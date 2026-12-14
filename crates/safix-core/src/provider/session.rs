//! One provider session: initialization, then reads, until EOF or
//! `rpc.shutdown`.
//!
//! Three threads. A reader moves bytes from standard input into the event
//! queue, so cancellations and deadlines are seen while an operation runs. One
//! worker owns the declarations and does the reads, one at a time, which is
//! the in-flight limit this endpoint advertises. The calling thread owns the
//! writer and every terminal transition: a result, a cancellation and a
//! deadline race only there, so exactly one of them is written for a request.
//!
//! A cancelled or expired read is answered at once; the worker finishes the
//! decryption it is in, and its result is discarded and wiped when it arrives.
//! A result that arrives at or after its request's deadline, because the
//! calling thread woke late, is discarded the same way and the request is
//! answered `deadline_exceeded`: no value is written once a deadline passes.
//! The endpoint does not kill a decrypting child: the drivers it shares with
//! `safix get` own their children, and a read that is abandoned has nothing
//! left to protect once its result is dropped.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender, SyncSender};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};
use zeroize::Zeroizing;

use super::address::{self, Resolved};
use super::frame::{ABSOLUTE_MAX_FRAME_BYTES, FrameDecoder};
use super::request::{Address, Call, Envelope, Initialize, Request};
use super::response::{self, Payload, refusal};
use super::{Kind, METHODS, OPENRPC, PROTOCOL, ProtocolError, SCHEME, VERSION, roots};
use crate::access::{self, Access, Supplied};
use crate::ciphertext::{self, Format};
use crate::declaration_file::DEFAULT_PROFILE;
use crate::git::Git;
use crate::nix::Nix;
use crate::progress::Silent;
use crate::{Error, Secret, Workspace, deliver};

/// The furthest ahead a deadline is honoured.
const HORIZON: Duration = Duration::from_secs(300);

/// Serve one session over `input` and `output`.
///
/// Returns when the client disconnects, after `rpc.shutdown`, or after a
/// protocol violation has been answered; none of these is an error of the
/// endpoint's.
///
/// # Errors
///
/// Only a failure to write to `output`.
pub fn serve<R, W>(input: R, output: W) -> std::io::Result<()>
where
    R: Read + Send + 'static,
    W: Write,
{
    let (events, inbox) = mpsc::sync_channel(64);
    let reader = events.clone();
    std::thread::spawn(move || read(input, &reader));
    let decoder = FrameDecoder::new(ABSOLUTE_MAX_FRAME_BYTES)
        .map_err(|_| std::io::Error::other("the frame limit is out of range"))?;
    Session {
        output,
        decoder,
        events,
        ready: None,
        last_id: 0,
        pending: None,
    }
    .run(&inbox)
}

enum Event {
    Bytes(Zeroizing<Vec<u8>>),
    End,
    Done {
        id: u64,
        outcome: Result<Zeroizing<Vec<u8>>, ProtocolError>,
    },
}

fn read<R: Read>(mut input: R, events: &SyncSender<Event>) {
    let mut buffer = Zeroizing::new([0_u8; 8192]);
    loop {
        match input.read(&mut *buffer) {
            Ok(0) | Err(_) => {
                let _ = events.send(Event::End);
                return;
            }
            Ok(count) => {
                let Some(bytes) = buffer.get(..count) else {
                    let _ = events.send(Event::End);
                    return;
                };
                if events
                    .send(Event::Bytes(Zeroizing::new(bytes.to_vec())))
                    .is_err()
                {
                    return;
                }
            }
        }
    }
}

struct Ready {
    jobs: Sender<Job>,
    limit: usize,
}

struct Pending {
    id: u64,
    deadline: Instant,
    cancelled: Arc<AtomicBool>,
}

struct Job {
    id: u64,
    deadline: Instant,
    cancelled: Arc<AtomicBool>,
    call: Call,
}

#[derive(PartialEq, Eq)]
enum Flow {
    Continue,
    Close,
}

struct Session<W> {
    output: W,
    decoder: FrameDecoder,
    events: SyncSender<Event>,
    ready: Option<Ready>,
    last_id: u64,
    pending: Option<Pending>,
}

/// The deadline a request carries, on the monotonic clock, or `None` when it
/// has passed.
fn deadline(unix_ms: u64) -> Option<Instant> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|now| u64::try_from(now.as_millis()).ok())?;
    let remaining = unix_ms
        .checked_sub(now)
        .filter(|remaining| *remaining > 0)?;
    Instant::now().checked_add(Duration::from_millis(remaining).min(HORIZON))
}

const EXPIRED: ProtocolError =
    ProtocolError::new(Kind::DeadlineExceeded, "the request deadline passed");

impl<W: Write> Session<W> {
    fn run(mut self, inbox: &Receiver<Event>) -> std::io::Result<()> {
        loop {
            let event = match &self.pending {
                Some(pending) => {
                    match inbox
                        .recv_timeout(pending.deadline.saturating_duration_since(Instant::now()))
                    {
                        Ok(event) => event,
                        Err(RecvTimeoutError::Timeout) => {
                            self.expire()?;
                            continue;
                        }
                        Err(RecvTimeoutError::Disconnected) => return Ok(()),
                    }
                }
                None => match inbox.recv() {
                    Ok(event) => event,
                    Err(_) => return Ok(()),
                },
            };
            let flow = match event {
                Event::End => Flow::Close,
                Event::Done { id, outcome } => self.done(id, outcome)?,
                Event::Bytes(bytes) => self.bytes(&bytes)?,
            };
            if flow == Flow::Close {
                return Ok(());
            }
        }
    }

    fn send(&mut self, frame: &[u8]) -> std::io::Result<()> {
        self.output.write_all(frame)?;
        self.output.flush()
    }

    fn refuse(&mut self, id: Option<u64>, refusal: ProtocolError) -> std::io::Result<()> {
        self.send(&response::error(id, refusal))
    }

    fn expire(&mut self) -> std::io::Result<()> {
        if let Some(pending) = self.pending.take() {
            pending.cancelled.store(true, Ordering::SeqCst);
            self.refuse(Some(pending.id), EXPIRED)?;
        }
        Ok(())
    }

    fn done(
        &mut self,
        id: u64,
        outcome: Result<Zeroizing<Vec<u8>>, ProtocolError>,
    ) -> std::io::Result<Flow> {
        if self
            .pending
            .as_ref()
            .is_some_and(|pending| pending.id == id)
            && let Some(pending) = self.pending.take()
        {
            if Instant::now() >= pending.deadline {
                self.refuse(Some(id), EXPIRED)?;
                return Ok(Flow::Continue);
            }
            match outcome {
                Ok(frame) => self.send(&frame)?,
                Err(refusal) => self.refuse(Some(id), refusal)?,
            }
        }
        Ok(Flow::Continue)
    }

    fn bytes(&mut self, bytes: &[u8]) -> std::io::Result<Flow> {
        let frames = match self.decoder.push(bytes) {
            Ok(frames) => frames,
            Err(refusal) => {
                self.refuse(None, refusal)?;
                return Ok(Flow::Close);
            }
        };
        for frame in frames {
            let flow = match Request::decode(&frame) {
                Ok(request) => self.handle(request)?,
                Err(refusal) => {
                    self.refuse(None, refusal)?;
                    Flow::Close
                }
            };
            if flow == Flow::Close {
                return Ok(Flow::Close);
            }
        }
        Ok(Flow::Continue)
    }

    /// Refuse an id that does not increase; record one that does.
    fn fresh(&mut self, envelope: Envelope) -> bool {
        if envelope.id <= self.last_id {
            return false;
        }
        self.last_id = envelope.id;
        true
    }

    fn limit(&self) -> usize {
        self.ready
            .as_ref()
            .map_or(ABSOLUTE_MAX_FRAME_BYTES, |ready| ready.limit)
    }

    fn handle(&mut self, request: Request) -> std::io::Result<Flow> {
        let envelope = match &request {
            Request::Response => return Ok(Flow::Close),
            Request::Ignored => return Ok(Flow::Continue),
            Request::Cancel(id) => {
                if self
                    .pending
                    .as_ref()
                    .is_some_and(|pending| pending.id == *id)
                    && let Some(pending) = self.pending.take()
                {
                    pending.cancelled.store(true, Ordering::SeqCst);
                    self.refuse(
                        Some(pending.id),
                        ProtocolError::new(Kind::Cancelled, "the request was cancelled"),
                    )?;
                }
                return Ok(Flow::Continue);
            }
            Request::Discover(envelope)
            | Request::Initialize(envelope, _)
            | Request::InvalidInitialize(envelope, _)
            | Request::Shutdown(envelope)
            | Request::Call(envelope, _)
            | Request::Unadvertised(envelope)
            | Request::UnknownMethod(envelope)
            | Request::Refused(envelope, _) => *envelope,
        };
        if !self.fresh(envelope) {
            self.refuse(
                None,
                ProtocolError::new(Kind::InvalidRequest, "the request id does not increase"),
            )?;
            return Ok(Flow::Close);
        }
        let id = Some(envelope.id);
        let Some(due) = deadline(envelope.deadline_unix_ms) else {
            self.refuse(id, EXPIRED)?;
            return Ok(
                if self.ready.is_some() || matches!(request, Request::Discover(_)) {
                    Flow::Continue
                } else {
                    Flow::Close
                },
            );
        };
        if let Request::Discover(_) = request {
            let frame = response::result(envelope.id, &discovery(), self.limit());
            match frame {
                Ok(frame) => self.send(&frame)?,
                Err(refusal) => self.refuse(id, refusal)?,
            }
            return Ok(Flow::Continue);
        }
        if self.ready.is_none() {
            return match request {
                Request::Initialize(_, initialize) => self.initialize(envelope.id, &initialize),
                Request::InvalidInitialize(_, refusal) => {
                    self.refuse(id, refusal)?;
                    Ok(Flow::Close)
                }
                _ => {
                    self.refuse(
                        id,
                        ProtocolError::new(Kind::InvalidRequest, "the session is not initialized"),
                    )?;
                    Ok(Flow::Close)
                }
            };
        }
        self.ready_request(request, envelope, due)
    }

    /// A request after initialization.
    fn ready_request(
        &mut self,
        request: Request,
        envelope: Envelope,
        due: Instant,
    ) -> std::io::Result<Flow> {
        let id = Some(envelope.id);
        match request {
            Request::Initialize(..) | Request::InvalidInitialize(..) => {
                self.refuse(
                    id,
                    ProtocolError::new(Kind::InvalidRequest, "the session is already initialized"),
                )?;
                Ok(Flow::Close)
            }
            Request::Shutdown(_) => {
                if let Some(pending) = self.pending.take() {
                    pending.cancelled.store(true, Ordering::SeqCst);
                }
                let frame = response::result(envelope.id, &json!({}), self.limit());
                if let Ok(frame) = frame {
                    self.send(&frame)?;
                }
                Ok(Flow::Close)
            }
            Request::Unadvertised(_) => {
                self.refuse(
                    id,
                    ProtocolError::new(Kind::CapabilityRequired, "safix serves reads only"),
                )?;
                Ok(Flow::Continue)
            }
            Request::UnknownMethod(_) => {
                self.refuse(
                    id,
                    ProtocolError::new(Kind::MethodNotFound, "method not found"),
                )?;
                Ok(Flow::Continue)
            }
            Request::Refused(_, refusal) => {
                self.refuse(id, refusal)?;
                Ok(Flow::Continue)
            }
            Request::Call(_, call) => {
                if self.pending.is_some() {
                    self.refuse(
                        id,
                        ProtocolError::new(Kind::Unavailable, "one request is served at a time"),
                    )?;
                    return Ok(Flow::Continue);
                }
                let cancelled = Arc::new(AtomicBool::new(false));
                let job = Job {
                    id: envelope.id,
                    deadline: due,
                    cancelled: Arc::clone(&cancelled),
                    call,
                };
                let sent = self
                    .ready
                    .as_ref()
                    .is_some_and(|ready| ready.jobs.send(job).is_ok());
                if sent {
                    self.pending = Some(Pending {
                        id: envelope.id,
                        deadline: due,
                        cancelled,
                    });
                } else {
                    self.refuse(id, ProtocolError::new(Kind::Internal, "the worker stopped"))?;
                    return Ok(Flow::Close);
                }
                Ok(Flow::Continue)
            }
            Request::Discover(_) | Request::Cancel(_) | Request::Ignored | Request::Response => {
                Ok(Flow::Continue)
            }
        }
    }

    fn initialize(&mut self, id: u64, initialize: &Initialize) -> std::io::Result<Flow> {
        if initialize.protocol != PROTOCOL || !initialize.versions.contains(&VERSION) {
            self.refuse(
                Some(id),
                ProtocolError::new(
                    Kind::UnsupportedVersion,
                    "safix speaks secretspec.provider version 1 only",
                ),
            )?;
            return Ok(Flow::Close);
        }
        let holder = if initialize.scheme == SCHEME {
            address::holder(&initialize.uri)
        } else {
            Err(ProtocolError::new(
                Kind::InvalidParams,
                "the scheme is not safix",
            ))
        };
        let holder = match holder {
            Ok(holder) => holder,
            Err(refusal) => {
                self.refuse(Some(id), refusal)?;
                return Ok(Flow::Close);
            }
        };
        let limit = initialize.max_frame_bytes.min(ABSOLUTE_MAX_FRAME_BYTES);
        if let Err(refusal) = self.decoder.set_limit(limit) {
            self.refuse(Some(id), refusal)?;
            return Ok(Flow::Close);
        }
        let context = Context {
            holder,
            base_dir: initialize.base_dir.clone(),
            profile: initialize.profile.clone(),
            reason: initialize.reason.clone(),
            limit,
            loaded: None,
        };
        let (jobs, queue) = mpsc::channel();
        let events = self.events.clone();
        std::thread::spawn(move || work(context, &queue, &events));
        self.ready = Some(Ready { jobs, limit });
        let result = json!({
            "protocol": PROTOCOL,
            "version": VERSION,
            "server": { "name": SCHEME, "version": env!("CARGO_PKG_VERSION") },
            "methods": METHODS,
            "capabilities": {},
            "limits": { "max_frame_bytes": limit, "max_in_flight": 1 },
            "application": { "provider": {
                "name": SCHEME,
                "display_uri": initialize.uri,
                "supported_coordinates": [],
                "generated_value_persistence": "persist",
                "prompted_value_persistence": "persist",
                "storage_identity": initialize.uri,
                "entry_container_identity": initialize.uri,
                "physical_store_path": null,
            }},
        });
        match response::result(id, &result, limit) {
            Ok(frame) => self.send(&frame)?,
            Err(refusal) => {
                self.refuse(Some(id), refusal)?;
                return Ok(Flow::Close);
            }
        }
        Ok(Flow::Continue)
    }
}

/// The `OpenRPC` document, with this build's version filled in.
fn discovery() -> Value {
    let mut document: Value = serde_json::from_str(OPENRPC).unwrap_or(Value::Null);
    if let Some(server) = document.pointer_mut("/x-secretspec/server/version") {
        *server = Value::String(env!("CARGO_PKG_VERSION").to_owned());
    }
    document
}

fn work(mut context: Context, queue: &Receiver<Job>, events: &SyncSender<Event>) {
    for job in queue {
        if job.cancelled.load(Ordering::SeqCst) || Instant::now() >= job.deadline {
            continue;
        }
        let outcome = context.run(job.id, &job.call);
        if events
            .send(Event::Done {
                id: job.id,
                outcome,
            })
            .is_err()
        {
            return;
        }
    }
}

/// The worker's state: what initialization said, and the declarations once
/// the first operation has loaded them.
struct Context {
    holder: Option<String>,
    base_dir: Option<String>,
    profile: Option<String>,
    reason: Option<String>,
    limit: usize,
    loaded: Option<Loaded>,
}

struct Loaded {
    workspace: Workspace,
    holder: String,
}

/// A stored value an address reached, with where it is.
struct Stored {
    name: String,
    path: PathBuf,
    key: String,
}

impl Context {
    fn run(&mut self, id: u64, call: &Call) -> Result<Zeroizing<Vec<u8>>, ProtocolError> {
        let limit = self.limit;
        let profile = self.profile.clone();
        let reason = self.reason.clone();
        let loaded = self.load()?;
        let resolve = |address: &Address| {
            address::resolve(
                &loaded.workspace,
                &loaded.holder,
                profile.as_deref(),
                address,
            )
        };
        match call {
            Call::ResolveAddress(target) => match resolve(target)? {
                Resolved::Entry { name, .. } => {
                    response::result(id, &json!({ "coordinates": { "item": name } }), limit)
                }
                Resolved::Missing => Err(ProtocolError::new(
                    Kind::InvalidParams,
                    "nothing is declared under this address",
                )),
            },
            Call::Exists(target) => {
                let exists = match resolve(target)? {
                    Resolved::Entry { placement, name } => {
                        loaded.stored(&name, &placement)?.is_some()
                    }
                    Resolved::Missing => false,
                };
                response::result(id, &json!({ "exists": exists }), limit)
            }
            Call::Get(target) => {
                let stored = match resolve(target)? {
                    Resolved::Entry { placement, name } => loaded.stored(&name, &placement)?,
                    Resolved::Missing => None,
                };
                let Some(stored) = stored else {
                    return response::result(id, &json!({ "status": "missing" }), limit);
                };
                let mut values = loaded.read(reason, std::slice::from_ref(&stored))?;
                let value = values.remove(&stored.name).ok_or(INTERNAL)?;
                let mut payload = Payload::begin(id);
                payload.raw(r#"{"status":"found","value":"#);
                payload.secret(&value)?;
                payload.raw(r#","expires_at_unix_ms":null}"#);
                payload.finish(limit)
            }
            Call::GetMany(batch) => {
                let mut reached = Vec::with_capacity(batch.len());
                let mut stored = Vec::new();
                for (name, target) in batch {
                    let found = match resolve(target)? {
                        Resolved::Entry { placement, name } => loaded.stored(&name, &placement)?,
                        Resolved::Missing => None,
                    };
                    reached.push((name, found.as_ref().map(|found| found.name.clone())));
                    if let Some(found) = found
                        && !stored.iter().any(|known: &Stored| known.name == found.name)
                    {
                        stored.push(found);
                    }
                }
                let values = if stored.is_empty() {
                    BTreeMap::new()
                } else {
                    loaded.read(reason, &stored)?
                };
                let mut payload = Payload::begin(id);
                payload.raw(r#"{"results":["#);
                for (index, (name, entry)) in reached.iter().enumerate() {
                    if index > 0 {
                        payload.raw(",");
                    }
                    payload.raw(r#"{"name":"#);
                    payload.json(name.as_str())?;
                    match entry.as_ref().and_then(|entry| values.get(entry)) {
                        Some(value) => {
                            payload.raw(r#","status":"found","value":"#);
                            payload.secret(value)?;
                            payload.raw(r#","expires_at_unix_ms":null}"#);
                        }
                        None => payload.raw(r#","status":"missing"}"#),
                    }
                }
                payload.raw("]}");
                payload.finish(limit)
            }
            Call::Reflect { project, profile } => {
                let declarations = loaded.reflect(project, profile)?;
                response::result(
                    id,
                    &json!({ "schema_version": 1, "declarations": declarations }),
                    limit,
                )
            }
        }
    }

    /// The declarations, loaded at the first operation: the repository
    /// holding the manifest, refused unless its root is on the user's list.
    fn load(&mut self) -> Result<&Loaded, ProtocolError> {
        if self.loaded.is_none() {
            let base = self
                .base_dir
                .as_deref()
                .map(Path::new)
                .filter(|base| base.is_absolute())
                .ok_or(ProtocolError::new(
                    Kind::InvalidParams,
                    "the manifest directory is not known",
                ))?;
            std::env::set_current_dir(base).map_err(|_| {
                ProtocolError::new(
                    Kind::OperationFailed,
                    "the manifest directory cannot be entered",
                )
            })?;
            // The list is consulted on the root git reports, before anything
            // the repository declares is evaluated.
            let root = Git::from_environment()
                .repository_root()
                .map_err(|error| refusal(&error))?;
            let root = std::fs::canonicalize(&root).map_err(|_| {
                ProtocolError::new(Kind::OperationFailed, "safix::not_a_repository")
            })?;
            if !roots::allowed(&root).map_err(|error| refusal(&error))? {
                return Err(refusal(&Error::ProviderRootNotAllowed {
                    root: root.display().to_string(),
                }));
            }
            let workspace = Workspace::discover_with(Nix::from_environment())
                .map_err(|error| refusal(&error))?;
            let holder = match &self.holder {
                Some(holder) => holder.clone(),
                None => workspace.default_user().map_err(|error| refusal(&error))?,
            };
            self.loaded = Some(Loaded { workspace, holder });
        }
        self.loaded.as_ref().ok_or(INTERNAL)
    }
}

const INTERNAL: ProtocolError = ProtocolError::new(Kind::Internal, "internal error");

/// Whether a format's keys are readable without decrypting, and whether it
/// decrypts to one JSON document a key is selected from.
const fn keyed_json(format: Format) -> bool {
    matches!(format, Format::Yaml | Format::Json)
}

impl Loaded {
    /// Where `placement`'s value is stored, or `None` when it has no value
    /// yet: no ciphertext file, or a shared document without its key. Decides
    /// without decrypting.
    fn stored(&self, name: &str, placement: &str) -> Result<Option<Stored>, ProtocolError> {
        let found = self
            .workspace
            .resolve(&self.holder, placement)
            .map_err(|error| refusal(&error))?;
        let path = self
            .workspace
            .vault_absolute(&found.file)
            .map_err(|error| refusal(&error))?;
        if !path.is_file() {
            return Ok(None);
        }
        if !found.key.is_empty() && keyed_json(found.format) {
            let text = std::fs::read_to_string(&path).map_err(|_| {
                ProtocolError::new(Kind::OperationFailed, "safix::document_operation")
            })?;
            if !crate::sops::document::holds_key(&text, &found.key)
                .map_err(|error| refusal(&error))?
            {
                return Ok(None);
            }
        }
        Ok(Some(Stored {
            name: name.to_owned(),
            path,
            key: found.key.clone(),
        }))
    }

    /// Decrypt `stored`, each distinct keyed document once, recording each
    /// entry in the access log before its document is decrypted: one record
    /// per entry, the document's records flushed together.
    fn read(
        &self,
        reason: Option<String>,
        stored: &[Stored],
    ) -> Result<BTreeMap<String, Secret>, ProtocolError> {
        let names: Vec<&str> = stored.iter().map(|stored| stored.name.as_str()).collect();
        let access = Access::begin(
            &self.workspace,
            access::Verb::Provider,
            reason.map(Supplied::protocol),
            &self.holder,
            &names,
            &Silent,
        )
        .map_err(|error| refusal(&error))?;
        let mut documents: BTreeMap<&Path, Vec<&Stored>> = BTreeMap::new();
        for entry in stored {
            documents
                .entry(entry.path.as_path())
                .or_default()
                .push(entry);
        }
        let identities = ciphertext::Identities::from_environment();
        let mut values = BTreeMap::new();
        for (path, entries) in documents {
            let in_document: Vec<&str> = entries.iter().map(|entry| entry.name.as_str()).collect();
            access
                .record_each(&Silent, access::Mode::Named, &self.holder, &in_document)
                .map_err(|error| refusal(&error))?;
            let format = Format::from_path(path).map_err(|error| refusal(&error))?;
            let once = entries.len() > 1
                && keyed_json(format)
                && identities.age_ssh_key_paths.is_empty()
                && entries.iter().all(|entry| !entry.key.is_empty());
            if once {
                let decrypted = self
                    .workspace
                    .sops()
                    .decrypt_document_json(path, None)
                    .map_err(|error| refusal(&error))?;
                if decrypted.status != 0 {
                    return Err(response::sops_status(decrypted.status));
                }
                let mut document = Zeroizing::new(Vec::new());
                decrypted.value.write_to(&mut *document).map_err(|_| {
                    ProtocolError::new(Kind::OperationFailed, "safix::secret_unreadable")
                })?;
                for entry in entries {
                    let source = ciphertext::Source {
                        path: path.to_path_buf(),
                        format,
                        key: entry.key.clone(),
                    };
                    let value = ciphertext::extract_json(&document, &source)
                        .map_err(|error| refusal(&error))?;
                    values.insert(entry.name.clone(), value);
                }
            } else {
                for entry in entries {
                    let decrypted = self
                        .workspace
                        .sops()
                        .decrypt_key(path, &entry.key)
                        .map_err(|error| refusal(&error))?;
                    if decrypted.status != 0 {
                        return Err(response::sops_status(decrypted.status));
                    }
                    values.insert(entry.name.clone(), decrypted.value);
                }
            }
        }
        Ok(values)
    }

    /// The holder's stored entries in `profile`, keyed by variable, as
    /// secretspec declarations; never a default.
    fn reflect(&self, project: &str, profile: &str) -> Result<Value, ProtocolError> {
        let contract = self.workspace.contract().map_err(|error| refusal(&error))?;
        if contract
            .project
            .as_ref()
            .is_some_and(|declared| declared.name != project)
        {
            return Err(ProtocolError::new(
                Kind::InvalidParams,
                "the request names another project",
            ));
        }
        if profile != DEFAULT_PROFILE && !contract.profiles.contains_key(profile) {
            return Err(ProtocolError::new(
                Kind::InvalidParams,
                "safix::unknown_profile",
            ));
        }
        let served = deliver::deliverable_in(&self.workspace, &self.holder, profile)
            .map_err(|error| refusal(&error))?;
        let mut declarations = serde_json::Map::new();
        for (name, deliverable) in &served {
            if deliverable.placement.is_none() {
                continue;
            }
            let description = contract
                .entry(profile, name)
                .and_then(|entry| entry.description.clone())
                .unwrap_or_default();
            let declared = json!({
                "description": description,
                "required": deliverable.required,
                "ref": { "item": name },
            });
            if declarations
                .insert(deliverable.variable.clone(), declared)
                .is_some()
            {
                return Err(ProtocolError::new(
                    Kind::Conflict,
                    "two entries are delivered as one key",
                ));
            }
        }
        Ok(Value::Object(declarations))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn now_ms() -> u64 {
        u64::try_from(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_millis(),
        )
        .unwrap()
    }

    fn frame(value: &Value) -> String {
        let mut text = value.to_string();
        text.push('\n');
        text
    }

    fn initialize(id: u64, versions: &Value) -> String {
        frame(&json!({
            "jsonrpc": "2.0", "id": id, "method": "rpc.initialize",
            "_meta": { "deadline_unix_ms": now_ms().saturating_add(10_000) },
            "params": {
                "protocol": "secretspec.provider", "versions": versions,
                "client": { "name": "test", "version": "1" },
                "limits": { "max_frame_bytes": 32_768, "max_in_flight": 8 },
                "client_methods": [],
                "application": { "scheme": "safix", "uri": "safix://alice", "context": {
                    "project": "demo", "profile": "default", "base_dir": null, "reason": null,
                    "requested_authorization_duration_ms": null
                }}
            }
        }))
    }

    fn request(id: u64, method: &str, params: &Value) -> String {
        frame(&json!({
            "jsonrpc": "2.0", "id": id, "method": method,
            "_meta": { "deadline_unix_ms": now_ms().saturating_add(10_000) }, "params": params,
        }))
    }

    /// Every response a transcript draws, in order.
    fn transcript(input: &str) -> Vec<Value> {
        let mut output = Vec::new();
        serve(std::io::Cursor::new(input.as_bytes().to_vec()), &mut output).unwrap();
        String::from_utf8(output)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }

    fn kind(response: &Value) -> &str {
        response
            .pointer("/error/data/kind")
            .and_then(Value::as_str)
            .unwrap_or("none")
    }

    #[test]
    fn initialization_advertises_reads_only() {
        let responses = transcript(&initialize(1, &json!([1])));
        let result = responses
            .first()
            .and_then(|response| response.get("result"))
            .unwrap();
        assert_eq!(result.get("methods"), Some(&json!(METHODS)));
        assert_eq!(
            result.get("limits"),
            Some(&json!({ "max_frame_bytes": 32_768, "max_in_flight": 1 }))
        );
        assert_eq!(
            result.pointer("/application/provider/supported_coordinates"),
            Some(&json!([]))
        );
        assert_eq!(
            result.pointer("/application/provider/generated_value_persistence"),
            Some(&json!("persist"))
        );
    }

    #[test]
    fn a_version_other_than_1_is_refused_and_closes() {
        let input = format!(
            "{}{}",
            initialize(1, &json!([2])),
            request(2, "rpc.discover", &json!({}))
        );
        let responses = transcript(&input);
        assert_eq!(responses.len(), 1);
        assert_eq!(responses.first().map(kind), Some("unsupported_version"));
    }

    #[test]
    fn an_application_request_before_initialization_is_refused() {
        let responses = transcript(&request(1, "provider.get", &json!({})));
        assert_eq!(responses.first().map(kind), Some("invalid_request"));
    }

    #[test]
    fn writes_are_not_advertised() {
        let input = format!(
            "{}{}{}",
            initialize(1, &json!([1])),
            request(
                2,
                "provider.set",
                &json!({ "address": {}, "value": "CANARY" })
            ),
            request(3, "provider.delete", &json!({})),
        );
        let responses = transcript(&input);
        assert_eq!(responses.get(1).map(kind), Some("capability_required"));
        assert_eq!(responses.get(2).map(kind), Some("capability_required"));
    }

    #[test]
    fn discovery_lists_the_advertised_methods() {
        let responses = transcript(&request(1, "rpc.discover", &json!({})));
        let document = responses
            .first()
            .and_then(|response| response.get("result"))
            .unwrap();
        assert_eq!(
            document.pointer("/x-secretspec/methods"),
            Some(&json!(METHODS))
        );
        let names: Vec<&str> = document
            .get("methods")
            .and_then(Value::as_array)
            .unwrap()
            .iter()
            .filter_map(|method| method.get("name").and_then(Value::as_str))
            .filter(|name| name.starts_with("provider."))
            .collect();
        assert_eq!(names, METHODS);
    }

    #[test]
    fn an_id_that_does_not_increase_closes_the_session() {
        let input = format!(
            "{}{}{}",
            initialize(1, &json!([1])),
            request(1, "rpc.discover", &json!({})),
            request(5, "rpc.discover", &json!({})),
        );
        let responses = transcript(&input);
        assert_eq!(responses.len(), 2);
        assert_eq!(responses.get(1).map(kind), Some("invalid_request"));
    }

    #[test]
    fn a_null_base_dir_is_refused_at_the_first_read() {
        let input = format!(
            "{}{}",
            initialize(1, &json!([1])),
            request(
                2,
                "provider.get",
                &json!({ "address": { "kind": "native", "coordinates": { "item": "a" } } })
            ),
        );
        let responses = transcript(&input);
        // EOF can win the race with the worker, which is a disconnect and owes
        // nothing; when the answer is written it is this refusal.
        if let Some(answer) = responses.get(1) {
            assert_eq!(kind(answer), "invalid_params");
        }
    }

    #[test]
    fn shutdown_answers_an_empty_result_and_closes() {
        let input = format!(
            "{}{}{}",
            initialize(1, &json!([1])),
            request(2, "rpc.shutdown", &json!({})),
            request(3, "rpc.discover", &json!({})),
        );
        let responses = transcript(&input);
        assert_eq!(responses.len(), 2);
        assert_eq!(
            responses.get(1).and_then(|response| response.get("result")),
            Some(&json!({}))
        );
    }

    #[test]
    fn an_expired_deadline_is_refused_without_closing() {
        let expired = frame(&json!({
            "jsonrpc": "2.0", "id": 2, "method": "rpc.discover",
            "_meta": { "deadline_unix_ms": 1 }, "params": {},
        }));
        let input = format!("{}{}", expired, request(3, "rpc.discover", &json!({})));
        let responses = transcript(&input);
        assert_eq!(responses.first().map(kind), Some("deadline_exceeded"));
        assert!(
            responses
                .get(1)
                .is_some_and(|response| response.get("result").is_some())
        );
    }

    #[test]
    fn a_result_that_arrives_after_its_deadline_is_not_sent() {
        let mut output = Vec::new();
        let (events, _inbox) = mpsc::sync_channel(1);
        let mut session = Session {
            output: &mut output,
            decoder: FrameDecoder::new(ABSOLUTE_MAX_FRAME_BYTES).unwrap(),
            events,
            ready: None,
            last_id: 7,
            pending: Some(Pending {
                id: 7,
                deadline: Instant::now(),
                cancelled: Arc::new(AtomicBool::new(false)),
            }),
        };
        let late = Zeroizing::new(
            br#"{"jsonrpc":"2.0","id":7,"result":{"status":"found","value":"CANARY-late"}}"#
                .to_vec(),
        );
        session.done(7, Ok(late)).unwrap();
        drop(session);
        let text = String::from_utf8(output).unwrap();
        assert!(!text.contains("CANARY"), "{text}");
        let response: Value = serde_json::from_str(text.trim()).unwrap();
        assert_eq!(response.get("id"), Some(&json!(7)));
        assert_eq!(kind(&response), "deadline_exceeded");
    }
}
