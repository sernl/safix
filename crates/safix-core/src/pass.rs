//! The operator's `pass` store, and the whole of how `sync` reaches it.
//!
//! One transport: the store's own command. Four invocations and no others,
//! which is the whole argument surface this module has:
//!
//! - read: `pass show <path>`, the whole record on standard output.
//! - write: `pass insert --multiline --force <path>`, the whole record body on
//!   standard input until EOF. `--multiline` is what makes the read go to EOF;
//!   `--force` is what suppresses the overwrite prompt, so a run never blocks
//!   on a question a non-interactive check cannot answer.
//! - list: the `*.gpg` filenames under the store root, with the suffix removed.
//! - preflight: the store root is a directory carrying a `.gpg-id`.
//!
//! `pass rm`, `pass init`, `pass generate`, `pass otp` and `pass git` are never
//! run: no mode deletes an entry, a store's `.gpg-id` is its own audience
//! declaration and writing one would be safix deciding who can read somebody
//! else's store, and safix mints its own values through its own generators.
//!
//! The store root reaches every child as `PASSWORD_STORE_DIR` in its
//! environment, and that is the only variable this module sets. A root is a
//! *location* rather than a value, which is why it may travel there at all: the
//! rule is that no value and no field travels an argument vector or an
//! environment variable, and where a store lives is neither.
//!
//! # The record layout, which is safix's own
//!
//! `pass` fixes no metadata schema. Its own convention is that the value is the
//! first line and further information follows it, and the machine-readable
//! spellings `login:`, `url:` and `notes:` are browserpass's rather than the
//! tool's. So unlike every other target, safix *defines* the layout here.
//!
//! A write emits the value's bytes, then — only when at least one field is
//! declared — one blank line, then one `<key>: <value>` line per set field in
//! [`FIELD_KEYS`] order, omitting a field that is unset and the `tags` line
//! when the list is empty. `tags` is joined with `", "`.
//!
//! A read is the inverse: the field block is the maximal suffix of lines every
//! one of which matches `^(login|url|notes|tags): `, one immediately preceding
//! empty line is consumed as the separator when it is there, and the value is
//! every byte before that, verbatim. A body with no such suffix is a value and
//! nothing else, which is what keeps a record safix wrote with no field
//! indistinguishable from one a person wrote by hand.
//!
//! Three properties follow, and they are why this layout rather than another. A
//! single-line value with no declared field round-trips as exactly its own
//! bytes. `pass show -c` and browserpass keep working, because the value is
//! still the first line and the field spellings are the ones they already read.
//! A multi-line value keeps its own last line, because the blank separator is
//! what tells the value's end from the field block's start.
//!
//! The one ambiguity this leaves is stated rather than engineered away: a
//! *value* whose own trailing lines all look like `url: …` reads back as
//! fields. Refusing such a value would be a safix-invented limitation on a
//! store that carries it fine, and a private framing marker would make the
//! record unreadable by the tools above — `pass -c` would copy a brace and
//! browserpass would find no password. The blank separator is what keeps
//! safix's own writes out of that case: a value is always written newline
//! terminated and followed by an empty line, so the parse strips exactly what
//! the write added and the round trip is byte-exact for every value, a trailing
//! newline included.
//!
//! # What the tool's own behaviour requires, measured rather than assumed
//!
//! Read out of `pass` against scratch stores minted by
//! `crates/safix/tests/pass_cli.rs`, which is the one place a store is created
//! and the only place these claims are made against the tool rather than
//! against a model:
//!
//! - `pass insert --multiline --force` reads the body to EOF and stores it, and
//!   replaces an existing entry without a prompt.
//! - `pass show` prints that body back byte for byte. It adds nothing, which is
//!   why [`Secret::without_one_trailing_newline`] is *not* applied here:
//!   `crates/safix-core/src/store.rs:47-50` records that keepassxc needs it
//!   because `show -s -a Password` appends a newline of its own, and that is a
//!   property of that command rather than of secrets.
//! - `--multiline` preserves a body's final newline byte for byte: a body
//!   ending in `\n` comes back ending in `\n`, and one ending without comes back
//!   without. That was `design.md`'s open question and this is its measured
//!   answer; `safix-pass-cli` is the check that keeps it answered.
//! - `pass show` on an absent entry exits non-zero, which is why absence is
//!   answered from the name listing rather than from a status: a declined
//!   decrypt exits non-zero too, and a `backup` mapping that read the two the
//!   same way would write over an entry it merely could not read.
//! - a `.gpg` file appears under the store root at the declared path, which is
//!   the listing's own coupling.
//!
//! [`Error::ValueSpansLines`] is not raised here either, and for the same shape
//! of reason: `crates/safix-core/src/store.rs:51-54` records that
//! `add --password-prompt` reads an entry's value as one line, so that refusal
//! is a keepassxc limitation rather than a truth about values. This transport
//! declares `multiline: true` and inherits no rule that was never about it.
//!
//! # The `*.gpg` listing is a measured coupling, and the alternative is worse
//!
//! [`Store::new`] walks the store root for `*.gpg` files and strips the suffix,
//! never opening one. That couples this module to the store's on-disk layout —
//! in one direction only, names and never content — and it is stated here the
//! way `store.rs:29-51` states its own measurements rather than left implicit.
//!
//! The alternative is parsing `pass ls`, which is `tree(1)` output: box-drawing
//! glyphs and colour. `store.rs:39-43` was willing to parse `ls -R -f` for
//! keepassxc precisely because that is a flat line-per-object format. A listing
//! is used for one thing, the lingering report, and building it on a rendering
//! meant for a human is how a report becomes wrong after somebody's `tree`
//! changes.
//!
//! # What is per-target here, and why each thing is
//!
//! Inside [`Endpoint`]: `unlock`, `read`, `write`, `list`, `capabilities`.
//! Outside it and deliberately so: the trailer parse and the blank separator,
//! because the layout is this target's; the companion entry and its suffix,
//! because it is a second object in the store's own namespace where keepassxc's
//! is a kdbx entry and clan's a safix entry; the `*.gpg` listing, for the
//! reason above; and the absence of a write burst, because a `pass` write is one
//! file and the deferred-pulls discipline at `crate::sync`'s own header exists
//! for a 292 MB whole-file rewrite that has no analogue here.

use std::collections::BTreeSet;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use zeroize::Zeroizing;

use crate::endpoint::{
    Capabilities, Channel, Endpoint, Existing, Field, FieldName, Reading, Record, ResolvedFields,
};
use crate::enroll::custody::named;
use crate::error::{Error, Result};
use crate::model::{Pass, PassMapping, PassMode};
use crate::secret::Secret;
use crate::sync::Outcome;

/// The environment variable that names the store's own command, for a consumer
/// whose `pass` is not on the path and for every check that drives the stub.
///
/// The shape `crate::enroll::custody::KEEPASSXC_OVERRIDE` has, resolved through
/// the same helper, so that "what an override spells" has one answer.
pub const PASS_OVERRIDE: &str = "SAFIX_PASS";

/// The store's own command [`PASS_OVERRIDE`] names, or `pass`.
#[must_use]
pub fn pass_cli() -> PathBuf {
    named(PASS_OVERRIDE, "pass")
}

/// The suffix safix reserves for the entry a two-way mapping records its last
/// agreement in.
///
/// The same string `modules/flake/safix/pass.nix` reserves, and the evaluation
/// refusal there is what keeps a declaration from naming one: the companion of
/// a declared path is that path plus this suffix, and a declared path carrying
/// the suffix is refused, so the two name spaces cannot overlap.
pub const STATE_SUFFIX: &str = ".safix-sync-state";

/// The entry a mapping's last agreement is recorded in, beside the entry
/// itself.
#[must_use]
pub fn companion_of(entry: &str) -> String {
    format!("{entry}{STATE_SUFFIX}")
}

/// Whether this entry path is one safix reserves rather than one a mapping may
/// name.
#[must_use]
pub fn is_companion(entry: &str) -> bool {
    entry.ends_with(STATE_SUFFIX)
}

/// The field spellings a record's trailing block carries, in the order a write
/// emits them and a read asks for them.
///
/// `login` rather than `username`: the ecosystem's own spelling is `login:`,
/// and the mapping between it and the declaration's name lives here rather than
/// in the report or in the declaration. The other three are spelled the same on
/// both sides.
pub const FIELD_KEYS: [&str; 4] = ["login", "url", "notes", "tags"];

/// The key one field is written under.
///
/// The literals rather than an index into [`FIELD_KEYS`]: one table is read
/// forwards by the parse and one is read per field by the write, and both name
/// the same four strings.
const fn key_of(field: FieldName) -> &'static str {
    match field {
        FieldName::Username => "login",
        FieldName::Url => "url",
        FieldName::Notes => "notes",
        FieldName::Tags => "tags",
    }
}

/// The field one key names, or none where the line is not a field line.
fn field_of(key: &str) -> Option<FieldName> {
    FieldName::ALL
        .into_iter()
        .find(|field| key_of(*field) == key)
}

/// What a store's own tools separate a tag list's elements with.
const TAG_SEPARATOR: &str = ", ";

/// The bytes one field's value contributes to a body.
///
/// A [`Field::Resolved`] is written through [`Secret::write_to`] rather than
/// read out as a slice, which is the type's own discipline: the plaintext does
/// not leave it.
fn append_field(body: &mut Vec<u8>, field: &Field) {
    match field {
        Field::Literal(text) => body.extend_from_slice(text.as_bytes()),
        // Into a `Vec` the caller holds inside a `Zeroizing`, which is what
        // makes this the one place a resolved field's bytes exist in the clear
        // and makes them go away when the body does.
        Field::Resolved(secret) => {
            let mut written = Vec::new();
            if secret.write_to(&mut written).is_ok() {
                body.extend_from_slice(&written);
            }
            written.fill(0);
        }
    }
}

/// The record body one write sends on standard input.
///
/// Zeroizing rather than a bare `Vec`, because this is the one buffer in which
/// a value and a resolved field exist as plaintext bytes: the body is what
/// crosses the pipe, so it has to be assembled, and it goes away when the write
/// returns.
pub(crate) fn body_of(record: &Record) -> Zeroizing<Vec<u8>> {
    let mut body: Vec<u8> = Vec::new();
    if let Some(value) = record.value.as_ref() {
        let _ = value.write_to(&mut body);
    }
    if !record.fields.declares() {
        return Zeroizing::new(body);
    }

    // The separator: the newline that terminates the value's own last line, and
    // then the empty line. Both are written unconditionally, which is what makes
    // the parse strip exactly what this added and the round trip byte-exact for
    // a value that ends in a newline of its own.
    body.extend_from_slice(b"\n\n");

    if let Some(username) = record.fields.username.as_ref() {
        append_line(&mut body, FieldName::Username, username);
    }
    if let Some(url) = record.fields.url.as_ref() {
        append_line(&mut body, FieldName::Url, url);
    }
    if let Some(notes) = record.fields.notes.as_ref() {
        append_line(&mut body, FieldName::Notes, notes);
    }
    if !record.fields.tags.is_empty() {
        body.extend_from_slice(key_of(FieldName::Tags).as_bytes());
        body.extend_from_slice(b": ");
        for (at, tag) in record.fields.tags.iter().enumerate() {
            if at > 0 {
                body.extend_from_slice(TAG_SEPARATOR.as_bytes());
            }
            append_field(&mut body, tag);
        }
        body.push(b'\n');
    }
    Zeroizing::new(body)
}

/// One `<key>: <value>` line, terminated.
fn append_line(body: &mut Vec<u8>, field: FieldName, value: &Field) {
    body.extend_from_slice(key_of(field).as_bytes());
    body.extend_from_slice(b": ");
    append_field(body, value);
    body.push(b'\n');
}

/// Where a body's own field block begins, or its length where there is none.
///
/// The maximal suffix of complete lines each of which is a field line. Computed
/// over bytes rather than over a `String`, because a value is arbitrary bytes
/// and a lossy conversion of it would be a value this module corrupted.
fn field_block_at(body: &[u8]) -> usize {
    // Every line's own byte range, terminator excluded. Built once and scanned
    // backwards, rather than walked by arithmetic over two indices at a time:
    // the maximal suffix is the whole question, and one pass each way is how it
    // is answered without an off-by-one to reason about.
    let mut lines: Vec<(usize, usize)> = Vec::new();
    let mut at = 0;
    while at < body.len() {
        let rest = body.get(at..).unwrap_or_default();
        if let Some(offset) = rest.iter().position(|byte| *byte == b'\n') {
            let end = at.saturating_add(offset);
            lines.push((at, end));
            at = end.saturating_add(1);
        } else {
            lines.push((at, body.len()));
            at = body.len();
        }
    }

    let mut start = body.len();
    for (begins, ends) in lines.into_iter().rev() {
        let line = body.get(begins..ends).unwrap_or_default();
        if !is_field_line(line) {
            break;
        }
        start = begins;
    }
    start
}

/// Whether one line, without its terminator, is a field line.
fn is_field_line(line: &[u8]) -> bool {
    FIELD_KEYS.into_iter().any(|key| {
        line.strip_prefix(key.as_bytes())
            .is_some_and(|rest| rest.starts_with(b": "))
    })
}

fn split_bytes_once<'a>(bytes: &'a [u8], separator: &[u8]) -> Option<(&'a [u8], &'a [u8])> {
    if separator.is_empty() {
        return None;
    }
    let index = bytes
        .windows(separator.len())
        .position(|part| part == separator)?;
    let (before, after) = bytes.split_at_checked(index)?;
    Some((before, after.strip_prefix(separator)?))
}

/// What one body holds: the value, and the fields the trailing block carries.
///
/// The inverse of [`body_of`]. A value of zero bytes is `None`, because a
/// record whose body is nothing but a field block holds no value.
pub(crate) fn record_from(bytes: &[u8]) -> Result<Record> {
    let start = field_block_at(bytes);
    let mut fields = ResolvedFields::default();

    if start < bytes.len() {
        let block = bytes.get(start..).unwrap_or_default();
        for line in block.split(|byte| *byte == b'\n') {
            if line.is_empty() {
                continue;
            }
            let Some((key, rest)) = split_bytes_once(line, b": ") else {
                continue;
            };
            let key = std::str::from_utf8(key).map_err(|_| Error::DocumentOperation {
                operation: "read pass metadata",
                path: "pass entry".into(),
                cause: "field name is not UTF-8".into(),
            })?;
            let Some(field) = field_of(key) else {
                continue;
            };
            let carried = |bytes: &[u8]| -> Result<Field> {
                Ok(Field::Resolved(Secret::read_from(&mut &*bytes)?))
            };
            match field {
                FieldName::Username => fields.username = Some(carried(rest)?),
                FieldName::Url => fields.url = Some(carried(rest)?),
                FieldName::Notes => fields.notes = Some(carried(rest)?),
                FieldName::Tags => {
                    let mut remaining = rest;
                    while let Some((tag, rest)) =
                        split_bytes_once(remaining, TAG_SEPARATOR.as_bytes())
                    {
                        fields.tags.push(carried(tag)?);
                        remaining = rest;
                    }
                    fields.tags.push(carried(remaining)?);
                }
            }
        }
    }

    // The separator, consumed: the newline that terminated the value's own last
    // line and the empty line after it, and only where a field block exists. A
    // body that is a value and nothing else is taken verbatim, which is what
    // keeps a trailing newline the operator stored.
    let head = bytes.get(..start).unwrap_or_default();
    let value_bytes = if start == bytes.len() {
        head
    } else if let Some(rest) = head.strip_suffix(b"\n\n") {
        rest
    } else if let Some(rest) = head.strip_suffix(b"\n") {
        rest
    } else {
        head
    };

    let value = if value_bytes.is_empty() {
        None
    } else {
        let mut source = value_bytes;
        Some(Secret::read_from(&mut source)?)
    };
    Ok(Record { value, fields })
}

fn matches_record(expected: &Record, held: &Record) -> bool {
    let same = match (&expected.value, &held.value) {
        (Some(ours), Some(theirs)) => ours.equals(theirs),
        (None, None) => true,
        _ => false,
    };
    same && expected.fields.diff(&held.fields).is_empty()
}

pub(crate) fn checked_body(
    target: &'static str,
    address: &str,
    record: &Record,
) -> Result<Zeroizing<Vec<u8>>> {
    let body = body_of(record);
    if !matches_record(record, &record_from(&body)?) {
        return Err(Error::StoreWriteRefused {
            target,
            address: address.to_owned(),
            reason: String::from(
                "the record would read back as an empty value or a different field block",
            ),
            remedy: String::from(
                "Encode the value or change its trailing field lines before syncing.",
            ),
        });
    }
    Ok(body)
}

pub(crate) fn confirm_record(
    target: &'static str,
    address: &str,
    record: &Record,
    held: Option<Record>,
) -> Result<()> {
    if held.is_some_and(|held| matches_record(record, &held)) {
        Ok(())
    } else {
        Err(Error::StoreWriteNotHeld {
            target,
            address: address.to_owned(),
        })
    }
}

/// One `pass` store, for the length of one run.
///
/// No `Debug`: nothing here is a value, but a listing of an operator's entry
/// names is not something a stray formatting call should be able to print.
pub struct Store {
    program: PathBuf,
    root: PathBuf,
    names: BTreeSet<String>,
}

impl Store {
    /// The declared store, checked to be one, with its own names read.
    ///
    /// The check happens here rather than in `Endpoint::unlock` and before
    /// any mapping is read, which is what makes it a refusal that costs the
    /// operator nothing: a run that treated an absent store as an empty one
    /// would report every mapping as one-sided and, in `backup` mode, write.
    ///
    /// # Errors
    ///
    /// [`Error::NoPassStore`] when the expanded root is not a directory or
    /// carries no `.gpg-id` anywhere in the declared tree. `mappings` is how
    /// many are declared against it, which the refusal names so the operator
    /// knows how much of the run this stopped.
    pub fn new(store: &str, mappings: usize) -> Result<Self> {
        let root = expanded(store);
        if !root.is_dir() || !holds_recipients(&root) {
            return Err(Error::NoPassStore {
                store: root.display().to_string(),
                mappings,
            });
        }
        let mut names = BTreeSet::new();
        collect_names(&root, &root, ".gpg", &mut names);
        Ok(Self {
            program: pass_cli(),
            root,
            names,
        })
    }

    /// The store this run is converging against, for a report that names it.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Whether the store holds this entry.
    ///
    /// Answered from the listing taken when the store was read rather than by
    /// asking about the entry, because `pass show` exits non-zero both for an
    /// entry that is not there and for a decrypt the operator's agent declined,
    /// and a `backup` mapping that read the two the same way would write over
    /// an entry it merely could not read.
    #[must_use]
    pub fn holds(&self, entry: &str) -> bool {
        self.names.contains(entry)
    }

    /// Every entry the store holds, in path order.
    ///
    /// What the report's information line about entries no mapping declares is
    /// computed from, companion entries included: a companion whose own entry
    /// is gone is exactly as much of a leftover as the entry would have been.
    pub fn entries(&self) -> impl Iterator<Item = &str> {
        self.names.iter().map(String::as_str)
    }

    /// What this transport can carry beside a value, and whether its value
    /// channel takes more than one line.
    ///
    /// The other half of `modules/flake/safix/fields.nix`'s `channels.pass`,
    /// which is what the nix half refuses a declaration against;
    /// `modules/flake/checks/pass.nix` holds that module's own table equal to
    /// the shared one. All four are `Stdin` because the whole body crosses on
    /// one pipe, and `multiline` is true because `pass insert --multiline`
    /// reads to EOF — so [`Error::FieldUnsupported`],
    /// [`Error::FieldSourceInArgv`] and [`Error::ValueSpansLines`] are all
    /// unreachable for this target.
    #[must_use]
    pub const fn capabilities(&self) -> Capabilities {
        Capabilities {
            username: Channel::Stdin,
            url: Channel::Stdin,
            notes: Channel::Stdin,
            tags: Channel::Stdin,
            multiline: true,
        }
    }

    /// What the store holds for one entry, or nothing where it holds no such
    /// entry.
    ///
    /// # Errors
    ///
    /// [`Error::PassUnavailable`] when the command cannot be run,
    /// [`Error::PassLocked`] when the operator's own agent declined the
    /// decrypt, and [`Error::PassCommandFailed`] for every other non-zero exit.
    pub fn read_record(&self, entry: &str) -> Result<Option<Record>> {
        if !self.holds(entry) {
            return Ok(None);
        }
        let arguments = vec![String::from("show"), entry.to_owned()];
        let finished =
            self.command(&arguments)
                .output()
                .map_err(|cause| Error::PassUnavailable {
                    program: self.program.display().to_string(),
                    cause,
                })?;
        if !finished.status.success() {
            let output = trimmed(&String::from_utf8_lossy(&finished.stderr));
            if declined(&output) {
                return Err(Error::PassLocked {
                    entry: entry.to_owned(),
                    output,
                });
            }
            return Err(Error::PassCommandFailed {
                entry: entry.to_owned(),
                arguments: arguments.join(" "),
                output,
            });
        }
        let body = Zeroizing::new(finished.stdout);
        record_from(&body).map(Some)
    }

    /// Put one record in the store, value and declared fields in one body.
    ///
    /// # Errors
    ///
    /// [`Error::PassUnavailable`] when the command cannot be run,
    /// [`Error::PassCommandFailed`] when its standard input was not there to
    /// write or when it refuses.
    pub fn write_record(&mut self, entry: &str, record: &Record) -> Result<()> {
        let arguments = vec![
            String::from("insert"),
            String::from("--multiline"),
            String::from("--force"),
            entry.to_owned(),
        ];
        let body = checked_body(self.target(), entry, record)?;
        let mut child = self
            .command(&arguments)
            .stdin(Stdio::piped())
            .spawn()
            .map_err(|cause| Error::PassUnavailable {
                program: self.program.display().to_string(),
                cause,
            })?;
        {
            // The analogue of `Error::StorePipeMissing`, raised as this target's
            // own refusal: a command started without the pipe its whole record
            // travels wrote nothing, and saying so names this entry.
            let Some(mut stdin) = child.stdin.take() else {
                return Err(Error::PassCommandFailed {
                    entry: entry.to_owned(),
                    arguments: arguments.join(" "),
                    output: String::from(
                        "the store's own command was started without the pipe its record travels",
                    ),
                });
            };
            stdin
                .write_all(&body)
                .and_then(|()| stdin.flush())
                .map_err(|cause| Error::SecretRead { cause })?;
        }
        let finished = child
            .wait_with_output()
            .map_err(|cause| Error::PassUnavailable {
                program: self.program.display().to_string(),
                cause,
            })?;
        if !finished.status.success() {
            return Err(Error::PassCommandFailed {
                entry: entry.to_owned(),
                arguments: arguments.join(" "),
                output: trimmed(&String::from_utf8_lossy(&finished.stderr)),
            });
        }
        self.names.insert(entry.to_owned());
        confirm_record(self.target(), entry, record, self.read_record(entry)?)
    }

    /// One invocation, with the store root in its environment and nothing else.
    ///
    /// `PASSWORD_STORE_DIR` and no other variable: a root is a location, and
    /// every value and every field crosses on standard input. Standard error is
    /// captured because a refusal's own words — gpg's included — are what the
    /// two refusals below carry.
    fn command(&self, arguments: &[String]) -> Command {
        let mut command = Command::new(&self.program);
        command
            .args(arguments)
            .env("PASSWORD_STORE_DIR", &self.root)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        command
    }
}

/// The store check happens in [`Store::new`], before any mapping is read, and
/// there is no passphrase prompt at all: `pass` shells to gpg, and the unlock
/// belongs to the ambient `gpg-agent`, which may answer from its own cache,
/// from a pinentry on the operator's own terminal, or not at all. Interposing
/// would defeat a hardware-backed key and would mean holding a passphrase safix
/// has no use for.
impl Endpoint for Store {
    fn unauthenticated(&self, _address: &str) -> Option<&Path> {
        Some(&self.root)
    }

    fn target(&self) -> &'static str {
        "pass"
    }

    fn capabilities(&self) -> Capabilities {
        Store::capabilities(self)
    }

    fn recheck(
        &self,
        address: &str,
        existing: Existing,
        value: Option<&Secret>,
        fields: &ResolvedFields,
    ) -> Result<()> {
        self.vouch(address, existing == Existing::Present)?;
        crate::endpoint::unchanged(self, address, existing, value, fields)
    }

    fn check_write(&self, address: &str, record: &Record) -> Result<()> {
        checked_body(self.target(), address, record).map(drop)
    }

    /// The whole record at this address, or nothing where the store holds no
    /// entry there.
    ///
    /// `declared` is unread, and the asymmetry with keepassxc is the layout's:
    /// one `show` returns the whole body, so there is no second invocation to
    /// decide about and nothing a declaration could narrow.
    fn read(&self, id: &str, _declared: &ResolvedFields) -> Result<Option<Reading>> {
        Ok(self.read_record(id)?.map(|record| Reading {
            record,
            memory: None,
        }))
    }

    fn vouch(&self, address: &str, found: bool) -> Result<()> {
        if found {
            return Ok(());
        }
        nothing_at("pass", &self.root, address, ".gpg")
    }

    /// The agreement the companion entry remembers, as the bytes it holds.
    fn recall(&self, id: &str) -> Option<Secret> {
        self.read_record(&companion_of(id))
            .ok()
            .flatten()
            .and_then(|record| record.value)
    }

    /// The value and its declared fields in one body, then the memory in the
    /// companion entry.
    ///
    /// `existing` is unread: `--force` makes the create and the overwrite one
    /// argument vector, so there is no `add`/`edit` decision for this target.
    fn write(
        &mut self,
        id: &str,
        record: &Record,
        _existing: Existing,
        memory: Option<&Secret>,
    ) -> Result<()> {
        if record.value.is_none() {
            return Err(Error::NoValueRead);
        }
        self.write_record(id, record)?;
        match memory {
            Some(memory) => self.remember(id, memory, ResolvedFields::default()),
            None => Ok(()),
        }
    }

    /// The memory, as the whole body of the companion entry.
    fn remember(&mut self, id: &str, memory: &Secret, _declared: ResolvedFields) -> Result<()> {
        let mut bytes = Zeroizing::new(Vec::new());
        memory
            .write_to(&mut *bytes)
            .map_err(|cause| Error::SecretRead { cause })?;
        let record = Record {
            value: Some(Secret::read_from(&mut bytes.as_slice())?),
            fields: ResolvedFields::default(),
        };
        self.write_record(&companion_of(id), &record)
    }

    /// Every entry the store holds, from its own `*.gpg` names.
    fn list(&self) -> Result<Vec<String>> {
        Ok(self.entries().map(str::to_owned).collect())
    }

    fn claims(&self, id: &str) -> Vec<String> {
        vec![id.to_owned(), companion_of(id)]
    }

    fn absent(&self, mapping: &str, address: &str, mode: &'static str, _: Existing) -> Error {
        Error::PassEntryAbsent {
            mapping: mapping.to_owned(),
            entry: address.to_owned(),
            mode,
        }
    }

    fn failed(&self, address: &str, output: String) -> Error {
        Error::PassCommandFailed {
            entry: address.to_owned(),
            arguments: String::from("<the safix write path>"),
            output,
        }
    }
}

/// The declared root with a leading `~/` expanded against `HOME`.
///
/// Expanded by the runtime rather than by nix, because evaluation has no home
/// to expand against — which is what `modules/flake/safix/options.nix` states
/// about this option.
pub(crate) fn expanded(store: &str) -> PathBuf {
    let Some(rest) = store.strip_prefix("~/") else {
        return PathBuf::from(store);
    };
    match std::env::var_os("HOME") {
        Some(home) if !home.is_empty() => PathBuf::from(home).join(rest),
        _ => PathBuf::from(store),
    }
}

/// Whether the tree carries a `.gpg-id` anywhere under it.
///
/// A store's `.gpg-id` is its own audience declaration, and a per-subtree one
/// is how `pass` lets a subtree have its own recipients — so a root whose own
/// level carries none but whose children do is still a store. safix reads
/// whether one exists and never writes one.
fn holds_recipients(root: &Path) -> bool {
    if root.join(".gpg-id").is_file() {
        return true;
    }
    let Ok(entries) = std::fs::read_dir(root) else {
        return false;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() && holds_recipients(&path) {
            return true;
        }
    }
    false
}

/// Every `*.gpg` name under the root, with the suffix removed.
///
/// Names and never content: no file here is opened. That is the coupling the
/// module doc records, and it is one direction wide.
pub(crate) fn collect_names(root: &Path, here: &Path, suffix: &str, names: &mut BTreeSet<String>) {
    let Ok(entries) = std::fs::read_dir(here) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
            continue;
        };
        if path.is_dir() {
            // `.git` and `.gpg-id` are the store's own bookkeeping rather than
            // entries, and a dotted directory is never an entry's parent in a
            // store `pass` itself wrote.
            if name.starts_with('.') {
                continue;
            }
            collect_names(root, &path, suffix, names);
            continue;
        }
        let Some(stem) = name.strip_suffix(suffix) else {
            continue;
        };
        let Ok(relative) = path.parent().unwrap_or(root).strip_prefix(root) else {
            continue;
        };
        let mut id = String::new();
        for segment in relative.components() {
            let Some(segment) = segment.as_os_str().to_str() else {
                continue;
            };
            id.push_str(segment);
            id.push('/');
        }
        id.push_str(stem);
        names.insert(id);
    }
}

/// Hold an entry the listing did not name to be one that is not there: a
/// directory that could not be listed is left out of the listing in silence.
///
/// # Errors
///
/// [`Error::StoreUnusable`] when the entry's file is there, or when the
/// directories above it do not let this account find out.
pub(crate) fn nothing_at(
    target: &'static str,
    root: &Path,
    entry: &str,
    suffix: &str,
) -> Result<()> {
    let path = root.join(format!("{entry}{suffix}"));
    let reason = match path.try_exists() {
        Ok(false) => return Ok(()),
        Ok(true) => String::from("the entry is there, in a directory safix could not list"),
        Err(cause) => format!("safix could not look for the entry: {cause}"),
    };
    Err(Error::StoreUnusable {
        target,
        place: path.display().to_string(),
        reason,
        remedy: String::from("Let the account safix runs as read every directory above the entry."),
    })
}

/// Whether a non-zero `pass show` is the operator's own agent declining rather
/// than any other failure.
///
/// gpg's own words about a passphrase, a secret key or the agent. Read out of
/// the message rather than out of the status because both cases exit non-zero
/// and the status does not distinguish them; the alternative — treating every
/// non-zero exit as a declined decrypt — would report a wrong invocation as the
/// operator's key problem.
fn declined(output: &str) -> bool {
    let said = output.to_lowercase();
    said.contains("passphrase") || said.contains("secret key") || said.contains("agent")
}

fn trimmed(complaint: &str) -> String {
    complaint.trim_end_matches('\n').to_owned()
}

// ── what a run over this target reports ──
//
// The converge itself is [`crate::converge`]'s, shared with every store
// target; what stays here is this target's selection and the shape of its
// report.

/// One mapping's line in a run's report.
pub struct Converged {
    /// The mapping's declared name.
    pub mapping: String,
    /// How it converges.
    pub mode: PassMode,
    /// The safix endpoint, as `<user>.<name>`.
    pub safix: String,
    /// The store endpoint, as the entry path inside the store.
    pub entry: String,
    /// What happened.
    pub outcome: Outcome,
}

/// Everything a run judged, and what it found beside it.
pub struct Report {
    /// The store root the run converged against, expanded.
    pub store: String,
    /// One entry per declared mapping, in declaration order.
    pub converged: Vec<Converged>,
    /// Entries in the store that no declared mapping names, including the
    /// companions of mappings that are gone.
    pub lingering: Vec<String>,
}

impl Report {
    /// Whether every mapping converged without a conflict, a refusal or an
    /// unjudgeable side.
    #[must_use]
    pub fn is_clean(&self) -> bool {
        !self
            .converged
            .iter()
            .any(|entry| entry.outcome.is_failure())
    }

    /// How many mappings ended in each outcome.
    ///
    /// [`crate::sync::Tally`] rather than a second struct with the same eight
    /// fields: the two store targets report the same set of outcomes, so one
    /// closing line's shape serves both and a divergence between them would be
    /// a difference with nothing behind it.
    #[must_use]
    pub fn tally(&self) -> crate::sync::Tally {
        let count = |wanted: &str| {
            self.converged
                .iter()
                .filter(|entry| entry.outcome.as_str() == wanted)
                .count()
        };
        crate::sync::Tally {
            unchanged: count("unchanged"),
            updated: count("updated"),
            pulled: count("pulled"),
            fields_updated: count("fields updated"),
            fields_diverged: count("fields diverged"),
            conflict: count("conflict"),
            refused: count("refused"),
            not_judged: count("not judged"),
        }
    }
}

/// The mappings one run acts on, refusing before any of them is touched.
///
/// `pub(crate)` rather than private: [`crate::audit`]'s pass target reuses this
/// exact selection so that scoping a comparison and scoping a write cannot
/// answer "which mappings" differently.
pub(crate) fn selected<'a>(declared: &'a Pass, only: &[String]) -> Result<Vec<&'a PassMapping>> {
    if only.is_empty() {
        return Ok(declared.mappings.iter().collect());
    }
    let mut mappings = Vec::with_capacity(only.len());
    for id in only {
        let mapping = declared
            .named(id)
            .ok_or_else(|| Error::UnknownSyncMapping {
                mapping: id.clone(),
                option: "flake.safix.pass.mappings",
                declared: declared.declared(),
            })?;
        mappings.push(mapping);
    }
    Ok(mappings)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn literal(text: &str) -> Field {
        Field::Literal(text.to_owned())
    }

    fn value_of(text: &str) -> Secret {
        Secret::read_from(&mut text.as_bytes()).unwrap()
    }

    fn record(value: Option<&str>, fields: ResolvedFields) -> Record {
        Record {
            value: value.map(value_of),
            fields,
        }
    }

    fn body(record: &Record) -> Vec<u8> {
        body_of(record).to_vec()
    }

    #[test]
    fn the_reserved_suffix_is_the_one_the_declaration_refuses() {
        assert_eq!(STATE_SUFFIX, ".safix-sync-state");
        assert_eq!(
            companion_of("alice/grafana"),
            "alice/grafana.safix-sync-state"
        );
        assert!(is_companion("alice/grafana.safix-sync-state"));
        assert!(!is_companion("alice/grafana"));
    }

    /// Equal on purpose: both name an entry *inside a store*, where clan's
    /// hyphenated `-safix-bridge-sync-state` names a safix entry and is
    /// therefore a different name space — `crate::bridge`'s own comment on that
    /// form is where the distinction is recorded.
    #[test]
    fn the_two_store_suffixes_agree() {
        assert_eq!(STATE_SUFFIX, crate::store::STATE_SUFFIX);
    }

    #[test]
    fn a_single_line_value_with_no_field_is_exactly_its_own_bytes() {
        let written = record(Some("hunter2"), ResolvedFields::default());
        assert_eq!(body(&written), b"hunter2");

        let read = record_from(b"hunter2").unwrap();
        assert!(read.value.unwrap().equals(&value_of("hunter2")));
        assert!(!read.fields.declares());
    }

    #[test]
    fn a_value_ending_in_a_newline_keeps_the_byte_when_no_field_is_declared() {
        let read = record_from(b"hunter2\n").unwrap();
        assert!(read.value.unwrap().equals(&value_of("hunter2\n")));
    }

    #[test]
    fn a_value_and_one_field_round_trip_both() {
        let fields = ResolvedFields {
            username: Some(literal("alice@example.invalid")),
            ..Default::default()
        };
        let written = record(Some("hunter2"), fields);
        assert_eq!(body(&written), b"hunter2\n\nlogin: alice@example.invalid\n");

        let read = record_from(&body(&written)).unwrap();
        assert!(read.value.unwrap().equals(&value_of("hunter2")));
        assert!(
            read.fields
                .username
                .unwrap()
                .equals(&literal("alice@example.invalid"))
        );
    }

    #[test]
    fn a_multi_line_value_plus_fields_keeps_its_final_line() {
        let fields = ResolvedFields {
            url: Some(literal("https://grafana.example.invalid")),
            ..Default::default()
        };
        let written = record(Some("-----BEGIN-----\nline two\nlast line"), fields);
        assert_eq!(
            body(&written),
            b"-----BEGIN-----\nline two\nlast line\n\nurl: https://grafana.example.invalid\n"
        );

        let read = record_from(&body(&written)).unwrap();
        assert!(
            read.value
                .unwrap()
                .equals(&value_of("-----BEGIN-----\nline two\nlast line"))
        );
    }

    #[test]
    fn a_multi_line_value_ending_in_a_newline_round_trips_with_fields() {
        let fields = ResolvedFields {
            notes: Some(literal("minted by safix")),
            ..Default::default()
        };
        let written = record(Some("first\nsecond\n"), fields);
        let read = record_from(&body(&written)).unwrap();
        assert!(read.value.unwrap().equals(&value_of("first\nsecond\n")));
        assert!(
            read.fields
                .notes
                .unwrap()
                .equals(&literal("minted by safix"))
        );
    }

    /// browserpass's own convention writes the field block with no blank line
    /// before it. Read as optional, written always: both layouts parse and only
    /// the unambiguous one is produced.
    #[test]
    fn a_body_written_without_the_blank_separator_parses_as_value_plus_fields() {
        let read = record_from(b"hunter2\nlogin: alice\nurl: https://x.invalid\n").unwrap();
        assert!(read.value.unwrap().equals(&value_of("hunter2")));
        assert!(read.fields.username.unwrap().equals(&literal("alice")));
        assert!(
            read.fields
                .url
                .unwrap()
                .equals(&literal("https://x.invalid"))
        );
    }

    /// The layout's one ambiguity, asserted as documented behaviour rather than
    /// reported as a bug: a *value* whose own trailing lines are spelled like
    /// fields reads back as fields. safix's own writes never produce it, because
    /// they emit the blank separator and the value is written above it.
    #[test]
    fn a_value_whose_trailing_lines_look_like_fields_is_read_as_fields() {
        let read = record_from(b"hunter2\nurl: not-a-field-but-part-of-the-value").unwrap();
        assert!(read.value.unwrap().equals(&value_of("hunter2")));
        assert!(
            read.fields
                .url
                .unwrap()
                .equals(&literal("not-a-field-but-part-of-the-value"))
        );
    }

    #[test]
    fn tags_round_trip_as_a_comma_separated_list() {
        let fields = ResolvedFields {
            tags: vec![literal("work"), literal("fleet")],
            ..Default::default()
        };
        let written = record(Some("hunter2"), fields);
        assert_eq!(body(&written), b"hunter2\n\ntags: work, fleet\n");

        let read = record_from(&body(&written)).unwrap();
        let tags = &read.fields.tags;
        assert_eq!(tags.len(), 2);
        assert!(tags.first().is_some_and(|tag| tag.equals(&literal("work"))));
        assert!(tags.get(1).is_some_and(|tag| tag.equals(&literal("fleet"))));
    }

    #[test]
    fn all_four_fields_are_written_in_the_declared_order() {
        let fields = ResolvedFields {
            username: Some(literal("alice")),
            url: Some(literal("https://x.invalid")),
            notes: Some(literal("a note")),
            tags: vec![literal("work")],
        };
        let written = record(Some("hunter2"), fields);
        assert_eq!(
            body(&written),
            b"hunter2\n\nlogin: alice\nurl: https://x.invalid\nnotes: a note\ntags: work\n"
        );
    }

    #[test]
    fn a_body_that_is_nothing_but_a_field_block_holds_no_value() {
        let read = record_from(b"\n\nlogin: alice\n").unwrap();
        assert!(read.value.is_none());
        assert!(read.fields.username.is_some());
    }

    /// Held by a check rather than by a sentence: all four fields are carried,
    /// which is what makes `Error::FieldUnsupported` and
    /// `Error::FieldSourceInArgv` unreachable for this target.
    #[test]
    fn capabilities_carry_all_four_fields_on_a_pipe() {
        let store = Store {
            program: PathBuf::from("pass"),
            root: PathBuf::from("/nowhere"),
            names: BTreeSet::new(),
        };
        let carried = Store::capabilities(&store);
        for field in FieldName::ALL {
            assert_eq!(
                carried.channel(field),
                Channel::Stdin,
                "{} is carried on a pipe",
                field.as_str()
            );
        }
        assert!(carried.multiline);
    }

    /// The environment rule, held: the store's location and nothing else, and no
    /// argument vector carrying a value.
    #[test]
    fn the_only_variable_a_child_is_given_is_the_store_root() {
        let store = Store {
            program: PathBuf::from("pass"),
            root: PathBuf::from("/tmp/fixture-store"),
            names: BTreeSet::new(),
        };
        let arguments = vec![
            String::from("insert"),
            String::from("--multiline"),
            String::from("--force"),
            String::from("alice/grafana"),
        ];
        let command = store.command(&arguments);

        let given: Vec<(String, Option<String>)> = command
            .get_envs()
            .map(|(key, value)| {
                (
                    key.to_string_lossy().into_owned(),
                    value.map(|value| value.to_string_lossy().into_owned()),
                )
            })
            .collect();
        assert_eq!(
            given,
            vec![(
                String::from("PASSWORD_STORE_DIR"),
                Some(String::from("/tmp/fixture-store"))
            )]
        );

        let vector: Vec<String> = command
            .get_args()
            .map(|argument| argument.to_string_lossy().into_owned())
            .collect();
        assert_eq!(vector, arguments);
        assert!(
            !vector.iter().any(|argument| argument.contains("hunter2")),
            "no value is in an argument vector"
        );
    }

    /// No `set_var` here: this crate forbids `unsafe`, and the safe form of
    /// that call does not exist. The two claims that matter are testable
    /// without one — an absolute declaration is passed through untouched, and a
    /// tilde declaration does not reach a child still spelled with a tilde,
    /// which is what a store root reaching `PASSWORD_STORE_DIR` as `~/…` would
    /// mean.
    #[test]
    fn a_leading_tilde_is_expanded_and_an_absolute_root_is_not_touched() {
        assert_eq!(
            expanded("/absolute/store"),
            PathBuf::from("/absolute/store")
        );

        let home = std::env::var_os("HOME").unwrap_or_default();
        let resolved = expanded("~/.password-store");
        if home.is_empty() {
            assert_eq!(resolved, PathBuf::from("~/.password-store"));
        } else {
            assert_eq!(resolved, PathBuf::from(home).join(".password-store"));
            assert!(!resolved.display().to_string().starts_with('~'));
        }
    }

    #[test]
    fn an_absent_store_is_refused_rather_than_read_as_empty() {
        let refused = Store::new("/nowhere/at/all/for/this/test", 3);
        assert!(matches!(
            refused,
            Err(Error::NoPassStore { mappings: 3, .. })
        ));
    }
}
