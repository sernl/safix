//! Rotate a credential against its service without losing either possible value.
mod credential;
mod database;
mod journal;
pub mod rollout;
mod scripts;

use crate::ciphertext::{self, Format, Identities, Source};
use crate::merge::Files;
use crate::model::{Placement, Service};
use crate::progress::note;
use crate::signing::{Directory, declarations::Selection};
use crate::{Error, Progress, Result, Secret, Workspace};
use crate::{age_audience, base64, definition, set, stamps};
pub(crate) use journal::{Guard, acquire};
use scripts::{Accepted, Scripts};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

pub(crate) fn fail(reason: impl Into<String>) -> Error {
    Error::ServiceRotation {
        reason: reason.into(),
    }
}
fn invalid() -> Error {
    fail(
        "Cannot verify the saved credential. Check its committed file, run safix fix --yes for changed readers or restore its original storage location.",
    )
}
fn missing() -> Error {
    fail("No matching saved credential. Use safix list to see outstanding rotations.")
}
fn storage() -> Error {
    fail(
        "Cannot read or write encrypted rotation files. Check permissions and free space, then retry.",
    )
}

pub(crate) fn declared(entry: &Placement) -> bool {
    entry
        .generator
        .as_ref()
        .is_some_and(|g| g.service.is_some())
}

pub(crate) fn path(entry: &Placement) -> String {
    format!("{}.safix-rotation", entry.definition_record)
}

pub(crate) fn refuse_replacement(ws: &Workspace, entry: &Placement) -> Result<()> {
    if declared(entry)
        || services(ws)?.any(|(user, _, primary)| {
            primary
                .generator
                .iter()
                .flat_map(|g| g.files.keys())
                .any(|name| {
                    ws.resolve(user, name)
                        .is_ok_and(|part| part.definition_record == entry.definition_record)
                })
        })
        || ws
            .vault_root()
            .join(path(entry))
            .try_exists()
            .map_err(|_| storage())?
    {
        return Err(fail(
            "Use safix rotate for a service credential. Seed its first value before adding service scripts.",
        ));
    }
    Ok(())
}

pub(crate) fn check_paths(ws: &Workspace) -> Result<()> {
    let tracked = crate::merge::Repo::vault(ws).run(&["ls-files", "-z"])?;
    if tracked.is_empty() {
        return Ok(());
    }
    let placements = ws.placements()?;
    for record in tracked
        .split(|b| *b == 0)
        .filter(|p| p.ends_with(b".safix-rotation"))
    {
        let mut matched = None;
        for (user, entries) in &placements.0 {
            if let Some((name, entry)) = entries.iter().find(|(_, p)| path(p).as_bytes() == record)
            {
                matched = Some((user, name, entry));
                if declared(entry) {
                    break;
                }
            }
        }
        let Some((user, name, entry)) = matched else {
            return Err(fail(format!(
                "Restore the entry and generate.service for {} to resume its rotation.",
                crate::terminal::inline(&String::from_utf8_lossy(record))
            )));
        };
        if !declared(entry) {
            return Err(removed(user, name));
        }
    }
    Ok(())
}

fn removed(user: &str, name: &str) -> Error {
    fail(format!(
        "Restore generate.service for {user} {name}, then run safix rotate {user} {name} to resume or safix rotate --abandon {user} {name} if only the old credential works."
    ))
}

pub(crate) fn refuse_records(files: &[u8]) -> Result<()> {
    if files
        .split(|b| *b == 0)
        .any(|p| p.ends_with(b".safix-rotation"))
    {
        return Err(fail(
            "An unfinished service rotation protects this checkout. Finish it before changing custody or pruning.",
        ));
    }
    Ok(())
}

pub(crate) fn refuse_interrupted(repo: &crate::merge::Repo<'_>) -> Result<()> {
    if !repo.root.join(".git").exists() {
        return Ok(());
    }
    let git = std::path::PathBuf::from(repo.text(&["rev-parse", "--absolute-git-dir"])?);
    if git
        .join("safix-rotation.json")
        .try_exists()
        .map_err(|_| storage())?
    {
        return Err(fail(
            "Resume the interrupted rotation in this checkout before changing other files.",
        ));
    }
    Ok(())
}

/// A credential saved in addition to the currently deployed entry.
#[derive(Clone, Copy)]
pub enum Read {
    /// Not yet promoted.
    Pending,
    /// Awaiting confirmed retirement.
    Previous,
}

/// The step recorded alongside a service credential.
#[derive(Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Phase {
    /// A candidate is saved and not yet promoted.
    Pending,
    /// The old credential is retained for clients awaiting deployment.
    Previous,
    /// The operator authorized retirement but it has not been confirmed.
    Retiring,
}

impl Phase {
    /// How to resume this entry without discarding either credential.
    #[must_use]
    pub fn notice(self, user: &str, name: &str) -> String {
        match self {
            Self::Pending => format!(
                "{user} {name}: pending service change. Clients may fail. Resume with safix rotate {user} {name}."
            ),
            Self::Previous => format!(
                "{user} {name}: previous credential retained. Deploy and verify all clients, then run safix rotate --retire {user} {name}."
            ),
            Self::Retiring => format!(
                "{user} {name}: retirement in progress. Resume with safix rotate --retire {user} {name}."
            ),
        }
    }
}

/// A decision that a timer must never make on behalf of an operator.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    /// Retire the previous credential after deployment.
    Retire,
    /// Remove a candidate the service does not accept.
    Abandon,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Record {
    version: u8,
    phase: Phase,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    creating: bool,
    binding: String,
    audience: String,
    digest: String,
    ciphertext: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    confirmation: Option<rollout::Confirmation>,
}

fn audience(ws: &Workspace, entry: &Placement) -> Result<String> {
    let keys = ws.audiences()?.for_file(&entry.file).ok_or_else(invalid)?;
    Ok(age_audience::audience_digest(&keys.recipients))
}

fn binding(entry: &Placement) -> String {
    crate::digest::sha256_hex(
        format!("{}\0{}\0{}", entry.file, entry.key, entry.definition_record).as_bytes(),
    )
}

fn candidate(dir: &Directory, entry: &Placement) -> Result<std::path::PathBuf> {
    Ok(dir
        .0
        .join(Path::new(&entry.file).file_name().ok_or_else(invalid)?))
}

fn encrypt(
    ws: &Workspace,
    entry: &Placement,
    value: &Secret,
    preserve: bool,
    previous: Option<&[u8]>,
) -> Result<Vec<u8>> {
    let dir = Directory::new()?;
    let file = candidate(&dir, entry)?;
    if let Some(bytes) = previous {
        fs::write(&file, bytes).map_err(|_| storage())?;
    } else if preserve
        && !entry.key.is_empty()
        && let Some(source) = ws.stored_at(entry)?
    {
        fs::copy(source, &file).map_err(|_| storage())?;
    }
    set::write_candidate(
        ws,
        &entry.file,
        &file,
        &entry.key,
        value,
        set::DataKey::Inherited,
    )?;
    if entry.format != Format::Age {
        set::refuse_recipient_drift(ws, &entry.file, &file)?;
    }
    fs::read(file).map_err(|_| storage())
}

pub(crate) fn check_record(ws: &Workspace, entry: &Placement, bytes: &[u8]) -> Result<()> {
    Record::parse(ws, entry, bytes).map(drop)
}

impl Record {
    fn prepare(
        ws: &Workspace,
        user: &str,
        entry: &Placement,
        values: &[Secret],
        phase: Phase,
    ) -> Result<Self> {
        if let [value] = values {
            Self::seal(ws, entry, value, phase)
        } else {
            Self::seal(
                ws,
                entry,
                &credential::pack(ws, user, entry, values)?,
                phase,
            )
        }
    }

    fn seal(ws: &Workspace, entry: &Placement, value: &Secret, phase: Phase) -> Result<Self> {
        let bytes = encrypt(ws, entry, value, false, None)?;
        Ok(Self {
            version: credential::version(entry),
            phase,
            creating: false,
            binding: binding(entry),
            audience: audience(ws, entry)?,
            digest: age_audience::ciphertext_digest(&bytes),
            ciphertext: base64::encode(&bytes),
            confirmation: None,
        })
    }
    fn encoded(&self) -> Result<Vec<u8>> {
        serde_json::to_vec(self).map_err(|_| invalid())
    }
    fn load(ws: &Workspace, entry: &Placement) -> Result<Option<Self>> {
        let Some(text) = ws.read_vault_relative(&path(entry))? else {
            return Ok(None);
        };
        Self::parse(ws, entry, text.as_bytes()).map(Some)
    }
    fn parse(ws: &Workspace, entry: &Placement, text: &[u8]) -> Result<Self> {
        let record = Self::bound(entry, text)?;
        if record.audience != audience(ws, entry)? {
            return Err(fail(format!(
                "Readers changed. Run safix fix --yes and commit {} and {} together before retrying.",
                entry.file,
                path(entry)
            )));
        }
        Ok(record)
    }
    fn bound(entry: &Placement, text: &[u8]) -> Result<Self> {
        if crate::records::version(text).is_some_and(|version| !matches!(version, 1 | 2)) {
            return Err(Error::RecordUnsupported {
                kind: "service rotation",
            });
        }
        let record: Self = serde_json::from_slice(text).map_err(|_| invalid())?;
        let version = if record.confirmation.is_some() {
            2
        } else {
            credential::version(entry)
        };
        if record.version != version
            || record.binding != binding(entry)
            || (record.creating && record.phase != Phase::Pending)
            || (record.phase == Phase::Pending && record.confirmation.is_some())
        {
            return Err(invalid());
        }
        Ok(record)
    }

    fn decrypt(&self, ws: &Workspace, user: &str, entry: &Placement) -> Result<Vec<Secret>> {
        credential::unpack(ws, user, entry, self.open(entry, Some(ws))?)
    }

    fn open(&self, entry: &Placement, check_readers: Option<&Workspace>) -> Result<Secret> {
        let bytes = base64::decode(&self.ciphertext).ok_or_else(invalid)?;
        if self.digest != age_audience::ciphertext_digest(&bytes) {
            return Err(invalid());
        }
        let dir = Directory::new()?;
        let file = candidate(&dir, entry)?;
        fs::write(&file, bytes).map_err(|_| storage())?;
        if entry.format != Format::Age
            && let Some(ws) = check_readers
        {
            set::refuse_recipient_drift(ws, &entry.file, &file)?;
        }
        ciphertext::read(
            &Source {
                path: file,
                format: entry.format,
                key: entry.key.clone(),
            },
            &Identities::from_environment()?,
        )
    }
}

/// Inspect the phase without decrypting a credential.
///
/// # Errors
/// Refuses malformed or unauthenticated rotation records.
pub fn phase(ws: &Workspace, entry: &Placement) -> Result<Option<Phase>> {
    if !declared(entry) {
        return Ok(None);
    }
    ws.read_vault_relative(&path(entry))?
        .map(|text| Record::bound(entry, text.as_bytes()).map(|r| r.phase))
        .transpose()
}

pub(crate) fn needs_operator(ws: &Workspace, entry: &Placement) -> Result<bool> {
    Ok(entry
        .generator
        .as_ref()
        .and_then(|g| g.service.as_ref())
        .is_some_and(|s| !s.overlaps() && !s.unattended)
        && !ws.vault_exists(&path(entry))?)
}

fn services(ws: &Workspace) -> Result<impl Iterator<Item = (&str, &str, &Placement)>> {
    let placements = ws.placements()?;
    Ok(placements.0.iter().flat_map(|(user, entries)| {
        entries
            .iter()
            .filter(|(_, entry)| declared(entry) && entry.origin != crate::model::Origin::Shared)
            .map(|(name, entry)| (user.as_str(), name.as_str(), entry))
    }))
}

pub(crate) fn refuse_signing(ws: &Workspace, file: &str) -> Result<()> {
    for (user, name, entry) in services(ws)? {
        if (entry.file == file
            || entry
                .generator
                .iter()
                .flat_map(|g| g.files.keys())
                .any(|name| ws.resolve(user, name).is_ok_and(|part| part.file == file)))
            && let Some(step) = phase(ws, entry)?
        {
            return Err(fail(step.notice(user, name)));
        }
    }
    Ok(())
}

pub(crate) fn companions(ws: &Workspace) -> Result<Vec<String>> {
    let mut files = Vec::new();
    for (_, _, entry) in services(ws)? {
        let relative = path(entry);
        if ws.vault_exists(&relative)? {
            files.push(relative);
        }
    }
    Ok(files)
}

pub(crate) fn rewrap(ws: &Workspace, progress: &dyn Progress) -> Result<()> {
    for (user, name, entry) in services(ws)? {
        let relative = path(entry);
        let Some(text) = ws.read_vault_relative(&relative)? else {
            continue;
        };
        let record = Record::bound(entry, text.as_bytes())?;
        if record.audience == audience(ws, entry)? {
            continue;
        }
        // A declined SOPS update must not widen access to the companion alone.
        let file = ws.vault_absolute(&entry.file)?;
        if entry.format != Format::Age && (!record.creating || file.exists()) {
            set::refuse_recipient_drift(ws, &entry.file, &file)?;
        }
        let value = record.open(entry, None)?;
        let mut sealed = Record::seal(ws, entry, &value, record.phase)?;
        sealed.creating = record.creating;
        let encoded = serde_json::to_string(&sealed).map_err(|_| invalid())?;
        age_audience::write(ws, &relative, &encoded)?;
        note(
            progress,
            &format!(
                "Updated readers for {user} {name}: keep {} and {relative} in the same commit.",
                entry.file
            ),
        );
    }
    Ok(())
}

pub(crate) fn retiring(ws: &Workspace, entry: &Placement) -> Result<bool> {
    Ok(declared(entry)
        && Record::load(ws, entry)?.is_some_and(|record| record.phase != Phase::Pending))
}

/// Read the selected encrypted credential after the caller has logged access.
///
/// # Errors
/// Refuses missing phases, changed readers and unreadable ciphertext.
pub fn read(ws: &Workspace, user: &str, name: &str, which: Read) -> Result<Secret> {
    let (primary, generator) = ws
        .placements()?
        .producer_of(user, name)
        .filter(|(_, g)| g.service.is_some())
        .ok_or_else(|| removed(user, name))?;
    let entry = ws.resolve(user, primary)?;
    let index = credential::names(primary, generator)
        .position(|n| n == name)
        .ok_or_else(invalid)?;
    let record = Record::load(ws, entry)?.ok_or_else(|| fail(format!("{user} {name}: no saved rotation. Use safix get {user} {name} for the current credential.")))?;
    if matches!(which, Read::Pending) != (record.phase == Phase::Pending) {
        return Err(fail(record.phase.notice(user, name)));
    }
    record
        .decrypt(ws, user, entry)?
        .into_iter()
        .nth(index)
        .ok_or_else(invalid)
}

struct Rotation<'a> {
    ws: &'a Workspace,
    guard: &'a Guard,
    progress: &'a dyn Progress,
    entry: &'a Placement,
    user: &'a str,
    name: &'a str,
    scripts: Scripts<'a>,
    service: &'a Service,
}

impl Rotation<'_> {
    fn publish(&self, mut files: Files, record: Option<&Record>, done: bool) -> Result<()> {
        let key = path(self.entry);
        files.insert(key.clone(), record.map(Record::encoded).transpose()?);
        let message = record.filter(|record| record.phase == Phase::Retiring && record.confirmation.is_some())
            .and_then(|_| self.entry.generator.as_ref()?.automatic_retirement)
            .map(|policy| format!("chore(safix): authorize retirement after {}s (machine_stores_only={}, readers_reopen_file={})", policy.after_seconds, policy.machine_stores_only, policy.readers_reopen_file));
        let publish = |changes: &Files| {
            self.guard.publish(
                self.ws,
                self.progress,
                changes,
                done.then_some(key),
                message.as_deref(),
            )
        };
        if let Some(session) = &self.ws.signed {
            let generator = self.entry.generator.as_ref().ok_or_else(invalid)?;
            let mut documents = credential::names(self.name, generator)
                .map(|n| self.ws.resolve(self.user, n).map(|p| p.file.clone()))
                .collect::<Result<Vec<_>>>()?;
            documents.sort_unstable();
            documents.dedup();
            session.rotate(self.ws, &documents, &mut files, publish)
        } else {
            publish(&files)
        }
    }

    fn promote(&self, old: &[Secret], new: &[Secret]) -> Result<()> {
        let entry = self.entry;
        let previous = (self.service.overlaps() && !old.is_empty())
            .then(|| Record::prepare(self.ws, self.user, entry, old, Phase::Previous))
            .transpose()?;
        let generator = entry.generator.as_ref().ok_or_else(invalid)?;
        let files = credential::promote(self.ws, self.user, self.name, generator, new)?;
        self.publish(files, previous.as_ref(), true)?;
        if previous.is_some() {
            note(self.progress, &Phase::Previous.notice(self.user, self.name));
        }
        Ok(())
    }

    fn abandon(&self, accepted: Accepted) -> Result<bool> {
        match accepted {
            Accepted::None => Err(fail(
                "Cannot abandon the first credential: there is no working old credential. Finish creation instead.",
            )),
            Accepted::Old => {
                self.publish(Files::new(), None, true)?;
                note(
                    self.progress,
                    "Only the old credential works. Removed the pending candidate.",
                );
                Ok(false)
            }
            Accepted::New => Err(fail(
                "Cannot abandon: the service accepts only the new credential.",
            )),
            Accepted::Both => Err(fail(
                "Cannot abandon: the service accepts both credentials.",
            )),
        }
    }

    fn resume(&self, current: &[Secret], intent: Intent) -> Result<bool> {
        let decision = match &intent {
            Intent::Manual(decision) => *decision,
            Intent::Confirm(_) | Intent::Invalidate => None,
            Intent::Automatic => Some(Decision::Retire),
        };
        let mut record = match Record::load(self.ws, self.entry)? {
            None if decision.is_some() || !matches!(intent, Intent::Manual(_)) => {
                return Err(fail(format!(
                    "{} {}: no saved rotation. Run safix list {} to inspect current entries.",
                    self.user, self.name, self.user
                )));
            }
            None => {
                let value = self.scripts.mint(current)?;
                let mut pending =
                    Record::prepare(self.ws, self.user, self.entry, &value, Phase::Pending)?;
                pending.creating = current.is_empty();
                self.publish(Files::new(), Some(&pending), false)?;
                Record::load(self.ws, self.entry)?.ok_or_else(invalid)?
            }
            Some(record) => record,
        };
        if record.creating != current.is_empty() {
            return Err(invalid());
        }
        match intent {
            Intent::Confirm(evidence) => {
                if record.phase == Phase::Pending {
                    return Err(invalid());
                }
                record.confirmation = Some(evidence);
                record.version = 2;
                self.publish(Files::new(), Some(&record), false)?;
                return Ok(false);
            }
            Intent::Invalidate => {
                if let Some(saved) = &mut record.confirmation {
                    saved.since = None;
                    self.publish(Files::new(), Some(&record), false)?;
                }
                return Ok(false);
            }
            Intent::Automatic if record.confirmation.is_none() => return Err(invalid()),
            Intent::Manual(None)
                if record.phase == Phase::Retiring && record.confirmation.is_some() =>
            {
                note(
                    self.progress,
                    "Recheck delivery with safix rotate --deploy before resuming automatic retirement.",
                );
                return Ok(false);
            }
            _ => (),
        }
        self.advance(current, record, decision)
    }

    fn advance(
        &self,
        current: &[Secret],
        mut record: Record,
        decision: Option<Decision>,
    ) -> Result<bool> {
        if record.phase == Phase::Previous && decision.is_none() {
            note(self.progress, &Phase::Previous.notice(self.user, self.name));
            return Ok(false);
        }
        if decision == Some(Decision::Abandon) && record.phase != Phase::Pending {
            return Err(fail(record.phase.notice(self.user, self.name)));
        }
        let other = record.decrypt(self.ws, self.user, self.entry)?;
        if other.iter().any(|v| v.is_empty() || v.contains_nul())
            || current
                .first()
                .zip(other.first())
                .is_some_and(|(a, b)| a.equals(b))
        {
            return Err(invalid());
        }
        if record.phase == Phase::Pending {
            if decision == Some(Decision::Retire) {
                return Err(fail(record.phase.notice(self.user, self.name)));
            }
            let mut accepted = self.scripts.verify(current, &other)?;
            if decision == Some(Decision::Abandon) {
                return self.abandon(accepted);
            }
            if accepted == Accepted::None {
                accepted = self.scripts.mutate(
                    "create",
                    self.service.create.as_deref(),
                    current,
                    &other,
                )?;
            }
            if accepted == Accepted::Old
                && (self.service.change.is_some() || self.service.client.is_some())
            {
                if !self.service.overlaps() {
                    note(
                        self.progress,
                        "Changing the only password. Clients will fail to authenticate until deployment.",
                    );
                }
                accepted = self.scripts.mutate(
                    "change",
                    self.service.change.as_deref(),
                    current,
                    &other,
                )?;
            }
            let expected = if current.is_empty() || !self.service.overlaps() {
                Accepted::New
            } else {
                Accepted::Both
            };
            if accepted != expected {
                return Err(fail(
                    "Candidate not verified as expected. Check the service and retry rotation; the pending credential is still saved.",
                ));
            }
            self.promote(current, &other)?;
            return Ok(true);
        }
        self.retire(record, &other, current)
    }

    fn retire(&self, mut record: Record, other: &[Secret], current: &[Secret]) -> Result<bool> {
        if !self.service.overlaps() {
            return Err(invalid());
        }
        let mut accepted = self.scripts.verify(other, current)?;
        if record.phase == Phase::Previous {
            if accepted != Accepted::Both {
                return Err(invalid());
            }
            record.phase = Phase::Retiring;
            self.publish(Files::new(), Some(&record), false)?;
        }
        if accepted == Accepted::Both {
            accepted =
                self.scripts
                    .mutate("retire", self.service.retire.as_deref(), other, current)?;
        }
        if accepted != Accepted::New {
            return Err(fail(
                "Retirement not confirmed. Check both credentials at the service and retry rotation.",
            ));
        }
        self.publish(Files::new(), None, true)?;
        note(self.progress, "Previous credential retired.");
        Ok(false)
    }
}

pub(crate) fn rotate(
    ws: &Workspace,
    progress: &dyn Progress,
    user: &str,
    name: &str,
    entry: &Placement,
    decision: Option<Decision>,
) -> Result<bool> {
    act(ws, progress, user, name, entry, Intent::Manual(decision))
}

enum Intent {
    Manual(Option<Decision>),
    Confirm(rollout::Confirmation),
    Invalidate,
    Automatic,
}

fn act(
    ws: &Workspace,
    progress: &dyn Progress,
    user: &str,
    name: &str,
    entry: &Placement,
    intent: Intent,
) -> Result<bool> {
    let generator = entry.generator.as_ref().ok_or_else(missing)?;
    let service = generator.service.as_ref().ok_or_else(missing)?;
    let guard = ws.rotation_guard.as_ref().ok_or_else(invalid)?;
    let companion = path(entry);
    if guard.finished.as_ref() == Some(&companion)
        && (matches!(intent, Intent::Manual(None)) || Record::load(ws, entry)?.is_none())
    {
        return Ok(false);
    }
    set::refuse_bad_repository_state(ws, &[(ws.vault_root(), &companion)])?;
    journal::require_committed(ws, &companion)?;
    let current = credential::load(ws, user, name, generator)?;
    if current.is_empty() && service.create.is_none() {
        if let Some(client) = service.client {
            let prompt = match client {
                crate::model::Client::Postgresql => r"Use the psql \password prompt.",
                crate::model::Client::Mariadb => {
                    "The temporary MariaDB password may appear in logs; never reuse it."
                }
            };
            return Err(fail(format!(
                "Create the database account or set its password once. {prompt} Before declaring the generator, store the same password with safix set {user} {name}. Add the generator, then run safix rotate {user} {name} to replace it."
            )));
        }
        return Err(fail(format!(
            "Seed the current service credential with safix set {user} {name} or declare generate.service.create."
        )));
    }
    let scripts = Scripts::new(ws, user, name, generator, service)?;
    Rotation {
        ws,
        guard,
        progress,
        entry,
        user,
        name,
        scripts,
        service,
    }
    .resume(&current, intent)
    .map_err(|error| {
        let Error::ServiceRotation { reason } = error else {
            return error;
        };
        let step = phase(ws, entry).ok().flatten();
        let next = step.map_or_else(
            || {
                format!(
                    "{user} {name}: preparing service rotation. Retry safix rotate {user} {name}."
                )
            },
            |p| p.notice(user, name),
        );
        fail(format!("{reason} {next}"))
    })
}

/// Authorize retirement or abandon an unaccepted pending candidate.
///
/// # Errors
/// Refuses an unauthorized writer, a missing previous value or an unverified change.
pub fn decide(
    ws: &Workspace,
    progress: &dyn Progress,
    user: &str,
    name: &str,
    decision: Decision,
) -> Result<()> {
    let entry = ws.resolve(user, name)?;
    let (_, generator) = ws
        .placements()?
        .producer_of(user, name)
        .ok_or_else(missing)?;
    generator.service.as_ref().ok_or_else(missing)?;
    ws.review_writes(&Selection::generators(user, &[name.to_owned()]), &[entry])?;
    rotate(ws, progress, user, name, entry, Some(decision))?;
    Ok(())
}
