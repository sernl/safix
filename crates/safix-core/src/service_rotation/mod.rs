//! Rotate a credential against its service without losing either possible value.
mod journal;
mod scripts;

use crate::ciphertext::{self, Format, Identities, Source};
use crate::merge::Files;
use crate::model::{Generator, Placement, Service};
use crate::progress::note;
use crate::signing::{Directory, declarations::Selection};
use crate::{Error, Progress, Result, Secret, Workspace};
use crate::{age_audience, base64, definition, set, stamps};
pub(crate) use journal::{Guard, acquire};
use scripts::{Accepted, Scripts};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

pub(crate) fn fail(reason: &'static str) -> Error {
    Error::ServiceRotation { reason }
}
fn invalid() -> Error {
    fail(
        "Cannot verify the rotation record. Restore the original declarations, recipients and committed files before retrying.",
    )
}
fn missing() -> Error {
    fail("No matching rotation credential. Check the entry and its rotation phase.")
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
    let placements = ws.placements()?;
    for record in tracked
        .split(|b| *b == 0)
        .filter(|p| p.ends_with(b".safix-rotation"))
    {
        let entry = placements
            .0
            .values()
            .flat_map(|entries| entries.values())
            .find(|p| declared(p) && path(p).as_bytes() == record)
            .ok_or_else(invalid)?;
        journal::require_committed(ws, &path(entry))?;
    }
    Ok(())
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

pub(crate) fn refuse_open(ws: &Workspace) -> Result<()> {
    let repo = crate::merge::Repo::vault(ws);
    refuse_interrupted(&repo)?;
    refuse_records(&repo.run(&["ls-files", "-z"])?)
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

#[derive(Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
enum Phase {
    Pending,
    Previous,
    Retiring,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Record {
    version: u8,
    phase: Phase,
    binding: String,
    audience: String,
    digest: String,
    ciphertext: String,
}

fn audience(ws: &Workspace, entry: &Placement) -> Result<String> {
    let keys = ws.audiences()?.for_file(&entry.file).ok_or_else(invalid)?;
    Ok(age_audience::audience_digest(&keys.recipients))
}

fn binding(entry: &Placement) -> Result<String> {
    let definition = definition::digest(entry.generator.as_ref().ok_or_else(invalid)?);
    Ok(crate::digest::sha256_hex(
        format!(
            "{}\0{}\0{}\0{definition}",
            entry.file, entry.key, entry.definition_record
        )
        .as_bytes(),
    ))
}

fn candidate(dir: &Directory, entry: &Placement) -> Result<std::path::PathBuf> {
    Ok(dir
        .0
        .join(Path::new(&entry.file).file_name().ok_or_else(invalid)?))
}

fn encrypt(ws: &Workspace, entry: &Placement, value: &Secret, preserve: bool) -> Result<Vec<u8>> {
    let dir = Directory::new()?;
    let file = candidate(&dir, entry)?;
    if preserve && !entry.key.is_empty() {
        fs::copy(ws.vault_absolute(&entry.file)?, &file).map_err(|_| storage())?;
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
    fn seal(ws: &Workspace, entry: &Placement, value: &Secret, phase: Phase) -> Result<Self> {
        let bytes = encrypt(ws, entry, value, false)?;
        Ok(Self {
            version: 1,
            phase,
            binding: binding(entry)?,
            audience: audience(ws, entry)?,
            digest: age_audience::ciphertext_digest(&bytes),
            ciphertext: base64::encode(&bytes),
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
        let record: Self = serde_json::from_slice(text).map_err(|_| invalid())?;
        if record.version != 1
            || record.binding != binding(entry)?
            || record.audience != audience(ws, entry)?
        {
            return Err(invalid());
        }
        Ok(record)
    }

    fn decrypt(&self, ws: &Workspace, entry: &Placement) -> Result<Secret> {
        let bytes = base64::decode(&self.ciphertext).ok_or_else(invalid)?;
        if self.digest != age_audience::ciphertext_digest(&bytes) {
            return Err(invalid());
        }
        let dir = Directory::new()?;
        let file = candidate(&dir, entry)?;
        fs::write(&file, bytes).map_err(|_| storage())?;
        if entry.format != Format::Age {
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

pub(crate) fn retiring(ws: &Workspace, entry: &Placement) -> Result<bool> {
    Ok(declared(entry)
        && Record::load(ws, entry)?.is_some_and(|record| record.phase != Phase::Pending))
}

/// Read the selected encrypted credential after the caller has logged access.
///
/// # Errors
/// Refuses missing phases, changed rules or recipients, and unreadable ciphertext.
pub fn read(ws: &Workspace, entry: &Placement, which: Read) -> Result<Secret> {
    if !declared(entry) {
        return Err(missing());
    }
    let record = Record::load(ws, entry)?.ok_or_else(missing)?;
    if matches!(which, Read::Pending) != (record.phase == Phase::Pending) {
        return Err(missing());
    }
    record.decrypt(ws, entry)
}

struct Rotation<'a> {
    ws: &'a Workspace,
    guard: &'a Guard,
    progress: &'a dyn Progress,
    entry: &'a Placement,
    scripts: Scripts<'a>,
    service: &'a Service,
}

impl Rotation<'_> {
    fn publish(&self, mut files: Files, record: Option<&Record>, done: bool) -> Result<()> {
        let key = path(self.entry);
        files.insert(key.clone(), record.map(Record::encoded).transpose()?);
        let publish = |changes: &Files| {
            self.guard
                .publish(self.ws, self.progress, changes, done.then_some(key))
        };
        if let Some(session) = &self.ws.signed {
            session.rotate(self.ws, &self.entry.file, &mut files, publish)
        } else {
            publish(&files)
        }
    }

    fn promote(&self, old: &Secret, new: &Secret) -> Result<()> {
        let entry = self.entry;
        let previous = self
            .service
            .retire
            .as_ref()
            .map(|_| Record::seal(self.ws, entry, old, Phase::Previous))
            .transpose()?;
        let mut files = Files::new();
        let bytes = encrypt(self.ws, entry, new, true)?;
        if entry.format == Format::Age {
            let record = entry.audience_record.as_ref().ok_or_else(invalid)?;
            files.insert(
                record.clone(),
                Some(age_audience::line(&audience(self.ws, entry)?, &bytes).into_bytes()),
            );
        }
        files.insert(entry.file.clone(), Some(bytes));
        let updated = stamps::now();
        let created = stamps::read(self.ws, entry)?.map_or(updated, |s| s.created);
        files.insert(
            entry.stamp_record.clone(),
            Some(stamps::line(stamps::Stamps { created, updated }).into_bytes()),
        );
        files.insert(
            entry.definition_record.clone(),
            Some(definition::line(entry.generator.as_ref().ok_or_else(invalid)?).into_bytes()),
        );
        self.publish(files, previous.as_ref(), true)?;
        if previous.is_some() {
            note(
                self.progress,
                "Deploy and verify every consumer before safix rotate --retire.",
            );
        }
        Ok(())
    }

    fn resume(&self, current: &Secret, retire: bool) -> Result<bool> {
        let mut record = match Record::load(self.ws, self.entry)? {
            None if retire => return Err(missing()),
            None => {
                let value = self.scripts.mint(current)?;
                let pending = Record::seal(self.ws, self.entry, &value, Phase::Pending)?;
                self.publish(Files::new(), Some(&pending), false)?;
                Record::load(self.ws, self.entry)?.ok_or_else(invalid)?
            }
            Some(record) => record,
        };
        if record.phase == Phase::Previous && !retire {
            note(
                self.progress,
                "Previous credential retained. Deploy and verify every consumer before safix rotate --retire.",
            );
            return Ok(false);
        }
        let other = record.decrypt(self.ws, self.entry)?;
        if current.equals(&other) || other.is_empty() || other.contains_nul() {
            return Err(invalid());
        }
        if record.phase == Phase::Pending {
            if retire {
                return Err(fail(
                    "Finish the pending rotation and deploy it before retirement.",
                ));
            }
            let mut accepted = self.scripts.verify(current, &other)?;
            if accepted == Accepted::Old
                && let Some(change) = &self.service.change
            {
                if self.service.retire.is_none() {
                    note(
                        self.progress,
                        "Changing the only password. Clients will fail to authenticate until deployment.",
                    );
                }
                accepted = self.scripts.mutate(change, current, &other)?;
            }
            let expected = if self.service.retire.is_none() {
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
        let script = self.service.retire.as_deref().ok_or_else(invalid)?;
        let mut accepted = self.scripts.verify(&other, current)?;
        if record.phase == Phase::Previous {
            if accepted != Accepted::Both {
                return Err(invalid());
            }
            record.phase = Phase::Retiring;
            self.publish(Files::new(), Some(&record), false)?;
        }
        if accepted == Accepted::Both {
            accepted = self.scripts.mutate(script, &other, current)?;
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
    name: &str,
    entry: &Placement,
    generator: &Generator,
    service: &Service,
    retire: bool,
) -> Result<bool> {
    let guard = ws.rotation_guard.as_ref().ok_or_else(invalid)?;
    let companion = path(entry);
    if guard.finished.as_ref() == Some(&companion) {
        return Ok(false);
    }
    let file = ws.stored_at(entry)?.ok_or_else(|| {
        fail("Seed the current service credential before adding service scripts.")
    })?;
    for member in [
        &entry.file,
        &companion,
        &entry.stamp_record,
        &entry.definition_record,
    ]
    .into_iter()
    .chain(&entry.audience_record)
    {
        set::refuse_bad_repository_state(ws, &[(ws.vault_root(), member)])?;
        journal::require_committed(ws, member)?;
    }
    if entry.format == Format::Age {
        let record = ws
            .read_vault_relative(entry.audience_record.as_ref().ok_or_else(invalid)?)?
            .ok_or_else(|| fail("Run safix fix --yes to record the raw age recipients before the first rotation."))?;
        if record
            != age_audience::line(
                &audience(ws, entry)?,
                &fs::read(&file).map_err(|_| storage())?,
            )
        {
            return Err(invalid());
        }
    } else {
        set::refuse_recipient_drift(ws, &entry.file, &file)?;
    }
    let current = ws.stored_value(entry, &file)?;
    if current.status != 0 || current.value.is_empty() || current.value.contains_nul() {
        return Err(invalid());
    }
    let scripts = Scripts::new(ws, name, generator, service)?;
    Rotation {
        ws,
        guard,
        progress,
        entry,
        scripts,
        service,
    }
    .resume(&current.value, retire)
}

/// Authorize retirement only after all consumers have switched.
///
/// # Errors
/// Refuses an unauthorized writer, a missing previous value or an unverified change.
pub fn retire(ws: &Workspace, progress: &dyn Progress, user: &str, name: &str) -> Result<()> {
    let entry = ws.resolve(user, name)?;
    let (_, generator) = ws
        .placements()?
        .producer_of(user, name)
        .ok_or_else(missing)?;
    let service = generator.service.as_ref().ok_or_else(missing)?;
    ws.review_writes(&Selection::generators(user, &[name.to_owned()]), &[entry])?;
    rotate(ws, progress, name, entry, generator, service, true)?;
    Ok(())
}
