//! One signed collection. A command compares just the rules it is about to use.
mod parts;
mod review;

use super::{
    Author, BTreeMap, BTreeSet, Deserialize, Result, Roster, Serialize, Session, Workspace, decode,
    digest, fail,
    inventory::put,
    permitted, read, sha256_hex, signed, ssh,
    trust::{self, Trust},
};
use crate::{merge::Repo, progress::Progress};
use parts::Parts;
pub(crate) use parts::Selection;
use serde_json::Value;
use std::io::{BufRead as _, Write as _};

pub(super) const PATH: &str = ".safix/declarations";
const NAMESPACE: &str = "safix-declarations@safix";
const REMEDY: &str = "Restore the declarations or review them with safix sign --declarations.";

fn malformed() -> crate::Error {
    fail(format!(
        "{PATH}: invalid declaration record. Restore the signed record and retry."
    ))
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record {
    version: u8,
    repository: String,
    serial: u64,
    parents: BTreeSet<String>,
    signer: String,
    parts: Parts,
}

pub(super) struct Snapshot {
    bytes: Vec<u8>,
    record: Record,
}

impl Record {
    fn verify(bytes: &[u8], roster: &Roster) -> Result<Self> {
        let (record, body, signature) = decode::<Self>(bytes).map_err(|_| malformed())?;
        if record.version != 1
            || record.repository != roster.repository
            || !ssh::principal(&record.signer)
            || record.serial == 0
            || record.parents.is_empty() != (record.serial == 1)
            || record.parents.len() > 2
            || !record.parents.iter().all(|p| digest(p))
        {
            return Err(malformed());
        }
        let key = permitted(&roster.signers, &record.signer, None)?;
        ssh::verify(NAMESPACE, &record.signer, key, body, signature).map_err(|_| malformed())?;
        Ok(record)
    }

    fn seal(
        parts: Parts,
        roster: &Roster,
        author: &Author,
        parents: &[&Snapshot],
    ) -> Result<Snapshot> {
        permitted(&roster.signers, author.name(), None)?;
        let record = Self {
            version: 1,
            repository: roster.repository.clone(),
            serial: parents
                .iter()
                .map(|p| p.record.serial)
                .max()
                .unwrap_or(0)
                .checked_add(1)
                .ok_or_else(malformed)?,
            parents: parents.iter().map(|p| sha256_hex(&p.bytes)).collect(),
            signer: author.name().to_owned(),
            parts,
        };
        let bytes = signed(&record, author, NAMESPACE)?;
        Ok(Snapshot { bytes, record })
    }
}

impl Snapshot {
    fn verified(bytes: Option<Vec<u8>>, roster: &Roster) -> Result<Self> {
        let bytes = bytes.ok_or_else(|| fail(format!("{PATH} is missing. Restore it, or run safix sign --adopt in a repository starting signing.")))?;
        let record = Record::verify(&bytes, roster)?;
        Ok(Self { bytes, record })
    }

    pub(super) fn load(
        ws: &Workspace,
        roster: &Roster,
        local: &mut Trust,
        allow: bool,
    ) -> Result<Self> {
        let snapshot = Self::verified(read(ws.root(), PATH)?, roster)?;
        let branch = trust::branch(ws, ws.root())?;
        let repo = Repo {
            git: ws.git(),
            root: ws.root(),
        };
        let mut highest = 0;
        for rev in trust::history(ws, ws.root(), PATH, &BTreeSet::new())? {
            if let Some(bytes) = repo.at(&rev, PATH)?
                && bytes != snapshot.bytes
                && let Ok(record) = Record::verify(&bytes, roster)
            {
                highest = highest.max(record.serial);
            }
        }
        local.observe(&branch, PATH, snapshot.record.serial, highest, allow)?;
        Ok(snapshot)
    }

    fn compare(&self, ws: &Workspace, selection: &Selection) -> Result<(Parts, String)> {
        let before = self
            .record
            .parts
            .iter()
            .filter(|(path, _)| selection.includes(path))
            .map(|(path, value)| (path.clone(), value.clone()))
            .collect();
        let after = selection.project(ws)?;
        let diff = review::difference(&before, &after);
        Ok((after, diff))
    }

    fn replace(&self, ws: &Workspace, next: &Self) -> Result<()> {
        if read(ws.root(), PATH)?.as_deref() != Some(&self.bytes) {
            return Err(fail(format!(
                "{PATH} changed during review. Reload and retry."
            )));
        }
        put(ws.root(), PATH, &next.bytes)
    }

    fn publish(&self, ws: &Workspace, next: &Self, progress: &dyn Progress) -> Result<()> {
        self.replace(ws, next)?;
        crate::git::commit_written_files(
            ws.git(),
            ws.root(),
            progress,
            "chore(safix): approve declaration rules",
            &[PATH.to_owned()],
            None,
        )
    }
}

pub(super) fn preview(ws: &Workspace, progress: &dyn Progress) -> Result<Parts> {
    let parts = Selection::prefix("").project(ws)?;
    progress.write(&review::difference(&Parts::new(), &parts));
    Ok(parts)
}

pub(super) fn adopt(parts: Parts, roster: &Roster, author: &Author) -> Result<Vec<u8>> {
    Ok(Record::seal(parts, roster, author, &[])?.bytes)
}

pub(super) fn renew(
    ws: &Workspace,
    roster: &Roster,
    next: &Roster,
    author: &Author,
) -> Result<Option<Vec<u8>>> {
    let mut local = Trust::load(ws)?.ok_or_else(malformed)?;
    let current = Snapshot::load(ws, roster, &mut local, false)?;
    let signer = &current.record.signer;
    if roster.signers.get(signer) == next.signers.get(signer) {
        return Ok(None);
    }
    let renewed = Record::seal(current.record.parts.clone(), next, author, &[&current])?;
    Ok(Some(renewed.bytes))
}

pub(super) fn approve(
    ws: &Workspace,
    roster: &Roster,
    author: &Author,
    progress: &dyn Progress,
    local: &mut Trust,
) -> Result<()> {
    let current = Snapshot::load(ws, roster, local, false)?;
    let (parts, diff) = current.compare(ws, &Selection::prefix(""))?;
    if diff.is_empty() {
        return Err(fail(format!("{PATH} already matches the declarations.")));
    }
    permitted(&roster.signers, author.name(), None)?;
    confirm(&diff)?;
    let next = Record::seal(parts, roster, author, &[&current])?;
    current.publish(ws, &next, progress)
}

fn confirm(diff: &str) -> Result<()> {
    let refused = || {
        fail(format!(
            "{PATH}: approval requires a signer at a terminal.\n{diff}{REMEDY}"
        ))
    };
    let mut tty = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
        .map_err(|_| refused())?;
    write!(tty, "{diff}Sign these declaration changes? [y/N] ").map_err(|_| refused())?;
    let mut answer = String::new();
    std::io::BufReader::new(tty)
        .read_line(&mut answer)
        .map_err(|_| refused())?;
    if !matches!(answer.trim(), "yes" | "y") {
        return Err(fail(format!("{PATH}: changes not approved. {REMEDY}")));
    }
    Ok(())
}

impl Workspace {
    pub(crate) fn verify_rules(&self, select: impl FnOnce() -> Selection) -> Result<()> {
        if let Some(session) = &self.signed {
            session.review(self, &select(), false)?;
        }
        Ok(())
    }
}

impl Session {
    pub(crate) fn sign_edit(
        &self,
        ws: &Workspace,
        fresh: &Workspace,
        paths: &mut Vec<String>,
    ) -> Result<()> {
        fresh.signing_declaration()?.ok_or_else(malformed)?;
        let all = Selection::prefix("");
        let before = all.project(ws)?;
        let after = all.project(fresh)?;
        if before == after {
            return Ok(());
        }
        let _lock = trust::lock(ws)?;
        let mut current = self.declarations.lock().map_err(|_| malformed())?;
        let mut parts = current.record.parts.clone();
        for path in before.keys().chain(after.keys()).collect::<BTreeSet<_>>() {
            if before.get(path) == after.get(path) {
                continue;
            }
            if before.get(path) != parts.get(path) {
                return Err(fail(format!(
                    "{PATH}: unapproved change to {path:?}. {REMEDY}"
                )));
            }
            if let Some(value) = after.get(path) {
                parts.insert(path.clone(), value.clone());
            } else {
                parts.remove(path);
            }
        }
        let diff = review::difference(&current.record.parts, &parts);
        if self.options.unattended || !self.persist {
            return Err(fail(format!(
                "{PATH}: declarations differ.\n{diff}{REMEDY}"
            )));
        }
        confirm(&diff)?;
        let next = Record::seal(parts, &self.roster, self.author(ws)?, &[&current])?;
        current.replace(ws, &next)?;
        *current = next;
        paths.push(PATH.to_owned());
        Ok(())
    }

    pub(crate) fn check_rules(&self, ws: &Workspace) -> Result<()> {
        self.review(ws, &Selection::prefix(""), true)
    }

    fn review(&self, ws: &Workspace, selection: &Selection, check_only: bool) -> Result<()> {
        let mut current = self.declarations.lock().map_err(|_| malformed())?;
        let (after, diff) = current.compare(ws, selection)?;
        if diff.is_empty() {
            return Ok(());
        }
        if check_only || self.options.unattended || !self.persist {
            return Err(fail(format!(
                "{PATH}: declarations differ.\n{diff}{REMEDY}"
            )));
        }
        let author = self
            .author(ws)
            .and_then(|author| {
                permitted(&self.roster.signers, author.name(), None)?;
                Ok(author)
            })
            .map_err(|err| fail(format!("{PATH}: {err}\n{diff}{REMEDY}")))?;
        confirm(&diff)?;
        let _lock = trust::lock(ws)?;
        let mut parts = current.record.parts.clone();
        parts.retain(|path, _| !selection.includes(path));
        parts.extend(after);
        let next = Record::seal(parts, &self.roster, author, &[&current])?;
        current.publish(ws, &next, &crate::progress::Silent)?;
        *current = next;
        Ok(())
    }
}
