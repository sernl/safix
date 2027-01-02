//! One signed collection. A command compares just the rules it is about to use.
mod lineage;
mod merge;
mod parts;
mod review;

use super::{
    Author, BTreeMap, BTreeSet, Deserialize, Result, Roster, Serialize, Session, Workspace, decode,
    digest, fail,
    history::Version,
    inventory::put,
    permitted, read, sha256_hex, signed, ssh,
    trust::{self, Trust},
};
use crate::progress::Progress;
pub(super) use merge::merge;
use parts::Parts;
pub(crate) use parts::Selection;
pub(super) use review::difference;
use serde_json::Value;

pub(crate) const PATH: &str = ".safix/declarations";
const NAMESPACE: &str = "safix-declarations@safix";
const REMEDY: &str = "Restore the declarations or review them with safix sign --declarations.";

fn malformed() -> crate::Error {
    fail(format!(
        "{PATH}: invalid declaration record. If a newer release wrote it, upgrade safix. Otherwise restore the signed record and retry."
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
    reconcile: Vec<Version>,
}

impl Record {
    fn verify(bytes: &[u8], roster: &Roster) -> Result<Self> {
        let (record, body, signature) = decode::<Self>(bytes).map_err(|_| malformed())?;
        if record.version != 1
            || record.repository != roster.repository
            || !ssh::principal(&record.signer)
            || record.serial == 0
            || record.parents.is_empty() != (record.serial == 1)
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
        let mut serial = 0;
        let mut digests = BTreeSet::new();
        for parent in parents {
            if parent.reconcile.is_empty() {
                serial = serial.max(parent.record.serial);
                digests.insert(sha256_hex(&parent.bytes));
            } else {
                for tip in &parent.reconcile {
                    serial = serial.max(tip.serial);
                    digests.insert(tip.digest.clone());
                }
            }
        }
        let record = Self {
            version: 1,
            repository: roster.repository.clone(),
            serial: serial.checked_add(1).ok_or_else(malformed)?,
            parents: digests,
            signer: author.name().to_owned(),
            parts,
        };
        let bytes = signed(&record, author, NAMESPACE)?;
        Ok(Snapshot {
            bytes,
            record,
            reconcile: Vec::new(),
        })
    }
}

impl Snapshot {
    fn verified(bytes: Option<Vec<u8>>, roster: &Roster) -> Result<Self> {
        let bytes = bytes.ok_or_else(|| fail(format!(
            "{PATH} is missing on one side of the merge. Restore the signed record on that branch before merging."
        )))?;
        let record = Record::verify(&bytes, roster)?;
        Ok(Self {
            bytes,
            record,
            reconcile: Vec::new(),
        })
    }

    pub(super) fn verify_vault(&self, ws: &Workspace) -> Result<()> {
        let (_, diff) = self.compare(ws, &Selection::one("policy/vault"))?;
        if !diff.is_empty() {
            return Err(fail(format!(
                "{PATH}: resolve the vault declaration before merging.\n{diff}"
            )));
        }
        Ok(())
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

    fn replace(&self, ws: &Workspace, previous: Option<&Self>) -> Result<()> {
        if read(ws.root(), PATH)?.as_deref() != previous.map(|s| s.bytes.as_slice()) {
            return Err(fail(format!(
                "{PATH} changed during review. Reload and retry."
            )));
        }
        put(ws.root(), PATH, &self.bytes)
    }

    fn publish(
        &self,
        ws: &Workspace,
        previous: Option<&Self>,
        progress: &dyn Progress,
    ) -> Result<()> {
        self.replace(ws, previous)?;
        crate::git::commit_written_files(
            ws.git(),
            ws.root(),
            progress,
            "chore(safix): approve declaration rules",
            &[PATH.to_owned()],
            None,
        )?;
        let mut local = Trust::load(ws)?.ok_or_else(malformed)?;
        local.declaration_commit = Some(trust::head(ws, ws.root())?);
        local.save(ws)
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
    let current = Snapshot::open(ws, roster, local, false)?;
    permitted(&roster.signers, author.name(), None)?;
    let next = if let Some(prior) = &current {
        let (parts, diff) = prior.compare(ws, &Selection::prefix(""))?;
        if diff.is_empty() {
            return Err(fail(format!("{PATH} already matches the declarations.")));
        }
        confirm(&diff)?;
        Record::seal(parts, roster, author, &[prior])?
    } else {
        let parts = Selection::prefix("").project(ws)?;
        let mut review = review::difference(&Parts::new(), &parts);
        if trust::git(ws, ws.root(), &["rev-parse", "--is-shallow-repository"])? == b"true\n" {
            review.push_str("This clone is shallow. Its missing history may contain an earlier approval. Fetch the full history with git fetch --unshallow to check.\n");
        }
        review.push_str("No previous declaration record was found. This starts a new history.\n");
        confirm(&review)?;
        Record::seal(parts, roster, author, &[])?
    };
    next.publish(ws, current.as_ref(), progress)
}

fn confirm(diff: &str) -> Result<()> {
    confirm_changes(diff, "")
}

pub(super) fn confirm_changes(diff: &str, readers: &str) -> Result<()> {
    let action = if readers.is_empty() {
        "Sign these declaration changes?"
    } else {
        "Allow these readers and sign these declaration changes?"
    };
    let question = format!("{diff}{action} [y/N] ");
    match crate::terminal::ask(readers, &question) {
        Some(true) => Ok(()),
        Some(false) => Err(fail(format!("{PATH}: changes not approved. {REMEDY}"))),
        None => Err(fail(format!(
            "{PATH}: approval requires a signer at a terminal.\n{diff}{REMEDY}"
        ))),
    }
}

impl Workspace {
    pub(crate) fn verify_rules(&self, select: impl FnOnce() -> Selection) -> Result<()> {
        if let Some(session) = &self.signed {
            session.review(self, &select(), Some(&[]))?;
        }
        Ok(())
    }

    pub(crate) fn review_writes(
        &self,
        selection: &Selection,
        entries: &[&crate::model::Placement],
    ) -> Result<()> {
        if let Some(session) = &self.signed {
            let writes: Vec<_> = entries.iter().map(|p| (*p).into()).collect();
            session.review(self, selection, Some(&writes))?;
        }
        Ok(())
    }
}

impl Session {
    pub(super) fn review_removal(
        &self,
        proposed: &Workspace,
        roster: &Roster,
        author: &Author,
        readers: &str,
    ) -> Result<()> {
        let current = self.declarations.lock().map_err(|_| malformed())?;
        let (parts, diff) = current.compare(proposed, &Selection::prefix(""))?;
        confirm_changes(&diff, readers)?;
        let next = Record::seal(parts, roster, author, &[&current])?;
        next.replace(proposed, Some(&current))
    }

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
        next.replace(fresh, Some(&current))?;
        *current = next;
        paths.push(PATH.to_owned());
        Ok(())
    }

    pub(crate) fn check_rules(&self, ws: &Workspace) -> Result<()> {
        self.review(ws, &Selection::prefix(""), None)
    }

    pub(crate) fn check_deployments(&self, ws: &Workspace) -> Result<()> {
        self.review(ws, &Selection::prefix("deploy/"), None)
    }

    fn review(
        &self,
        ws: &Workspace,
        selection: &Selection,
        writes: Option<&[super::Write<'_>]>,
    ) -> Result<()> {
        let mut current = self.declarations.lock().map_err(|_| malformed())?;
        let (after, diff) = current.compare(ws, selection)?;
        if diff.is_empty() {
            return match writes {
                Some(entries) if !entries.is_empty() => {
                    self.approve(ws, entries, super::Losses::Ignore)
                }
                _ => Ok(()),
            };
        }
        if writes.is_none() || self.options.unattended || !self.persist {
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
        match writes {
            Some(entries) if !entries.is_empty() => {
                self.approve_changes(ws, entries, super::Losses::Ignore, &diff)?;
            }
            _ => confirm(&diff)?,
        }
        let _lock = trust::lock(ws)?;
        let mut parts = current.record.parts.clone();
        parts.retain(|path, _| !selection.includes(path));
        parts.extend(after);
        let next = Record::seal(parts, &self.roster, author, &[&current])?;
        next.publish(ws, Some(&current), &crate::progress::Silent)?;
        *current = next;
        Ok(())
    }
}
