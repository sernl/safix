//! Exposure is per stored value, not per holder or encrypted document.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write as _;

use serde::{Deserialize, Serialize};

use crate::model::Placement;
use crate::{Error, Progress, Result, Workspace, fix, service_rotation, stamps};

mod history;
mod readers;
use readers::{Change, Readers};

pub(crate) const PATH: &str = ".safix/exposures.json";

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Exposure {
    removed: u64,
    id: String,
    accepted: Option<String>,
}

/// Versioned by the variant, so an unfamiliar version is never treated as empty.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Record {
    version: Version,
    entries: BTreeMap<String, Exposure>,
}

#[derive(Deserialize, Serialize)]
enum Version {
    V1,
}

fn unsupported() -> Error {
    Error::RecordUnsupported { kind: "exposure" }
}

impl Record {
    /// # Errors
    /// Refuses unreadable and unsupported records.
    pub fn load(ws: &Workspace) -> Result<Self> {
        Self::load_reporting(ws, None)
    }

    pub(crate) fn load_reporting(ws: &Workspace, progress: Option<&dyn Progress>) -> Result<Self> {
        let repository = crate::merge::Repo {
            git: ws.git(),
            root: ws.root(),
        };
        if !repository.run(&["ls-files", "-u", "--", PATH])?.is_empty() {
            return Err(crate::removeuser::refuse(
                "Resolve the conflict in .safix/exposures.json, keeping every open exposure.",
            ));
        }
        match ws.read_relative(PATH)? {
            Some(text) => {
                let record = serde_json::from_str(&text).map_err(|_| unsupported())?;
                if let Some(progress) = progress {
                    history::report(ws, &repository, &record, progress)?;
                }
                Ok(record)
            }
            None if !repository.run(&["rev-parse", "--revs-only", "HEAD"])?.is_empty()
                && let Some(change) = history::last_change(&repository)? =>
            {
                Err(crate::removeuser::refuse(format!(
                    "Restore the missing .safix/exposures.json from Git history. Last change: {change}. Open and accepted counts are unknown. Git authors are claims, not proof."
                )))
            }
            None if repository.text(&["rev-parse", "--is-shallow-repository"])? == "true" => {
                Err(crate::removeuser::refuse(
                    "Cannot tell whether .safix/exposures.json was deleted in a shallow clone. Fetch the full history with git fetch --unshallow.",
                ))
            }
            None => Ok(Self {
                version: Version::V1,
                entries: BTreeMap::new(),
            }),
        }
    }

    /// # Errors
    /// Refuses unreadable write stamps and service phases.
    pub fn open(&self, ws: &Workspace, entry: &Placement) -> Result<bool> {
        let Some(item) = self.entries.get(&entry.stamp_record) else {
            return Ok(false);
        };
        if item.accepted.is_some() {
            return Ok(false);
        }
        Ok(stamps::replacement(ws, entry)?.as_ref() != Some(&item.id)
            || service_rotation::phase(ws, entry)?.is_some())
    }

    pub(crate) fn mark(&mut self, entry: &Placement) -> Result<()> {
        let mut bytes = [0; 16];
        crate::random::fill(&mut bytes)?;
        self.entries.insert(
            entry.stamp_record.clone(),
            Exposure {
                removed: stamps::now(),
                id: format!("{:032x}", u128::from_be_bytes(bytes)),
                accepted: None,
            },
        );
        Ok(())
    }

    pub(crate) fn save(&self, ws: &Workspace) -> Result<()> {
        let path = ws.absolute(PATH)?;
        let tmp = path.with_added_extension("proposed");
        let fail = |cause| Error::FileUnwritable {
            path: PATH.to_owned(),
            cause,
        };
        std::fs::create_dir_all(ws.absolute(".safix")?).map_err(fail)?;
        // One line forces Git to surface concurrent changes, including acceptance vs. reopening.
        let encoded = serde_json::to_vec(self).map_err(|_| unsupported())?;
        let mut file = std::fs::File::create_new(&tmp).map_err(fail)?;
        let result = file
            .write_all(&encoded)
            .and_then(|()| file.write_all(b"\n"))
            .and_then(|()| file.sync_all())
            .and_then(|()| std::fs::rename(&tmp, path));
        if result.is_err() {
            let _ = std::fs::remove_file(tmp);
        }
        result.map_err(fail)
    }
}

impl Record {
    pub(crate) fn replacement<'a>(
        &'a self,
        ws: &Workspace,
        entry: &Placement,
        value: &crate::secret::Secret,
        progress: &dyn Progress,
    ) -> Result<Option<&'a str>> {
        let Some(item) = self.entries.get(&entry.stamp_record) else {
            return Ok(None);
        };
        if !self.open(ws, entry)? {
            return Ok(None);
        }
        let path = ws.document_root().join(&entry.file);
        match ws.stored_value(entry, &path) {
            Ok(previous) if previous.status == 0 => {
                if !previous.value.equals(value) {
                    return Ok(Some(&item.id));
                }
                progress.write("The value is unchanged. Its exposure remains open.\n");
            }
            _ => progress
                .write("Cannot compare with the previous value. Its exposure remains open.\n"),
        }
        Ok(None)
    }
}

pub(crate) fn remedy(ws: &Workspace, user: &str, name: &str, entry: &Placement) -> Result<String> {
    if let Some(phase) = service_rotation::phase(ws, entry)? {
        return Ok(phase.notice(user, name));
    }
    let command = if ws.placements()?.producer_of(user, name).is_some() {
        "rotate"
    } else {
        "set"
    };
    Ok(format!("safix {command} {user} {name}"))
}

pub(crate) fn losses(
    ws: &Workspace,
    previous: Option<&Workspace>,
    progress: &dyn Progress,
    key_loss: &mut dyn FnMut() -> Result<bool>,
) -> Result<bool> {
    let mut record = Record::load(ws)?;
    let mut documents = crate::check::Documents::default();
    let mut affected = BTreeSet::new();
    let mut replacements = BTreeSet::new();
    let mut readers = None;
    for file in &ws.governed_files()?.managed {
        if !ws.vault_exists(file)? {
            continue;
        }
        let Some(after) = fix::file_audience(ws.audiences()?, file) else {
            continue;
        };
        if let Some(before) = previous {
            if fix::file_audience(before.audiences()?, file).is_some_and(|old| {
                old.recipients.iter().any(|key| !after.recipients.contains(key))
            }) {
                affected.insert(file);
            }
            continue;
        }
        let readers = match &readers {
            Some(known) => known,
            None => readers.insert(Readers::load(ws)?),
        };
        match readers.change(ws, file, &after.recipients)? {
            Change::Same => {}
            Change::Lost => {
                affected.insert(file);
            }
            Change::Replaced => {
                replacements.insert(file);
            }
        }
    }
    if !replacements.is_empty() {
        progress.write(&format!(
            "Keys changed for {} file(s) without losing a reader. Use fix --record-key-loss if an old key may have been lost or seen.\n",
            replacements.len()
        ));
        if key_loss()? {
            affected.append(&mut replacements);
        }
    }
    if affected.is_empty() {
        return Ok(false);
    }
    let mut changed = false;
    for entry in ws.placements()?.0.values().flat_map(BTreeMap::values) {
        if entry.public.is_none()
            && affected.contains(&entry.file)
            && documents.has_value(ws, &entry.file, &entry.key)?
        {
            record.mark(entry)?;
            changed = true;
        }
    }
    if changed {
        record.save(ws)?;
    }
    Ok(changed)
}

/// Commit an explicit exception, without modifying a value or its timestamp.
///
/// # Errors
/// Refuses an empty reason, a settled entry or a dirty exposure record.
pub fn accept(
    ws: &Workspace,
    progress: &dyn Progress,
    user: &str,
    name: &str,
    reason: &str,
) -> Result<()> {
    if reason.trim().is_empty() || reason.chars().any(char::is_control) {
        return Err(Error::RemovalRefused {
            reason: "Give a nonempty, single-line reason.".into(),
        });
    }
    let entry = ws.resolve(user, name)?;
    let mut record = Record::load(ws)?;
    if !record.open(ws, entry)? {
        return Err(Error::RemovalRefused {
            reason: "This entry has no outstanding exposure.".into(),
        });
    }
    crate::set::refuse_bad_repository_state(ws, &[(ws.root(), PATH)])?;
    if let Some(session) = &ws.signed {
        session.roster_author(ws)?;
    }
    record
        .entries
        .get_mut(&entry.stamp_record)
        .ok_or_else(unsupported)?
        .accepted = Some(reason.to_owned());
    record.save(ws)?;
    crate::git::commit_written_files(
        ws.git(),
        ws.root(),
        progress,
        &format!("chore(safix): accept exposure of {user} {name}\n\n{reason}"),
        &[PATH.to_owned()],
        None,
    )
}
