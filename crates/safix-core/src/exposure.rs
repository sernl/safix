//! Exposure is per stored value, not per holder or encrypted document.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write as _;

use serde::{Deserialize, Serialize};

use crate::model::Placement;
use crate::{Error, Progress, Result, Workspace, age_audience, fix, service_rotation, stamps};

pub(crate) const PATH: &str = ".safix/exposures.json";

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Exposure {
    removed: u64,
    updated: Option<u64>,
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
        match ws.read_relative(PATH)? {
            Some(text) => serde_json::from_str(&text).map_err(|_| unsupported()),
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
        Ok(
            stamps::read(ws, entry)?.is_none_or(|s| Some(s.updated) <= item.updated)
                || service_rotation::phase(ws, entry)?.is_some(),
        )
    }

    pub(crate) fn mark(&mut self, ws: &Workspace, entry: &Placement) -> Result<()> {
        self.entries.insert(
            entry.stamp_record.clone(),
            Exposure {
                removed: stamps::now(),
                updated: stamps::read(ws, entry)?.map(|s| s.updated),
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
        let encoded = serde_json::to_vec_pretty(self).map_err(|_| unsupported())?;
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

// A rewrite within the same wall-clock second must still be distinguishable.
pub(crate) fn updated(ws: &Workspace, entry: &Placement, now: u64) -> Result<u64> {
    if let Some(item) = Record::load(ws)?.entries.get(&entry.stamp_record)
        && item.accepted.is_none()
        && let Some(previous) = item.updated
        && previous >= now
    {
        return previous.checked_add(1).ok_or_else(unsupported);
    }
    Ok(now)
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

pub(crate) fn losses(ws: &Workspace, previous: Option<&Workspace>) -> Result<bool> {
    let mut record = Record::load(ws)?;
    let mut documents = crate::check::Documents::default();
    let mut affected = BTreeSet::new();
    for file in &ws.governed_files()?.managed {
        if !ws.vault_exists(file)? {
            continue;
        }
        let Some(after) = fix::file_audience(ws.audiences()?, file) else {
            continue;
        };
        let lost = if let Some(before) = previous {
            fix::file_audience(before.audiences()?, file).is_some_and(|old| {
                old.recipients
                    .iter()
                    .any(|key| !after.recipients.contains(key))
            })
        } else if after.format == crate::ciphertext::Format::Age || file.ends_with(".age") {
            let Some(path) = age_audience::record_for(ws.placements()?, file) else {
                continue;
            };
            let text = crate::records::Sidecar::Audience.read(ws, path)?;
            text.as_deref()
                .and_then(age_audience::recorded)
                .is_some_and(|(old, _)| old != age_audience::audience_digest(&after.recipients))
        } else {
            fix::recipients(ws, file)?
                .iter()
                .any(|key| !after.recipients.contains(key))
        };
        if lost {
            affected.insert(file);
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
            && !record.open(ws, entry)?
        {
            record.mark(ws, entry)?;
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
