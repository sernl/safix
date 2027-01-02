//! Git supplies attribution for the unsigned list, never signing authority.

use std::collections::BTreeSet;

use super::{PATH, Record};
use crate::merge::Repo;
use crate::{Progress, Result, Workspace, terminal};

const FORMAT: &str = "--format=%H by %an";

pub(super) fn last_change(repo: &Repo<'_>) -> Result<Option<String>> {
    let last = repo.text(&["log", "--full-history", "-1", FORMAT, "HEAD", "--", PATH])?;
    Ok((!last.is_empty()).then(|| terminal::inline(&last)))
}

fn at(repo: &Repo<'_>, change: &str) -> Result<Option<Record>> {
    let commit = change.split_once(' ').ok_or_else(super::unsupported)?.0;
    repo.at(commit, PATH)?
        .map(|bytes| serde_json::from_slice(&bytes).map_err(|_| super::unsupported()))
        .transpose()
}

fn acceptance_changed(record: &Record, prior: Option<&Record>) -> bool {
    record.entries.iter().any(|(key, item)| {
        item.accepted.is_some()
            && prior
                .and_then(|r| r.entries.get(key))
                .is_none_or(|old| old.id != item.id || old.accepted != item.accepted)
    })
}

fn changes(
    repo: &Repo<'_>,
    record: &Record,
    progress: &dyn Progress,
    accepted: usize,
) -> Result<Option<Record>> {
    let log = repo.text(&["log", "--first-parent", "-z", FORMAT, "HEAD", "--", PATH])?;
    let mut changes = log.split_terminator('\0');
    let Some(change) = changes.next() else {
        progress.write("No committed exposure list.\n");
        return Ok(None);
    };
    progress.write(&format!("Last change: {}\n", terminal::inline(change)));
    let before = at(repo, change)?;
    let older = changes.next();
    let previous = older.map(|line| at(repo, line)).transpose()?.flatten();
    let dirty = !repo.run(&["status", "--porcelain", "--", PATH])?.is_empty();
    if dirty {
        progress.write("The exposure list has uncommitted changes.\n");
    }
    if accepted > 0 {
        if acceptance_changed(record, before.as_ref()) {
            progress.write("Last acceptance: uncommitted.\n");
        } else {
            let mut author = change;
            if let Some(line) = older
                && !acceptance_changed(record, previous.as_ref())
            {
                author = line;
                for prior in changes {
                    if acceptance_changed(record, at(repo, prior)?.as_ref()) {
                        break;
                    }
                    author = prior;
                }
            }
            progress.write(&format!("Last acceptance: {}\n", terminal::inline(author)));
        }
    }
    Ok(if dirty { before } else { previous })
}

pub(super) fn report(
    ws: &Workspace,
    repo: &Repo<'_>,
    record: &Record,
    progress: &dyn Progress,
) -> Result<()> {
    let accepted = record
        .entries
        .values()
        .filter(|e| e.accepted.is_some())
        .count();
    if ws.signed.is_none() && accepted == 0 {
        return Ok(());
    }
    progress.write("Unsigned .safix/exposures.json. Git authors are claims, not proof.\n");
    let previous = changes(repo, record, progress, accepted)?;
    let mut seen = BTreeSet::new();
    let mut open = 0usize;
    for entries in ws.placements()?.0.values() {
        for (name, entry) in entries {
            if !seen.insert(&entry.stamp_record) {
                continue;
            }
            if record.open(ws, entry)? {
                open = open.saturating_add(1);
            } else if !record.entries.contains_key(&entry.stamp_record)
                && let Some(old) = &previous
                && old.open(ws, entry)?
            {
                progress.write(&format!(
                    "Exposure for {} disappeared without acceptance or replacement.\n",
                    terminal::inline(name)
                ));
            }
        }
    }
    progress.write(&format!("Exposures: {open} open, {accepted} accepted.\n"));
    Ok(())
}
