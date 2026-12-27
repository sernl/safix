//! What each recovery key opens, read off the declarations.
//!
//! A recovery key holds nothing and is no person, so nothing else in a report
//! says it can read a value. [`opened`] is the one answer `check`, `fix` and
//! `audit` print, so that the three name the same keys against the same
//! entries.

use std::collections::BTreeMap;

use crate::model::Placements;

/// One entry a recovery key can open.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct OpenedEntry {
    /// A person who declares the entry; for a shared entry, each carrier.
    pub user: String,
    /// The entry's name.
    pub name: String,
    /// The file holding the value, relative to the repository or vault root.
    pub file: String,
}

/// One recovery key and every entry it can open.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Opened {
    /// The key's name.
    pub key: String,
    /// Where its private half is kept, where the caller had the notes.
    pub note: Option<String>,
    /// In user then name order; empty for a key no entry names.
    pub entries: Vec<OpenedEntry>,
}

/// Every recovery key in `notes`, or named by a placement, in name order.
///
/// An entry granted to somebody is listed under the person who declares it and
/// not again under the grantee, because it is one value in one file.
#[must_use]
pub fn opened(placements: &Placements, notes: &BTreeMap<String, String>) -> Vec<Opened> {
    let mut entries: BTreeMap<&str, Vec<OpenedEntry>> = notes
        .keys()
        .map(|key| (key.as_str(), Vec::new()))
        .collect();
    for user in placements.users() {
        for (name, placement) in placements.held_by(user).into_iter().flatten() {
            if placement.owner != user {
                continue;
            }
            for key in &placement.recoverable_by {
                entries.entry(key).or_default().push(OpenedEntry {
                    user: user.to_owned(),
                    name: name.clone(),
                    file: placement.file.clone(),
                });
            }
        }
    }
    entries
        .into_iter()
        .map(|(key, entries)| Opened {
            key: key.to_owned(),
            note: notes.get(key).cloned(),
            entries,
        })
        .collect()
}
