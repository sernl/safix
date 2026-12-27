//! What each recovery key opens, as `check --json` and `audit --json` carry it.

use serde::Serialize;

use safix_core::recovery::Opened;

/// One entry a recovery key can open.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Entry {
    /// A person who declares it; each carrier, for a shared entry.
    pub user: String,
    /// Its name.
    pub name: String,
    /// The file holding its value.
    pub file: String,
}

/// One recovery key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RecoveryKey {
    /// Its name.
    pub name: String,
    /// Where its private half is kept, in the reports that read the notes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// Every entry it can open.
    pub opens: Vec<Entry>,
}

/// The keys as a document carries them.
#[must_use]
pub fn keys(opened: &[Opened]) -> Vec<RecoveryKey> {
    opened
        .iter()
        .map(|one| RecoveryKey {
            name: one.key.clone(),
            note: one.note.clone(),
            opens: one
                .entries
                .iter()
                .map(|entry| Entry {
                    user: entry.user.clone(),
                    name: entry.name.clone(),
                    file: entry.file.clone(),
                })
                .collect(),
        })
        .collect()
}
