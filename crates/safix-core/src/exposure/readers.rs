//! Attribute old recipients only when the same generated policy anchor still
//! grants access. A raw file's old rule must also match its recorded roster.
use std::collections::{BTreeMap, BTreeSet};

use crate::{Result, Workspace, age_audience, fix};

pub(super) enum Change {
    Same,
    Replaced,
    Lost,
}

fn anchors(policy: &str) -> BTreeMap<&str, String> {
    policy
        .lines()
        .filter_map(|line| {
            let (name, value) = line.strip_prefix("  - &")?.split_once(' ')?;
            let key = if value.starts_with('"') {
                let text = serde_json::from_str::<String>(value).ok()?;
                if text.bytes().all(|b| b.is_ascii_hexdigit()) {
                    format!("pgp:{text}")
                } else {
                    text
                }
            } else {
                value.to_owned()
            };
            Some((name, key))
        })
        .collect()
}

#[derive(Default)]
pub(super) struct Readers {
    replacements: BTreeMap<String, BTreeSet<String>>,
    raw: BTreeMap<String, Vec<String>>,
}

impl Readers {
    pub fn load(ws: &Workspace) -> Result<Self> {
        let Some(old) = ws.read_relative(".sops.yaml")? else {
            return Ok(Self::default());
        };
        let new = ws.policy_text()?;
        let before = anchors(&old);
        let after = anchors(&new);
        let mut readers = Self::default();
        for rule in old.split("\n  - path_regex: ").skip(1) {
            let keys = rule
                .lines()
                .filter_map(|line| line.strip_prefix("          - *"))
                .map(|anchor| before.get(anchor).cloned())
                .collect::<Option<Vec<_>>>();
            if let Some(keys) = keys {
                readers.raw.insert(age_audience::audience_digest(&keys), keys);
            }
        }
        for (name, key) in before {
            let next = readers.replacements.entry(key).or_default();
            // Every previous holder must retain access, even if they shared a key.
            next.insert(after.get(name).cloned().unwrap_or_default());
        }
        Ok(readers)
    }

    pub fn change(&self, ws: &Workspace, file: &str, after: &[String]) -> Result<Change> {
        if std::path::Path::new(file).extension().is_some_and(|ext| ext == "age") {
            let Some(path) = age_audience::record_for(ws.placements()?, file) else {
                return Ok(Change::Same);
            };
            let text = crate::records::Sidecar::Audience.read(ws, path)?;
            let Some((old, _)) = text.as_deref().and_then(age_audience::recorded) else {
                return Ok(Change::Same);
            };
            if old == age_audience::audience_digest(after) {
                return Ok(Change::Same);
            }
            return Ok(self.raw.get(old).map_or(Change::Lost, |keys| self.compare(keys, after)));
        }
        Ok(self.compare(&fix::recipients(ws, file)?, after))
    }

    fn compare(&self, before: &[String], after: &[String]) -> Change {
        let mut change = Change::Same;
        for key in before.iter().filter(|key| !after.contains(key)) {
            if !self.replacements.get(key).is_some_and(|next| {
                next.iter().all(|replacement| after.contains(replacement))
            }) {
                return Change::Lost;
            }
            change = Change::Replaced;
        }
        change
    }
}
