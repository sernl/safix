//! Only activation may change policy. The closure remains the authority for delivery.
use super::{Bundle, Result, State, invalid, versions};
use crate::host::proof::Trust;
use crate::install::{Manifest, ManifestSecret, Phase, visit_template};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

#[derive(Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(in crate::host) struct Notice {
    pub(in crate::host) pending_rebuild: Vec<String>,
    pub(in crate::host) older_configuration: bool,
    pub(in crate::host) refused_entries: Vec<String>,
    changed_access: Vec<String>,
    pub(in crate::host) early: BTreeMap<String, Vec<String>>,
}

impl Notice {
    pub(super) fn show(&self, progress: &dyn crate::progress::Progress) {
        let say = |line: &str| crate::progress::log(progress, line);
        if self.older_configuration {
            say("older configuration, newest values; not evidence for retirement");
        }
        for name in &self.changed_access {
            say(&format!(
                "{name}: this configuration grants different access"
            ));
        }
        for name in &self.pending_rebuild {
            say(&format!("{name}: waits for rebuild"));
        }
    }

    fn early(&mut self, base: &Bundle, latest: &Bundle) -> Result<()> {
        for (i, entry) in base.manifest.secrets.iter().enumerate() {
            if entry.needed_for == Phase::Services {
                continue;
            }
            let key = base.key(i)?;
            let phase = format!("{:?}", entry.needed_for).to_lowercase();
            let usage = format!("{} ({phase})", entry.name);
            self.early
                .entry(key.into())
                .or_default()
                .push(usage.clone());
            if !latest
                .manifest
                .secrets
                .iter()
                .enumerate()
                .any(|(n, e)| latest.key(n).ok() == Some(key) && e.sops_file == entry.sops_file)
            {
                self.pending_rebuild.push(usage);
            }
        }
        Ok(())
    }
}

pub(super) fn policy(bundle: &Bundle) -> Result<String> {
    bundle.proof().ok_or_else(invalid)?.policy_digest()
}

fn compatible(a: &ManifestSecret, b: &ManifestSecret) -> bool {
    a.key == b.key && a.format == b.format
}

fn different_access(a: &ManifestSecret, b: &ManifestSecret) -> bool {
    a.owner != b.owner
        || a.group != b.group
        || a.uid != b.uid
        || a.gid != b.gid
        || a.mode != b.mode
        || a.restart_units != b.restart_units
        || a.reload_units != b.reload_units
        || a.path != b.path
        || a.name != b.name
}

struct Sources<'a> {
    base: &'a Bundle,
    selected: &'a Bundle,
    trust: &'a Trust,
    directory: &'a Path,
}

impl Sources<'_> {
    fn bind(&self, local: &mut ManifestSecret, key: &str, notice: &mut Notice) -> Result<bool> {
        let original = versions(self.base)?
            .statements
            .get(key)
            .ok_or_else(invalid)?;
        let Some(current) = versions(self.selected)?.statements.get(key) else {
            notice.changed_access.push(local.name.clone());
            return Ok(self
                .trust
                .statements
                .get(key)
                .is_none_or(|last| last == original));
        };
        if !self
            .selected
            .proof()
            .ok_or_else(invalid)?
            .descends(original, current, Some(key))?
        {
            return Ok(false);
        }
        let mut matches = self
            .selected
            .manifest
            .secrets
            .iter()
            .enumerate()
            .filter_map(|(i, e)| {
                (self.selected.key(i).ok() == Some(key) && compatible(local, e)).then_some(e)
            });
        let Some(first) = matches.next() else {
            return Ok(false);
        };
        if notice.older_configuration
            && different_access(local, first)
            && matches.all(|e| different_access(local, e))
        {
            notice.changed_access.push(local.name.clone());
        }
        local.sops_file = self.directory.join(&first.sops_file);
        Ok(true)
    }
}

pub(super) fn project(
    local: &mut Manifest,
    base: &Bundle,
    selected: &Bundle,
    state: &State,
    directory: &Path,
) -> Result<Notice> {
    let target = local.report.as_mut().ok_or_else(invalid)?;
    let root = target.root.as_ref().ok_or_else(invalid)?;
    let sources = Sources {
        base,
        selected,
        trust: &state.trust,
        directory,
    };
    let mut notice = Notice {
        older_configuration: policy(base)? != policy(selected)?,
        ..Notice::default()
    };
    notice.early(base, selected)?;
    let mut withheld = BTreeSet::new();
    for entry in &mut local.secrets {
        let key = entry
            .sops_file
            .strip_prefix(root)
            .ok()
            .and_then(Path::to_str)
            .ok_or_else(invalid)?
            .to_owned();
        if sources.bind(entry, &key, &mut notice)? {
            target.bindings.insert(entry.name.clone(), key);
        } else {
            withheld.insert(entry.name.clone());
        }
    }
    if !withheld.is_empty() {
        local
            .secrets
            .retain(|entry| !withheld.contains(&entry.name));
        for template in &local.templates {
            let mut omit = false;
            visit_template(&template.content, |reference, name| {
                omit |= reference && withheld.contains(name);
                Ok(())
            })?;
            if omit {
                withheld.insert(template.name.clone());
            }
        }
        local.templates.retain(|t| !withheld.contains(&t.name));
        notice.refused_entries.extend(withheld);
    }
    Ok(notice)
}
