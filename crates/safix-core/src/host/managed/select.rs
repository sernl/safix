//! Only activation may change policy. The closure remains the authority for delivery.
use super::{Bundle, Result, Selection, State, invalid, versions};
use crate::install::{Manifest, ManifestSecret, Phase, visit_template};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

#[derive(Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(in crate::host) struct Notice {
    pub(in crate::host) pending_rebuild: Vec<String>,
    pub(in crate::host) older_configuration: bool,
    pub(in crate::host) stale_configuration: bool,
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
        if self.stale_configuration {
            say("configuration built without the latest values; pull and rebuild");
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

    fn early(&mut self, base: &Bundle, latest: &Selection) -> Result<()> {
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
            if latest
                .sources
                .get(key)
                .is_none_or(|s| Path::new(&s.digest) != entry.sops_file)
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

fn bind(
    local: &mut ManifestSecret,
    key: &str,
    selected: &Selection,
    state: &State,
    notice: &mut Notice,
) -> bool {
    let Some(source) = selected.sources.get(key) else {
        return false;
    };
    if !source.uses.iter().any(|e| compatible(local, e))
        || !selected.documents.contains_key(&source.digest)
    {
        return false;
    }
    if notice.older_configuration
        && state
            .authority
            .access
            .get(key)
            .is_none_or(|entries| entries.iter().all(|e| different_access(local, e)))
    {
        notice.changed_access.push(local.name.clone());
    }
    local.sops_file = source.digest.clone().into();
    true
}

pub(super) fn project(
    local: &mut Manifest,
    base: &Bundle,
    selected: &mut Selection,
    state: &State,
) -> Result<Notice> {
    let target = local.report.as_mut().ok_or_else(invalid)?;
    let root = target.root.as_ref().ok_or_else(invalid)?;
    let tip = versions(base)?;
    let older = tip.plan != state.trust.plan || tip.roster != state.trust.roster;
    let mut notice = Notice {
        older_configuration: older,
        stale_configuration: !older
            && state.notice.stale_configuration
            && selected
                .lineage
                .tip
                .statements
                .iter()
                .any(|(k, v)| tip.statements.get(k) != Some(v)),
        ..Notice::default()
    };
    notice.early(base, selected)?;
    let mut withheld = BTreeSet::new();
    let mut installed = BTreeSet::new();
    for entry in &mut local.secrets {
        let key = entry
            .sops_file
            .strip_prefix(root)
            .ok()
            .and_then(Path::to_str)
            .ok_or_else(invalid)?
            .to_owned();
        if bind(entry, &key, selected, state, &mut notice) {
            installed.insert(entry.sops_file.to_str().ok_or_else(invalid)?.to_owned());
            target.bindings.insert(entry.name.clone(), key);
        } else {
            withheld.insert(entry.name.clone());
        }
    }
    selected.retain_installed(installed);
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
