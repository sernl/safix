//! A generation identifies a publication; `since` identifies uninterrupted use of one document.
use super::{Installation, Result, UnitAction, report::digest};
use crate::install::{Manifest, visit_template};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Evidence for one continuously installed ciphertext, including its derived outputs.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EntryEvidence {
    /// Opaque identifier of the publication that made this ciphertext current.
    pub since: String,
    /// Actions required by consumers of this document, including templates.
    pub actions: Vec<UnitAction>,
}

impl UnitAction {
    pub(super) fn valid(&self) -> bool {
        !self.unit.is_empty()
            && matches!(self.action.as_str(), "restart" | "reload")
            && matches!(self.result.as_str(), "pending" | "failed" | "succeeded")
    }
}

impl EntryEvidence {
    fn watch(&mut self, restart: &[String], reload: &[String]) {
        for (verb, units) in [("restart", restart), ("reload", reload)] {
            for unit in units {
                if let Some(action) = self.actions.iter_mut().find(|a| a.unit == *unit) {
                    if verb == "restart" && action.action == "reload" {
                        action.action = verb.into();
                        action.result = "pending".into();
                    }
                } else {
                    self.actions.push(UnitAction {
                        action: verb.into(),
                        unit: unit.clone(),
                        result: "pending".into(),
                    });
                }
            }
        }
    }
}

impl Installation {
    /// Whether this installation accepts a deployment without a system rebuild.
    #[must_use]
    pub fn accepts_updates(&self) -> bool {
        self.channel || self.bundle.is_some()
    }

    /// Entries read before updates are available, including kept boot choices.
    #[must_use]
    pub fn early_uses(&self, path: &str) -> &[String] {
        self.early.get(path).map_or(&[], Vec::as_slice)
    }

    /// Return evidence only for this exact ciphertext. Unsigned v1 bundles have
    /// no stored paths, so their content address alone identifies the document.
    #[must_use]
    pub fn entry(&self, path: &str, hash: &str) -> Option<&EntryEvidence> {
        if !self.early_uses(path).is_empty() {
            return None;
        }
        self.matching(path, hash)
    }

    fn matching(&self, path: &str, hash: &str) -> Option<&EntryEvidence> {
        if path.is_empty() || !digest(hash) {
            return None;
        }
        let key = if self.bundle.is_some() && self.lineage.is_none() {
            hash
        } else {
            path
        };
        let entry = self.evidence.get(key)?;
        (self.entries.get(key)? == hash
            && digest(&entry.since)
            && entry.actions.iter().all(UnitAction::valid))
        .then_some(entry)
    }

    pub(super) fn complete(&self) -> bool {
        self.evidence.len() == self.entries.len()
            && self
                .entries
                .iter()
                .all(|(key, hash)| self.matching(key, hash).is_some())
    }

    pub(crate) fn track<'a>(
        &mut self,
        manifest: &Manifest,
        previous: Option<&Self>,
        key: impl Fn(usize) -> Result<&'a str>,
    ) -> Result<()> {
        for (path, hash) in &self.entries {
            let old = previous.and_then(|p| p.matching(path, hash));
            self.evidence.insert(
                path.clone(),
                EntryEvidence {
                    since: old.map_or(&self.generation, |e| &e.since).clone(),
                    actions: Vec::new(),
                },
            );
        }
        let mut names = BTreeMap::new();
        for (i, secret) in manifest.secrets.iter().enumerate() {
            let path = key(i)?;
            if secret.needed_for.root_only() {
                let phase = format!("{:?}", secret.needed_for).to_lowercase();
                self.early
                    .entry(path.to_owned())
                    .or_default()
                    .push(format!("{} ({phase})", secret.name));
            }
            if let Some(entry) = self.evidence.get_mut(path) {
                entry.watch(&secret.restart_units, &secret.reload_units);
                names.insert(secret.name.as_str(), path);
            }
        }
        for template in &manifest.templates {
            visit_template(&template.content, |reference, name| {
                if reference
                    && let Some(path) = names.get(name)
                    && let Some(entry) = self.evidence.get_mut(*path)
                {
                    entry.watch(&template.restart_units, &template.reload_units);
                }
                Ok(())
            })?;
        }
        if let Some(previous) = previous {
            for (path, entry) in &mut self.evidence {
                if let Some(old) = self
                    .entries
                    .get(path)
                    .and_then(|hash| previous.matching(path, hash))
                {
                    for action in &mut entry.actions {
                        if let Some(prior) = old.actions.iter().find(|a| {
                            a.unit == action.unit
                                && (a.action == action.action || a.action == "restart")
                        }) {
                            action.clone_from(prior);
                        }
                    }
                }
            }
            for prior in &previous.actions {
                if self.evidence.values().any(|e| {
                    e.actions.iter().any(|a| {
                        a.unit == prior.unit && a.action == prior.action && a.result == prior.result
                    })
                }) {
                    self.actions.push(prior.clone());
                }
            }
        }
        Ok(())
    }

    pub(crate) fn sync_actions(&mut self) {
        for entry in self.evidence.values_mut() {
            for action in &mut entry.actions {
                if let Some(applied) = self.actions.iter().find(|a| {
                    a.unit == action.unit && (a.action == "restart" || a.action == action.action)
                }) {
                    action.clone_from(applied);
                }
            }
        }
    }

    pub(crate) fn mark_published(&mut self, user: bool) {
        let now = rustix::time::clock_gettime(rustix::time::ClockId::Monotonic);
        self.published = u64::try_from(now.tv_sec)
            .unwrap_or_default()
            .saturating_mul(1_000_000)
            .saturating_add(u64::try_from(now.tv_nsec).unwrap_or_default() / 1_000);
        #[cfg(target_os = "linux")]
        let _ = user;
        #[cfg(target_os = "macos")]
        for action in self
            .actions
            .iter()
            .chain(self.evidence.values().flat_map(|e| &e.actions))
        {
            if action.result != "succeeded"
                && !self.processes.contains_key(&action.unit)
                && let Some(pid) = launchd_pid(&action.unit, user)
            {
                self.processes.insert(action.unit.clone(), pid);
            }
        }
    }

    pub(super) fn openrc_markers(
        &self,
        user: bool,
    ) -> BTreeMap<String, Option<crate::install::Stamp>> {
        use std::path::Path;
        let root = Path::new("/run/openrc/started");
        let mut markers = BTreeMap::new();
        if user || !root.is_dir() {
            return markers;
        }
        for action in self
            .actions
            .iter()
            .chain(self.evidence.values().flat_map(|e| &e.actions))
        {
            if action.result == "succeeded"
                || action.unit.contains('/')
                || action.unit.starts_with('-')
                || markers.contains_key(&action.unit)
            {
                continue;
            }
            let path = root.join(&action.unit);
            let stamp = match path.symlink_metadata() {
                Ok(_) => {
                    let Ok(stamp) = crate::install::Stamp::of(&path) else {
                        continue;
                    };
                    Some(stamp)
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
                Err(_) => continue,
            };
            markers.insert(action.unit.clone(), stamp);
        }
        markers
    }

    pub(super) fn confirm_openrc(
        &mut self,
        markers: &BTreeMap<String, Option<crate::install::Stamp>>,
    ) {
        let mut checked = BTreeMap::new();
        for action in self
            .actions
            .iter_mut()
            .chain(self.evidence.values_mut().flat_map(|e| &mut e.actions))
        {
            let Some(before) = markers.get(&action.unit) else {
                continue;
            };
            let restarted = checked.entry(&action.unit).or_insert_with(|| {
                let path = std::path::Path::new("/run/openrc/started").join(&action.unit);
                let Ok(after) = crate::install::Stamp::of(&path) else {
                    return false;
                };
                before.as_ref() != Some(&after)
                    && std::process::Command::new("/sbin/rc-service")
                        .args([&action.unit, "status"])
                        .output()
                        .is_ok_and(|o| o.status.success())
            });
            if *restarted {
                action.result = "succeeded".into();
            }
        }
    }

    pub(crate) fn confirm_starts(&mut self, user: bool) {
        let mut checked = BTreeMap::new();
        let mut confirm = |action: &mut UnitAction| {
            if action.result != "succeeded"
                && *checked.entry(action.unit.clone()).or_insert_with(|| {
                    #[cfg(target_os = "linux")]
                    {
                        started(&action.unit, user, self.published)
                    }
                    #[cfg(target_os = "macos")]
                    {
                        self.processes.get(&action.unit).is_some_and(|before| {
                            launchd_pid(&action.unit, user)
                                .is_some_and(|after| after != 0 && after != *before)
                        })
                    }
                })
            {
                action.result = "succeeded".into();
            }
        };
        for action in &mut self.actions {
            confirm(action);
        }
        for entry in self.evidence.values_mut() {
            for action in &mut entry.actions {
                confirm(action);
            }
        }
    }
}

#[cfg(target_os = "linux")]
fn started(unit: &str, user: bool, published: u64) -> bool {
    use std::path::Path;
    let Some(tool) = [
        "/run/current-system/sw/bin/systemctl",
        "/usr/bin/systemctl",
        "/bin/systemctl",
    ]
    .into_iter()
    .find(|tool| Path::new(tool).is_file()) else {
        return false;
    };
    let mut command = std::process::Command::new(tool);
    if user {
        command.arg("--user");
    }
    let Ok(output) = command
        .args([
            "show",
            "-p",
            "ActiveState",
            "-p",
            "ExecMainStartTimestampMonotonic",
            "--",
            unit,
        ])
        .output()
    else {
        return false;
    };
    let properties = String::from_utf8_lossy(&output.stdout);
    output.status.success()
        && published != 0
        && properties.lines().any(|s| s == "ActiveState=active")
        && properties.lines().any(|s| {
            s.strip_prefix("ExecMainStartTimestampMonotonic=")
                .and_then(|v| v.parse::<u64>().ok())
                .is_some_and(|start| start > published)
        })
}

#[cfg(target_os = "macos")]
fn launchd_pid(unit: &str, user: bool) -> Option<u32> {
    let domain = if user {
        format!("gui/{}", rustix::process::geteuid().as_raw())
    } else {
        "system".to_owned()
    };
    let output = std::process::Command::new("/bin/launchctl")
        .args(["print", &format!("{domain}/{unit}")])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let properties = String::from_utf8_lossy(&output.stdout);
    for line in properties.lines() {
        if let Some(pid) = line.trim().strip_prefix("pid = ") {
            return pid.parse().ok();
        }
    }
    properties
        .lines()
        .any(|line| line.trim() == "state = not running")
        .then_some(0)
}
