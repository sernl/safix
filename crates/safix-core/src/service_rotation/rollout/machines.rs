use super::fleet::Snapshot;
use super::{Result, Workspace, fail};
use crate::declaration_file::MachineInstall;
use crate::digest::sha256_hex;
use crate::host::{Installation, deploy::Values};
use crate::install::{Manifest, ManifestSecret, ManifestTemplate};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

#[derive(Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct Evidence {
    digest: String,
    since: String,
    restart: BTreeSet<String>,
    reload: BTreeSet<String>,
}

pub(super) type Receipt = BTreeMap<String, BTreeMap<String, Evidence>>;

#[derive(Default)]
struct Document {
    digest: String,
    restart: BTreeSet<String>,
    early: bool,
    reload: BTreeSet<String>,
}

impl Document {
    fn units(&mut self, restart: &[String], reload: &[String]) {
        self.restart.extend(restart.iter().cloned());
        self.reload.extend(reload.iter().cloned());
        self.reload.retain(|unit| !self.restart.contains(unit));
    }
}

fn documents<'a>(
    secrets: &[ManifestSecret],
    templates: &[ManifestTemplate],
    mut select: impl FnMut(usize, &ManifestSecret) -> Result<Option<&'a str>>,
    mut digest: impl FnMut(&'a str, &ManifestSecret) -> Result<String>,
) -> Result<BTreeMap<&'a str, Document>> {
    let mut files = BTreeMap::<_, Document>::new();
    let mut inputs = BTreeMap::new();
    for (i, secret) in secrets.iter().enumerate() {
        let Some(file) = select(i, secret)? else {
            continue;
        };
        inputs.insert(secret.name.as_str(), file);
        let document = files.entry(file).or_default();
        document.early |= secret.needed_for.root_only();
        if document.digest.is_empty() {
            document.digest = digest(file, secret)?;
        }
        document.units(&secret.restart_units, &secret.reload_units);
    }
    if !files.is_empty() {
        for template in templates {
            crate::install::visit_template(&template.content, |reference, input| {
                if reference
                    && let Some(path) = inputs.get(input)
                    && let Some(document) = files.get_mut(path)
                {
                    document.units(&template.restart_units, &template.reload_units);
                }
                Ok(())
            })?;
        }
    }
    Ok(files)
}

pub(crate) fn compare_values(
    ws: &Workspace,
    manifest: &Manifest,
    sources: &[PathBuf],
    installed: &Installation,
) -> Values {
    let Ok(files) = documents(
        &manifest.secrets,
        &manifest.templates,
        |i, _| {
            let file = sources.get(i).and_then(|path| path.to_str());
            file.map(Some).ok_or_else(super::invalid)
        },
        |path, secret| {
            let hash = super::super::journal::committed_digest(ws, path)?
                .filter(|hash| secret.sops_file.to_str() == Some(hash.as_str()))
                .ok_or_else(super::invalid)?;
            Ok(hash)
        },
    ) else {
        return Values::Unknown {
            reason: "cannot verify committed ciphertext",
        };
    };
    if files.is_empty() {
        return Values::Unknown {
            reason: "no declared values",
        };
    }
    let mut stale = BTreeSet::new();
    for (&path, document) in &files {
        if document.early || !installed.early_uses(path).is_empty() {
            return Values::Unknown {
                reason: "used before updates are available",
            };
        }
        if installed.entries.get(path) != Some(&document.digest) {
            stale.insert(path);
        } else if let Err(reason) = document.check(installed, path) {
            return Values::Unknown { reason };
        }
    }
    if stale.is_empty() {
        return Values::Current;
    }
    let entries = manifest
        .secrets
        .iter()
        .zip(sources)
        .filter(|(_, path)| path.to_str().is_some_and(|p| stale.contains(p)))
        .map(|(entry, _)| entry.name.clone())
        .collect();
    Values::WaitingForRebuild { entries }
}

pub(super) struct Inventory<'a> {
    managed: BTreeSet<String>,
    installs: BTreeMap<&'a str, MachineInstall>,
}

impl<'a> Inventory<'a> {
    pub(super) fn consumers<'b>(&'b self, file: &'b str) -> impl Iterator<Item = &'a str> + 'b {
        self.installs.iter().filter_map(move |(&name, install)| {
            install
                .secrets
                .iter()
                .any(|entry| entry.sops_file.to_str() == Some(file))
                .then_some(name)
        })
    }

    pub(super) fn load(ws: &'a Workspace) -> Result<Self> {
        let installs = ws
            .subjects()?
            .machines
            .keys()
            .map(|name| Ok((name.as_str(), ws.machine_install(name, None)?)))
            .collect::<Result<BTreeMap<_, _>>>()?;
        Ok(Self {
            managed: if installs.is_empty() {
                BTreeSet::new()
            } else {
                ws.managed_machines()?
            },
            installs,
        })
    }
}

struct Target<'a> {
    address: Option<&'a str>,
    managed: bool,
    pending: bool,
    files: BTreeMap<&'a str, Document>,
}

pub(super) struct Machines<'a>(BTreeMap<&'a str, Target<'a>>);

impl<'a> Machines<'a> {
    pub(super) fn for_entries(
        ws: &'a Workspace,
        inventory: &Inventory<'a>,
        names: &[String],
    ) -> Result<Self> {
        let mut files = BTreeMap::new();
        for qualified in names {
            let (user, name) = qualified.split_once('/').ok_or_else(super::invalid)?;
            let entry = ws.resolve(user, name)?;
            if entry.public.is_none() {
                files
                    .entry(entry.file.as_str())
                    .or_insert_with(BTreeSet::new)
                    .insert(entry.key.as_str());
            }
        }
        let mut hashes = BTreeMap::new();
        let mut targets = BTreeMap::new();
        for (name, machine) in &ws.subjects()?.machines {
            let install = inventory
                .installs
                .get(name.as_str())
                .ok_or_else(super::invalid)?;
            let target = Target {
                address: machine.deploy_to.as_deref(),
                managed: inventory.managed.contains(name),
                pending: machine.pending,
                files: documents(
                    &install.secrets,
                    &install.templates,
                    |_, secret| {
                        let path = secret.sops_file.to_str().ok_or_else(super::invalid)?;
                        Ok(files.get_key_value(path).and_then(|(file, keys)| {
                            keys.contains(secret.key.as_str()).then_some(*file)
                        }))
                    },
                    |file, _| {
                        if let Some(hash) = hashes.get(file) {
                            return Ok(String::clone(hash));
                        }
                        let bytes = std::fs::read(ws.vault_absolute(file)?)
                            .map_err(|_| fail(format!("Cannot read the ciphertext for {name}.")))?;
                        let hash = sha256_hex(&bytes);
                        hashes.insert(file, hash.clone());
                        Ok(hash)
                    },
                )?,
            };
            if !target.files.is_empty() {
                targets.insert(name.as_str(), target);
            }
        }
        Ok(Self(targets))
    }

    pub(super) fn awaiting_rebuild(&self, snapshot: &Snapshot) -> BTreeSet<String> {
        self.0
            .iter()
            .filter(|(name, target)| {
                !target.pending
                    && snapshot.installation(name).is_ok_and(|status| {
                        !status.accepts_updates()
                            && target
                                .files
                                .iter()
                                .any(|(&file, doc)| status.entry(file, &doc.digest).is_none())
                    })
            })
            .map(|(&name, _)| name.to_owned())
            .collect()
    }

    pub(super) fn observe(&self, snapshot: &Snapshot) -> Result<Receipt> {
        self.observe_except(snapshot, &BTreeSet::new())
    }

    pub(super) fn observe_except(
        &self,
        snapshot: &Snapshot,
        waiting: &BTreeSet<String>,
    ) -> Result<Receipt> {
        let mut all = Receipt::new();
        let mut failures = Vec::new();
        for (&name, target) in &self.0 {
            if let Ok(status) = snapshot.installation(name) {
                for path in target.files.keys() {
                    let uses = status.early_uses(path);
                    if !uses.is_empty() {
                        failures.push(format!(
                            "{name}: {} used before updates are available. Retained boot choices may still use the old value; check them before manual retirement",
                            crate::terminal::inline(&uses.join(", "))
                        ));
                    }
                }
            }
            if waiting.contains(name) {
                continue;
            }
            match target.current(snapshot, name) {
                Ok(proof) => {
                    all.insert(name.to_owned(), proof);
                }
                Err(reason) => failures.push(format!("{name}: {reason}")),
            }
        }
        if failures.is_empty() {
            Ok(all)
        } else {
            Err(fail(format!(
                "Cannot confirm delivery: {}. Correct the installation.",
                failures.join("; ")
            )))
        }
    }

    pub(super) fn addresses(&self) -> impl Iterator<Item = (&'a str, &'a str)> + '_ {
        self.0.iter().filter_map(|(&name, target)| {
            if target.pending {
                None
            } else {
                Some((name, target.address?))
            }
        })
    }

    pub(super) fn stale(&self, snapshot: &Snapshot) -> Vec<(&'a str, &'a str)> {
        self.0
            .iter()
            .filter_map(|(&name, target)| {
                if snapshot
                    .installation(name)
                    .map_or(target.managed, |installed| !installed.accepts_updates())
                    || target.pending
                    || matches!(snapshot.installation(name), Err("unreachable"))
                    || target.current(snapshot, name).is_ok()
                {
                    return None;
                }
                Some((name, target.address?))
            })
            .collect()
    }

    pub(super) fn advise(&self, groups: &mut Advisory, offline: bool) {
        let snapshot = if offline {
            Snapshot::default()
        } else {
            Snapshot::advisory(self)
        };
        for (&name, target) in &self.0 {
            let observed = snapshot.installation(name);
            if target.files.iter().any(|(path, doc)| {
                doc.early || observed.is_ok_and(|status| !status.early_uses(path).is_empty())
            }) {
                groups
                    .unchecked
                    .insert(format!("{name} (retained boot choices)"));
            } else if observed.is_err() {
                groups.unchecked.insert(name.to_owned());
            } else if target.current(&snapshot, name).is_err() {
                groups.stale.insert(name.to_owned());
            } else {
                groups.current.insert(name.to_owned());
            }
        }
    }

    pub(super) fn changed(&self, snapshot: &Snapshot) -> bool {
        self.0.iter().any(|(name, target)| {
            snapshot.installation(name).is_ok() && target.current(snapshot, name).is_err()
        })
    }
}

impl Target<'_> {
    fn current(
        &self,
        snapshot: &Snapshot,
        name: &str,
    ) -> std::result::Result<BTreeMap<String, Evidence>, &'static str> {
        if self.pending {
            return Err("pending enrollment");
        }
        self.address.ok_or("no deploy_to address")?;
        let status = snapshot.installation(name)?;
        self.files
            .iter()
            .map(|(&path, document)| {
                let since = document.check(status, path)?;
                let proof = Evidence {
                    since: since.to_owned(),
                    digest: document.digest.clone(),
                    restart: document.restart.clone(),
                    reload: document.reload.clone(),
                };
                Ok((path.to_owned(), proof))
            })
            .collect()
    }
}

impl Document {
    fn check<'a>(
        &self,
        status: &'a Installation,
        path: &str,
    ) -> std::result::Result<&'a str, &'static str> {
        let entry = status
            .entry(path, &self.digest)
            .ok_or("missing or stale ciphertext")?;
        let actions = &entry.actions;
        let succeeded = |unit: &str, action: &str| {
            actions.iter().any(|observed| {
                observed.unit == unit && observed.action == action && observed.result == "succeeded"
            })
        };
        if actions.iter().any(|a| a.result != "succeeded")
            || self.restart.iter().any(|u| !succeeded(u, "restart"))
            || self
                .reload
                .iter()
                .any(|u| !succeeded(u, "reload") && !succeeded(u, "restart"))
        {
            return Err("missing, failed or pending unit action");
        }
        Ok(&entry.since)
    }
}
/// Consumer state just before manual retirement. No group authorizes a change.
#[derive(Default, Serialize)]
pub struct Advisory {
    /// Machines holding this version with completed unit actions.
    pub current: BTreeSet<String>,
    /// Reachable machines with old ciphertext or an incomplete unit action.
    pub stale: BTreeSet<String>,
    /// Other users, stores, offline machines and retained boot choices.
    pub unchecked: BTreeSet<String>,
}
