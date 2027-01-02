use super::{Result, Workspace, fail};
use crate::host::{self, deploy};
use crate::{Progress, digest::sha256_hex};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroUsize;

#[derive(Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct Evidence {
    generation: String,
    entries: BTreeMap<String, String>,
    restart: BTreeSet<String>,
    reload: BTreeSet<String>,
}

pub(super) type Receipt = BTreeMap<String, Evidence>;

struct Target<'a> {
    address: Option<&'a str>,
    managed: bool,
    pending: bool,
    files: BTreeMap<&'a str, String>,
    restart: BTreeSet<String>,
    reload: BTreeSet<String>,
}

pub(super) struct Machines<'a>(BTreeMap<&'a str, Target<'a>>);

impl<'a> Machines<'a> {
    pub(super) fn for_entries(ws: &'a Workspace, names: &[String]) -> Result<Self> {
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
        let managed = ws.managed_machines()?;
        let mut targets = BTreeMap::new();
        for (name, machine) in &ws.subjects()?.machines {
            let install = ws.machine_install(name, None)?;
            let mut target = Target {
                address: machine.deploy_to.as_deref(),
                managed: managed.contains(name),
                pending: machine.pending,
                files: BTreeMap::new(),
                restart: BTreeSet::new(),
                reload: BTreeSet::new(),
            };
            for secret in install.secrets {
                let Some((file, keys)) = secret
                    .sops_file
                    .to_str()
                    .and_then(|f| files.get_key_value(f))
                else {
                    continue;
                };
                if !keys.contains(secret.key.as_str()) {
                    continue;
                }
                if !target.files.contains_key(file) {
                    let bytes = std::fs::read(ws.vault_absolute(file)?)
                        .map_err(|_| fail(format!("Cannot read the ciphertext for {name}.")))?;
                    target.files.insert(file, sha256_hex(&bytes));
                }
                target.restart.extend(secret.restart_units);
                target.reload.extend(secret.reload_units);
            }
            if !target.files.is_empty() {
                target.reload.retain(|unit| !target.restart.contains(unit));
                targets.insert(name.as_str(), target);
            }
        }
        Ok(Self(targets))
    }

    pub(super) fn observe(&self) -> Result<Receipt> {
        let mut all = Receipt::new();
        let mut failures = Vec::new();
        for (&name, target) in &self.0 {
            match target.current(name) {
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
                "Cannot confirm delivery: {}. Correct the installation and retry --deploy.",
                failures.join("; ")
            )))
        }
    }

    pub(super) fn deploy(&self, ws: &Workspace, progress: &dyn Progress) -> Result<()> {
        for (&name, target) in &self.0 {
            if target.managed
                || target.pending
                || target.address.is_none()
                || target.current(name).is_ok()
            {
                continue;
            }
            let mut accepted = false;
            deploy::prepare(ws, deploy::Targets::Named(&[name], None), false, progress)?.run(
                NonZeroUsize::MIN,
                false,
                progress,
                |report| accepted = report.status == deploy::Status::Installed,
            );
            if !accepted {
                return Err(fail(format!(
                    "Deployment to {name} failed or was not acknowledged. Retry --deploy."
                )));
            }
            target.current(name).map_err(|why| {
                fail(format!(
                    "{name}: {why}. Stopped deployment before the next machine."
                ))
            })?;
        }
        Ok(())
    }
}

impl Target<'_> {
    fn current(&self, name: &str) -> std::result::Result<Evidence, &'static str> {
        if self.pending {
            return Err("pending enrollment");
        }
        let address = self.address.ok_or("no deploy_to address")?;
        let status = host::observe(name, address, false).map_err(|error| match error {
            host::ObservationError::Unknown => "unknown installation",
            host::ObservationError::Unreachable => "unreachable",
        })?;
        if self
            .files
            .iter()
            .any(|(path, digest)| status.entries.get(*path) != Some(digest))
        {
            return Err("missing or stale ciphertext");
        }
        let succeeded = |unit: &str, action: &str| {
            status.actions.iter().any(|observed| {
                observed.unit == unit && observed.action == action && observed.result == "succeeded"
            })
        };
        if status.actions.iter().any(|a| a.result != "succeeded")
            || self.restart.iter().any(|u| !succeeded(u, "restart"))
            || self
                .reload
                .iter()
                .any(|u| !succeeded(u, "reload") && !succeeded(u, "restart"))
        {
            return Err("missing, failed or pending unit action");
        }
        Ok(Evidence {
            generation: status.generation,
            entries: self
                .files
                .iter()
                .map(|(path, digest)| ((*path).to_owned(), digest.clone()))
                .collect(),
            restart: self.restart.clone(),
            reload: self.reload.clone(),
        })
    }
}
