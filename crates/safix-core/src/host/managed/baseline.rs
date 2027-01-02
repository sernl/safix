//! Reconstruct the signed review copy without evaluating the flake or using a key.
use super::{Bundle, Fetch, Result, invalid};
use crate::host::{Policy, json, proof::Proof};
use crate::install::{Manifest, ManifestSecret, Phase};
use crate::signing::{MachineScope, MachineTarget, Signers, plans};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, path::PathBuf};

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct Settings {
    version: u32,
    declarations: PathBuf,
    recipient: String,
    signers: Signers,
    early: Vec<ManifestSecret>,
    pub(super) environment: BTreeMap<String, String>,
    pub(super) notify: Option<Vec<String>>,
    url: Option<String>,
    every: String,
    max_age: Option<String>,
    credential_file: Option<PathBuf>,
}

impl Settings {
    pub(super) fn fetch(&self) -> Result<Option<Fetch>> {
        if let Some(argv) = &self.notify {
            crate::notify::validate(argv)?;
        }
        if self.url.is_none() && (self.credential_file.is_some() || self.max_age.is_some()) {
            return Err(invalid());
        }
        self.url
            .as_ref()
            .map(|url| {
                Fetch::parse(
                    url,
                    Some(&self.every),
                    self.max_age.as_deref(),
                    self.credential_file.clone(),
                )
            })
            .transpose()
    }

    fn check_entries(&self, local: &Manifest, reviewed: &Manifest) -> Result<()> {
        let root = local
            .report
            .as_ref()
            .and_then(|r| r.root.as_ref())
            .ok_or_else(invalid)?;
        if local.user_mode
            || reviewed.user_mode
            || local.pending_machine.is_some()
            || local.secrets.len().checked_add(self.early.len()) != Some(reviewed.secrets.len())
            || json(&local.templates)? != json(&reviewed.templates)?
            || local.secrets_mount_point != reviewed.secrets_mount_point
            || local.symlink_path != reviewed.symlink_path
        {
            return Err(crate::host::fail(
                "module entries, templates or store layout differ from the approved machine plan; review and rebuild",
            ));
        }
        let mut expected: BTreeMap<_, _> = reviewed.secrets.iter().map(|e| (&e.name, e)).collect();
        for entry in local.secrets.iter().chain(&self.early) {
            let mut relative = entry.clone();
            entry
                .sops_file
                .strip_prefix(root)
                .map_err(|_| crate::host::fail("ciphertext is outside the signed document root; review the module sources and rebuild"))?
                .clone_into(&mut relative.sops_file);
            if json(&relative)? != json(expected.remove(&entry.name).ok_or_else(invalid)?)? {
                return Err(crate::host::fail(format!(
                    "{} differs from the signed machine plan; approve this configuration and rebuild",
                    entry.name
                )));
            }
        }
        if !expected.is_empty()
            || local
                .secrets
                .iter()
                .any(|e| e.needed_for != Phase::Services)
            || self.early.iter().any(|e| e.needed_for == Phase::Services)
        {
            return Err(invalid());
        }
        Ok(())
    }
}

pub(super) fn baseline(local: &Manifest) -> Result<Bundle> {
    let target = local.report.as_ref().ok_or_else(invalid)?;
    let settings = target.updates.as_deref().ok_or_else(invalid)?;
    if settings.version != 1 {
        return Err(invalid());
    }
    settings.fetch()?;
    let machine = target.machine.as_ref().ok_or_else(invalid)?;
    let documents = target.root.as_deref().ok_or_else(invalid)?;
    let target = MachineTarget {
        subject: machine.clone(),
        machine: machine.clone(),
        scope: MachineScope::System,
    };
    let read = |vault, path: &str| {
        plans::optional(
            if vault {
                documents
            } else {
                &settings.declarations
            },
            path,
        )
    };
    let review = read(false, &plans::copy(&target)?)?.ok_or_else(|| {
        crate::host::fail("missing installation review; sign this machine plan and rebuild")
    })?;
    let policy: Policy = serde_json::from_slice(&review).map_err(|_| {
        crate::host::fail("cannot read the signed installation review; check the safix version")
    })?;
    settings.check_entries(local, &policy.manifest)?;
    let proof = Proof::collect(&target, read)?;
    let bundle = Bundle::reviewed(machine, settings.recipient.clone(), policy)
        .pack(Some(proof), |path| read(true, path)?.ok_or_else(invalid))?;
    if bundle.verified.as_ref().ok_or_else(invalid)?.roster.signers != settings.signers {
        return Err(crate::host::fail(
            "the approved roster differs from the configured signers; review the roster and rebuild",
        ));
    }
    Ok(bundle)
}
