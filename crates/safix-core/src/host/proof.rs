//! An authenticated plan chooses the stored path and logical signing scope for
//! each entry. Only a signature for that exact path can supply its ciphertext.
use super::{Bundle, Result, Workspace, json};
use crate::{
    Error,
    digest::sha256_hex,
    install::Manifest,
    progress::Progress,
    signing::{
        Chain, MachinePlan, MachineTarget, Roster, Session, Statement, Verifier, plans,
        statement_path,
    },
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write as _,
    path::Path,
};

pub(super) fn refuse(reason: impl Into<String>) -> Error {
    Error::SigningRefused {
        reason: reason.into(),
    }
}

fn invalid() -> Error {
    refuse(
        "Bundle differs from its signed plan or documents. Restore a signed bundle for this machine.",
    )
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "These approvals are independent installation decisions"
)]
pub(crate) struct Policy {
    pub(super) manifest: Manifest,
    pub(super) directories: BTreeMap<String, String>,
    pub(super) default_ssh: bool,
    pub(super) accept_unencrypted_boot: bool,
    pub(super) accept_unencrypted_identity: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) initrd_recipient: Option<String>,
    pub(super) accept_hibernation: bool,
}

impl Policy {
    pub(crate) fn describe(&self, out: &mut String) {
        let m = &self.manifest;
        for entry in &m.secrets {
            let _ = writeln!(
                out,
                "  Install {:?} from {:?}, field {:?} ({:?}), at {:?} by {:?} during {:?}.",
                entry.name,
                entry.sops_file.to_string_lossy(),
                entry.key,
                entry.format,
                entry.path,
                entry.delivery,
                entry.needed_for
            );
            if let Some(convert) = entry.conversion {
                let _ = writeln!(
                    out,
                    "    Convert to {:?} in {:?} format.",
                    convert.kind, convert.format
                );
            }
            let _ = writeln!(
                out,
                "    Owner {}, group {}, mode {}; restart {:?}, reload {:?}.",
                account(entry.owner.as_deref(), entry.uid),
                account(entry.group.as_deref(), entry.gid),
                entry.mode,
                entry.restart_units,
                entry.reload_units
            );
        }
        for t in &m.templates {
            let _ = writeln!(
                out,
                "  Render {:?} from {:?} at {:?} by {:?}. Owner {}, group {}, mode {}; restart {:?}, reload {:?}.",
                t.name,
                t.content,
                t.path,
                t.delivery,
                account(t.owner.as_deref(), t.uid),
                account(t.group.as_deref(), t.gid),
                t.mode,
                t.restart_units,
                t.reload_units
            );
        }
        let _ = writeln!(
            out,
            "  Identity: age file {}; SSH paths {:?}; use default SSH key: {}; SSH command {:?}; GnuPG home {}.",
            optional(m.age_key_file.as_deref()),
            m.age_ssh_key_paths,
            self.default_ssh,
            m.age_ssh_key_command.as_deref().unwrap_or_default(),
            optional(m.gnupg_home.as_deref().and_then(Path::to_str))
        );
        let _ = writeln!(
            out,
            "  Store {:?} at {:?}; keep {} generations; tmpfs: {}; log key imports: {}; log changes: {}; pending enrollment: {}.",
            m.secrets_mount_point,
            m.symlink_path,
            m.keep_generations,
            m.use_tmpfs,
            m.logging.key_import,
            m.logging.secret_changes,
            optional(m.pending_machine.as_deref())
        );
        let _ = writeln!(
            out,
            "  Accept unencrypted boot: {}; unencrypted identity: {}; hibernation: {}.",
            self.accept_unencrypted_boot, self.accept_unencrypted_identity, self.accept_hibernation
        );
        if let Some(key) = &self.initrd_recipient {
            let _ = writeln!(out, "  Initrd recipient: {key}.");
        }
        for (file, dir) in &self.directories {
            let _ = writeln!(out, "  Signing directory for {file:?}: {dir:?}.");
        }
    }
}

fn optional(value: Option<&str>) -> String {
    value.map_or_else(|| "none".into(), |s| format!("{s:?}"))
}

fn account(name: Option<&str>, id: u32) -> String {
    name.map_or_else(|| id.to_string(), |name| format!("{name:?}"))
}

fn file(path: &Path) -> Result<&str> {
    path.to_str().ok_or_else(invalid)
}

pub(super) fn project(ws: &Workspace, bundle: &Bundle) -> Result<Policy> {
    let files = bundle
        .manifest
        .secrets
        .iter()
        .map(|entry| file(&entry.sops_file).map(str::to_owned))
        .collect::<Result<_>>()?;
    Ok(bundle.policy(plans::directories(ws, files)?))
}

pub(super) fn prepare(
    ws: &Workspace,
    session: &Session,
    bundle: &Bundle,
    progress: &dyn Progress,
) -> Result<Proof> {
    let target = bundle.target();
    let policy = project(ws, bundle)?;
    plans::approve(ws, &target, &policy, false, progress)?;
    prepared(ws, session, &target, &policy)
}

pub(super) fn prepared(
    ws: &Workspace,
    session: &Session,
    target: &MachineTarget,
    policy: &Policy,
) -> Result<Proof> {
    let proof = Proof::collect(target, |vault, at| {
        plans::optional(if vault { ws.vault_root() } else { ws.root() }, at)
    })?;
    if Roster::parse(proof.roster.as_bytes())? != session.roster
        || proof.directories != policy.directories
    {
        return Err(invalid());
    }
    Ok(proof)
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Proof {
    roster: String,
    chain: BTreeMap<String, String>,
    plan: String,
    pub(super) sources: Vec<String>,
    directories: BTreeMap<String, String>,
    statements: BTreeMap<String, String>,
    ancestors: BTreeMap<String, String>,
}

pub(super) struct Verified {
    pub(super) roster: Roster,
    pub(super) chain: BTreeSet<String>,
    pub(super) versions: Trust,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(super) struct Trust {
    pub(super) repository: String,
    pub(super) roster: String,
    pub(super) plan: String,
    pub(super) statements: BTreeMap<String, String>,
}

fn text(bytes: Vec<u8>) -> Result<String> {
    String::from_utf8(bytes).map_err(|_| invalid())
}

impl Proof {
    pub(super) fn collect(
        target: &MachineTarget,
        mut source: impl FnMut(bool, &str) -> Result<Option<Vec<u8>>>,
    ) -> Result<Self> {
        let mut read = |vault, at: &str| {
            source(vault, at)?.ok_or_else(|| {
                refuse(format!(
                    "Restore missing signed record {at} from Git history."
                ))
            })
        };
        let roster = text(read(false, plans::CURRENT)?)?;
        let mut pending = Roster::parse(roster.as_bytes())?.parents;
        let mut chain = BTreeMap::new();
        while let Some(hash) = pending.pop_first() {
            if chain.contains_key(&hash) {
                continue;
            }
            let prior = text(read(false, &plans::archive(&hash))?)?;
            pending.extend(Roster::parse(prior.as_bytes())?.parents);
            chain.insert(hash, prior);
        }
        let plan = text(read(false, &plans::path(target)?)?)?;
        let signed = MachinePlan::parse(plan.as_bytes())?;
        let review = read(false, &plans::copy(target)?)?;
        if sha256_hex(&review) != signed.plan || &signed.target != target {
            return Err(invalid());
        }
        let policy: Policy = serde_json::from_slice(&review).map_err(|_| invalid())?;
        let mut sources = Vec::new();
        let mut statements = BTreeMap::new();
        let mut history: Vec<_> = signed.parents.into_iter().map(|h| (false, h)).collect();
        for secret in policy.manifest.secrets {
            let path = file(&secret.sops_file)?;
            sources.push(path.to_owned());
            if !statements.contains_key(path) {
                let bytes = read(true, &statement_path(path))?;
                history.extend(
                    Statement::parse(&bytes)?
                        .parents
                        .into_iter()
                        .map(|h| (true, h)),
                );
                statements.insert(path.to_owned(), text(bytes)?);
            }
        }
        let mut ancestors = BTreeMap::new();
        while let Some((vault, hash)) = history.pop() {
            if ancestors.contains_key(&hash) {
                continue;
            }
            let Some(bytes) = source(vault, &plans::ancestor(&hash))? else {
                continue;
            };
            if sha256_hex(&bytes) != hash {
                return Err(invalid());
            }
            let parents = if vault {
                Statement::parse(&bytes)?.parents
            } else {
                MachinePlan::parse(&bytes)?.parents
            };
            history.extend(parents.into_iter().map(|h| (vault, h)));
            ancestors.insert(hash, text(bytes)?);
        }
        Ok(Self {
            roster,
            chain,
            plan,
            sources,
            directories: policy.directories,
            statements,
            ancestors,
        })
    }

    pub(super) fn policy_digest(&self) -> Result<String> {
        Ok(MachinePlan::parse(self.plan.as_bytes())?.plan)
    }

    pub(super) fn directory(&self, key: &str) -> Result<&str> {
        self.directories
            .get(key)
            .map(String::as_str)
            .ok_or_else(invalid)
    }

    pub(super) fn document_history(
        &self,
        key: &str,
        tip: &str,
    ) -> Result<(String, BTreeMap<String, String>)> {
        let mut hashes = BTreeSet::new();
        self.walk(None, tip, Some(key), &mut hashes)?;
        hashes.remove(tip);
        let history = hashes
            .into_iter()
            .filter_map(|hash| self.ancestors.get(&hash).map(|raw| (hash, raw.clone())))
            .collect();
        Ok((
            self.statements.get(key).ok_or_else(invalid)?.clone(),
            history,
        ))
    }

    pub(super) fn plan_ancestors(&self, tip: &str) -> Result<BTreeSet<String>> {
        let mut hashes = BTreeSet::new();
        self.walk(None, tip, None, &mut hashes)?;
        Ok(hashes)
    }

    pub(super) fn verify(
        &self,
        bundle: &Bundle,
        documents: &BTreeMap<String, super::bundle::Ciphertext>,
        early: bool,
    ) -> Result<Verified> {
        let chain = Chain::verify(self.roster.as_bytes(), None, |hash| {
            self.chain
                .get(hash)
                .map(|s| s.as_bytes().to_vec())
                .ok_or_else(invalid)
        })?;
        let roster = chain.tip;
        let recipients = roster
            .recipients
            .get(bundle.subject())
            .ok_or_else(invalid)?;
        match bundle.recipient() {
            Some(key) if !recipients.contains(key) => return Err(invalid()),
            None if !bundle.manifest.user_mode && !recipients.is_empty() => return Err(invalid()),
            _ => (),
        }
        let mut policy = bundle.policy(self.directories.clone());
        if self.sources.len() != policy.manifest.secrets.len() {
            return Err(invalid());
        }
        for (entry, path) in policy.manifest.secrets.iter_mut().zip(&self.sources) {
            entry.sops_file = path.into();
        }
        MachinePlan::verify(
            self.plan.as_bytes(),
            &roster.repository,
            &roster.signers,
            &bundle.target(),
            &json(&policy)?,
        )?;
        let mut verifier = Verifier::new(&roster.signers);
        let mut statements = BTreeMap::new();
        let mut blobs = BTreeMap::new();
        for (entry, path) in bundle.manifest.secrets.iter().zip(&self.sources) {
            let hash = file(&entry.sops_file)?;
            if early && entry.needed_for != crate::install::Phase::Initrd {
                continue;
            }
            if let Some(known) = blobs.insert(path, hash) {
                if known != hash {
                    return Err(invalid());
                }
                continue;
            }
            let bytes = self.statements.get(path).ok_or_else(invalid)?.as_bytes();
            let directory = self.directories.get(path).ok_or_else(invalid)?;
            let record =
                Statement::verify_with(bytes, &roster.repository, &mut verifier, path, directory)?;
            record.verify_bytes(path, Some(documents.get(hash).ok_or_else(invalid)?))?;
            statements.insert(path.clone(), sha256_hex(bytes));
        }
        if !early
            && (statements.len() != self.statements.len()
                || statements.len() != self.directories.len())
        {
            return Err(invalid());
        }
        let versions = Trust {
            repository: roster.repository.clone(),
            roster: sha256_hex(self.roster.as_bytes()),
            plan: sha256_hex(self.plan.as_bytes()),
            statements,
        };
        Ok(Verified {
            roster,
            chain: chain.records.into_keys().collect(),
            versions,
        })
    }

    pub(super) fn descends(&self, from: &str, to: &str, path: Option<&str>) -> Result<bool> {
        let mut seen = BTreeSet::new();
        self.walk(Some(from), to, path, &mut seen)
    }

    fn walk(
        &self,
        from: Option<&str>,
        to: &str,
        path: Option<&str>,
        seen: &mut BTreeSet<String>,
    ) -> Result<bool> {
        let mut pending = vec![to.to_owned()];
        let mut gap = false;
        while let Some(hash) = pending.pop() {
            if Some(hash.as_str()) == from {
                return Ok(true);
            }
            if !seen.insert(hash.clone()) {
                continue;
            }
            let raw = if hash == to {
                match path {
                    None => &self.plan,
                    Some(file) => self.statements.get(file).ok_or_else(invalid)?,
                }
            } else if let Some(ancestor) = self.ancestors.get(&hash) {
                ancestor
            } else {
                gap = true;
                continue;
            };
            if sha256_hex(raw.as_bytes()) != hash {
                return Err(invalid());
            }
            if let Some(file) = path {
                let record = Statement::parse(raw.as_bytes())?;
                if record.path != file {
                    return Err(invalid());
                }
                pending.extend(record.parents);
            } else {
                let record = MachinePlan::parse(raw.as_bytes())?;
                if record.target != MachinePlan::parse(self.plan.as_bytes())?.target {
                    return Err(invalid());
                }
                pending.extend(record.parents);
            }
        }
        if gap && from.is_some() {
            return Err(refuse(
                "Missing signed history. Restore .safix/ancestors from Git and rebuild the bundle. If history is lost, independently review the installation before safix host trust --forget and safix host trust --from DIR.",
            ));
        }
        Ok(false)
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub(super) struct Lineage {
    pub(super) tip: Trust,
    pub(super) ancestors: BTreeSet<String>,
}

impl Lineage {
    pub(super) fn of(bundle: &Bundle) -> Result<Option<Self>> {
        let Some(verified) = &bundle.verified else {
            return Ok(None);
        };
        let proof = bundle.proof().ok_or_else(invalid)?;
        let tip = &verified.versions;
        let mut ancestors = verified.chain.clone();
        proof.walk(None, &tip.plan, None, &mut ancestors)?;
        for (file, hash) in &tip.statements {
            proof.walk(None, hash, Some(file), &mut ancestors)?;
        }
        Ok(Some(Self {
            tip: tip.clone(),
            ancestors,
        }))
    }

    pub(super) fn succeeds(&self, old: &Self) -> bool {
        self.tip.repository == old.tip.repository
            && self.ancestors.contains(&old.tip.roster)
            && self.ancestors.contains(&old.tip.plan)
            && old.tip.statements.iter().all(|(name, hash)| {
                !self.tip.statements.contains_key(name) || self.ancestors.contains(hash)
            })
    }
}

impl Trust {
    pub(super) fn advance(&self, bundle: &Bundle) -> Result<Self> {
        let proof = bundle.proof().ok_or_else(invalid)?;
        let verified = bundle.verified.as_ref().ok_or_else(invalid)?;
        let next = &verified.versions;
        let stale = || {
            refuse(
                "Older or unrelated signed deployment. Send a descendant of the installed version or use safix host rollback for the retained installation.",
            )
        };
        if self.repository != next.repository
            || !verified.chain.contains(&self.roster)
            || !proof.descends(&self.plan, &next.plan, None)?
        {
            return Err(stale());
        }
        let mut versions = next.clone();
        for (file, old) in &self.statements {
            if let Some(new) = next.statements.get(file) {
                if !proof.descends(old, new, Some(file))? {
                    return Err(stale());
                }
            } else {
                versions.statements.insert(file.clone(), old.clone());
            }
        }
        Ok(versions)
    }
}
