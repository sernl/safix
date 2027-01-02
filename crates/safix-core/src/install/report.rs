//! A module may publish several stores at different points during activation.
use super::retirement::{Stamp, check_directory, directory};
use super::{Manifest, Result, layout_error, unwritable};
use crate::digest::sha256_hex;
use crate::host::{Attempt, Installation};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write as _;
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};

/// Identifies the machine and the root against which stored paths are relative.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Target {
    pub(crate) machine: Option<String>,
    pub(crate) root: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) updates: Option<Box<crate::host::managed::Settings>>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(crate) bindings: BTreeMap<String, String>,
    #[serde(skip)]
    pub(crate) synchronous: bool,
    #[serde(skip)]
    pub(crate) commit_selection: bool,
    #[serde(skip)]
    pub(crate) unrecorded: bool,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Evidence {
    version: u32,
    machine: Option<String>,
    link: PathBuf,
    stamp: Stamp,
    installation: Installation,
    #[serde(default)]
    unrecorded: bool,
}

fn path(manifest: &Manifest) -> Result<PathBuf> {
    let name = sha256_hex(manifest.secrets_mount_point.as_bytes());
    Ok(directory(manifest.user_mode)?
        .join(name)
        .with_extension("status"))
}

fn save(path: &Path, evidence: &impl Serialize) -> Result<()> {
    let bytes = crate::host::json(evidence)?;
    let tmp = path.with_extension("pending");
    let mut file = fs::OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .custom_flags(i32::from_ne_bytes(
            rustix::fs::OFlags::NOFOLLOW.bits().to_ne_bytes(),
        ))
        .mode(0o600)
        .open(&tmp)
        .map_err(|e| unwritable(&tmp, e))?;
    file.write_all(&bytes)
        .and_then(|()| file.sync_all())
        .and_then(|()| fs::rename(&tmp, path))
        .map_err(|e| unwritable(path, e))
}

fn live_path(user: bool) -> Result<PathBuf> {
    Ok(directory(user)?.join("standalone.live"))
}

pub(crate) fn invalidate_live(user: bool) -> Result<()> {
    let root = directory(user)?;
    if root.try_exists().map_err(|e| unwritable(&root, e))? {
        check_directory(&root)?;
        let path = live_path(user)?;
        match fs::remove_file(&path) {
            Ok(()) => (),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
            Err(e) => return Err(unwritable(&path, e)),
        }
    }
    Ok(())
}

pub(crate) fn mark_live(user: bool, generation: &str) -> Result<()> {
    ensure_directory(user)?;
    save(&live_path(user)?, &(1, generation))
}

pub(crate) fn live(user: bool, generation: &str) -> bool {
    let Ok(root) = directory(user) else {
        return false;
    };
    check_directory(&root).is_ok()
        && fs::read(root.join("standalone.live"))
            .ok()
            .and_then(|bytes| serde_json::from_slice::<(u32, String)>(&bytes).ok())
            .is_some_and(|(version, id)| version == 1 && id == generation)
}

fn ensure_directory(user: bool) -> Result<PathBuf> {
    let root = directory(user)?;
    if !root.try_exists().map_err(|e| unwritable(&root, e))? {
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&root)
            .map_err(|e| unwritable(&root, e))?;
    }
    check_directory(&root)?;
    Ok(root)
}

pub(crate) fn attempt(user: bool, run: impl FnOnce() -> Result<()>) -> Result<()> {
    let root = ensure_directory(user)?;
    let path = root.join("latest.attempt");
    save(&path, &Attempt::new("pending")?)?;
    let result = run();
    save(
        &path,
        &Attempt::new(if result.is_ok() {
            "succeeded"
        } else {
            "failed"
        })?,
    )?;
    result
}

pub(crate) fn managed_attempt(user: bool) -> Result<Option<Attempt>> {
    let root = directory(user)?;
    if !root.try_exists().map_err(|e| unwritable(&root, e))? {
        return Ok(None);
    }
    check_directory(&root)?;
    let path = root.join("latest.attempt");
    match fs::read(&path) {
        Ok(bytes) => Attempt::decode(&bytes).map(Some),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(unwritable(&path, error)),
    }
}

pub(super) fn prepare(
    manifest: &Manifest,
    options: super::Options,
) -> Result<Option<Installation>> {
    if options.check_mode != super::CheckMode::Off || options.dry_run {
        return Ok(None);
    }
    let Some(target) = &manifest.report else {
        return Ok(None);
    };
    let mut entries = BTreeMap::new();
    let stored = |i: usize| {
        let secret = manifest
            .secrets
            .get(i)
            .ok_or_else(|| layout_error("missing secret"))?;
        if let Some(path) = target.bindings.get(&secret.name) {
            return Ok(path.as_str());
        }
        let file = &secret.sops_file;
        let stored = target
            .root
            .as_ref()
            .and_then(|root| file.strip_prefix(root).ok())
            .unwrap_or(file);
        stored
            .to_str()
            .ok_or_else(|| layout_error("invalid stored path"))
    };
    for (i, entry) in manifest.secrets.iter().enumerate() {
        let name = stored(i)?;
        if !entries.contains_key(name) {
            let file = &entry.sops_file;
            let bytes = fs::read(file).map_err(|e| unwritable(file, e))?;
            entries.insert(name.to_owned(), sha256_hex(&bytes));
        }
    }
    let mut installation = Installation::new(entries, None)?;
    installation.channel = target.updates.is_some();
    let mut previous = load(&path(manifest)?)
        .ok()
        .filter(|old| !old.unrecorded && old.machine == target.machine);
    if let Some(old) = &mut previous {
        old.installation.confirm_starts(manifest.user_mode);
    }
    installation.track(manifest, previous.as_ref().map(|e| &e.installation), stored)?;
    Ok(Some(installation))
}

pub(super) fn record(
    manifest: &Manifest,
    installation: Option<Installation>,
    restart: &BTreeSet<String>,
    reload: &BTreeSet<String>,
) -> Result<()> {
    let (Some(target), Some(mut installation)) = (&manifest.report, installation) else {
        return Ok(());
    };
    installation.pending(restart, reload);
    installation.mark_published(manifest.user_mode);
    let link = PathBuf::from(&manifest.symlink_path);
    save(
        &path(manifest)?,
        &Evidence {
            version: 1,
            machine: target.machine.clone(),
            stamp: Stamp::of(&link)?,
            unrecorded: target.unrecorded,
            link,
            installation,
        },
    )?;
    if target.commit_selection {
        crate::host::managed::commit()?;
    }
    Ok(())
}

fn load(path: &Path) -> Result<Evidence> {
    let bytes = fs::read(path).map_err(|e| unwritable(path, e))?;
    let evidence: Evidence =
        serde_json::from_slice(&bytes).map_err(|_| layout_error("invalid installation status"))?;
    if evidence.version != 1 {
        return Err(crate::Error::RecordUnsupported {
            kind: "installation status",
        });
    }
    if !evidence.stamp.matches(&evidence.link) || !evidence.link.exists() {
        return Err(layout_error(
            "installation status no longer matches the live store",
        ));
    }
    Ok(evidence)
}

pub(super) fn finish(
    manifest: &Manifest,
    restart: &BTreeSet<String>,
    reload: &BTreeSet<String>,
) -> Result<()> {
    let synchronous = manifest.report.as_ref().is_some_and(|r| r.synchronous);
    if !synchronous && restart.is_empty() && reload.is_empty() {
        return Ok(());
    }
    let path = path(manifest)?;
    let mut evidence = load(&path)?;
    let mut failures = Vec::new();
    for action in &mut evidence.installation.actions {
        if action.result == "succeeded" {
            continue;
        }
        let one = BTreeSet::from([action.unit.clone()]);
        let empty = BTreeSet::new();
        let (restart, reload) = if action.action == "restart" {
            (&one, &empty)
        } else {
            (&empty, &one)
        };
        let result = if synchronous {
            crate::host::managed::perform(action)
        } else {
            super::propagate(restart, reload, manifest.user_mode)
        };
        match result {
            Err(error) => {
                action.result = "failed".into();
                failures.push(error.to_string());
            }
            // NixOS activation lists and systemctl --no-block only acknowledge a queue.
            Ok(()) if synchronous || cfg!(target_os = "macos") => {
                action.result = "succeeded".into();
            }
            Ok(()) => {}
        }
    }
    evidence.installation.sync_actions();
    save(&path, &evidence)?;
    if failures.is_empty() {
        Ok(())
    } else {
        Err(super::hook_refusal("service actions failed", &failures))
    }
}

pub(crate) fn managed_status(user: bool) -> Result<Option<(Option<String>, Installation)>> {
    let root = directory(user)?;
    if !root.try_exists().map_err(|e| unwritable(&root, e))? {
        return Ok(None);
    }
    check_directory(&root)?;
    let mut stores = BTreeSet::new();
    for entry in fs::read_dir(&root).map_err(|e| unwritable(&root, e))? {
        let path = entry.map_err(|e| unwritable(&root, e))?.path();
        if path.extension().is_some_and(|s| s == "status") {
            stores.insert(path);
        }
    }
    let mut reports = stores.iter().map(|path| {
        let mut report = load(path)?;
        report.installation.confirm_starts(user);
        Ok::<_, crate::Error>(report)
    });
    let Some(first) = reports.next() else {
        return Ok(None);
    };
    let Evidence {
        machine,
        mut installation,
        unrecorded,
        ..
    } = first?;
    if unrecorded {
        return Ok(None);
    }
    for report in reports {
        let report = report?;
        if report.unrecorded {
            return Ok(None);
        }
        if machine != report.machine {
            return Err(layout_error("conflicting installation subjects"));
        }
        let other = report.installation;
        let prefer_other = other.channel;
        installation.channel |= other.channel;
        for (path, uses) in other.early {
            installation.early.entry(path).or_default().extend(uses);
        }
        for (key, value) in other.entries {
            if installation.entries.get(&key).is_some_and(|v| *v != value) {
                if !installation.channel || !installation.early.contains_key(&key) {
                    return Err(layout_error("installation phases disagree on a ciphertext"));
                }
                if !prefer_other {
                    continue;
                }
            }
            installation.entries.insert(key, value);
        }
        for (key, evidence) in other.evidence {
            if let Some(first) = installation.evidence.get_mut(&key) {
                first.since.push_str(&evidence.since);
                first.since = sha256_hex(first.since.as_bytes());
                first.actions.extend(evidence.actions);
            } else {
                installation.evidence.insert(key, evidence);
            }
        }
        installation.actions.extend(other.actions);
        installation.installed_at = installation.installed_at.max(other.installed_at);
        installation.generation.push_str(&other.generation);
    }
    if installation.generation.len() > 64 {
        installation.generation = sha256_hex(installation.generation.as_bytes());
    }
    Ok(Some((machine, installation)))
}
