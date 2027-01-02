//! The running Nix configuration controls paths, identities and actions. A delivery
//! may replace document bytes, never the configuration that consumes them.
mod baseline;
mod delivery;
mod select;
mod selection;
pub(crate) use baseline::Settings;
use baseline::baseline;
pub(super) use delivery::{environment, execute, status};
pub(super) use select::Notice;
use selection::{Authority, Selection};

use super::{
    Action, Bundle, Error, Fetch, Host, HostStatus, LOCK_PATIENCE, Result, fail, io, json, mkdir,
    private, proof::Trust, state_root, sync, unlink, write_checked,
};
use crate::install::{self, Manifest, Options};
use crate::progress::{Progress, log};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    io::ErrorKind,
    path::{Path, PathBuf},
};

fn invalid() -> Error {
    super::fetch::refused(
        "the signed machine plan does not match the active module; approve the configuration and rebuild",
    )
}

fn damaged() -> Error {
    super::fetch::refused(
        "damaged managed state: restore the complete safix state directory from a current backup and rebuild; resetting it loses replay protection",
    )
}

fn require_persistent(root: &Path) -> Result<()> {
    #[cfg(not(target_os = "macos"))]
    let volatile = crate::staging::memory_backed(root) != Some(false);
    #[cfg(target_os = "macos")]
    let volatile = rustix::fs::statfs(root)
        .map_err(|e| io(root)(e.into()))?
        .f_fstypename
        .starts_with(&b"tmpfs\0".map(|c| c.cast_signed()));
    if volatile {
        return Err(fail(format!(
            "persist {} on disk before activating safix updates; volatile state loses replay protection",
            root.display()
        )));
    }
    Ok(())
}

fn versions(bundle: &Bundle) -> Result<&Trust> {
    Ok(&bundle.verified.as_ref().ok_or_else(invalid)?.versions)
}

fn settings(manifest: &Manifest) -> Result<&Settings> {
    manifest
        .report
        .as_ref()
        .and_then(|r| r.updates.as_deref())
        .ok_or_else(invalid)
}

pub(crate) fn perform(action: &super::UnitAction) -> Result<()> {
    use super::units::Manager;
    let manager = if cfg!(target_os = "macos") {
        Manager::Launchd
    } else {
        Manager::Systemd
    };
    manager.perform(action, false)
}

const INDEX: &str = "managed.json";
const NEXT: &str = "managed.next";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct State {
    version: u32,
    manifest: PathBuf,
    machine: String,
    slot: u8,
    selected: String,
    trust: Trust,
    authority: Authority,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    checksum: Option<String>,
    notice: Notice,
    fetch: Option<Fetch>,
    managed: bool,
}

impl State {
    fn open(host: &Host<'_>) -> Result<Self> {
        let path = host.root.join(INDEX);
        let mut state: Self =
            serde_json::from_slice(&super::bundle::read_file(&path).map_err(|_| damaged())?)
                .map_err(|_| damaged())?;
        let pin = state.checksum.take().ok_or_else(damaged)?;
        if state.version != 2
            || state.slot > 1
            || !state.manifest.starts_with("/nix/store")
            || crate::digest::sha256_hex(&json(&state)?) != pin
        {
            return Err(damaged());
        }
        state.checksum = Some(pin);
        Ok(state)
    }

    fn directory(&self, host: &Host<'_>) -> PathBuf {
        host.root.join(format!("managed-{}", self.slot))
    }

    fn selected(&self, host: &Host<'_>) -> Result<Selection> {
        Selection::load(&self.directory(host), &self.selected).map_err(|_| damaged())
    }

    fn stage(&mut self, host: &Host<'_>, selected: &Selection) -> std::io::Result<bool> {
        selected.stage(self, host)?;
        let previous = self.checksum.take();
        self.checksum = Some(crate::digest::sha256_hex(&serde_json::to_vec_pretty(self)?));
        if previous == self.checksum {
            return Ok(false);
        }
        let pending = host.root.join(NEXT);
        if pending.try_exists()? {
            fs::remove_file(&pending)?;
        }
        write_checked(&pending, &serde_json::to_vec_pretty(self)?, 0o600)?;
        fs::File::open(&host.root)?.sync_all()?;
        Ok(true)
    }

    fn publish(
        &mut self,
        host: &Host<'_>,
        mut local: Manifest,
        base: &Bundle,
        selected: &mut Selection,
        synchronous: bool,
    ) -> Result<()> {
        self.notice = select::project(&mut local, base, selected, self)?;
        let recorded = self.checksum.is_some();
        let previous = self.directory(host);
        self.notice.show(host.progress);
        let target = local.report.as_mut().ok_or_else(invalid)?;
        target.synchronous = synchronous;
        let changed = match self.stage(host, selected) {
            Ok(changed) => {
                target.commit_selection = changed;
                let directory = self.directory(host);
                for entry in &mut local.secrets {
                    entry.sops_file = directory.join(&entry.sops_file);
                }
                changed
            }
            Err(error)
                if recorded
                    && !synchronous
                    && matches!(
                        error.kind(),
                        ErrorKind::ReadOnlyFilesystem
                            | ErrorKind::StorageFull
                            | ErrorKind::QuotaExceeded
                    ) =>
            {
                log(
                    host.progress,
                    &format!(
                        "cannot record selection: {error}; restore writable state and reactivate before updating or retiring credentials"
                    ),
                );
                target.unrecorded = true;
                select::use_verified_sources(&mut local, &previous)?;
                false
            }
            Err(error) => return Err(io(&host.root)(error)),
        };
        let options = Options {
            managed: self.managed,
            ..Options::default()
        };
        let result = install::install(local, options, host.progress, None, install::propagate);
        if changed {
            sync(&host.root)?;
        }
        result?;
        if !self.notice.refused_entries.is_empty() {
            return Err(fail(format!(
                "withheld entries without a safe successor: {}",
                self.notice.refused_entries.join(", ")
            )));
        }
        Ok(())
    }
}

// Called at the last fallible step of generation publication while rollback is
// still possible. A power cut before the rename leaves the previous slot live.
pub(crate) fn commit() -> Result<()> {
    let root = state_root(false)?;
    fs::rename(root.join(NEXT), root.join(INDEX)).map_err(io(&root))
}

pub(super) fn enabled(host: &Host<'_>) -> Result<bool> {
    let path = host.root.join(INDEX);
    Ok(!host.user && path.try_exists().map_err(io(&path))?)
}

pub(crate) fn validate(local: &Manifest) -> Result<()> {
    baseline(local).map(drop)
}

pub(crate) fn activate(
    path: &Path,
    local: Manifest,
    options: Options,
    progress: &dyn Progress,
) -> Result<()> {
    let base = baseline(&local)?;
    if !path.starts_with("/nix/store") || !rustix::process::geteuid().is_root() {
        return Err(invalid());
    }
    let host = Host {
        root: state_root(false)?,
        user: false,
        progress,
    };
    mkdir(&host.root)?;
    let _lock = host.lock(false, LOCK_PATIENCE)?;
    require_persistent(&host.root)?;
    if host.configured()? {
        return Err(fail(
            "unregister standalone safix before enabling module updates",
        ));
    }
    let fetch = settings(&local)?.fetch()?;
    if let Some(fetch) = &fetch {
        fetch.check(base.machine(), true)?;
    }
    install::attempt(false, || {
        let mut state = if enabled(&host)? {
            State::open(&host)?
        } else {
            State {
                version: 2,
                authority: Authority::new(&base)?,
                checksum: None,
                slot: 1,
                selected: String::new(),
                machine: base.machine().into(),
                manifest: path.into(),
                trust: versions(&base)?.clone(),
                notice: Notice::default(),
                fetch: None,
                managed: options.managed,
            }
        };
        if state.machine != base.machine() || state.trust.repository != versions(&base)?.repository
        {
            return Err(invalid());
        }
        let held = state
            .checksum
            .is_some()
            .then(|| state.selected(&host))
            .transpose()?;
        let mut selected = match held {
            Some(selection) if state.manifest == path => selection,
            previous => state.merge(&base, previous)?,
        };
        state.manifest = path.into();
        state.managed = options.managed;
        state.fetch = fetch;
        state.publish(&host, local, &base, &mut selected, false)
    })
}
