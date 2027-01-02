//! The running Nix configuration controls paths, identities and actions. A delivery
//! may replace document bytes, never the configuration that consumes them.
mod baseline;
mod delivery;
mod select;
pub(crate) use baseline::Settings;
use baseline::baseline;
pub(super) use delivery::{environment, execute, status};
pub(super) use select::Notice;

use super::{
    Action, Bundle, Error, Fetch, Host, HostStatus, LOCK_PATIENCE, Result, fail, io, json, mkdir,
    private, proof::Trust, state_root, sync, unlink, write_new,
};
use crate::install::{self, Manifest, Options};
use crate::progress::{Progress, log};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    path::{Path, PathBuf},
};

fn invalid() -> Error {
    super::fetch::refused(
        "the signed machine plan does not match the active module; approve the configuration and rebuild",
    )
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
    notice: Notice,
    fetch: Option<Fetch>,
    managed: bool,
}

impl State {
    fn open(host: &Host<'_>) -> Result<Self> {
        let path = host.root.join(INDEX);
        let state: Self =
            serde_json::from_slice(&super::bundle::read_file(&path)?).map_err(|_| invalid())?;
        if state.version != 1 || state.slot > 1 || !state.manifest.starts_with("/nix/store") {
            return Err(invalid());
        }
        Ok(state)
    }

    fn directory(&self, host: &Host<'_>) -> PathBuf {
        host.root.join(format!("managed-{}", self.slot))
    }

    fn selected(&self, host: &Host<'_>) -> Result<Bundle> {
        let bundle = Bundle::open(&self.directory(host))?;
        if bundle.machine() != self.machine
            || bundle.fingerprint()? != self.selected
            || versions(&bundle)?.repository != self.trust.repository
        {
            return Err(invalid());
        }
        Ok(bundle)
    }

    fn stage(&mut self, host: &Host<'_>, bundle: &Bundle) -> Result<()> {
        self.slot ^= 1;
        self.selected = bundle.fingerprint()?;
        let directory = self.directory(host);
        if directory.try_exists().map_err(io(&directory))? {
            fs::remove_dir_all(&directory).map_err(io(&directory))?;
        }
        bundle.save(&directory)?;
        sync(&host.root)
    }

    fn publish(
        &mut self,
        host: &Host<'_>,
        mut local: Manifest,
        base: &Bundle,
        selected: &Bundle,
        synchronous: bool,
    ) -> Result<()> {
        self.notice = select::project(&mut local, base, selected, self, &self.directory(host))?;
        self.notice.show(host.progress);
        let target = local.report.as_mut().ok_or_else(invalid)?;
        target.synchronous = synchronous;
        let pending = host.root.join(NEXT);
        unlink(&pending)?;
        write_new(&pending, &json(self)?, 0o600)?;
        sync(&host.root)?;
        let options = Options {
            managed: self.managed,
            ..Options::default()
        };
        let result = install::install(local, options, host.progress, None, install::propagate);
        sync(&host.root)?;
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
                version: 1,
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
        state.manifest = path.into();
        state.managed = options.managed;
        state.fetch = fetch;
        let held = enabled(&host)?.then(|| state.selected(&host)).transpose()?;
        let selected = match state.trust.advance(&base) {
            Ok(trust) => {
                state.trust = trust;
                if state.selected != base.fingerprint()? {
                    state.stage(&host, &base)?;
                }
                &base
            }
            Err(_) => {
                let selected = held.as_ref().ok_or_else(invalid)?;
                if !selected
                    .verified
                    .as_ref()
                    .ok_or_else(invalid)?
                    .chain
                    .contains(&versions(&base)?.roster)
                    || !selected.proof().ok_or_else(invalid)?.descends(
                        &versions(&base)?.plan,
                        &versions(selected)?.plan,
                        None,
                    )?
                {
                    return Err(invalid());
                }
                selected
            }
        };
        state.publish(&host, local, &base, selected, false)
    })
}
