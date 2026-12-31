//! Three ciphertext slots: two referenced by a single durable index, one for staging.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use super::{
    Action, Bundle, Config, Host, Result, Workspace, fail, io, json, run, runtime, sync, unlink,
    write_new,
};
use crate::install::{self, Manifest, Options, Phase};
use crate::progress::log;
use serde::{Deserialize, Serialize};

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Index {
    current: Option<u8>,
    previous: Option<u8>,
}

impl Index {
    fn staging(&self) -> Result<u8> {
        (0..3)
            .find(|&slot| Some(slot) != self.current && Some(slot) != self.previous)
            .ok_or_else(|| fail("no free deployment slot"))
    }
}

#[derive(Default)]
struct Hooks {
    restart: BTreeSet<String>,
    reload: BTreeSet<String>,
}

fn phase(manifest: &Manifest) -> Phase {
    manifest
        .secrets
        .first()
        .map_or(Phase::Services, |entry| entry.needed_for)
}

fn clear_slot(path: &Path) -> Result<()> {
    if path.try_exists().map_err(io(path))? {
        fs::remove_dir_all(path).map_err(io(path))?;
    }
    Ok(())
}

impl Host<'_> {
    fn index(&self) -> Result<Index> {
        let path = self.root.join("index.json");
        match fs::read(&path) {
            Ok(bytes) => {
                serde_json::from_slice(&bytes).map_err(|_| fail("invalid deployment index"))
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Index::default()),
            Err(error) => Err(io(&path)(error)),
        }
    }

    fn slot(&self, slot: u8) -> PathBuf {
        self.root.join(format!("bundle-{slot}"))
    }

    pub(super) fn current(&self) -> Result<Option<PathBuf>> {
        Ok(self.index()?.current.map(|slot| self.slot(slot)))
    }

    pub(super) fn pull(
        &self,
        from: &Path,
        subject: Option<&str>,
        machine: Option<&str>,
    ) -> Result<Bundle> {
        if from.join("bundle.json").is_file() {
            return Bundle::open(from);
        }
        let subject =
            subject.ok_or_else(|| fail("name a machine or user for the first host update"))?;
        let directory = from.canonicalize().map_err(io(from))?;
        if !directory.join("safix.toml").is_file() {
            return Err(fail("--from must contain bundle.json or safix.toml"));
        }
        let previous = std::env::current_dir().map_err(io(from))?;
        std::env::set_current_dir(&directory).map_err(io(from))?;
        let result = Workspace::discover()
            .and_then(|workspace| Bundle::build(&workspace, subject, machine, self.user));
        std::env::set_current_dir(&previous).map_err(io(&previous))?;
        result
    }

    pub(super) fn apply(&self, config: &Config, action: Action) -> Result<()> {
        let index = self.index()?;
        let live = self
            .current()?
            .map(|path| Bundle::open(&path))
            .transpose()?;
        let bound = live
            .as_ref()
            .map(Bundle::subject)
            .or(config.subject.as_deref());
        if matches!(action, Action::Status) {
            log(
                self.progress,
                &format!(
                    "configured for {}; current: {:?}; previous: {:?}",
                    bound.unwrap_or("first deployment"),
                    index.current,
                    index.previous
                ),
            );
            if self.root.join("next.json").exists() {
                log(
                    self.progress,
                    "Interrupted deployment; run host boot to restore the selected bundle.",
                );
            }
            return Ok(());
        }
        let staging = index.staging()?;
        let (slot, incoming) = match action {
            Action::Boot => {
                runtime::prepare(self, config)?;
                if let Some(slot) = index.current {
                    self.activate(config, slot, false)?;
                }
                unlink(&self.root.join("next.json"))?;
                return Ok(());
            }
            Action::Rollback => (
                index
                    .previous
                    .ok_or_else(|| fail("no previous deployment"))?,
                None,
            ),
            Action::Receive => (staging, Some(Bundle::receive(std::io::stdin().lock())?)),
            Action::Update {
                from,
                subject,
                machine,
            } => (
                staging,
                Some(
                    self.pull(
                        &from,
                        subject.as_deref().or(bound),
                        machine
                            .as_deref()
                            .or_else(|| live.as_ref().map(Bundle::machine)),
                    )?,
                ),
            ),
            _ => return Err(fail("invalid host operation")),
        };
        if let Some(bundle) = incoming {
            if bundle.manifest.user_mode != self.user
                || bound.is_some_and(|s| s != bundle.subject())
            {
                return Err(fail(
                    "bundle subject or user scope does not match this host",
                ));
            }
            if live
                .as_ref()
                .is_some_and(|prior| prior.machine() != bundle.machine())
            {
                return Err(fail("bundle targets another machine"));
            }
            runtime::identity(self, config.generated, &bundle)?;
            let path = self.slot(slot);
            clear_slot(&path)?;
            bundle.save(&path)?;
            let result = self.commit(config, &index, slot, live.as_ref());
            if result.is_err() && self.index()?.current != Some(slot) {
                clear_slot(&path)?;
            }
            return result;
        }
        self.commit(config, &index, slot, live.as_ref())
    }

    fn commit(
        &self,
        config: &Config,
        index: &Index,
        slot: u8,
        live: Option<&Bundle>,
    ) -> Result<()> {
        let next = self.root.join("next.json");
        let current = self.root.join("index.json");
        unlink(&next)?;
        write_new(
            &next,
            &json(&Index {
                current: Some(slot),
                previous: index.current,
            })?,
            0o600,
        )?;
        sync(&self.root)?;
        let mut hooks = self.activate(config, slot, true)?;
        fs::rename(&next, &current).map_err(io(&next))?;
        sync(&self.root)?;
        if let Some(old) = live {
            let new = Bundle::open(&self.slot(slot))?;
            let runtime = runtime::directory(self, config)?;
            retire(old, &new, &runtime)?;
        }
        if let Some(previous) = index.previous.filter(|&old| old != slot) {
            clear_slot(&self.slot(previous))?;
        }
        hooks.reload.retain(|unit| !hooks.restart.contains(unit));
        config
            .manager
            .hooks(&hooks.restart, &hooks.reload, self.user)
    }

    fn activate(&self, config: &Config, slot: u8, updating: bool) -> Result<Hooks> {
        let path = self.slot(slot);
        let mut bundle = Bundle::open(&path)?;
        if bundle.manifest.user_mode != self.user
            || config
                .subject
                .as_deref()
                .is_some_and(|name| name != bundle.subject())
        {
            return Err(fail("bundle scope or subject differs from setup"));
        }
        runtime::check(self, &bundle)?;
        bundle.manifest = runtime::identity(self, config.generated, &bundle)?;
        let runtime = runtime::directory(self, config)?;
        let mut manifests = bundle.phases(&path);
        if !updating {
            manifests.retain(|m| !matches!(phase(m), Phase::Bootloader | Phase::Initrd));
        }
        for manifest in &mut manifests {
            runtime::localize(manifest, &runtime);
            if phase(manifest) == Phase::Initrd {
                let image = config.initrd.as_ref().ok_or_else(|| {
                    fail("set up --initrd-identity with --accept-unencrypted-identity first")
                })?;
                image.verify(manifest)?;
            } else if manifests_need_preflight(&bundle) {
                install::install(
                    manifest.clone(),
                    Options {
                        dry_run: true,
                        ..Options::default()
                    },
                    self.progress,
                    |_, _, _| Ok(()),
                )?;
            }
        }
        let mut hooks = Hooks::default();
        let mut bootloader = None;
        for manifest in manifests {
            if phase(&manifest) == Phase::Initrd {
                continue;
            }
            if phase(&manifest) == Phase::Bootloader {
                bootloader = Some(manifest.clone());
            }
            if phase(&manifest) == Phase::Services && updating {
                let result = rebuild(config, &path, bootloader.is_some());
                if let Some(early) = &bootloader {
                    runtime::clean(early)?;
                }
                result?;
            }
            install::install(
                manifest,
                Options::default(),
                self.progress,
                |restart, reload, _| {
                    hooks.restart.extend(restart.iter().cloned());
                    hooks.reload.extend(reload.iter().cloned());
                    Ok(())
                },
            )?;
        }
        Ok(hooks)
    }

    pub(super) fn clear(&self, config: &Config) -> Result<()> {
        if let Some(path) = self.current()? {
            let bundle = Bundle::open(&path)?;
            let runtime = runtime::directory(self, config)?;
            for mut manifest in bundle.phases(&path) {
                if phase(&manifest) == Phase::Initrd {
                    continue;
                }
                runtime::localize(&mut manifest, &runtime);
                runtime::clean(&manifest)?;
            }
        }
        for slot in 0..3 {
            clear_slot(&self.slot(slot))?;
        }
        unlink(&self.root.join("next.json"))?;
        unlink(&self.root.join("index.json"))
    }
}

fn manifests_need_preflight(bundle: &Bundle) -> bool {
    bundle
        .manifest
        .secrets
        .iter()
        .any(|entry| entry.needed_for != Phase::Services)
}

fn rebuild(config: &Config, path: &Path, grub: bool) -> Result<()> {
    if let Some(image) = &config.initrd {
        image.rebuild(Some(path))?;
    }
    if grub {
        run(&mut Command::new("update-grub"))?;
    }
    Ok(())
}

fn retire(old: &Bundle, new: &Bundle, runtime: &str) -> Result<()> {
    let mut retained = new.phases(Path::new(""));
    for manifest in &mut retained {
        runtime::localize(manifest, runtime);
    }
    let paths = retained
        .iter()
        .flat_map(runtime::links)
        .map(|(_, path)| path)
        .collect::<BTreeSet<_>>();
    for mut previous in old.phases(Path::new("")) {
        let stage = phase(&previous);
        if matches!(stage, Phase::Initrd | Phase::Bootloader) {
            continue;
        }
        runtime::localize(&mut previous, runtime);
        if stage != Phase::Services && !new.has(stage) {
            runtime::clean(&previous)?;
            continue;
        }
        for (name, path) in runtime::links(&previous) {
            if !paths.contains(path)
                && fs::read_link(path)
                    .is_ok_and(|target| target == Path::new(&previous.symlink_path).join(name))
            {
                unlink(Path::new(path))?;
            }
        }
    }
    Ok(())
}
