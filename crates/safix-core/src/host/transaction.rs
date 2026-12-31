//! Three ciphertext slots: two referenced by a single durable index, one for staging.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use super::{
    Action, Bundle, Config, Host, Result, fail, io, json, run, runtime, sync, unlink, write_new,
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

// An administrator's mount otherwise gets a user temporary-file type on Fedora.
// Set the policy's type before creating any identity or generation below it.
fn label_store(path: &Path, recursive: bool) -> Result<()> {
    if Path::new("/sys/fs/selinux/enforce").exists() {
        let mut command = Command::new("restorecon");
        if recursive {
            command.arg("-R");
        }
        run(command.arg(path))?;
    }
    Ok(())
}

fn clear_slot(path: &Path) -> Result<()> {
    if path.try_exists().map_err(io(path))? {
        fs::remove_dir_all(path).map_err(io(path))?;
    }
    Ok(())
}

impl Config {
    fn machine(&self) -> &str {
        self.machine.as_deref().unwrap_or(&self.subject)
    }

    pub(super) fn check_target(&self, bundle: &Bundle, user: bool) -> Result<()> {
        if bundle.manifest.user_mode != user
            || bundle.subject() != self.subject
            || bundle.machine() != self.machine()
        {
            return Err(fail(
                "bundle machine, subject or user scope differs from local setup",
            ));
        }
        Ok(())
    }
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

    pub(super) fn pull(&self, from: &Path, subject: &str, machine: &str) -> Result<Bundle> {
        let bundle = if from.join("bundle.json").is_file() {
            Bundle::open(from)?
        } else {
            super::checkout::build(from, subject, machine, self.user)?
        };
        bundle.preview(self.progress);
        Ok(bundle)
    }

    pub(super) fn apply(&self, config: &Config, action: Action) -> Result<()> {
        let index = self.index()?;
        let live = self
            .current()?
            .map(|path| Bundle::open(&path))
            .transpose()?;
        if let Some(bundle) = &live {
            config.check_target(bundle, self.user)?;
        }
        if matches!(action, Action::Status) {
            log(
                self.progress,
                &format!(
                    "configured for {}; current: {:?}; previous: {:?}",
                    config.subject, index.current, index.previous
                ),
            );
            if config.rotation.is_some() {
                log(
                    self.progress,
                    super::rotation_policy(config.allow_disk_staging),
                );
            }
            if self.root.join("next.json").exists() {
                log(
                    self.progress,
                    "Interrupted deployment; run host boot to restore the selected bundle.",
                );
            }
            return Ok(());
        }
        let pending = self.root.join("next.json");
        if pending.try_exists().map_err(io(&pending))? {
            let journal: Index = serde_json::from_slice(&fs::read(&pending).map_err(io(&pending))?)
                .map_err(|_| fail("invalid deployment journal"))?;
            let slot = journal
                .current
                .ok_or_else(|| fail("missing interrupted deployment"))?;
            let candidate = Bundle::open(&self.slot(slot))?;
            config.check_target(&candidate, self.user)?;
            self.restore(config, &index, live.as_ref(), &candidate)?;
            unlink(&pending)?;
            if matches!(action, Action::Boot) {
                return Ok(());
            }
        }
        let staging = index.staging()?;
        let (slot, incoming) = match action {
            Action::Boot => {
                runtime::prepare(self, config)?;
                if let (Some(slot), Some(mut bundle)) = (index.current, live) {
                    self.install_bundle(config, &self.slot(slot), &mut bundle, false)?;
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
            } => {
                if subject.as_deref().is_some_and(|s| s != config.subject)
                    || machine.as_deref().is_some_and(|m| m != config.machine())
                {
                    return Err(fail(
                        "requested machine or subject differs from local setup",
                    ));
                }
                (
                    staging,
                    Some(self.pull(&from, &config.subject, config.machine())?),
                )
            }
            _ => return Err(fail("invalid host operation")),
        };
        if let Some(bundle) = incoming {
            config.check_target(&bundle, self.user)?;
            runtime::identity(self, config.generated, &bundle)?;
            let path = self.slot(slot);
            clear_slot(&path)?;
            bundle.save(&path)?;
            let result = self.commit(config, &index, slot, live.as_ref());
            if result.is_err() && self.index()?.current != Some(slot) && !pending.exists() {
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
        let mut bundle = Bundle::open(&self.slot(slot))?;
        config.check_target(&bundle, self.user)?;
        let manifests = self.prepare_bundle(config, &self.slot(slot), &mut bundle, true)?;
        let current = self.root.join("index.json");
        let temporary = self.root.join("journal.tmp");
        unlink(&temporary)?;
        write_new(
            &temporary,
            &json(&Index {
                current: Some(slot),
                previous: index.current,
            })?,
            0o600,
        )?;
        fs::rename(&temporary, &next).map_err(io(&next))?;
        sync(&self.root)?;
        let install = self
            .publish(config, &self.slot(slot), manifests, true)
            .and_then(|hooks| {
                if let Some(old) = live {
                    retire(old, &bundle, &runtime::directory(self, config)?)?;
                }
                fs::rename(&next, &current).map_err(io(&next))?;
                Ok(hooks)
            });
        let mut hooks = match install {
            Ok(hooks) => hooks,
            Err(error) => {
                self.restore(config, index, live, &bundle).map_err(|recovery| fail(format!(
                    "{error}; restoring the previous deployment also failed: {recovery}; run safix host boot after repair"
                )))?;
                unlink(&next)?;
                return Err(error);
            }
        };
        sync(&self.root)?;
        if let Some(previous) = index.previous.filter(|&old| old != slot) {
            clear_slot(&self.slot(previous))?;
        }
        hooks.reload.retain(|unit| !hooks.restart.contains(unit));
        config
            .manager
            .hooks(&hooks.restart, &hooks.reload, self.user)
    }

    fn restore(
        &self,
        config: &Config,
        index: &Index,
        live: Option<&Bundle>,
        candidate: &Bundle,
    ) -> Result<()> {
        let runtime = runtime::directory(self, config)?;
        if let Some((slot, previous)) = index.current.zip(live) {
            let path = self.slot(slot);
            self.install_bundle(config, &path, &mut Bundle::open(&path)?, true)?;
            retire(candidate, previous, &runtime)?;
        } else {
            clean_bundle(candidate, &runtime)?;
        }
        if candidate.has(Phase::Bootloader) {
            clean_loader(candidate, &runtime)?;
        }
        log(self.progress, "Restored the previous deployment.");
        Ok(())
    }

    fn install_bundle(
        &self,
        config: &Config,
        path: &Path,
        bundle: &mut Bundle,
        updating: bool,
    ) -> Result<Hooks> {
        let manifests = self.prepare_bundle(config, path, bundle, updating)?;
        self.publish(config, path, manifests, updating)
    }

    fn prepare_bundle(
        &self,
        config: &Config,
        path: &Path,
        bundle: &mut Bundle,
        updating: bool,
    ) -> Result<Vec<Manifest>> {
        runtime::check(self, bundle)?;
        bundle.manifest = runtime::identity(self, config.generated, bundle)?;
        let runtime = runtime::directory(self, config)?;
        let mut manifests = bundle.phases(path);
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
            } else if manifests_need_preflight(bundle) {
                install::install(
                    manifest.clone(),
                    Options {
                        dry_run: true,
                        ..Options::default()
                    },
                    self.progress,
                    (!self.user).then_some(label_store),
                    |_, _, _| Ok(()),
                )?;
            }
        }
        Ok(manifests)
    }

    fn publish(
        &self,
        config: &Config,
        path: &Path,
        manifests: Vec<Manifest>,
        updating: bool,
    ) -> Result<Hooks> {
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
                let result = rebuild(config, path, bootloader.is_some());
                if let Some(early) = &bootloader {
                    runtime::clean(early)?;
                }
                result?;
            }
            install::install(
                manifest,
                Options::default(),
                self.progress,
                (!self.user).then_some(label_store),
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
            config.check_target(&bundle, self.user)?;
            let runtime = runtime::directory(self, config)?;
            clean_bundle(&bundle, &runtime)?;
        }
        let journal = self.root.join("next.json");
        if journal.exists() {
            let next: Index = serde_json::from_slice(&fs::read(&journal).map_err(io(&journal))?)
                .map_err(|_| fail("invalid deployment journal"))?;
            if let Some(slot) = next.current {
                let bundle = Bundle::open(&self.slot(slot))?;
                config.check_target(&bundle, self.user)?;
                clean_bundle(&bundle, &runtime::directory(self, config)?)?;
            }
        }
        unlink(&self.root.join("journal.tmp"))?;
        unlink(&self.root.join("next.json"))?;
        unlink(&self.root.join("index.json"))?;
        for slot in 0..3 {
            clear_slot(&self.slot(slot))?;
        }
        Ok(())
    }
}

fn clean_bundle(bundle: &Bundle, runtime: &str) -> Result<()> {
    for mut manifest in bundle.phases(Path::new("")) {
        if phase(&manifest) != Phase::Initrd {
            runtime::localize(&mut manifest, runtime);
            runtime::clean(&manifest)?;
        }
    }
    Ok(())
}

fn clean_loader(bundle: &Bundle, runtime: &str) -> Result<()> {
    for mut manifest in bundle.phases(Path::new("")) {
        if phase(&manifest) == Phase::Bootloader {
            runtime::localize(&mut manifest, runtime);
            return runtime::clean(&manifest);
        }
    }
    Ok(())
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
