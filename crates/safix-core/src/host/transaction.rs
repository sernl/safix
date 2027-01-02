//! Three ciphertext slots: two referenced by a single durable index, one for staging.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use super::proof::{Trust, refuse};
use super::{
    Action, Bundle, Config, Host, Result, fail, io, json, run, runtime, sync, unlink, write_new,
};
use crate::digest::sha256_hex;
use crate::install::{self, Manifest, Options, Phase};
use crate::progress::log;
use serde::{Deserialize, Serialize};

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Index {
    #[serde(deserialize_with = "Deserialize::deserialize")]
    current: Option<u8>,
    #[serde(deserialize_with = "Deserialize::deserialize")]
    previous: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    trust: Option<Trust>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    accepted: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    retained: Option<String>,
    #[serde(skip)]
    installation: Option<super::Installation>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    checksum: Option<String>,
}

impl Index {
    fn encode(&mut self) -> Result<Vec<u8>> {
        self.checksum = None;
        if self.trust.is_some() || self.accepted.is_some() || self.retained.is_some() {
            self.checksum = Some(sha256_hex(&json(self)?));
        }
        json(self)
    }

    fn decode(bytes: &[u8]) -> Result<Self> {
        let mut state: Self = serde_json::from_slice(bytes)
            .map_err(|_| fail("invalid deployment index; if a newer release wrote it, upgrade safix; otherwise restore a trusted copy"))?;
        let checksum = state.checksum.take();
        state.encode()?;
        if state.checksum != checksum {
            return Err(refuse(
                "Damaged local trust or generation record. Restore the last accepted index.",
            ));
        }
        Ok(state)
    }

    fn selected(&self, bundle: &Bundle, previous: bool) -> Result<()> {
        let expected = if previous {
            &self.retained
        } else {
            &self.accepted
        };
        match expected {
            Some(hash)
                if *hash == bundle.fingerprint()?
                    && (!previous || self.trust.is_none() || bundle.verified.is_some()) =>
            {
                Ok(())
            }
            None if self.trust.is_none() && bundle.verified.is_none() => Ok(()),
            _ => Err(refuse(
                "Not a locally accepted installation. Restore the retained bundle and index before boot or rollback.",
            )),
        }
    }

    fn next(&self, slot: u8, bundle: &Bundle) -> Result<Self> {
        let rollback = self.previous == Some(slot);
        let trust = if rollback {
            self.selected(bundle, true)?;
            self.trust.clone()
        } else if let Some(trust) = &self.trust {
            Some(trust.advance(bundle)?)
        } else if bundle.verified.is_some() {
            return Err(refuse(
                "No local signing record. Compare fingerprints with safix host trust --from DIR first.",
            ));
        } else {
            None
        };
        Ok(Self {
            current: Some(slot),
            previous: self.current,
            trust,
            accepted: bundle
                .verified
                .as_ref()
                .map(|_| bundle.fingerprint())
                .transpose()?,
            retained: self.accepted.clone(),
            installation: None,
            checksum: None,
        })
    }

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
        self.read_index(false)
    }

    fn read_index(&self, booting: bool) -> Result<Index> {
        let path = self.root.join("index.json");
        match fs::read(&path) {
            Ok(bytes) => {
                let mut index = Index::decode(&bytes)?;
                if index.current.is_some() {
                    index.installation = self.receipt(&bytes, booting);
                }
                Ok(index)
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Index::default()),
            Err(error) => Err(io(&path)(error)),
        }
    }

    fn save_index(&self, mut index: Index) -> Result<()> {
        let path = self.root.join("index.json");
        let temp = self.root.join("journal.tmp");
        unlink(&temp)?;
        write_new(&temp, &index.encode()?, 0o600)?;
        fs::rename(&temp, &path).map_err(io(&path))?;
        sync(&self.root)
    }

    pub(super) fn establish(
        &self,
        bundle: &Bundle,
        pin: Option<&str>,
        migration: &str,
    ) -> Result<Option<Trust>> {
        let env = std::env::var_os("SAFIX_TRUSTED_ROSTER")
            .map(|value| {
                value
                    .into_string()
                    .map_err(|_| refuse("Invalid SAFIX_TRUSTED_ROSTER. Compare the roster digest."))
            })
            .transpose()?;
        if let (Some(flag), Some(value)) = (pin, env.as_deref())
            && flag != value
        {
            return Err(refuse(
                "--trusted-roster and SAFIX_TRUSTED_ROSTER differ. Compare the roster digest.",
            ));
        }
        let pin = pin.or(env.as_deref());
        let Some(verified) = &bundle.verified else {
            if pin.is_some() {
                return Err(refuse(
                    "Unsigned bundle. Supply a signed bundle for this roster.",
                ));
            }
            return Ok(None);
        };
        super::require("ssh-keygen")?;
        let shown = format!(
            "{}{migration}",
            crate::signing::describe(&verified.roster, Some(&verified.versions.roster))?
        );
        if pin.is_some() {
            log(self.progress, &shown);
        }
        match pin {
            Some(hash) if !verified.chain.contains(hash) => {
                return Err(refuse(
                    "Roster does not descend from the supplied digest. Compare safix trust --show with a colleague.",
                ));
            }
            None if crate::terminal::ask(
                "",
                &format!(
                    "{shown}Compared the repository, roster digest and fingerprints independently? Trust them? [y/N] "
                ),
            ) != Some(true) =>
            {
                return Err(refuse(
                    "Trust was not established. Compare at a terminal or supply --trusted-roster DIGEST from a trusted clone.",
                ));
            }
            _ => (),
        }
        Ok(Some(verified.versions.clone()))
    }

    pub(super) fn pin(&self, trust: Trust, live: Option<&Bundle>) -> Result<()> {
        let mut index = self.index()?;
        if index.trust.is_some() {
            return Err(refuse(
                "Trust already established. Use safix host update to advance it, or safix host trust --forget before changing repositories.",
            ));
        }
        if self.root.join("next.json").exists() {
            return Err(fail(
                "run safix host boot to recover the interrupted deployment first",
            ));
        }
        index.accepted = live.map(Bundle::fingerprint).transpose()?;
        index.retained = None;
        index.trust = Some(trust);
        self.save_index(index)
    }

    pub(super) fn trust(&self, config: &Config, from: &Path, pin: Option<&str>) -> Result<()> {
        let bundle = self.pull(from, &config.subject, config.machine())?;
        config.check_target(&bundle, self.user)?;
        let index = self.index()?;
        let live = index
            .current
            .map(|slot| Bundle::open(&self.slot(slot)))
            .transpose()?;
        let mut migration = String::new();
        if let Some(current) = &live {
            config.check_target(current, self.user)?;
            index.selected(current, false)?;
            if current.verified.is_none() {
                migration = format!(
                    "Bundle {}: currently installed, unsigned, stays in force until the first signed update.\n",
                    current.fingerprint()?
                );
            }
        }
        let trust = self
            .establish(&bundle, pin, &migration)?
            .ok_or_else(|| refuse("No roster. Use a signed bundle or checkout."))?;
        self.pin(trust, live.as_ref())?;
        if crate::terminal::ask("", "Install this signed bundle now? [y/N] ") == Some(true) {
            self.stage(config, &self.index()?, live.as_ref(), &bundle)?;
        }
        Ok(())
    }

    pub(super) fn forget(&self) -> Result<()> {
        let mut index = self.index()?;
        let trust = index
            .trust
            .take()
            .ok_or_else(|| refuse("This machine has no trusted roster."))?;
        if self.root.join("next.json").exists() {
            return Err(fail(
                "run safix host boot to recover the interrupted deployment first",
            ));
        }
        if crate::terminal::ask(
            "",
            &format!(
                "Forget repository {} and roster {}? Unsigned updates will be allowed. [y/N] ",
                trust.repository, trust.roster
            ),
        ) != Some(true)
        {
            return Err(refuse(
                "Trust retained. Confirm forgetting it at a terminal.",
            ));
        }
        self.save_index(index)
    }

    pub(super) fn image_source(&self, source: &Path, bundle: &Bundle) -> Result<()> {
        let index = self.index()?;
        if index.current.is_some_and(|s| self.slot(s) == source) {
            return index.selected(bundle, false);
        }
        let pending = self.root.join("next.json");
        let next = Index::decode(&fs::read(&pending).map_err(io(&pending))?)?;
        if next.current.is_none_or(|s| self.slot(s) != source) {
            return Err(fail(
                "image source is not the selected or pending installation",
            ));
        }
        next.selected(bundle, false)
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
        Ok(bundle)
    }

    pub(super) fn report(&self, config: &Config) -> Result<super::HostStatus> {
        let mut index = self.index()?;
        let pending = self.root.join("next.json");
        let interrupted = pending.try_exists().map_err(io(&pending))?;
        let mut fingerprint = None;
        let mut current = None;
        if let Some(slot) = index.current {
            let bundle = Bundle::open(&self.slot(slot))?;
            config.check_target(&bundle, self.user)?;
            index.selected(&bundle, false)?;
            fingerprint = Some(bundle.fingerprint()?);
            current = Some(bundle);
            if let Some(record) = &index.installation
                && record.bundle != fingerprint
            {
                return Err(fail("installed bundle differs from the publication record"));
            }
        }
        if let Some(record) = &mut index.installation {
            record.confirm_starts(self.user);
        }
        Ok(super::HostStatus {
            updates: None,
            machine: Some(config.machine().into()),
            user: self.user,
            interrupted,
            boot: config
                .initrd
                .as_ref()
                .map(|image| image.status(fingerprint.as_deref().filter(|_| !interrupted), current.as_ref()))
                .transpose()?,
            installation: if interrupted {
                None
            } else {
                index.installation
            },
            last_attempt: self.last_attempt()?,
            rejected: self.rejected()?,
            fetch: config
                .fetch
                .as_ref()
                .map(|fetch| self.freshness(fetch))
                .transpose()?,
        })
    }

    fn show_status(&self, config: &Config, index: &Index) -> Result<()> {
        log(
            self.progress,
            &format!(
                "configured for {}; current: {:?}; previous: {:?}",
                config.subject, index.current, index.previous
            ),
        );
        if let Some(boot) = self.report(config)?.boot {
            log(self.progress, &boot.summary());
        }
        if index.installation.is_none() && index.current.is_some() {
            let attempt = self.last_attempt()?;
            log(
                self.progress,
                match attempt.as_ref().map(|a| a.result.as_str()) {
                    Some("failed") => "last attempt failed",
                    Some("pending") => "last attempt interrupted",
                    _ => "not installed since startup",
                },
            );
        }
        if let Some(fetch) = &config.fetch {
            log(
                self.progress,
                &format!(
                    "fetch: {}",
                    serde_json::to_string(&self.freshness(fetch)?)
                        .map_err(|_| fail("cannot encode fetch status"))?
                ),
            );
        }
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
        Ok(())
    }

    fn recover(&self, config: &Config, index: &Index, live: Option<&Bundle>) -> Result<bool> {
        let pending = self.root.join("next.json");
        if !pending.try_exists().map_err(io(&pending))? {
            return Ok(false);
        }
        let journal = Index::decode(&fs::read(&pending).map_err(io(&pending))?)?;
        let slot = journal
            .current
            .ok_or_else(|| fail("missing interrupted deployment"))?;
        let candidate = Bundle::open(&self.slot(slot))?;
        config.check_target(&candidate, self.user)?;
        journal.selected(&candidate, false)?;
        self.restore(config, index, live, &candidate)?;
        unlink(&pending)?;
        Ok(true)
    }

    fn open_live(&self, config: &Config, index: &Index) -> Result<Option<Bundle>> {
        let live = index
            .current
            .map(|slot| Bundle::open(&self.slot(slot)))
            .transpose()?;
        if let Some(bundle) = &live {
            config.check_target(bundle, self.user)?;
            index.selected(bundle, false)?;
        }
        Ok(live)
    }

    pub(super) fn apply(&self, config: &Config, action: Action) -> Result<()> {
        let mut index = self.index()?;
        let live = self.open_live(config, &index)?;
        if matches!(action, Action::Status) {
            return self.show_status(config, &index);
        }
        self.recover(config, &index, live.as_ref())?;
        if let Some(record) = &mut index.installation {
            record.confirm_starts(self.user);
        }
        let protected = matches!(action, Action::ReceiveProtected);
        if protected && index.current.is_none() {
            return Err(fail(
                "--rollback-on-failure requires an installed generation",
            ));
        }
        let incoming = match action {
            Action::Fetch { scheduled } => {
                let Some(incoming) = self.candidate(config, &index, live.as_ref(), scheduled)?
                else {
                    return Ok(());
                };
                incoming
            }
            Action::Rollback => {
                let slot = index
                    .previous
                    .ok_or_else(|| fail("no previous deployment"))?;
                return self.commit(config, &index, slot, live.as_ref());
            }
            Action::Receive | Action::ReceiveProtected => Bundle::receive(std::io::stdin().lock())?,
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
                self.pull(&from, &config.subject, config.machine())?
            }
            _ => return Err(fail("invalid host operation")),
        };
        let result = self.stage(config, &index, live.as_ref(), &incoming);
        if protected && let Err(error) = &result {
            let installed = self.index()?;
            if installed.current != index.current
                && let Some(previous) = index.current
            {
                if config.fetch.is_some() {
                    self.reject(&incoming.fingerprint()?)?;
                }
                self.commit(config, &installed, previous, Some(&incoming))
                    .map_err(|restore| {
                        fail(format!(
                            "{error}; rollback also failed: {restore}; check safix host status"
                        ))
                    })?;
                return Err(fail(format!("{error}; restored previous installation")));
            }
        }
        if result.is_ok() && config.fetch.is_some() {
            unlink(&self.root.join("rejected.json"))?;
        }
        result
    }

    fn candidate(
        &self,
        config: &Config,
        index: &Index,
        live: Option<&Bundle>,
        scheduled: bool,
    ) -> Result<Option<Bundle>> {
        let trust = index
            .trust
            .as_ref()
            .ok_or_else(|| refuse("establish trust before fetching"))?;
        let fetch = config
            .fetch
            .as_ref()
            .ok_or_else(|| fail("no fetch source"))?;
        let incoming = fetch.download(config.machine(), live.map(|bundle| &bundle.documents))?;
        config.check_target(&incoming, self.user)?;
        let fingerprint = incoming.fingerprint()?;
        if scheduled && self.rejected()?.as_ref() == Some(&fingerprint) {
            return Err(super::fetch::refused(
                "this bundle failed a protected deployment; publish a newer bundle or run host fetch to retry",
            ));
        }
        if let Some(current) = live
            && current.fingerprint()? == fingerprint
            && index
                .installation
                .as_ref()
                .is_some_and(|record| record.actions.iter().all(|a| a.result == "succeeded"))
        {
            trust.advance(&incoming)?;
            return Ok(None);
        }
        Ok(Some(incoming))
    }

    fn stage(
        &self,
        config: &Config,
        index: &Index,
        live: Option<&Bundle>,
        bundle: &Bundle,
    ) -> Result<()> {
        config.check_target(bundle, self.user)?;
        let slot = index.staging()?;
        index.next(slot, bundle)?;
        bundle.preview(self.progress);
        let path = self.slot(slot);
        clear_slot(&path)?;
        bundle.save(&path)?;
        let result = self.commit(config, index, slot, live);
        if result.is_err()
            && self.index()?.current != Some(slot)
            && !self.root.join("next.json").exists()
        {
            clear_slot(&path)?;
        }
        result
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
        let mut proposed = index.next(slot, &bundle)?;
        let mut record = super::Installation::for_bundle(&bundle, index.installation.as_ref())?;
        let snapshot = bundle.snapshot()?;
        let manifests = self.prepare_bundle(
            config,
            snapshot
                .as_ref()
                .map_or(self.slot(slot).as_path(), |dir| dir.0.as_path()),
            &mut bundle,
            true,
        )?;
        let current = self.root.join("index.json");
        let temporary = self.root.join("journal.tmp");
        unlink(&temporary)?;
        write_new(&temporary, &proposed.encode()?, 0o600)?;
        fs::rename(&temporary, &next).map_err(io(&next))?;
        sync(&self.root)?;
        let install = self
            .publish(config, &self.slot(slot), manifests, true)
            .and_then(|hooks| {
                if let Some(old) = live {
                    retire(old, &bundle, &runtime::directory(self, config)?)?;
                }
                record.pending(&hooks.restart, &hooks.reload);
                record.mark_published(self.user);
                fs::rename(&next, &current).map_err(io(&next))?;
                Ok(())
            });
        if let Err(error) = install {
            self.restore(config, index, live, &bundle).map_err(|recovery| fail(format!(
                    "{error}; restoring the previous deployment also failed: {recovery}; run safix host boot after repair"
                )))?;
            unlink(&next)?;
            return Err(error);
        }
        sync(&self.root)?;
        self.save_receipt(&record)?;
        if let Some(previous) = index.previous.filter(|&old| old != slot) {
            clear_slot(&self.slot(previous))?;
        }
        self.finish_hooks(config, &mut record)
    }

    fn finish_hooks(&self, config: &Config, record: &mut super::Installation) -> Result<()> {
        let mut failed = Vec::new();
        if record.actions.iter().all(|a| a.result == "succeeded") {
            return Ok(());
        }
        for action in record
            .actions
            .iter_mut()
            .filter(|a| a.result != "succeeded")
        {
            if config.manager.perform(action, self.user).is_ok() {
                action.result = "succeeded".into();
            } else {
                action.result = "failed".into();
                failed.push(format!("{} {:?}", action.action, action.unit));
            }
        }
        record.sync_actions();
        self.save_receipt(record)?;
        if failed.is_empty() {
            Ok(())
        } else {
            Err(fail(format!(
                "published but these service actions failed: {}",
                failed.join(", ")
            )))
        }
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
            let mut restored = Bundle::open(&path)?;
            index.selected(&restored, false)?;
            self.install_bundle(config, &path, &mut restored, true)?;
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
        let snapshot = bundle.snapshot()?;
        let manifests = self.prepare_bundle(
            config,
            snapshot.as_ref().map_or(path, |dir| dir.0.as_path()),
            bundle,
            updating,
        )?;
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
                    fail("set up --sealed-initrd-identity or explicitly accept an unencrypted initrd identity first")
                })?;
                image.verify(manifest, bundle)?;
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
            self.index()?.selected(&bundle, false)?;
            let runtime = runtime::directory(self, config)?;
            clean_bundle(&bundle, &runtime)?;
        }
        let journal = self.root.join("next.json");
        if journal.exists() {
            let next = Index::decode(&fs::read(&journal).map_err(io(&journal))?)?;
            if let Some(slot) = next.current {
                let bundle = Bundle::open(&self.slot(slot))?;
                config.check_target(&bundle, self.user)?;
                next.selected(&bundle, false)?;
                clean_bundle(&bundle, &runtime::directory(self, config)?)?;
            }
        }
        self.clear_reports()?;
        unlink(&self.root.join("fetch.tmp"))?;
        unlink(&self.root.join("fetch.json"))?;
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

impl Host<'_> {
    pub(super) fn startup(&self) -> Result<()> {
        // A receipt can bridge boots but never proves installation without
        // a matching live marker. Persistent bookkeeping may be read-only.
        let config = self.checked_config(true);
        let index = self.read_index(config.as_ref().is_ok_and(|c| c.manager.starting(self.user)));
        let begin = || {
            crate::install::invalidate_live(self.user)?;
            unlink(&self.root.join("installation.json"))?;
            sync(&self.root)?;
            self.attempt("pending")
        };
        let tracking = begin();
        let result = config.and_then(|c| self.boot(&c, &index?));
        let finish = || {
            self.attempt(if result.is_ok() {
                "succeeded"
            } else {
                "failed"
            })?;
            if let Ok(Some(record)) = &result {
                self.save_receipt(record)?;
            }
            Ok(())
        };
        if let Err(error) = tracking.and_then(|()| finish()) {
            log(
                self.progress,
                &format!("safix: cannot record boot evidence: {error}; check state storage"),
            );
        }
        result?;
        Ok(())
    }

    fn boot(&self, config: &Config, index: &Index) -> Result<Option<super::Installation>> {
        if let Err(error) = super::units::check(&config.files, false) {
            log(
                self.progress,
                &format!("safix: warning: {error}; continuing at boot"),
            );
        }
        super::tools::verify(&config.programs, self.user)?;
        let live = self.open_live(config, index)?;
        self.recover(config, index, live.as_ref())?;
        runtime::prepare(self, config)?;
        if let (Some(slot), Some(mut bundle)) = (index.current, live) {
            let hooks = self.install_bundle(config, &self.slot(slot), &mut bundle, false)?;
            let mut record = super::Installation::for_bundle(&bundle, index.installation.as_ref())?;
            record.pending(&hooks.restart, &hooks.reload);
            for action in record
                .actions
                .iter_mut()
                .chain(record.evidence.values_mut().flat_map(|e| &mut e.actions))
            {
                action.result = "pending".into();
            }
            record.mark_published(self.user);
            return Ok(Some(record));
        }
        Ok(None)
    }
}
