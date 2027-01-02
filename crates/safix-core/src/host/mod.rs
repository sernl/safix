//! Host-managed installation without a Nix activation.

mod boot;
mod bundle;
mod checkout;
mod cron;
pub mod deploy;
mod evidence;
pub use evidence::EntryEvidence;
mod fetch;
pub(crate) mod managed;
pub use fetch::Fetch;
mod publish;
pub use publish::publish;
mod proof;
mod report;
pub(crate) use proof::Policy;
pub(crate) use report::{Attempt, observe_until};
pub use report::{HostStatus, Installation, ObservationError, UnitAction, observe, status};
#[cfg(target_os = "macos")]
pub(crate) mod darwin;
mod runtime;
mod sealed;
pub use sealed::{early_manifest, seal_initrd, verify_initrd};
mod tools;
mod transaction;
mod units;

pub use tools::secure_cli;

pub(crate) fn valid_address(address: &str) -> bool {
    static ADDRESS: std::sync::LazyLock<std::result::Result<regex_lite::Regex, regex_lite::Error>> =
        std::sync::LazyLock::new(|| {
            regex_lite::Regex::new(
                r"^([a-zA-Z0-9_][a-zA-Z0-9_.-]*@)?([a-zA-Z0-9_:][a-zA-Z0-9_.:%-]*|\[[a-fA-F0-9:.%]+\])$",
            )
        });
    ADDRESS
        .as_ref()
        .is_ok_and(|pattern| pattern.is_match(address))
}

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{self, Write as _};
use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::install;
use crate::progress::{Progress, log};
use crate::{Error, Result, Workspace};
use bundle::Bundle;

fn fail(reason: impl Into<String>) -> Error {
    Error::DocumentOperation {
        operation: "manage host",
        path: "safix".into(),
        cause: reason.into(),
    }
}

fn io(path: &Path) -> impl FnOnce(io::Error) -> Error + '_ {
    move |cause| fail(format!("{}: {cause}", path.display()))
}

pub(crate) fn json(value: &impl Serialize) -> Result<Vec<u8>> {
    serde_json::to_vec_pretty(value).map_err(|_| fail("cannot encode host state"))
}

fn require(tool: &str) -> Result<()> {
    if install::available(Path::new(tool)) {
        Ok(())
    } else {
        Err(fail(format!(
            "{tool} is required but not executable on PATH"
        )))
    }
}

fn run(command: &mut Command) -> Result<()> {
    let program = Path::new(command.get_program());
    let name = program.display().to_string();
    let status = command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map_err(|cause| fail(format!("{name}: {cause}")))?;
    if !status.success() {
        return Err(fail(format!("{name} failed ({status})")));
    }
    Ok(())
}

fn sync(path: &Path) -> Result<()> {
    File::open(path)
        .and_then(|file| file.sync_all())
        .map_err(io(path))
}

fn write_new(path: &Path, bytes: &[u8], mode: u32) -> Result<()> {
    write_checked(path, bytes, mode).map_err(io(path))
}

fn write_checked(path: &Path, bytes: &[u8], mode: u32) -> io::Result<()> {
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(mode)
        .open(path)?;
    let result = file
        .write_all(bytes)
        .and_then(|()| file.sync_all())
        .and_then(|()| {
            if crate::digest::sha256(&fs::read(path)?) != crate::digest::sha256(bytes) {
                return Err(io::Error::other("failed read-back"));
            }
            Ok(())
        });
    if result.is_err() {
        let _ = fs::remove_file(path);
    }
    result
}

fn unlink(path: &Path) -> Result<()> {
    match fs::remove_file(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        result => result.map_err(io(path)),
    }
}

fn home() -> Result<PathBuf> {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .ok_or_else(|| fail("set HOME to an absolute directory"))
}

fn private(path: &Path) -> Result<()> {
    let meta = path.symlink_metadata().map_err(io(path))?;
    if !meta.is_dir()
        || meta.uid() != rustix::process::geteuid().as_raw()
        || meta.mode() & 0o077 != 0
    {
        return Err(fail(format!(
            "{} must be a private directory owned by the caller",
            path.display()
        )));
    }
    Ok(())
}

fn mkdir(path: &Path) -> Result<()> {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)
        .map_err(io(path))?;
    private(path)
}

pub(crate) fn policy(
    workspace: &Workspace,
    target: &crate::signing::MachineTarget,
) -> Result<Policy> {
    let user = target.scope == crate::signing::MachineScope::User;
    let install =
        workspace.machine_install(&target.machine, user.then_some(target.subject.as_str()))?;
    let bundle = Bundle::resolve(install, &target.subject, Some(&target.machine), user)?;
    proof::project(workspace, &bundle)
}

/// Review the installation rules for one machine or one user.
///
/// # Errors
/// Refuses unsigned projects, stale plans and changes not approved at a terminal.
pub fn sign(
    workspace: &Workspace,
    subject: &str,
    machine: Option<&str>,
    user: bool,
    full: bool,
    progress: &dyn Progress,
) -> Result<()> {
    let target = crate::signing::MachineTarget {
        machine: machine.unwrap_or(subject).into(),
        subject: subject.into(),
        scope: if user {
            crate::signing::MachineScope::User
        } else {
            crate::signing::MachineScope::System
        },
    };
    crate::signing::plans::approve(
        workspace,
        &target,
        &policy(workspace, &target)?,
        full,
        progress,
    )
}

/// Write an offline bundle, or send it directly over a verified SSH connection.
///
/// # Errors
/// Refuses undeclared subjects, incomplete documents, existing destinations and transfer failures.
pub fn deliver(
    workspace: &Workspace,
    subject: &str,
    machine: Option<&str>,
    user: bool,
    destination: Destination<'_>,
    progress: &dyn Progress,
) -> Result<()> {
    let install = workspace.machine_install(machine.unwrap_or(subject), user.then_some(subject))?;
    let bundle = Bundle::resolve(install, subject, machine, user)?;
    let proof = workspace
        .signed
        .as_ref()
        .map(|session| proof::prepare(workspace, session, &bundle, progress))
        .transpose()?;
    let bundle = bundle.pack(proof, |name| {
        bundle::read_file(&workspace.vault_absolute(name)?)
    })?;
    match destination {
        Destination::Directory(directory) => bundle.save(directory),
        Destination::Remote(address) => {
            if !valid_address(address) {
                return Err(fail("expected an SSH host or user@host"));
            }
            require("ssh")?;
            bundle.preview(progress);
            deploy::single(bundle, address, progress)
        }
    }
}

/// Where the ciphertext goes.
#[derive(Clone, Copy)]
pub enum Destination<'a> {
    /// A new directory.
    Directory(&'a Path),
    /// A host known to SSH.
    Remote(&'a str),
}

/// Local installation choices. No identity bytes cross this interface.
#[derive(Default)]
pub struct Setup {
    /// Pin the declaration name.
    pub subject: String,
    /// Machine for per-host overrides of a person's entries.
    pub machine: Option<String>,
    /// Check a local bundle or repository before registering services.
    pub from: Option<PathBuf>,
    /// Initial roster digest obtained independently of the source.
    pub trusted_roster: Option<String>,
    /// Mint an age identity rather than use the SSH host key.
    pub generate_key: bool,
    /// Separate identity explicitly accepted for inclusion in boot images.
    pub initrd_identity: Option<PathBuf>,
    /// Separate TPM-only systemd credential for boot images.
    pub sealed_initrd_identity: Option<PathBuf>,
    /// Repository for the user rotation schedule.
    pub rotation: Option<PathBuf>,
    /// Absolute notification executable and its literal arguments.
    pub notify: Option<Vec<String>>,
    /// Scheduled HTTPS updates for a signed machine.
    pub fetch: Option<Fetch>,
    /// Permit a scheduled generator to stage plaintext on disk.
    pub allow_disk_staging: bool,
    /// Explicitly choose a disk-backed user store on macOS.
    pub allow_disk_store: bool,
}

/// Operations on an administrator-provided macOS user mount.
pub enum UserStore {
    /// Create the mount and its launch daemon.
    Setup,
    /// Mount at boot.
    Boot,
    /// Remove the daemon and unmount the store.
    Remove,
}

/// Operations accepted on the destination. Only a pull needs a repository.
pub enum Action {
    /// Manage a local account's macOS runtime without a system deployment.
    UserStore(String, UserStore),
    /// Register the host with its service manager.
    Setup(Box<Setup>),
    /// Establish a local signing requirement independently of future bundles.
    Trust {
        /// Signed bundle or local checkout.
        from: PathBuf,
        /// Roster digest compared independently.
        trusted_roster: Option<String>,
    },
    /// Deliberately return to unsigned updates.
    Forget,
    /// Verify and install the initrd projection of an accepted bundle.
    Early,
    /// Install the initrd projection only after a successful TPM unseal.
    EarlySealed,
    /// Install a local bundle or build one from a local clone.
    Update {
        /// Directory containing a bundle or safix.toml.
        from: PathBuf,
        /// Declaration name if not pinned yet.
        subject: Option<String>,
        /// Select machine-specific user overrides.
        machine: Option<String>,
    },
    /// Read a deployment from standard input.
    Receive,
    /// Receive with a required restoration point for service failure.
    ReceiveProtected,
    /// Fetch the machine's signed directory.
    Fetch {
        /// Honor the persisted next attempt time.
        scheduled: bool,
    },
    /// Reinstall the selected generation at boot.
    Boot,
    /// Exchange the active and previous deployments.
    Rollback,
    /// Report the selected generation without decrypting it.
    Status,
    /// Unregister the service and clear the store.
    Remove,
    /// Populate a kernel image's memory-only build tree.
    Image(PathBuf),
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    subject: String,
    machine: Option<String>,
    manager: units::Manager,
    programs: tools::Programs,
    files: BTreeMap<PathBuf, String>,
    rotation: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    notify: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    fetch: Option<Fetch>,
    #[serde(default)]
    allow_disk_staging: bool,
    initrd: Option<boot::Image>,
    generated: bool,
    disk: bool,
}

struct Host<'a> {
    root: PathBuf,
    user: bool,
    progress: &'a dyn Progress,
}

fn rotation_policy(disk: bool) -> &'static str {
    if disk {
        "Rotation: --allow-disk-staging permits temporary plaintext on disk."
    } else {
        "Rotation: staging requires a memory filesystem."
    }
}

/// Probe the scheduled generators, including downstream generators not due yet.
///
/// # Errors
/// Refuses an unresolved plan, interactive prompts, missing tools or unusable staging.
pub fn check_rotation(workspace: &Workspace, disk: bool) -> Result<()> {
    use crate::model::TypedKind;

    let placements = workspace.placements()?;
    for (user, plan) in &workspace.generator_plan()?.0 {
        let roots: Vec<_> = placements
            .held_by(user)
            .into_iter()
            .flatten()
            .filter(|(_, p)| p.rotation.is_some())
            .filter_map(|(name, _)| plan.producer_of(name).map(str::to_owned))
            .collect();
        if roots.is_empty() {
            continue;
        }
        let order = plan.cascade_all(&roots);
        let mut staging = false;
        for name in &order {
            let Some(record) = &workspace.resolve(user, name)?.generator else {
                continue;
            };
            if !record.prompts.is_empty() {
                return Err(fail(format!("{user}/{name} needs interactive input")));
            }
            if record.kind.is_some_and(TypedKind::converts) {
                crate::typed::conversion_envelope(name)?;
            }
            staging |= match record.kind {
                Some(
                    TypedKind::SshPrivateKey | TypedKind::RsaPrivateKey | TypedKind::JwkPrivateKey,
                ) => {
                    require("ssh-keygen")?;
                    true
                }
                Some(TypedKind::OpenpgpPrivateKey) => {
                    require("gpg")?;
                    true
                }
                Some(TypedKind::Dhparams) => {
                    require("openssl")?;
                    false
                }
                Some(kind) => kind.needs_envelope() || kind.converts(),
                None => true,
            };
        }
        if staging {
            crate::staging::Staging::establish(disk)?;
        }
        crate::generate::prepare_fragments(workspace, user, &order, disk)?;
    }
    Ok(())
}

fn check_schedule(repo: &Path, disk: bool) -> Result<()> {
    let mut check = Command::new(units::program()?);
    check.current_dir(repo).args(["host", "check-rotation"]);
    if disk {
        check.arg("--allow-disk-staging");
    }
    if !check
        .stdin(Stdio::null())
        .status()
        .map_err(io(repo))?
        .success()
    {
        return Err(fail("cannot schedule rotation from this checkout"));
    }
    Ok(())
}

/// Registering the service starts it, so the next command can meet an
/// installation in progress that takes a few seconds.
const LOCK_PATIENCE: Duration = Duration::from_secs(120);

fn unconfigured() -> Error {
    fail("run safix host setup <machine> first to record the local machine name")
}

impl Host<'_> {
    fn configured(&self) -> Result<bool> {
        let record = self.root.join("setup.json");
        record.try_exists().map_err(io(&record))
    }

    /// Wait for the operation that holds this installation, then hold it.
    fn lock(&self, create: bool, patience: Duration) -> Result<File> {
        let deadline = Instant::now().checked_add(patience);
        let mut announced = false;
        loop {
            let lock = match File::open(&self.root) {
                Err(cause) if cause.kind() == std::io::ErrorKind::NotFound => {
                    if !create {
                        return Err(unconfigured());
                    }
                    mkdir(&self.root)?;
                    continue;
                }
                opened => opened.map_err(io(&self.root))?,
            };
            match lock.try_lock() {
                Ok(()) => {
                    // A removal deletes the directory, and a lock on the
                    // deleted one excludes nobody.
                    let held = lock.metadata().map_err(io(&self.root))?;
                    if fs::metadata(&self.root)
                        .is_ok_and(|now| (now.dev(), now.ino()) == (held.dev(), held.ino()))
                    {
                        return Ok(lock);
                    }
                    continue;
                }
                Err(TryLockError::WouldBlock) => {}
                Err(TryLockError::Error(cause)) => return Err(io(&self.root)(cause)),
            }
            if crate::scratch::interrupted().is_some() {
                return Err(fail("interrupted while waiting; nothing was changed"));
            }
            if deadline.is_none_or(|end| Instant::now() >= end) {
                return Err(fail(format!(
                    "another safix host command has held {} for {} seconds; finish or stop it, then try again",
                    self.root.display(),
                    patience.as_secs()
                )));
            }
            if !announced {
                log(
                    self.progress,
                    "Waiting for another safix host operation to finish.",
                );
                announced = true;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    fn key(&self) -> PathBuf {
        self.root.join("identity.txt")
    }
    fn config(&self) -> Result<Config> {
        self.checked_config(false)
    }

    fn checked_config(&self, status: bool) -> Result<Config> {
        let path = self.root.join("setup.json");
        let bytes = fs::read(&path).map_err(io(&path))?;
        let config: Config = serde_json::from_slice(&bytes).map_err(|_| {
            fail("invalid host setup record; if a newer release wrote it, upgrade safix")
        })?;
        if status {
            tools::capture(self.user)?;
        } else {
            tools::verify(&config.programs, self.user)?;
        }
        Ok(config)
    }

    fn retained(&self) -> String {
        let key = self.key();
        if key.exists() {
            format!(
                "\nKeep {}. Anyone holding it can decrypt this machine's values. After backing it up, delete it with rm -- '{}'.",
                key.display(),
                key.display().to_string().replace('\'', "'\\''")
            )
        } else {
            String::new()
        }
    }

    fn generate(&self) -> Result<()> {
        let path = self.key();
        if !path.exists() {
            let output = Command::new(crate::keygen::keygen_binary())
                .stdin(Stdio::null())
                .stderr(Stdio::null())
                .output()
                .map_err(io(&path))?;
            let bytes = zeroize::Zeroizing::new(output.stdout);
            if !output.status.success() || bytes.is_empty() {
                return Err(fail("age-keygen failed"));
            }
            let recipient = crate::identity::age_recipients_of(&crate::secret::Secret::read_from(
                &mut bytes.as_slice(),
            )?)?;
            if recipient.len() != 1 {
                return Err(fail("age-keygen returned no unique recipient"));
            }
            let mut file = OpenOptions::new()
                .create_new(true)
                .mode(0o600)
                .write(true)
                .open(&path)
                .map_err(io(&path))?;
            file.write_all(&bytes)
                .and_then(|()| file.sync_all())
                .map_err(io(&path))?;
            if crate::pending::age_key_recipients(&path)? != recipient {
                return Err(fail("generated identity failed read-back"));
            }
        }
        for key in crate::pending::age_key_recipients(&path)? {
            log(self.progress, &key);
        }
        Ok(())
    }

    fn check_source(&self, options: &Setup, image: Option<&boot::Image>) -> Result<Option<proof::Trust>> {
        let Some(path) = &options.from else {
            if options.trusted_roster.is_some()
                || std::env::var_os("SAFIX_TRUSTED_ROSTER").is_some()
            {
                return Err(fail("pass --from DIR with a trusted roster"));
            }
            log(
                self.progress,
                "No declarations checked; pass --from DIR to check a bundle or repository.",
            );
            if let Some(image) = image {
                log(self.progress, &image.disk_preview(None)?);
            }
            return Ok(None);
        };
        let machine = options.machine.as_deref().unwrap_or(&options.subject);
        let bundle = self.pull(path, &options.subject, machine)?;
        if bundle.manifest.user_mode != self.user
            || options.subject != bundle.subject()
            || machine != bundle.machine()
        {
            return Err(fail("bundle subject or user scope differs from setup"));
        }
        let trust = self.establish(&bundle, options.trusted_roster.as_deref(), "")?;
        bundle.preview(self.progress);
        if let Some(expected) = bundle.initrd_recipient() {
            image.ok_or_else(|| fail("select the declared initrd identity at setup"))?
                .check_recipient(expected)?;
        }
        if let Some(image) = image {
            log(self.progress, &image.disk_preview(Some(&bundle))?);
        }
        if !options.generate_key || self.key().exists() {
            runtime::identity(self, options.generate_key, &bundle)?;
        } else if bundle.manifest.pending_machine.is_none() {
            return Err(fail(
                "a new identity cannot open an existing bundle; run setup without --from, declare its recipient, then run safix fix",
            ));
        }
        Ok(trust)
    }

    fn preview_setup(&self, files: &units::Files, generate: bool) -> Result<()> {
        for path in files.keys().flat_map(|p| [p.clone(), units::pending(p)]) {
            if path.symlink_metadata().is_ok() {
                return Err(fail(format!(
                    "{} already exists; refusing to overwrite it",
                    path.display()
                )));
            }
        }
        let mut preview = format!(
            "Create {} and register installation at boot or login:",
            self.root.display()
        );
        for path in files.keys() {
            let _ = write!(preview, "\n  {}", path.display());
        }
        if generate {
            let _ = write!(
                preview,
                "\nUse age identity {} (retained on removal).",
                self.key().display()
            );
        }
        log(self.progress, &preview);
        Ok(())
    }

    fn validate_setup(&self, options: &Setup) -> Result<()> {
        if options.subject.is_empty() || (!self.user && options.machine.is_some()) {
            return Err(fail(
                "run safix host setup <machine> to record the local machine name",
            ));
        }
        if options.allow_disk_store && !(self.user && cfg!(target_os = "macos")) {
            return Err(fail(
                "--allow-disk-store applies only to a macOS user store",
            ));
        }
        if options.allow_disk_staging && options.rotation.is_none() {
            return Err(fail("--allow-disk-staging requires --rotate DIR"));
        }
        if let Some(argv) = &options.notify {
            crate::notify::validate(argv)?;
        }
        if Path::new("/sys/fs/selinux/enforce").exists() {
            require("restorecon")?;
        }
        Ok(())
    }

    fn setup(
        &self,
        mut options: Setup,
        confirm: impl FnOnce(&str) -> Result<bool>,
    ) -> Result<units::Manager> {
        self.validate_setup(&options)?;
        let record = self.root.join("setup.json");
        if record.exists() {
            return Err(fail(
                "already configured; use host update, or host remove before retrying an interrupted setup",
            ));
        }
        let manager = units::Manager::detect(self.user)?;
        let programs = tools::capture(self.user)?;
        #[cfg(target_os = "macos")]
        if self.user && !options.allow_disk_store {
            darwin::directory()?;
        }
        if options.generate_key {
            require("age-keygen")?;
        }
        if options.rotation.is_some() && !self.user {
            return Err(fail(
                "rotation needs a user timer or LaunchAgent; pass --user",
            ));
        }
        if self.user && (options.initrd_identity.is_some() || options.sealed_initrd_identity.is_some()) {
            return Err(fail("a user service cannot build an initrd"));
        }
        let initrd = match (options.initrd_identity.take(), options.sealed_initrd_identity.take()) {
            (Some(_), Some(_)) => return Err(fail("select only one initrd identity")),
            (Some(path), None) => Some(boot::Image::detect(path, false, self.progress)?),
            (None, Some(path)) => Some(boot::Image::detect(path, true, self.progress)?),
            (None, None) => None,
        };
        let trust = self.check_source(&options, initrd.as_ref())?;
        if let Some(fetch) = &options.fetch {
            fetch.check(&options.subject, !self.user && trust.is_some())?;
        }
        let rotation = options
            .rotation
            .map(|dir| dir.canonicalize().map_err(io(&dir)))
            .transpose()?;
        if let Some(repo) = &rotation {
            check_schedule(repo, options.allow_disk_staging)?;
            log(self.progress, rotation_policy(options.allow_disk_staging));
        }
        let mut files = manager.files(
            self.user,
            rotation.as_deref(),
            options.allow_disk_staging,
            options.notify.as_deref(),
        )?;
        if options.fetch.is_some() {
            manager.fetch_files(&mut files)?;
        }
        if let Some(image) = &initrd {
            image.files(&mut files)?;
        }
        self.preview_setup(&files, options.generate_key)?;
        if !confirm("Proceed with host setup? [y/N] ")? {
            return Err(fail("setup cancelled"));
        }
        let config = Config {
            subject: options.subject,
            machine: options.machine,
            manager,
            programs,
            rotation,
            notify: options.notify,
            fetch: options.fetch,
            allow_disk_staging: options.allow_disk_staging,
            initrd,
            generated: options.generate_key,
            disk: options.allow_disk_store,
            files: files
                .iter()
                .map(|(path, contents)| {
                    (path.clone(), crate::digest::sha256_hex(contents.as_bytes()))
                })
                .collect(),
        };
        if !self.root.join("index.json").exists() {
            self.clear_reports()?;
        }
        if options.generate_key {
            self.generate()?;
        } else if !self.user {
            runtime::show_ssh(self.progress)?;
        }
        let pending = self.root.join("setup.pending");
        unlink(&pending)?;
        write_new(&pending, &json(&config)?, 0o600)?;
        if let Some(trust) = trust {
            self.pin(trust, None)?;
        }
        fs::rename(&pending, &record).map_err(io(&record))?;
        sync(&self.root)?;
        runtime::prepare(self, &config)?;
        units::place(&files)?;
        manager.register(self.user, config.rotation.is_some())?;
        if config.fetch.is_some() {
            manager.start_fetch()?;
        }
        Ok(manager)
    }

    fn remove(&self, config: &Config, confirm: impl FnOnce(&str) -> Result<bool>) -> Result<()> {
        let mut preview = format!(
            "Unregister safix and remove its bundles and runtime values. Running consumers are not stopped; they may retain old values.{}",
            self.retained()
        );
        preview.push_str(
            "\nAfter unregistration, removal cannot be undone. If interrupted, run host remove again.",
        );
        if config.initrd.is_some() {
            preview.push_str(
                "\nRebuild kernel images. Deleted disk blocks can still contain the identity.",
            );
        }
        let script = Path::new(boot::crypttab::SCRIPT);
        let retain = config.files.contains_key(script) && boot::crypttab::referenced()?;
        if retain {
            preview.push_str("\nKeep /lib/cryptsetup/scripts/safix because /etc/crypttab uses it. It will ask for the passphrase.");
        }
        for path in config.files.keys() {
            if retain && path == script {
                continue;
            }
            let _ = write!(preview, "\n  {}", path.display());
        }
        log(self.progress, &preview);
        if !confirm("Remove safix from this host? [y/N] ")? {
            return Err(fail("removal cancelled"));
        }
        if config.fetch.is_some() {
            config.manager.stop_fetch()?;
        }
        config
            .manager
            .unregister(self.user, config.rotation.is_some())?;
        for path in config.files.keys() {
            if !retain || path != script {
                unlink(path)?;
            }
            unlink(&units::pending(path))?;
        }
        if let Some(image) = &config.initrd {
            image.rebuild(None)?;
        }
        self.clear(config)?;
        if let Some(image) = &config.initrd {
            image.release()?;
        }
        unlink(&self.root.join("setup.json"))?;
        if !self.key().exists() {
            fs::remove_dir(&self.root).map_err(io(&self.root))?;
        }
        log(self.progress, &format!("Removed safix.{}", self.retained()));
        Ok(())
    }
}

fn state_root(user: bool) -> Result<PathBuf> {
    Ok(if user {
        home()?.join(".local/state/safix/host")
    } else if cfg!(target_os = "macos") {
        PathBuf::from("/var/db/safix")
    } else {
        PathBuf::from("/var/lib/safix")
    })
}

/// Execute one host operation under an exclusive lock on the state directory.
///
/// # Errors
/// Refuses concurrent changes, edited units, unavailable tools and failed installation steps.
pub fn execute(
    user: bool,
    action: Action,
    progress: &dyn Progress,
    confirm: impl FnOnce(&str) -> Result<bool>,
) -> Result<()> {
    if matches!(action, Action::Early | Action::EarlySealed) {
        return boot::early(progress, matches!(action, Action::EarlySealed));
    }
    if let Action::UserStore(name, operation) = action {
        #[cfg(target_os = "macos")]
        if !user {
            return darwin::manage(&name, &operation, progress, confirm);
        }
        #[cfg(not(target_os = "macos"))]
        let _ = (name, operation);
        return Err(fail(
            "--user-store requires macOS and cannot be combined with --user",
        ));
    }
    let root = state_root(user)?;
    if !user && !rustix::process::geteuid().is_root() && !matches!(action, Action::Status) {
        return Err(fail("machine setup needs root; for one person use --user"));
    }
    let host = Host {
        root,
        user,
        progress,
    };
    if let Action::Image(tree) = action {
        return boot::populate(&host, &tree);
    }
    if matches!(action, Action::Setup(_)) {
        mkdir(&host.root)?;
    } else if !host.configured()? && !managed::enabled(&host)? {
        if matches!(action, Action::Status) {
            log(progress, "not configured");
            return Ok(());
        }
        return Err(unconfigured());
    }
    private(&host.root)?;
    // launchd runs the new job while setup may still own the lock. Until
    // the first deployment there is nothing to install or recover.
    #[cfg(target_os = "macos")]
    if matches!(action, Action::Boot) {
        let pending = host.root.join("next.json");
        let current = host.root.join("index.json");
        if !pending.try_exists().map_err(io(&pending))?
            && !current.try_exists().map_err(io(&current))?
        {
            return Ok(());
        }
    }
    let lock = host.lock(matches!(action, Action::Setup(_)), LOCK_PATIENCE)?;
    if managed::enabled(&host)? {
        return managed::execute(&host, &action, lock);
    }
    if let Action::Setup(options) = action {
        let manager = host.setup(*options, confirm)?;
        // A consumer with Requires=safix.service would otherwise start boot
        // while its first deployment holds this lock waiting for the consumer.
        drop(lock);
        return manager.start_registered(user);
    }
    // The operation this one waited for may have been a removal.
    if !host.configured()? {
        return Err(unconfigured());
    }
    if let Action::Fetch { scheduled } = action {
        let config = host.config()?;
        units::check(&config.files, false)?;
        return host.fetch(&config, scheduled, lock);
    }
    if matches!(action, Action::Boot) {
        return host.startup();
    }
    let tracked = matches!(
        action,
        Action::Update { .. } | Action::Receive | Action::ReceiveProtected | Action::Rollback
    );
    if tracked {
        host.attempt("pending")?;
    }
    let result = dispatch(&host, action, confirm);
    if tracked {
        host.attempt(if result.is_ok() {
            "succeeded"
        } else {
            "failed"
        })?;
    }
    result
}

fn dispatch(
    host: &Host<'_>,
    action: Action,
    confirm: impl FnOnce(&str) -> Result<bool>,
) -> Result<()> {
    let config = host.checked_config(matches!(action, Action::Status))?;
    if host.user && config.manager == units::Manager::OpenRc && matches!(action, Action::Status) {
        cron::check()?;
    }
    units::check(&config.files, matches!(action, Action::Remove))?;
    if matches!(action, Action::Remove) {
        return host.remove(&config, confirm);
    }
    if let Action::Trust {
        from,
        trusted_roster,
    } = action
    {
        return host.trust(&config, &from, trusted_roster.as_deref());
    }
    if matches!(action, Action::Forget) {
        return host.forget();
    }
    host.apply(&config, action)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::progress::Silent;

    fn host(name: &str) -> Host<'static> {
        let root =
            std::env::temp_dir().join(format!("safix-host-lock-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        mkdir(&root).unwrap();
        Host {
            root,
            user: true,
            progress: &Silent,
        }
    }

    #[test]
    fn a_command_waits_for_the_installation_in_progress() {
        let host = host("wait");
        let held = host.lock(false, Duration::ZERO).unwrap();
        std::thread::scope(|scope| {
            scope.spawn(move || {
                std::thread::sleep(Duration::from_millis(300));
                drop(held);
            });
            host.lock(false, Duration::from_secs(30)).unwrap();
        });
        fs::remove_dir_all(&host.root).unwrap();
    }

    #[test]
    fn a_command_gives_up_on_an_operation_that_does_not_end() {
        let host = host("stuck");
        let _held = host.lock(false, Duration::ZERO).unwrap();
        let refused = host.lock(false, Duration::from_millis(250)).unwrap_err();
        assert!(refused.to_string().contains("another safix host command"));
        fs::remove_dir_all(&host.root).unwrap();
    }

    #[test]
    fn a_lock_on_a_removed_installation_is_not_taken_for_the_new_one() {
        let host = host("removed");
        let held = host.lock(false, Duration::ZERO).unwrap();
        std::thread::scope(|scope| {
            let root = host.root.clone();
            scope.spawn(move || {
                std::thread::sleep(Duration::from_millis(200));
                fs::remove_dir_all(&root).unwrap();
                drop(held);
            });
            let refused = host.lock(false, Duration::from_secs(30)).unwrap_err();
            assert!(refused.to_string().contains("safix host setup"));
        });
        let lock = host.lock(true, Duration::ZERO).unwrap();
        assert_eq!(
            lock.metadata().unwrap().ino(),
            fs::metadata(&host.root).unwrap().ino()
        );
        fs::remove_dir_all(&host.root).unwrap();
    }
}
