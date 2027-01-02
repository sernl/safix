//! The installer: one manifest in, one generation of a secret store out.
//!
//! This is the half of safix that runs on the host being activated rather than
//! at an operator's terminal. Nobody types `safix install`; a NixOS activation
//! script or a home-manager activation entry does, against a manifest the nix
//! half built in the store. A signed build also supplies a verification
//! plan, which is not part of the manifest that reaches the host.
//!
//! # The schema is here, and only here
//!
//! [`Manifest`] is the single definition of the shape both scopes' modules
//! emit. It denies unknown fields and carries a [`MANIFEST_VERSION`], because
//! the decoder this replaces ignored what it did not understand: a schema
//! change then becomes a wrong installation rather than a message, and a
//! version field is what turns it back into a message.
//!
//! # The sequence
//!
//! Validate paths and ownership, prepare the runtime filesystem and identities,
//! then decrypt and render into a private generation. Prepare reversible
//! external links before committing the generation symlink. Prune old
//! generations, then propagate changed values through checked service hooks.
//! A dry run removes its private staging and changes neither live links nor
//! services. Early-user and normal outputs use separate manifests and stores.
//!
//! # Values
//!
//! Upstream age or SOPS writes plaintext into zeroizing buffers. Structured
//! key extraction decodes the byte envelope; whole-document reads preserve
//! the decrypted bytes. Templates substitute those bytes only at runtime.
//! No value reaches an argument vector or an environment variable.
//!
//! # Privilege without `unsafe`
//!
//! `mount(2)` is the one syscall here the standard library does not expose,
//! and it is reached through `rustix`'s safe wrapper; whether a store is
//! already mounted is read from `/proc/self/mountinfo` as text. The workspace
//! forbids unsafe code with no per-module exception, and a new syscall is
//! exactly the occasion on which such a rule acquires its first one.
//!
//! # darwin
//!
//! The system store is a tmpfs there, mounted by the platform's own
//! `mount_tmpfs` and recognised by `statfs`, which names a tmpfs by type and
//! the path it is mounted on. Unlike linux's `noswap`, nothing keeps its pages
//! out of the platform's swap files, which macOS encrypts; that difference is
//! the documented weaker guarantee of the darwin store, not an omission here.
//! Names are resolved in the local directory node, hooks go to launchd, and a
//! reload hook is refused, launchd having no reload verb. Every platform tool
//! is named by an absolute path on the sealed system volume, which is as fixed
//! as a store path and is not something nixpkgs ships.

mod report;
pub use report::Target as ReportTarget;
pub(crate) use report::{
    attempt, invalidate_live, live, managed_attempt, managed_status, mark_live,
};
mod retirement;
pub(crate) use retirement::Stamp;
pub use retirement::retire;
mod verify;

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{DirBuilder, File, OpenOptions, Permissions};
use std::io;
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _, PermissionsExt as _, symlink};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use rustix::fs::{Gid, Uid};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::ciphertext::{self, Format, Identities, Source};
use crate::error::{Error, Result};
use crate::key_format::{self, KeyEncoding, KeyType};
use crate::progress::{Progress, log};
use crate::secret::Secret;

/// The manifest schema version this binary reads.
pub const MANIFEST_VERSION: u32 = 1;

/// The environment variable naming the `ssh-to-age` binary, overriding the
/// default.
///
/// The same shape `SAFIX_SOPS` and `SAFIX_AGE_KEYGEN` have, and here it is what
/// lets a check assert that an ssh key was converted at all: the conversion is
/// a subprocess precisely so that no age implementation is linked into this
/// crate, and a subprocess nothing can redirect is a subprocess no hermetic
/// check can observe.
pub const SSH_TO_AGE_VARIABLE: &str = "SAFIX_SSH_TO_AGE";

/// The environment variable an activation sets to say which activation it is.
///
/// Read here rather than translated by the activation script, so that the
/// module's `supportsDryActivation` claim is true of the program.
pub const ACTIVATION_VARIABLE: &str = "NIXOS_ACTION";

/// The value of [`ACTIVATION_VARIABLE`] that means "perform everything but the
/// change".
pub const DRY_ACTIVATION: &str = "dry-activate";

/// The environment variable that selects `systemctl` over the activation
/// lists.
///
/// The unit sets it and the activation script does not, which is the whole
/// mechanism by which the two registration paths propagate a restart
/// differently.
pub const RESTART_VIA_SYSTEMCTL: &str = "SOPS_RESTART_UNITS_VIA_SYSTEMCTL";

/// Where an activation script expects to find the units to restart.
#[cfg(not(target_os = "macos"))]
const RESTART_LIST: &str = "/run/nixos/activation-restart-list";

/// Where an activation script expects to find the units to reload.
#[cfg(not(target_os = "macos"))]
const RELOAD_LIST: &str = "/run/nixos/activation-reload-list";

/// The mode every directory of the store is made at.
///
/// `0751`: traversable by anyone who already knows the name of the file they
/// are allowed to read, and listable by nobody but root.
const DIRECTORY_MODE: u32 = 0o751;

/// The mode the assembled identity file is made at.
const IDENTITY_MODE: u32 = 0o600;

/// The group the store's directories belong to where the host has one.
const KEYS_GROUP: &str = "keys";

/// Where darwin's own tools live: the sealed system volume, which no
/// activation and no `PATH` can change.
#[cfg(target_os = "macos")]
const DSCL: &str = "/usr/bin/dscl";

/// darwin's tmpfs mount program, present since macOS 11.
#[cfg(target_os = "macos")]
const MOUNT_TMPFS: &str = "/sbin/mount_tmpfs";

/// darwin's service manager client.
#[cfg(target_os = "macos")]
const LAUNCHCTL: &str = "/bin/launchctl";

/// The filesystem type darwin's `statfs` reports for a tmpfs.
#[cfg(any(target_os = "macos", test))]
const DARWIN_STORE_FILESYSTEM: &[u8] = b"tmpfs";

/// darwin's `MNT_IGNORE_OWNERSHIP` (`sys/mount.h`): a filesystem mounted
/// with it presents every file as owned by whoever looks, which on a store of
/// per-owner secrets is every secret readable by every user.
#[cfg(any(target_os = "macos", test))]
const DARWIN_IGNORE_OWNERSHIP: u32 = 0x0020_0000;

/// The darwin store's size ceiling. A tmpfs takes memory as it is written,
/// so this bounds a runaway rather than reserving anything.
#[cfg(target_os = "macos")]
const DARWIN_STORE_CEILING: &str = "128m";

/// The directory under a store's mount point that holds the copies whose
/// entries name no path of their own. Not a number, so pruning never takes it
/// for a generation.
pub const COPY_DIRECTORY: &str = "copy";

/// The record, under a store's mount point, of every copy the last
/// installation placed, which is what lets the next one replace or remove a
/// copy and refuse to replace anything else.
const COPY_RECORD: &str = "copies.json";

/// When an entry is installed, relative to the host's boot and activation.
///
/// Every phase but [`Phase::Services`] runs before the accounts a service
/// runs as can be relied on, so its entries are root-owned with owner-only
/// permission bits, and each phase has its own manifest and its own store.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum Phase {
    /// After users exist, before services start: the normal store.
    #[default]
    Services,
    /// Before user creation, for what creating users reads.
    Users,
    /// During activation, before any other activation step that depends on it.
    Activation,
    /// In the initrd, before the root filesystem is mounted, and removed
    /// before the initrd hands over to it.
    Initrd,
    /// Immediately before the boot loader is installed, for what the boot
    /// loader's installation reads, and removed once it has run.
    Bootloader,
}

impl Phase {
    /// Whether this phase's entries must be root-owned with owner-only
    /// permission bits.
    #[must_use]
    pub const fn root_only(self) -> bool {
        !matches!(self, Self::Services)
    }
}

/// How an installed value reaches its declared path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
#[non_exhaustive]
pub enum Delivery {
    /// The declared path is a symbolic link into the current generation.
    #[default]
    Link,
    /// The declared path is a regular file holding the value, replaced by a
    /// rename on every installation and removed by the first installation
    /// whose manifest no longer names it.
    Copy,
}

/// The two account databases an owner or a group name is resolved in.
#[derive(Debug, Clone, Copy)]
enum Accounts {
    /// Users, for an owner.
    Users,
    /// Groups, for a group.
    Groups,
}

impl Accounts {
    /// The colon-separated file holding the database on linux.
    #[cfg(not(target_os = "macos"))]
    const fn file(self) -> &'static str {
        match self {
            Self::Users => "/etc/passwd",
            Self::Groups => "/etc/group",
        }
    }

    /// The directory-service record path prefix and the attribute holding
    /// the identifier, on darwin.
    #[cfg(any(target_os = "macos", test))]
    const fn record(self) -> (&'static str, &'static str) {
        match self {
            Self::Users => ("/Users", "UniqueID"),
            Self::Groups => ("/Groups", "PrimaryGroupID"),
        }
    }
}

/// One entry of the resolved set, as the manifest carries it.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ManifestSecret {
    /// The entry's name, which is also its file name inside the store.
    pub name: String,
    /// The `/`-nested key holding the value inside the document.
    pub key: String,
    /// Where the entry is readable from, which is inside the store unless the
    /// declaration moved it.
    pub path: String,
    /// The user the file belongs to, or `null` for [`ManifestSecret::uid`].
    pub owner: Option<String>,
    /// The group the file belongs to, or `null` for [`ManifestSecret::gid`].
    pub group: Option<String>,
    /// The numeric owner, used when no name is given.
    pub uid: u32,
    /// The numeric group, used when no name is given.
    pub gid: u32,
    /// The encrypted document the value is read from.
    pub sops_file: PathBuf,
    /// The document's format.
    pub format: Format,
    /// The file's mode, as an octal string.
    pub mode: String,
    /// Units to restart when this entry is new or has changed.
    pub restart_units: Vec<String>,
    /// Units to reload when this entry is new or has changed.
    pub reload_units: Vec<String>,
    /// The phase the entry is installed in; every phase but services has a
    /// store of its own and a manifest of its own.
    #[serde(default)]
    pub needed_for: Phase,
    /// Whether the declared path is a link into the generation or a copy.
    #[serde(default)]
    pub delivery: Delivery,
    /// The certificate or key the decrypted value is installed as, or absent
    /// where the value itself is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conversion: Option<ManifestConversion>,
}

/// The certificate or key an entry's value is converted to in memory, after
/// it is decrypted and before the generation is written.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ManifestConversion {
    /// What is installed.
    #[serde(rename = "type")]
    pub kind: KeyType,
    /// How it is written.
    pub format: KeyEncoding,
}

/// Public template text and the deployment contract of its rendered output.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ManifestTemplate {
    /// The output's name inside the generation.
    pub name: String,
    /// Public text containing `<safix:NAME>` placeholders.
    pub content: String,
    /// Installed path of the rendered file.
    pub path: String,
    /// Owner name, or null for the numeric owner.
    pub owner: Option<String>,
    /// Group name, or null for the numeric group.
    pub group: Option<String>,
    /// Numeric owner.
    pub uid: u32,
    /// Numeric group.
    pub gid: u32,
    /// Permission bits in octal.
    pub mode: String,
    /// Units restarted after a changed output is published.
    pub restart_units: Vec<String>,
    /// Units reloaded after a changed output is published.
    pub reload_units: Vec<String>,
    /// Whether the declared path is a link into the generation or a copy.
    #[serde(default)]
    pub delivery: Delivery,
}

impl ManifestTemplate {
    fn into_parts(self) -> (ManifestSecret, String) {
        let output = ManifestSecret {
            name: self.name,
            path: self.path,
            owner: self.owner,
            group: self.group,
            uid: self.uid,
            gid: self.gid,
            mode: self.mode,
            restart_units: self.restart_units,
            reload_units: self.reload_units,
            // Rendering supplies the value; this deployment record is never decrypted.
            key: String::new(),
            sops_file: PathBuf::new(),
            format: Format::Binary,
            needed_for: Phase::Services,
            delivery: self.delivery,
            conversion: None,
        };
        (output, self.content)
    }
}

/// What the installer says while it works.
#[derive(Debug, Clone, Copy, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ManifestLogging {
    /// Report each identity imported.
    pub key_import: bool,
    /// Report each entry that is new or has changed.
    pub secret_changes: bool,
}

/// The whole input of one installation.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Manifest {
    /// The schema version, which this binary refuses when it is not
    /// [`MANIFEST_VERSION`].
    pub version: u32,
    /// The resolved set.
    pub secrets: Vec<ManifestSecret>,
    /// Public templates expanded only in private runtime memory.
    #[serde(default)]
    pub templates: Vec<ManifestTemplate>,
    /// Explicit `GnuPG` identity directory, outside the Nix store.
    #[serde(default)]
    pub gnupg_home: Option<PathBuf>,
    /// The directory the generations are made under.
    pub secrets_mount_point: String,
    /// The symlink that names the current generation.
    pub symlink_path: String,
    /// How many generations survive a run. Zero retains all.
    pub keep_generations: usize,
    /// The age identity file, appended to the assembled identity.
    pub age_key_file: Option<String>,
    /// The ssh private keys converted into the assembled identity.
    pub age_ssh_key_paths: Vec<String>,
    /// A program and its arguments whose standard output is an ssh private
    /// key, converted into the assembled identity without touching a disk.
    #[serde(default)]
    pub age_ssh_key_command: Option<Vec<String>>,
    /// Mount a tmpfs rather than a ramfs.
    pub use_tmpfs: bool,
    /// A user-scope install: no mount or chown, user-manager hooks, and
    /// `%r` expanded against the platform's runtime directory.
    pub user_mode: bool,
    /// What to report.
    pub logging: ManifestLogging,
    /// A hash over the documents this manifest names, or `null` when the
    /// consumer turned validation off.
    ///
    /// Read by nobody here, and deliberately so: it exists to make the
    /// manifest derivation a function of the ciphertext, so that editing a
    /// document rebuilds the manifest. Deserializing it is what keeps
    /// `deny_unknown_fields` from refusing the field that carries that
    /// property.
    pub manifest_input_hash: Option<String>,
    /// The machine this manifest is for, where its declaration is still
    /// pending; its presence is what makes an installation refuse.
    ///
    /// Absent from every other manifest, so an installer that predates it
    /// refuses the field by name instead of installing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_machine: Option<String>,
    /// Module installations only, excluded from standalone bundle manifests.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub report: Option<ReportTarget>,
}

impl Manifest {
    /// Refuse a manifest whose schema version this binary does not know.
    ///
    /// # Errors
    ///
    /// [`Error::ManifestVersionUnknown`], naming both numbers.
    pub const fn validate_version(&self) -> Result<()> {
        if self.version == MANIFEST_VERSION {
            Ok(())
        } else {
            Err(Error::ManifestVersionUnknown {
                found: self.version,
                supported: MANIFEST_VERSION,
            })
        }
    }
}

/// How much of the manifest is checked before anything is done with it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CheckMode {
    /// Install: validate as far as each step needs and perform them.
    #[default]
    Off,
    /// Validate the schema, the version, every mode and every owner and group,
    /// and stop. Opens no document at all.
    Manifest,
    /// Everything [`CheckMode::Manifest`] does, and additionally open each
    /// distinct document and verify that every declared key is in it.
    ///
    /// Still decrypts nothing: the check reads the document's cleartext
    /// structure, since sops enciphers leaf values and leaves mapping keys in
    /// the clear. That is what makes this the mode the manifest derivation's
    /// own check phase runs in, inside a build sandbox holding no identity.
    Document,
    /// Check the build's signed inventory and, for an installation, do
    /// everything [`CheckMode::Document`] does on the same document bytes.
    Signed,
}

impl CheckMode {
    /// The mode this word selects, if it selects one.
    #[must_use]
    pub fn parse(word: &str) -> Option<Self> {
        match word {
            "off" => Some(Self::Off),
            "manifest" => Some(Self::Manifest),
            "document" => Some(Self::Document),
            "signed" => Some(Self::Signed),
            _ => None,
        }
    }
}

/// How one installation is run.
#[derive(Debug, Clone, Copy, Default)]
pub struct Options {
    /// How much to check before doing anything.
    pub check_mode: CheckMode,
    /// Skip every user, group and `keys`-group lookup and force ownership to
    /// `0`.
    pub ignore_passwd: bool,
    /// Perform every step except the atomic symlink swap.
    pub dry_run: bool,
    /// Record this publication for removal by the owning module.
    pub managed: bool,
}

/// Whether the environment says this is a dry activation.
///
/// The program reads it rather than the activation script translating it,
/// which is what makes the module's `supportsDryActivation` a claim about the
/// program.
#[must_use]
pub fn dry_activation_requested() -> bool {
    std::env::var_os(ACTIVATION_VARIABLE).is_some_and(|action| action == DRY_ACTIVATION)
}

/// Read and parse one manifest.
///
/// # Errors
///
/// [`Error::ManifestUnreadable`] when the file cannot be read and
/// [`Error::ManifestUnparsable`] when it is not this schema.
pub fn load(path: &Path) -> Result<Manifest> {
    let text = std::fs::read_to_string(path).map_err(|cause| Error::ManifestUnreadable {
        path: path.display().to_string(),
        cause,
    })?;
    serde_json::from_str(&text).map_err(|cause| {
        version_error(text.as_bytes()).unwrap_or_else(|| Error::ManifestUnparsable {
            path: path.display().to_string(),
            cause: cause.to_string(),
        })
    })
}

pub(crate) fn version_error(bytes: &[u8]) -> Option<Error> {
    let found = crate::records::version(bytes)?;
    (found != MANIFEST_VERSION).then_some(Error::ManifestVersionUnknown {
        found,
        supported: MANIFEST_VERSION,
    })
}

/// What validation resolved for one entry, once, so that no later step repeats
/// a lookup or a parse that could have failed.
#[derive(Debug, Clone, Copy)]
struct Resolved {
    /// The file's mode.
    mode: u32,
    /// The owning user.
    uid: u32,
    /// The owning group.
    gid: u32,
}

/// Install one manifest.
///
/// # Errors
///
/// [`Error::MachinePending`] for a machine declared before its recipient is
/// known, before anything is changed, and every other refusal this module
/// raises: a manifest that does not read or parse, a version it does not know,
/// a mode, owner, group or key it cannot resolve, an identity file it cannot
/// read, a document that does not decrypt, a mount it cannot make, and any
/// filesystem step that fails.
pub fn run(manifest_path: &Path, options: &Options, progress: &dyn Progress) -> Result<()> {
    if options.check_mode == CheckMode::Signed && manifest_path == Path::new("-") {
        return verify::check(&BTreeMap::new());
    }
    let manifest = load(manifest_path)?;
    manifest.validate_version()?;
    if manifest
        .report
        .as_ref()
        .is_some_and(|r| r.updates.is_some())
    {
        if options.check_mode == CheckMode::Off && !options.dry_run {
            return crate::host::managed::activate(manifest_path, manifest, *options, progress);
        }
        crate::host::managed::validate(&manifest)?;
    }
    match &manifest.pending_machine {
        Some(machine) if options.check_mode == CheckMode::Off => Err(crate::pending::refuse(
            &manifest,
            machine,
            &ssh_to_age_binary(),
            progress,
        )),
        _ => {
            let mut manifest = manifest;
            if manifest.user_mode && options.check_mode == CheckMode::Off {
                expand_user_paths(&mut manifest, &runtime_directory()?);
            }
            if manifest.report.is_some() && options.check_mode == CheckMode::Off && !options.dry_run
            {
                return report::attempt(manifest.user_mode, || {
                    install(manifest, *options, progress, None, propagate)
                });
            }
            install(manifest, *options, progress, None, propagate)
        }
    }
}

/// [`run`], over a manifest of a known version for an enrolled machine, or for
/// any machine in a check mode.
pub(crate) fn install(
    mut manifest: Manifest,
    options: Options,
    progress: &dyn Progress,
    label_store: Option<fn(&Path, bool) -> Result<()>>,
    hooks: impl FnOnce(&BTreeSet<String>, &BTreeSet<String>, bool) -> Result<()>,
) -> Result<()> {
    let mut report = report::prepare(&manifest, options)?;
    let templates: Vec<_> = std::mem::take(&mut manifest.templates)
        .into_iter()
        .map(ManifestTemplate::into_parts)
        .collect();
    let entries = || {
        manifest
            .secrets
            .iter()
            .chain(templates.iter().map(|(entry, _)| entry))
    };
    validate_layout(&manifest, entries())?;
    validate_template_references(&manifest, &templates)?;
    #[cfg(target_os = "macos")]
    refuse_reload_hooks(entries())?;
    let mut resolved = validate(&manifest, options.ignore_passwd)?;
    resolved.extend(validate_entries(
        templates.iter().map(|(entry, _)| entry),
        options.ignore_passwd,
    )?);
    if matches!(options.check_mode, CheckMode::Document | CheckMode::Signed) {
        check_documents(&manifest, options.check_mode)?;
    }
    if options.check_mode != CheckMode::Off {
        return Ok(());
    }

    let keys_gid = keys_group(options.ignore_passwd);
    let mount_point = PathBuf::from(&manifest.secrets_mount_point);
    let symlink_path = PathBuf::from(&manifest.symlink_path);
    refuse_occupied_store(&symlink_path)?;
    mount_store(&manifest, &mount_point, keys_gid, progress)?;
    if let Some(label) = label_store {
        label(&mount_point, false)?;
    }
    let placed = CopyRecord::read(&mount_point)?;
    refuse_copy_destinations(&manifest, entries(), &mount_point, &placed)?;
    let identity = assemble_identity(&manifest, &mount_point, progress)?;
    let values = decrypt_values(&manifest, &templates, &identity)?;

    let generation = next_generation(&symlink_path)?;
    let directory = mount_point.join(generation.to_string());
    if directory.exists() {
        std::fs::remove_dir_all(&directory).map_err(|cause| unwritable(&directory, cause))?;
    }
    let mut pending = PendingGeneration {
        path: &directory,
        published: false,
    };
    let changed = write_generation(
        &manifest,
        &directory,
        entries().zip(&resolved),
        &values,
        keys_gid,
        progress,
    )?;
    if let Some(label) = label_store {
        label(&directory, true)?;
    }
    if options.dry_run {
        return Ok(());
    }
    let (restart, reload) = units_of(&changed, symlink_path.exists());
    let copies = record_copies(&manifest, entries(), &mount_point, keys_gid, &placed)?;
    publish_generation(
        &directory,
        &symlink_path,
        entries().zip(&resolved),
        &placed,
        !manifest.user_mode,
        || {
            if options.managed {
                retirement::record(&manifest, &directory, entries())?;
            }
            report::record(&manifest, report.take(), &restart, &reload)
        },
    )?;
    pending.published = true;
    prune(
        &mount_point,
        manifest.keep_generations,
        &symlink_path,
        generation,
    )?;
    let destinations: BTreeSet<&str> = entries().map(|entry| entry.path.as_str()).collect();
    let retired = if placed.paths.is_subset(&copies) {
        Ok(())
    } else {
        let result = retire_copies(&placed, &copies, &destinations);
        if options.managed {
            retirement::record(&manifest, &directory, entries())?;
        }
        result
    };
    if manifest.report.is_some() {
        report::finish(&manifest, &restart, &reload)?;
    } else {
        hooks(&restart, &reload, manifest.user_mode)?;
    }
    retired
}

fn write_generation<'a>(
    manifest: &Manifest,
    directory: &Path,
    entries: impl Iterator<Item = (&'a ManifestSecret, &'a Resolved)>,
    values: &BTreeMap<&str, Secret>,
    keys_gid: u32,
    progress: &dyn Progress,
) -> Result<Vec<&'a ManifestSecret>> {
    make_directory(directory, 0o700)?;
    if !manifest.user_mode {
        own(directory, 0, keys_gid)?;
    }
    let symlink_path = Path::new(&manifest.symlink_path);
    let mut changed = Vec::new();
    for (entry, resolved) in entries {
        let value = values
            .get(entry.name.as_str())
            .ok_or_else(|| missing_key(entry))?;
        let destination = directory.join(&entry.name);
        if let Some(parent) = destination.parent().filter(|parent| *parent != directory) {
            make_directory(parent, DIRECTORY_MODE)?;
            if !manifest.user_mode {
                own(parent, 0, keys_gid)?;
            }
        }
        write_entry(&destination, value, resolved.mode)?;
        if !manifest.user_mode {
            own(&destination, resolved.uid, resolved.gid)?;
        }
        if differs(&symlink_path.join(&entry.name), value) {
            changed.push(entry);
            if manifest.logging.secret_changes {
                log(progress, &format!("safix: {} changed", entry.name));
            }
        }
    }
    Ok(changed)
}

/// Every entry's value and every rendered template, by name.
fn decrypt_values<'a>(
    manifest: &'a Manifest,
    templates: &'a [(ManifestSecret, String)],
    identity: &Path,
) -> Result<BTreeMap<&'a str, Secret>> {
    let documents = decrypt_documents(manifest, Some(identity))?;
    let mut values = BTreeMap::new();
    for entry in &manifest.secrets {
        let document = documents
            .get(&(entry.sops_file.clone(), entry.format, entry.key.is_empty()))
            .ok_or_else(|| missing_key(entry))?;
        let stored = extract_key(document, entry)?;
        let value = match entry.conversion {
            Some(conversion) => {
                key_format::convert(&entry.name, conversion.kind, conversion.format, &stored)?
                    .value()?
            }
            None => stored,
        };
        values.insert(entry.name.as_str(), value);
    }
    drop(documents);
    for (entry, content) in templates {
        let value = render_template(content, &values)?;
        values.insert(entry.name.as_str(), value);
    }
    Ok(values)
}

/// The paths this installation copies to, with their directories made and
/// the record widened to hold them before any is written, so a run stopped
/// part way leaves no copy the record does not name.
fn record_copies<'a>(
    manifest: &Manifest,
    entries: impl Iterator<Item = &'a ManifestSecret> + Clone,
    mount_point: &Path,
    keys_gid: u32,
    placed: &CopyRecord,
) -> Result<BTreeSet<String>> {
    let copies: BTreeSet<String> = entries
        .clone()
        .filter(|entry| entry.delivery == Delivery::Copy)
        .map(|entry| entry.path.clone())
        .collect();
    prepare_copy_directories(
        mount_point,
        entries,
        (!manifest.user_mode).then_some(keys_gid),
    )?;
    placed.write(&placed.paths.union(&copies).cloned().collect())?;
    Ok(copies)
}

fn publish_generation<'a>(
    directory: &Path,
    symlink_path: &Path,
    outputs: impl Iterator<Item = (&'a ManifestSecret, &'a Resolved)>,
    placed: &CopyRecord,
    ownership: bool,
    record: impl FnOnce() -> Result<()>,
) -> Result<()> {
    let mut links = Vec::new();
    let mut root_ordinal = 0;
    for (ordinal, (entry, resolved)) in outputs.enumerate() {
        root_ordinal = ordinal
            .checked_add(1)
            .ok_or_else(|| layout_error("too many installation outputs"))?;
        let declared = Path::new(&entry.path);
        let inside = symlink_path.join(&entry.name);
        let candidate = match entry.delivery {
            Delivery::Link if declared == inside => continue,
            Delivery::Link => Candidate::Link(&inside),
            Delivery::Copy => Candidate::Copy {
                source: directory.join(&entry.name),
                resolved: *resolved,
                ownership,
            },
        };
        if let Some(link) = PreparedLink::prepare(candidate, declared, ordinal, placed)? {
            links.push(link);
        }
    }
    let mut current = PreparedLink::prepare(
        Candidate::Link(directory),
        symlink_path,
        root_ordinal,
        &CopyRecord::default(),
    )?;
    for link in &mut links {
        link.publish()?;
    }
    std::fs::set_permissions(directory, Permissions::from_mode(DIRECTORY_MODE))
        .map_err(|cause| unwritable(directory, cause))?;
    if let Some(current) = &mut current {
        current.publish()?;
    }
    record()?;
    if let Some(current) = &mut current {
        current.committed = true;
    }
    for link in &mut links {
        link.committed = true;
    }
    Ok(())
}

/// The copies the last installation into one store placed, read from and
/// written to [`COPY_RECORD`] under its mount point.
#[derive(Debug, Default)]
struct CopyRecord {
    /// The record's own path; empty for the record of no store.
    path: PathBuf,
    /// Every copy's declared path.
    paths: BTreeSet<String>,
}

impl CopyRecord {
    /// The record a store holds, or an empty one where it holds none.
    fn read(mount_point: &Path) -> Result<Self> {
        let path = mount_point.join(COPY_RECORD);
        let paths = match std::fs::read(&path) {
            Ok(bytes) => {
                serde_json::from_slice(&bytes).map_err(|cause| Error::DocumentOperation {
                    operation: "read the record of placed copies",
                    path: path.display().to_string(),
                    cause: format!("{cause}; if a newer release wrote it, upgrade safix"),
                })?
            }
            Err(cause) if cause.kind() == io::ErrorKind::NotFound => BTreeSet::new(),
            Err(cause) => {
                return Err(Error::FileUnreadable {
                    path: path.display().to_string(),
                    cause,
                });
            }
        };
        Ok(Self { path, paths })
    }

    /// Whether the last installation placed a copy at this path.
    fn placed(&self, destination: &Path) -> bool {
        destination
            .to_str()
            .is_some_and(|destination| self.paths.contains(destination))
    }

    /// Replace the record with these paths, by a rename, so a reader finds
    /// the old record or the new one and never half of either.
    fn write(&self, paths: &BTreeSet<String>) -> Result<()> {
        let staged = self.path.with_extension("json.new");
        let bytes = serde_json::to_vec(paths).map_err(|cause| Error::DocumentOperation {
            operation: "write the record of placed copies",
            path: self.path.display().to_string(),
            cause: cause.to_string(),
        })?;
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(IDENTITY_MODE)
            .open(&staged)
            .map_err(|cause| unwritable(&staged, cause))?;
        io::Write::write_all(&mut file, &bytes)
            .and_then(|()| file.sync_all())
            .map_err(|cause| unwritable(&staged, cause))?;
        std::fs::rename(&staged, &self.path).map_err(|cause| unwritable(&self.path, cause))
    }
}

/// The directories under [`COPY_DIRECTORY`] that copies without a path of
/// their own land in, made like the generation's own directories.
fn prepare_copy_directories<'a>(
    mount_point: &Path,
    entries: impl Iterator<Item = &'a ManifestSecret>,
    keys_gid: Option<u32>,
) -> Result<()> {
    let root = mount_point.join(COPY_DIRECTORY);
    for entry in entries.filter(|entry| entry.delivery == Delivery::Copy) {
        let destination = Path::new(&entry.path);
        let Ok(relative) = destination.strip_prefix(&root) else {
            continue;
        };
        let mut directory = root.clone();
        let parents = relative.parent().into_iter().flat_map(Path::components);
        for part in std::iter::once(None).chain(parents.map(Some)) {
            if let Some(part) = part {
                directory.push(part);
            }
            make_directory(&directory, DIRECTORY_MODE)?;
            if let Some(gid) = keys_gid {
                own(&directory, 0, gid)?;
            }
        }
    }
    Ok(())
}

/// Refuse, before anything is decrypted, a copy this installation could not
/// place without weakening where a value lives or replacing something it did
/// not put there.
///
/// A copy under the store's own mount point is on the store by construction.
/// Anywhere else its directory must be on a filesystem that keeps a value at
/// least as well as the store does: see [`copy_filesystem_refusal`].
fn refuse_copy_destinations<'a>(
    manifest: &Manifest,
    entries: impl Iterator<Item = &'a ManifestSecret>,
    mount_point: &Path,
    placed: &CopyRecord,
) -> Result<()> {
    for entry in entries.filter(|entry| entry.delivery == Delivery::Copy) {
        let destination = Path::new(&entry.path);
        if destination.starts_with(mount_point) {
            continue;
        }
        match std::fs::symlink_metadata(destination) {
            Ok(found) if found.is_symlink() => {}
            Ok(found) if found.is_file() && placed.placed(destination) => {}
            Ok(_) => return Err(non_symlink_destination(destination)),
            Err(cause) if cause.kind() == io::ErrorKind::NotFound => {}
            Err(cause) => return Err(unwritable(destination, cause)),
        }
        let directory = destination
            .parent()
            .ok_or_else(|| layout_error("installation path has no parent"))?;
        let existing = directory
            .ancestors()
            .find(|ancestor| ancestor.exists())
            .ok_or_else(|| layout_error("installation path has no existing ancestor"))?;
        if let Some(filesystem) =
            copy_filesystem_refusal(manifest.user_mode, existing, mount_point)?
        {
            return Err(Error::InstallCopyDestinationUnsafe {
                name: entry.name.clone(),
                path: entry.path.clone(),
                filesystem,
            });
        }
    }
    Ok(())
}

/// What is wrong with the filesystem holding `directory` as a place for a
/// copy, or `None` where nothing is.
///
/// At system scope a copy is held to the store's own bar: ramfs, or tmpfs
/// with `noswap`, so that no value is written to a disk filesystem or paged
/// out to swap whether or not `useTmpfs` is on. Neither filesystem keeps a
/// page out of a hibernation image, which holds all of memory. At user scope
/// the store is the session's runtime directory, a tmpfs without the swap
/// guarantee, so a copy may be on any tmpfs or ramfs.
#[cfg(target_os = "linux")]
fn copy_filesystem_refusal(
    user_mode: bool,
    directory: &Path,
    _mount_point: &Path,
) -> Result<Option<String>> {
    let canonical =
        std::fs::canonicalize(directory).map_err(|cause| unwritable(directory, cause))?;
    let mountinfo = read_mountinfo()?;
    Ok(match mount_entry_containing(&mountinfo, &canonical) {
        Some(entry) if copy_filesystem_acceptable(user_mode, &entry) => None,
        Some(entry) if entry.filesystem == "tmpfs" => Some("tmpfs without noswap".to_owned()),
        Some(entry) => Some(entry.filesystem.to_owned()),
        None => Some("a filesystem the mount table does not list".to_owned()),
    })
}

/// On darwin a system-scope copy must be on a tmpfs that honours ownership,
/// as the store is; a user-scope store is wherever the platform's per-user
/// temporary directory is, so a copy must be on the filesystem that holds it.
#[cfg(target_os = "macos")]
fn copy_filesystem_refusal(
    user_mode: bool,
    directory: &Path,
    mount_point: &Path,
) -> Result<Option<String>> {
    use std::os::unix::fs::MetadataExt as _;

    if user_mode {
        let device = |path: &Path| {
            std::fs::metadata(path)
                .map(|found| found.dev())
                .map_err(|cause| Error::FileUnreadable {
                    path: path.display().to_string(),
                    cause,
                })
        };
        return Ok((device(directory)? != device(mount_point)?)
            .then(|| "a filesystem other than the store's".to_owned()));
    }
    let answer = rustix::fs::statfs(directory).map_err(|cause| Error::FileUnreadable {
        path: directory.display().to_string(),
        cause: io::Error::from(cause),
    })?;
    let filesystem: Vec<u8> = c_bytes(&answer.f_fstypename).collect();
    Ok((filesystem.as_slice() != DARWIN_STORE_FILESYSTEM
        || answer.f_flags & DARWIN_IGNORE_OWNERSHIP != 0)
        .then(|| String::from_utf8_lossy(&filesystem).into_owned()))
}

/// The platforms with no store refuse every copy outside one.
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn copy_filesystem_refusal(
    _user_mode: bool,
    _directory: &Path,
    _mount_point: &Path,
) -> Result<Option<String>> {
    Ok(Some(
        "a filesystem this platform cannot classify".to_owned(),
    ))
}

/// Whether a mount may hold a copy: the store's own test at system scope,
/// and any memory filesystem at user scope.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn copy_filesystem_acceptable(user_mode: bool, entry: &MountEntry<'_>) -> bool {
    store_already_mounted(true, Some(entry)) || (user_mode && entry.filesystem == "tmpfs")
}

/// The mount a path is on: the deepest mount point that is the path or one
/// of its ancestors, and of several stacked there, the last made.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn mount_entry_containing<'table>(
    mountinfo: &'table str,
    path: &Path,
) -> Option<MountEntry<'table>> {
    use std::os::unix::ffi::OsStrExt as _;

    let mut deepest: Option<(usize, MountEntry<'table>)> = None;
    for entry in mountinfo.lines().filter_map(parse_mount_entry) {
        let point: Vec<u8> = unescape_octal(entry.mount_point).collect();
        let point = Path::new(std::ffi::OsStr::from_bytes(&point));
        if !path.starts_with(point) {
            continue;
        }
        let depth = point.components().count();
        if deepest.is_none_or(|(previous, _)| depth >= previous) {
            deepest = Some((depth, entry));
        }
    }
    deepest.map(|(_, entry)| entry)
}

pub(crate) fn erase_copies(mount_point: &Path) -> Result<()> {
    let record = CopyRecord::read(mount_point)?;
    retire_copies(&record, &BTreeSet::new(), &BTreeSet::new())
}

/// Remove every copy the last installation placed that this one did not,
/// after the new generation is published, then record what is left.
///
/// A path some entry of this installation now links instead was already
/// replaced by its link. Anything at a retired path that is no longer a
/// regular file is not the copy that was placed there, and is left alone. A
/// copy that cannot be removed stays in the record, so the next installation
/// tries again, and the refusal names it.
fn retire_copies(
    placed: &CopyRecord,
    copies: &BTreeSet<String>,
    destinations: &BTreeSet<&str>,
) -> Result<()> {
    let mut kept = copies.clone();
    let mut failed = Vec::new();
    for retired in placed.paths.difference(copies) {
        if destinations.contains(retired.as_str()) {
            continue;
        }
        let path = Path::new(retired);
        match std::fs::symlink_metadata(path) {
            Ok(found) if found.is_file() => {
                if let Err(cause) = std::fs::remove_file(path) {
                    failed.push(format!("{retired} ({cause})"));
                    kept.insert(retired.clone());
                }
            }
            Ok(_) => {}
            Err(cause) if cause.kind() == io::ErrorKind::NotFound => {}
            Err(cause) => {
                failed.push(format!("{retired} ({cause})"));
                kept.insert(retired.clone());
            }
        }
    }
    placed.write(&kept)?;
    if failed.is_empty() {
        return Ok(());
    }
    Err(layout_error(&format!(
        "the new values are published, and these copies of entries no longer installed could not be removed: {}",
        failed.join(", ")
    )))
}

fn layout_error(reason: &str) -> Error {
    Error::DocumentOperation {
        operation: "validate installation",
        path: "<manifest>".into(),
        cause: reason.into(),
    }
}

fn validate_entry_layout(
    entry: &ManifestSecret,
    mount: &Path,
    root: &Path,
    user_mode: bool,
) -> Result<()> {
    let name = Path::new(&entry.name);
    if entry.name.is_empty()
        || name
            .components()
            .any(|part| !matches!(part, std::path::Component::Normal(_)))
    {
        return Err(layout_error(
            "output names must be relative paths without traversal",
        ));
    }
    let path = Path::new(&entry.path);
    let copied = entry.delivery == Delivery::Copy;
    if copied && path.starts_with(root) {
        return Err(layout_error(
            "a copied output must be placed outside the current-generation link, which would write it into the generation",
        ));
    }
    let in_copy_directory = copied && path == mount.join(COPY_DIRECTORY).join(&entry.name);
    if (path.starts_with(mount) && !in_copy_directory)
        || mount.starts_with(path)
        || root.starts_with(path)
        || (path.starts_with(root) && path != root.join(&entry.name))
    {
        return Err(layout_error(
            "output path collides with another location inside the secret stores",
        ));
    }
    if !(path.is_absolute() || user_mode && entry.path.starts_with("%r/"))
        || path.components().any(|part| {
            matches!(
                part,
                std::path::Component::ParentDir | std::path::Component::CurDir
            )
        })
    {
        return Err(layout_error(
            "installation paths must be absolute and without traversal",
        ));
    }
    if user_mode
        && (entry.owner.is_some()
            || entry.group.is_some()
            || entry.uid != 0
            || entry.gid != 0
            || entry.needed_for != Phase::Services)
    {
        return Err(layout_error(
            "user installations cannot override ownership or request a phase before services",
        ));
    }
    if entry.needed_for.root_only()
        && (entry.uid != 0
            || entry.gid != 0
            || entry.owner.as_deref().is_some_and(|name| name != "root")
            || entry.group.as_deref().is_some_and(|name| name != "root")
            || u32::from_str_radix(&entry.mode, 8).is_ok_and(|mode| mode & 0o7077 != 0))
    {
        return Err(layout_error(
            "secrets installed before services (the users, activation, initrd and bootloader phases) must be root-owned with owner-only permission bits",
        ));
    }
    if !entry.sops_file.as_os_str().is_empty()
        && matches!(entry.format, Format::Age | Format::Binary)
        && !entry.key.is_empty()
    {
        return Err(layout_error("age and binary sources require an empty key"));
    }
    if entry
        .conversion
        .is_some_and(|one| one.format == KeyEncoding::Der && !one.kind.has_der())
    {
        return Err(layout_error(
            "a certificate chain is several certificates, which only pem carries",
        ));
    }
    if entry
        .restart_units
        .iter()
        .chain(&entry.reload_units)
        .any(|unit| {
            unit.is_empty() || unit.starts_with('-') || unit.chars().any(char::is_whitespace)
        })
    {
        return Err(layout_error(
            "service unit names must be nonempty arguments without whitespace",
        ));
    }
    Ok(())
}

fn validate_layout<'a>(
    manifest: &Manifest,
    entries: impl Iterator<Item = &'a ManifestSecret>,
) -> Result<()> {
    let mount = Path::new(&manifest.secrets_mount_point);
    let root = Path::new(&manifest.symlink_path);
    for path in [mount, root] {
        let runtime_relative =
            manifest.user_mode && path.to_str().is_some_and(|path| path.starts_with("%r/"));
        if (!path.is_absolute() && !runtime_relative)
            || path.file_name().is_none()
            || path.components().any(|part| {
                matches!(
                    part,
                    std::path::Component::ParentDir | std::path::Component::CurDir
                )
            })
        {
            return Err(layout_error(
                "secret store roots must be absolute, normalized directories",
            ));
        }
    }
    if mount.starts_with(root) || root.starts_with(mount) {
        return Err(layout_error(
            "the mount point and current-generation link must be disjoint",
        ));
    }
    if let Some(command) = &manifest.age_ssh_key_command
        && !command
            .first()
            .is_some_and(|program| Path::new(program).is_absolute())
    {
        return Err(layout_error(
            "an ssh key command must name its program by an absolute path",
        ));
    }
    let mut names = BTreeSet::new();
    let mut paths = BTreeSet::new();
    let mut formats = BTreeMap::new();
    let mut phase = None;
    for entry in entries {
        validate_entry_layout(entry, mount, root, manifest.user_mode)?;
        if !names.insert(Path::new(&entry.name)) || !paths.insert(Path::new(&entry.path)) {
            return Err(layout_error("duplicate output name or installation path"));
        }
        if phase.is_some_and(|previous| previous != entry.needed_for) {
            return Err(layout_error(
                "outputs of different phases require separate installation manifests",
            ));
        }
        phase = Some(entry.needed_for);
        if !entry.sops_file.as_os_str().is_empty()
            && formats
                .insert(&entry.sops_file, entry.format)
                .is_some_and(|format| format != entry.format)
        {
            return Err(layout_error(
                "one source file cannot have conflicting formats",
            ));
        }
    }
    for name in &names {
        if name
            .ancestors()
            .skip(1)
            .any(|parent| names.contains(parent))
        {
            return Err(layout_error(
                "an output name cannot be a parent of another output",
            ));
        }
    }
    for path in &paths {
        if path
            .ancestors()
            .skip(1)
            .any(|parent| paths.contains(parent))
        {
            return Err(layout_error(
                "an installed file cannot be a parent of another output",
            ));
        }
    }
    Ok(())
}

pub(crate) fn visit_template<'a>(
    content: &'a str,
    mut visit: impl FnMut(bool, &'a str) -> Result<()>,
) -> Result<()> {
    let mut remaining = content;
    while let Some((literal, reference)) = remaining.split_once("<safix:") {
        visit(false, literal)?;
        let (name, rest) = reference
            .split_once('>')
            .ok_or_else(|| layout_error("unterminated template placeholder"))?;
        visit(true, name)?;
        remaining = rest;
    }
    visit(false, remaining)
}

fn validate_template_references(
    manifest: &Manifest,
    templates: &[(ManifestSecret, String)],
) -> Result<()> {
    for (_, content) in templates {
        visit_template(content, |reference, text| {
            if reference
                && !manifest
                    .secrets
                    .iter()
                    .any(|entry| entry.name == text && entry.needed_for == Phase::Services)
            {
                return Err(layout_error(
                    "template references an unknown secret or one installed before services",
                ));
            }
            if reference
                && manifest.secrets.iter().any(|entry| {
                    entry.name == text
                        && entry
                            .conversion
                            .is_some_and(|one| one.format == KeyEncoding::Der)
                })
            {
                return Err(layout_error(
                    "template references a secret converted to der, which is binary; reference its pem form",
                ));
            }
            Ok(())
        })?;
    }
    Ok(())
}

pub(crate) fn render_template(content: &str, values: &BTreeMap<&str, Secret>) -> Result<Secret> {
    let mut length = 0usize;
    visit_template(content, |reference, text| {
        let bytes = if reference {
            values
                .get(text)
                .ok_or_else(|| layout_error("unknown template reference"))?
                .len()
        } else {
            text.len()
        };
        length = length
            .checked_add(bytes)
            .ok_or_else(|| layout_error("rendered template is too large"))?;
        Ok(())
    })?;
    let mut rendered = Zeroizing::new(Vec::with_capacity(length));
    visit_template(content, |reference, text| {
        if reference {
            values
                .get(text)
                .ok_or_else(|| layout_error("unknown template reference"))?
                .write_to(&mut *rendered)
                .map_err(|cause| Error::SecretRead { cause })?;
        } else {
            rendered.extend_from_slice(text.as_bytes());
        }
        Ok(())
    })?;
    Secret::read_from(&mut rendered.as_slice())
}

/// Validate every entry's mode, owner and group, in the manifest's own order.
///
/// Performed before anything is mounted or written, because a manifest naming
/// a user that does not exist is a configuration error and a store half
/// written under one is an incident.
///
/// # Errors
///
/// [`Error::ManifestModeUnparsable`], [`Error::ManifestOwnerUnknown`] and
/// [`Error::ManifestGroupUnknown`], each naming the entry.
fn validate(manifest: &Manifest, ignore_passwd: bool) -> Result<Vec<Resolved>> {
    validate_entries(manifest.secrets.iter(), ignore_passwd)
}

fn validate_entries<'a>(
    entries: impl Iterator<Item = &'a ManifestSecret>,
    ignore_passwd: bool,
) -> Result<Vec<Resolved>> {
    entries
        .map(|entry| {
            let mode =
                u32::from_str_radix(&entry.mode, 8).map_err(|_| Error::ManifestModeUnparsable {
                    name: entry.name.clone(),
                    mode: entry.mode.clone(),
                })?;
            if mode > 0o7777 {
                return Err(Error::ManifestModeUnparsable {
                    name: entry.name.clone(),
                    mode: entry.mode.clone(),
                });
            }
            if ignore_passwd {
                return Ok(Resolved {
                    mode,
                    uid: 0,
                    gid: 0,
                });
            }
            let uid = match &entry.owner {
                None => entry.uid,
                Some(owner) => identifier_of(Accounts::Users, owner).ok_or_else(|| {
                    Error::ManifestOwnerUnknown {
                        name: entry.name.clone(),
                        owner: owner.clone(),
                    }
                })?,
            };
            let gid = match &entry.group {
                None => entry.gid,
                Some(group) => identifier_of(Accounts::Groups, group).ok_or_else(|| {
                    Error::ManifestGroupUnknown {
                        name: entry.name.clone(),
                        group: group.clone(),
                    }
                })?,
            };
            Ok(Resolved { mode, uid, gid })
        })
        .collect()
}

/// The numeric identifier a name has in one of the two account databases, or
/// the number the name already is.
///
/// On linux the files are read directly rather than through the name-service
/// switch, which is a deliberate limit and not an oversight: this runs during
/// activation on a host whose users the same configuration declares, where the
/// switch's other sources — a directory service reached over a network that is
/// not up yet — are exactly the ones that cannot be consulted. darwin keeps its
/// accounts in the local directory node rather than in `/etc/passwd`, and the
/// same limit holds there by asking that node alone (`dscl .`), never the
/// search path that reaches network directories. The numeric fallback is what
/// a manifest naming an identifier rather than a name gets, and it is checked
/// first so that a host with no databases at all still installs entries whose
/// ownership is stated numerically.
fn identifier_of(accounts: Accounts, name: &str) -> Option<u32> {
    if let Ok(numeric) = name.parse::<u32>() {
        return Some(numeric);
    }
    named_identifier(accounts, name)
}

/// A name's identifier in the colon-separated file.
#[cfg(not(target_os = "macos"))]
fn named_identifier(accounts: Accounts, name: &str) -> Option<u32> {
    let text = std::fs::read_to_string(accounts.file()).ok()?;
    text.lines().find_map(|line| {
        let mut fields = line.split(':');
        (fields.next()? == name).then(|| fields.nth(1)?.parse().ok())?
    })
}

/// A name's identifier in darwin's local directory node.
///
/// A name holding `/` would address another record than its own, and is not a
/// name at all.
#[cfg(target_os = "macos")]
fn named_identifier(accounts: Accounts, name: &str) -> Option<u32> {
    if name.is_empty() || name.contains('/') {
        return None;
    }
    let (directory, attribute) = accounts.record();
    let output = Command::new(DSCL)
        .arg(".")
        .arg("-read")
        .arg(format!("{directory}/{name}"))
        .arg(attribute)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    directory_identifier(&String::from_utf8_lossy(&output.stdout), attribute)
}

#[cfg(target_os = "macos")]
pub(crate) fn local_user(name: &str) -> Option<u32> {
    named_identifier(Accounts::Users, name)
}

/// The identifier `dscl . -read <record> <attribute>` printed.
///
/// The value follows the attribute's colon on the same line, or, where `dscl`
/// wraps it, on the next line indented. A value that is not an unsigned
/// number — darwin's `nogroup` is `-1` — is no identifier.
#[cfg(any(target_os = "macos", test))]
fn directory_identifier(output: &str, attribute: &str) -> Option<u32> {
    let mut lines = output.lines();
    while let Some(line) = lines.next() {
        let Some(rest) = line
            .strip_prefix(attribute)
            .and_then(|rest| rest.strip_prefix(':'))
        else {
            continue;
        };
        let value = if rest.trim().is_empty() {
            lines.next()?
        } else {
            rest
        };
        return value.trim().parse().ok();
    }
    None
}

/// The gid of the group the store's directories belong to.
///
/// The dedicated reader group where one exists; never grant access to `nogroup`.
fn keys_group(ignore_passwd: bool) -> u32 {
    if ignore_passwd {
        return 0;
    }
    identifier_of(Accounts::Groups, KEYS_GROUP).unwrap_or(0)
}

/// Expand `%r` in the two store roots and in every entry's path.
///
/// Only under `userMode`: a system-scope store is an absolute path and a `%r`
/// in one is a literal directory named `%r`, which is what the substitution
/// this mirrors does too.
///
/// The runtime directory is resolved once and handed in, so that one
/// installation cannot expand two of its own paths against two answers.
pub(crate) fn expand_user_paths(manifest: &mut Manifest, runtime: &str) {
    manifest.secrets_mount_point = expand_runtime_dir(&manifest.secrets_mount_point, runtime);
    manifest.symlink_path = expand_runtime_dir(&manifest.symlink_path, runtime);
    for entry in &mut manifest.secrets {
        entry.path = expand_runtime_dir(&entry.path, runtime);
    }
    for template in &mut manifest.templates {
        template.path = expand_runtime_dir(&template.path, runtime);
    }
}

/// `%r` replaced by `runtime`, and `%%` by one literal `%`.
///
/// Split on `%%` first and substitute inside each piece, so that a path
/// spelling `%%r` means a literal `%r` rather than an escaped percent followed
/// by an expansion.
///
/// Pure, and takes the directory rather than looking it up, because the lookup
/// is the platform-dependent half ([`runtime_directory`]) and the
/// substitution is the half a test can state a literal expectation about on
/// either platform.
#[must_use]
pub fn expand_runtime_dir(template: &str, runtime: &str) -> String {
    if !template.contains('%') {
        return template.to_owned();
    }
    template
        .split("%%")
        .map(|piece| piece.replace("%r", runtime))
        .collect::<Vec<_>>()
        .join("%")
}

/// The session's own runtime directory.
///
/// `XDG_RUNTIME_DIR` on linux, and darwin's per-user temporary directory
/// elsewhere — asked of `getconf`, which is where the platform states it,
/// rather than assembled from a uid. safix supports a darwin platform, so the
/// second arm is not optional: a user scope that only works on linux is a
/// scope that only half exists.
///
/// # Errors
///
/// [`Error::InstallRuntimeDirUnknown`] when the platform names none.
pub fn runtime_directory() -> Result<String> {
    #[cfg(target_os = "linux")]
    {
        std::env::var("XDG_RUNTIME_DIR")
            .ok()
            .filter(|value| !value.is_empty())
            .ok_or_else(|| Error::InstallRuntimeDirUnknown {
                asked: "XDG_RUNTIME_DIR".to_owned(),
            })
    }
    #[cfg(not(target_os = "linux"))]
    {
        #[cfg(target_os = "macos")]
        if std::env::var_os("SAFIX_DARWIN_USER_STORE").as_deref() == Some(std::ffi::OsStr::new("1"))
        {
            return crate::host::darwin::directory();
        }
        session_directory()
    }
}

#[cfg(not(target_os = "linux"))]
fn session_directory() -> Result<String> {
    let named = "getconf DARWIN_USER_TEMP_DIR";
    let answer = Command::new("getconf")
        .arg("DARWIN_USER_TEMP_DIR")
        .stdin(Stdio::null())
        .output()
        .map_err(|_| Error::InstallRuntimeDirUnknown {
            asked: named.to_owned(),
        })?;
    let text = String::from_utf8_lossy(&answer.stdout).trim().to_owned();
    if !answer.status.success() || text.is_empty() {
        return Err(Error::InstallRuntimeDirUnknown {
            asked: named.to_owned(),
        });
    }
    Ok(text.trim_end_matches('/').to_owned())
}

/// Convert one ssh private key to its age form.
///
/// A subprocess, and the one genuinely cryptography-adjacent step of the
/// installation: the conversion is an ed25519-to-X25519 birational map plus an
/// OpenSSH private-key parser, and doing it here would be the first
/// cryptographic implementation in a crate whose stated design is to have
/// none. The binary is upstream's own, and [`SSH_TO_AGE_VARIABLE`] is what
/// points a check at a script instead.
///
/// # Errors
///
/// [`Error::InstallSshKeyUnconvertible`] when the binary cannot be run, exits
/// non-zero, or produces nothing. The installer prints that refusal as one
/// line and skips the key rather than propagating it — see
/// [`assemble_identity`].
pub fn ssh_to_age(key: &Path) -> Result<Secret> {
    convert_ssh_key(&ssh_to_age_binary(), key)
}

/// The binary [`SSH_TO_AGE_VARIABLE`] names, or `ssh-to-age`.
pub(crate) fn ssh_to_age_binary() -> PathBuf {
    std::env::var_os(SSH_TO_AGE_VARIABLE).map_or_else(|| PathBuf::from("ssh-to-age"), PathBuf::from)
}

pub(crate) fn available(program: &Path) -> bool {
    let executable = |path: &Path| {
        path.metadata()
            .is_ok_and(|meta| meta.is_file() && meta.permissions().mode() & 0o111 != 0)
    };
    if program.components().count() > 1 {
        return executable(program);
    }
    std::env::var_os("PATH")
        .is_some_and(|path| std::env::split_paths(&path).any(|dir| executable(&dir.join(program))))
}

/// Run the declared command, read the ssh private key it prints, and convert
/// it to its age form.
///
/// The key travels from the command's standard output into this process's
/// memory and from there into the converter's standard input: it is never in
/// a file and never in an argument vector, and the converted identity goes
/// where every converted identity goes, the assembled identity file on the
/// store. Unlike a key file, which is skipped when it does not convert, a
/// declared command that fails is a refusal: it is the identity the profile
/// chose, not one of several it offered.
///
/// # Errors
///
/// [`Error::InstallSshKeyCommandFailed`] when the command cannot be run, exits
/// non-zero or prints nothing, and when its output does not convert.
pub(crate) fn convert_commanded_ssh_key(converter: &Path, command: &[String]) -> Result<Secret> {
    let (program, arguments) = command
        .split_first()
        .ok_or_else(|| layout_error("an ssh key command must name a program"))?;
    let failed = |reason: String| Error::InstallSshKeyCommandFailed {
        program: program.clone(),
        reason,
    };
    let mut child = Command::new(program)
        .args(arguments)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|cause| failed(format!("it could not be run: {cause}")))?;
    let key = {
        let mut stdout = child
            .stdout
            .take()
            .ok_or_else(|| failed("its output could not be read".to_owned()))?;
        Secret::read_from(&mut stdout)?
    };
    let status = child
        .wait()
        .map_err(|cause| failed(format!("it could not be waited for: {cause}")))?;
    if !status.success() {
        return Err(failed(format!("it exited {}", status.code().unwrap_or(1))));
    }
    if key.is_empty() {
        return Err(failed("it printed nothing".to_owned()));
    }

    let mut converting = Command::new(converter)
        .arg("-private-key")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|cause| failed(format!("{} could not be run: {cause}", converter.display())))?;
    {
        let mut stdin = converting
            .stdin
            .take()
            .ok_or_else(|| failed("the converter's input could not be opened".to_owned()))?;
        key.write_to(&mut stdin).map_err(|cause| {
            failed(format!(
                "its key could not be handed to the converter: {cause}"
            ))
        })?;
    }
    drop(key);
    let age_identity = {
        let mut stdout = converting
            .stdout
            .take()
            .ok_or_else(|| failed("the converter's output could not be read".to_owned()))?;
        Secret::read_from(&mut stdout)?
    };
    let status = converting.wait().map_err(|cause| {
        failed(format!(
            "{} could not be waited for: {cause}",
            converter.display()
        ))
    })?;
    if !status.success() || age_identity.is_empty() {
        return Err(failed(format!(
            "what it printed did not convert to an age identity ({} exited {})",
            converter.display(),
            status.code().unwrap_or(1)
        )));
    }
    Ok(age_identity)
}

/// One conversion, through a named binary.
///
/// The binary is a parameter and not a lookup so that the identity assembly
/// resolves it once for a whole run, and so that a test can drive the
/// conversion against a script without setting a variable in its own process
/// — `std::env::set_var` is `unsafe` under the 2024 edition and this
/// workspace forbids unsafe code.
pub(crate) fn convert_ssh_key(program: &Path, key: &Path) -> Result<Secret> {
    let mut child = Command::new(program)
        .arg("-private-key")
        .arg("-i")
        .arg(key)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|cause| Error::InstallSshKeyUnconvertible {
            path: key.display().to_string(),
            reason: format!("could not run {}: {cause}", program.display()),
        })?;

    let converted = {
        let mut stdout = child
            .stdout
            .take()
            .ok_or_else(|| Error::InstallSshKeyUnconvertible {
                path: key.display().to_string(),
                reason: "its output could not be read".to_owned(),
            })?;
        Secret::read_from(&mut stdout)?
    };

    let status = child
        .wait()
        .map_err(|cause| Error::InstallSshKeyUnconvertible {
            path: key.display().to_string(),
            reason: format!("could not wait for {}: {cause}", program.display()),
        })?;

    if !status.success() {
        return Err(Error::InstallSshKeyUnconvertible {
            path: key.display().to_string(),
            reason: format!(
                "{} exited {}",
                program.display(),
                status.code().unwrap_or(1)
            ),
        });
    }
    if converted.is_empty() {
        return Err(Error::InstallSshKeyUnconvertible {
            path: key.display().to_string(),
            reason: format!("{} produced nothing", program.display()),
        });
    }
    Ok(converted)
}

/// Write `<secretsMountPoint>/age-keys.txt` and return its path.
///
/// The ssh keys first, in the order the manifest names them, then the age key
/// file's own contents. The asymmetry between the two sources is the
/// behaviour, not an accident of the implementation: an unreadable age key
/// file is fatal and names the path, where an ssh key that is absent or does
/// not convert is one line on standard error and a skip, so a host with three
/// ssh keys of which one is unconvertible still decrypts.
///
/// # Errors
///
/// [`Error::IdentityKeyFileUnreadable`] for the age key file, and
/// [`Error::FileUnwritable`] for the assembled file itself.
pub fn assemble_identity(
    manifest: &Manifest,
    mount_point: &Path,
    progress: &dyn Progress,
) -> Result<PathBuf> {
    assemble_identity_with(manifest, mount_point, progress, &ssh_to_age_binary())
}

/// [`assemble_identity`], against a named converter.
fn assemble_identity_with(
    manifest: &Manifest,
    mount_point: &Path,
    progress: &dyn Progress,
    converter: &Path,
) -> Result<PathBuf> {
    let path = mount_point.join("age-keys.txt");
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(IDENTITY_MODE)
        .open(&path)
        .map_err(|cause| unwritable(&path, cause))?;
    std::fs::set_permissions(&path, Permissions::from_mode(IDENTITY_MODE))
        .map_err(|cause| unwritable(&path, cause))?;

    for key in &manifest.age_ssh_key_paths {
        let key = Path::new(key);
        if !key.exists() {
            log(
                progress,
                &format!("safix: {} is not there; skipping it", key.display()),
            );
            continue;
        }
        if std::fs::read(key)
            .map(zeroize::Zeroizing::new)
            .is_ok_and(|text| crate::openssh_key::is_rsa_private_key(&text))
        {
            if manifest.logging.key_import {
                log(
                    progress,
                    &format!(
                        "safix: {} is an RSA key, which age and sops decrypt with directly",
                        key.display()
                    ),
                );
            }
            continue;
        }
        if !available(converter) {
            continue;
        }
        match convert_ssh_key(converter, key) {
            Ok(identity) => {
                identity
                    .write_to(&mut file)
                    .and_then(|()| io::Write::write_all(&mut file, b"\n"))
                    .map_err(|cause| unwritable(&path, cause))?;
                if manifest.logging.key_import {
                    log(progress, &format!("safix: imported {}", key.display()));
                }
            }
            Err(refusal) => log(progress, &format!("safix: {refusal}")),
        }
    }

    if let Some(command) = &manifest.age_ssh_key_command {
        let identity = convert_commanded_ssh_key(converter, command)?;
        identity
            .write_to(&mut file)
            .and_then(|()| io::Write::write_all(&mut file, b"\n"))
            .map_err(|cause| unwritable(&path, cause))?;
        if manifest.logging.key_import {
            log(
                progress,
                &format!(
                    "safix: imported the ssh key {} printed",
                    command.first().map_or("", String::as_str)
                ),
            );
        }
    }

    if let Some(named) = &manifest.age_key_file {
        let named = Path::new(named);
        let mut source = File::open(named).map_err(|cause| Error::IdentityKeyFileUnreadable {
            path: named.display().to_string(),
            cause,
        })?;
        let identity = Secret::read_from(&mut source)?;
        identity
            .write_to(&mut file)
            .and_then(|()| io::Write::write_all(&mut file, b"\n"))
            .map_err(|cause| unwritable(&path, cause))?;
        if manifest.logging.key_import {
            log(progress, &format!("safix: imported {}", named.display()));
        }
    }

    io::Write::flush(&mut file).map_err(|cause| unwritable(&path, cause))?;
    Ok(path)
}

/// Verify each entry's key exists in the document that is to hold it, without
/// decrypting anything.
///
/// What `--check-mode=document` performs, and it reads no ciphertext: sops
/// enciphers leaf values and leaves the mapping keys in the clear, so whether
/// a declared key is in its document is answerable from the bytes. That is
/// what makes this runnable as the manifest derivation's own check phase,
/// inside a build sandbox holding no identity — a check mode that needed a key
/// would be a check mode no build could run, which is the mode this replaces
/// and the reason it read structure rather than plaintext.
///
/// Each distinct document is read once, for the reason
/// [`decrypt_documents`] runs once per document rather than once per entry.
///
/// # Errors
///
/// [`Error::FileUnreadable`] when a named document is absent or unreadable,
/// [`Error::SopsDocumentUnreadable`] when it is not YAML, and
/// [`Error::ManifestKeyMissing`] when a declared key is not in it.
fn check_documents(manifest: &Manifest, mode: CheckMode) -> Result<()> {
    if mode == CheckMode::Signed && manifest.pending_machine.is_some() {
        return verify::check(&BTreeMap::new());
    }
    let distinct: BTreeSet<_> = manifest
        .secrets
        .iter()
        .map(|entry| &entry.sops_file)
        .collect();
    let mut documents = BTreeMap::new();
    for path in distinct {
        let bytes = std::fs::read(path).map_err(|cause| Error::FileUnreadable {
            path: path.display().to_string(),
            cause,
        })?;
        documents.insert(path, bytes);
    }
    if mode == CheckMode::Signed {
        verify::check(&documents)?;
    }
    for entry in &manifest.secrets {
        let bytes = documents
            .get(&entry.sops_file)
            .ok_or_else(|| missing_key(entry))?;
        if entry.format == Format::Age {
            if !bytes.starts_with(b"age-encryption.org/v1\n")
                && !bytes.starts_with(b"-----BEGIN AGE ENCRYPTED FILE-----")
            {
                return Err(layout_error("raw age source has no age container header"));
            }
        } else {
            let text = std::str::from_utf8(bytes)
                .map_err(|_| layout_error("SOPS ciphertext must be a text container"))?;
            if !crate::sops::document::holds_key(text, &entry.key)? {
                return Err(missing_key(entry));
            }
        }
    }
    Ok(())
}

/// Decrypt each distinct document the manifest names, once.
///
/// Per document rather than per entry: the document set is small by
/// construction — one audience gets one file — and an entry count is not a
/// subprocess count.
///
/// `identity` names the assembled age identity file. Empty assemblies are
/// omitted so native SSH and `GnuPG` identities can decrypt on their own.
/// Only identities from this manifest are used; ambient keys are excluded.
///
/// # Errors
///
/// [`Error::DocumentOperation`] when the selected cryptographic backend refuses.
/// Backend diagnostics are discarded because some tools include private input.
pub fn decrypt_documents(
    manifest: &Manifest,
    identity: Option<&Path>,
) -> Result<BTreeMap<(PathBuf, Format, bool), Secret>> {
    let age_key_file = match identity {
        Some(path) => {
            let metadata =
                std::fs::metadata(path).map_err(|cause| Error::IdentityKeyFileUnreadable {
                    path: path.display().to_string(),
                    cause,
                })?;
            (metadata.len() != 0).then(|| path.to_path_buf())
        }
        None => manifest.age_key_file.as_ref().map(PathBuf::from),
    };
    let identities = Identities {
        age_key_file,
        age_ssh_key_paths: manifest
            .age_ssh_key_paths
            .iter()
            .map(PathBuf::from)
            .collect(),
        gnupg_home: manifest.gnupg_home.clone(),
        order: crate::offer::IdentityKind::default_order(),
        inherit_environment: false,
    };
    let distinct: BTreeSet<_> = manifest
        .secrets
        .iter()
        .map(|entry| (&entry.sops_file, entry.format, entry.key.is_empty()))
        .collect();
    let mut documents = BTreeMap::new();
    for (path, format, whole) in distinct {
        let source = Source {
            path: path.clone(),
            format,
            key: String::new(),
        };
        let value = if whole {
            ciphertext::read(&source, &identities)?
        } else {
            ciphertext::read_document_json(&source, &identities)?
        };
        documents.insert((path.clone(), format, whole), value);
    }
    Ok(documents)
}

/// Resolve one entry's `/`-nested key inside its decrypted document.
///
/// The document is JSON because sops was asked for JSON, and the walk is the
/// recursion the program this replaces performs: each `/`-separated segment
/// selects a member of an object, and the leaf is a scalar.
///
/// The value comes back as a [`Secret`] rather than a `String`, which is the
/// discipline rather than a preference: the parse happens over a zeroizing
/// buffer inside this function and nothing from it is returned, so the only
/// long-lived holder of a decrypted byte is the type that zeroes itself.
///
/// # Errors
///
/// [`Error::InstallDocumentUnparsable`] when the decrypted document is not
/// JSON, and [`Error::ManifestKeyMissing`] when a segment is absent, a segment
/// is not an object, or the leaf is not a scalar.
pub fn extract_key(document: &Secret, entry: &ManifestSecret) -> Result<Secret> {
    let mut buffer = Zeroizing::new(Vec::new());
    document
        .write_to(&mut *buffer)
        .map_err(|cause| Error::SecretRead { cause })?;
    if entry.key.is_empty() {
        return Secret::read_from(&mut buffer.as_slice());
    }
    ciphertext::extract_json(
        &buffer,
        &Source {
            path: entry.sops_file.clone(),
            format: entry.format,
            key: entry.key.clone(),
        },
    )
    .map_err(|_| missing_key(entry))
}

/// The refusal an entry whose key does not resolve carries.
pub(crate) fn missing_key(entry: &ManifestSecret) -> Error {
    Error::ManifestKeyMissing {
        name: entry.name.clone(),
        document: entry.sops_file.display().to_string(),
        key: entry.key.clone(),
    }
}

/// Make the store's mount point and mount a memory-backed filesystem on it.
///
/// A no-op under `userMode`, which mounts nothing: a user-scope install has
/// none of the privileges the three steps here need, and the installation it
/// replaces did not have them either.
///
/// On linux, `ramfs` by default and `tmpfs` with `noswap` when the consumer
/// asked for one, falling back to `ramfs` where the kernel refuses `noswap` —
/// the mount options are the point of the whole step, since a secret store
/// that can be swapped out is a secret store on a disk. On darwin, a tmpfs,
/// whatever the manifest asks: the platform has nothing else that is memory
/// and no way to keep a tmpfs out of its encrypted swap.
///
/// # Errors
///
/// [`Error::InstallMountFailed`] when the mount cannot be made,
/// [`Error::FileUnreadable`] when the mount table cannot be read, and
/// [`Error::FileUnwritable`] when the directory cannot be made or owned.
pub(crate) fn mount_store(
    manifest: &Manifest,
    mount_point: &Path,
    keys_gid: u32,
    progress: &dyn Progress,
) -> Result<()> {
    match std::fs::symlink_metadata(mount_point) {
        Ok(metadata) if !metadata.is_dir() => {
            return Err(layout_error(
                "the secret mount point must be a real directory, not a link",
            ));
        }
        Ok(_) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => return Err(unwritable(mount_point, error)),
    }
    make_directory(mount_point, DIRECTORY_MODE)?;
    if manifest.user_mode {
        return Ok(());
    }

    let canonical =
        std::fs::canonicalize(mount_point).map_err(|cause| unwritable(mount_point, cause))?;
    prepare_memory_store(manifest.use_tmpfs, mount_point, &canonical, progress)?;
    own(mount_point, 0, keys_gid)
}

/// The linux store: reuse the mount the table shows at the point when it
/// satisfies the request, and mount one otherwise.
#[cfg(target_os = "linux")]
fn prepare_memory_store(
    use_tmpfs: bool,
    mount_point: &Path,
    canonical: &Path,
    progress: &dyn Progress,
) -> Result<()> {
    let mountinfo = read_mountinfo()?;
    let current = mount_entry_at(&mountinfo, canonical);
    if !store_already_mounted(use_tmpfs, current.as_ref()) {
        let mounted = mount_memory_backed(mount_point, use_tmpfs)?;
        if use_tmpfs && mounted == "ramfs" {
            crate::progress::note(
                progress,
                &format!(
                    "safix: the kernel refused noswap for a tmpfs at {}, so ramfs was mounted instead",
                    mount_point.display()
                ),
            );
        }
    }
    Ok(())
}

/// The darwin store: reuse a tmpfs mounted at the point itself, mount one
/// otherwise, and then measure that what is at the point is one.
///
/// The measurement after mounting is what makes `mount_tmpfs`'s exit status
/// evidence rather than trust: nothing is written into the store until
/// `statfs` names a tmpfs mounted at exactly this path. The mode is set after
/// mounting because it is the new filesystem's root, not the directory it
/// covers, that the store's entries live under.
#[cfg(target_os = "macos")]
fn prepare_memory_store(
    _use_tmpfs: bool,
    mount_point: &Path,
    canonical: &Path,
    _progress: &dyn Progress,
) -> Result<()> {
    if !darwin_store_at(mount_point, canonical)? {
        let status = Command::new(MOUNT_TMPFS)
            .arg("-o")
            .arg("nodev,nosuid,noexec")
            .arg("-s")
            .arg(DARWIN_STORE_CEILING)
            .arg(mount_point)
            .stdin(Stdio::null())
            .status()
            .map_err(|cause| darwin_mount_failed(mount_point, cause))?;
        if !status.success() {
            return Err(darwin_mount_failed(
                mount_point,
                io::Error::other(format!("{MOUNT_TMPFS} exited with {status}")),
            ));
        }
        if !darwin_store_at(mount_point, canonical)? {
            return Err(darwin_mount_failed(
                mount_point,
                io::Error::other("no tmpfs is mounted at the point after mounting one"),
            ));
        }
    }
    make_directory(mount_point, DIRECTORY_MODE)
}

#[cfg(target_os = "macos")]
pub(crate) fn mount_user_store(path: &Path, uid: u32) -> Result<()> {
    prepare_memory_store(true, path, path, &crate::progress::Silent)?;
    make_directory(path, 0o700)?;
    own(path, uid, 0)
}

/// Whether a tmpfs honouring ownership is mounted at exactly this point, as
/// `statfs` reports it.
#[cfg(target_os = "macos")]
pub(crate) fn darwin_store_at(mount_point: &Path, canonical: &Path) -> Result<bool> {
    let answer = rustix::fs::statfs(mount_point).map_err(|cause| Error::FileUnreadable {
        path: mount_point.display().to_string(),
        cause: io::Error::from(cause),
    })?;
    Ok(darwin_store_reusable(
        c_bytes(&answer.f_fstypename),
        c_bytes(&answer.f_mntonname),
        answer.f_flags,
        canonical,
    ))
}

/// A fixed-size C string field as its bytes, up to its terminator.
#[cfg(target_os = "macos")]
fn c_bytes(field: &[std::ffi::c_char]) -> impl Iterator<Item = u8> + '_ {
    field
        .iter()
        .map(|character| {
            let [byte] = character.to_ne_bytes();
            byte
        })
        .take_while(|byte| *byte != 0)
}

/// The refusal a darwin store that could not be made carries.
#[cfg(target_os = "macos")]
fn darwin_mount_failed(mount_point: &Path, cause: io::Error) -> Error {
    Error::InstallMountFailed {
        path: mount_point.display().to_string(),
        filesystem: "tmpfs".to_owned(),
        cause,
    }
}

/// Whether what `statfs` reported at the mount point is a darwin store.
///
/// The filesystem must be a tmpfs, the path it is mounted on must be the
/// canonical mount point itself — `statfs` on a directory that is not a mount
/// reports the filesystem containing it, mounted somewhere else — and it must
/// honour ownership. Anything else is mounted over, and what it covers stays
/// where it was, unreachable through the point, until it is unmounted or the
/// machine restarts.
#[cfg(any(target_os = "macos", test))]
fn darwin_store_reusable(
    filesystem: impl Iterator<Item = u8>,
    mounted_on: impl Iterator<Item = u8>,
    flags: u32,
    canonical: &Path,
) -> bool {
    use std::os::unix::ffi::OsStrExt as _;

    filesystem.eq(DARWIN_STORE_FILESYSTEM.iter().copied())
        && mounted_on.eq(canonical.as_os_str().as_bytes().iter().copied())
        && flags & DARWIN_IGNORE_OWNERSHIP == 0
}

/// The platforms with neither store: refused rather than installed onto a
/// disk.
#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn prepare_memory_store(
    use_tmpfs: bool,
    mount_point: &Path,
    _canonical: &Path,
    _progress: &dyn Progress,
) -> Result<()> {
    Err(Error::InstallMountFailed {
        path: mount_point.display().to_string(),
        filesystem: (if use_tmpfs { "tmpfs" } else { "ramfs" }).to_owned(),
        cause: io::Error::from(io::ErrorKind::Unsupported),
    })
}

/// Where Linux lists the mounts of the calling process's namespace.
#[cfg(target_os = "linux")]
const MOUNTINFO: &str = "/proc/self/mountinfo";

/// The mount table, read whole; a failure is refused, because guessing past
/// it would stack a store at every activation.
#[cfg(target_os = "linux")]
pub(crate) fn read_mountinfo() -> Result<String> {
    std::fs::read_to_string(MOUNTINFO).map_err(|cause| Error::FileUnreadable {
        path: MOUNTINFO.to_owned(),
        cause,
    })
}

/// One line of `/proc/self/mountinfo`, borrowed from the table.
#[cfg(any(target_os = "linux", test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct MountEntry<'table> {
    /// The mount point as the kernel writes it, with `\ooo` octal escapes.
    pub(crate) mount_point: &'table str,
    /// The filesystem type, the first field after the lone `-`.
    pub(crate) filesystem: &'table str,
    /// The super-block options, the third field after the lone `-`.
    pub(crate) super_options: &'table str,
}

/// One mount table line, or none when it does not have the documented shape.
///
/// The mount point is field 5; the optional fields after the mount options run
/// to a lone `-`, after which come the type, the source and the super-block
/// options (proc(5)).
#[cfg(any(target_os = "linux", test))]
pub(crate) fn parse_mount_entry(line: &str) -> Option<MountEntry<'_>> {
    let mut fields = line.split(' ');
    let mount_point = fields.nth(4)?;
    let mut after = fields.skip_while(|field| *field != "-").skip(1);
    let filesystem = after.next()?;
    let _source = after.next()?;
    let super_options = after.next()?;
    Some(MountEntry {
        mount_point,
        filesystem,
        super_options,
    })
}

/// The topmost mount at exactly this path, if the path is a mount point.
///
/// The kernel lists a namespace's mounts in the order they were made, so of
/// two stacked at one point the later line is the one the path reaches.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn mount_entry_at<'table>(
    mountinfo: &'table str,
    path: &Path,
) -> Option<MountEntry<'table>> {
    use std::os::unix::ffi::OsStrExt as _;

    let wanted = path.as_os_str().as_bytes();
    mountinfo
        .lines()
        .rev()
        .filter_map(parse_mount_entry)
        .find(|entry| unescape_octal(entry.mount_point).eq(wanted.iter().copied()))
}

/// The bytes of a mount table field, with each `\ooo` escape decoded.
///
/// The kernel escapes space, tab, newline and backslash this way; a backslash
/// not followed by three octal digits is kept as it is.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn unescape_octal(field: &str) -> impl Iterator<Item = u8> + '_ {
    let mut pieces = field.split('\\');
    let first = pieces.next().unwrap_or_default();
    let escaped = pieces.map(|piece| {
        let code = piece
            .get(..3)
            .filter(|digits| digits.bytes().all(|digit| matches!(digit, b'0'..=b'7')))
            .and_then(|digits| u8::from_str_radix(digits, 8).ok());
        match code {
            Some(byte) => (byte, piece.get(3..).unwrap_or_default()),
            None => (b'\\', piece),
        }
    });
    first
        .bytes()
        .chain(escaped.flat_map(|(byte, rest)| std::iter::once(byte).chain(rest.bytes())))
}

/// Whether the mount at the mount point, if it is one, serves the request.
///
/// Only a mount at the path itself counts: a directory on a tmpfs `/run` is
/// not a store. ramfs is never swapped, so it is accepted for either request;
/// for a tmpfs request that is what the `noswap` fallback mounts, and mounting
/// again on top of it at every activation would stack stores. A tmpfs is
/// accepted only for a tmpfs request and only with `noswap` among its
/// super-block options. A ramfs request accepts only ramfs.
///
/// Anything else is mounted over, and what it covers stays in memory,
/// unreachable, until reboot. So turning tmpfs on for a running host keeps the
/// existing ramfs; turning it off mounts ramfs over the existing tmpfs; and a
/// tmpfs store without `noswap` gets a `noswap` store over it.
#[cfg(any(target_os = "linux", test))]
pub(crate) fn store_already_mounted(use_tmpfs: bool, entry: Option<&MountEntry<'_>>) -> bool {
    entry.is_some_and(|entry| match entry.filesystem {
        "ramfs" => true,
        "tmpfs" => {
            use_tmpfs
                && entry
                    .super_options
                    .split(',')
                    .any(|option| option == "noswap")
        }
        _ => false,
    })
}

/// `mount(2)`, through a safe wrapper.
#[cfg(target_os = "linux")]
fn mount_memory_backed(mount_point: &Path, use_tmpfs: bool) -> Result<&'static str> {
    use rustix::mount::{MountFlags, mount};

    let flags = MountFlags::NODEV | MountFlags::NOSUID | MountFlags::NOEXEC;
    mount_attempts(mount_point, use_tmpfs, |filesystem, data| {
        mount(filesystem, mount_point, filesystem, flags, data)
    })
}

/// The sequence of mounts a store request makes, with the syscall handed in
/// as `(filesystem, data)`, returning the filesystem that was mounted.
///
/// The mount data is a C string because that is what the syscall takes; every
/// spelling is a literal, so none is assembled at runtime.
#[cfg(any(target_os = "linux", test))]
fn mount_attempts(
    mount_point: &Path,
    use_tmpfs: bool,
    mut mount: impl FnMut(&str, &std::ffi::CStr) -> rustix::io::Result<()>,
) -> Result<&'static str> {
    let failed = |filesystem: &str, cause: rustix::io::Errno| Error::InstallMountFailed {
        path: mount_point.display().to_string(),
        filesystem: filesystem.to_owned(),
        cause: io::Error::from(cause),
    };
    let ramfs = |mount: &mut dyn FnMut(&str, &std::ffi::CStr) -> rustix::io::Result<()>| {
        mount("ramfs", c"mode=0751")
            .map(|()| "ramfs")
            .map_err(|cause| failed("ramfs", cause))
    };

    if !use_tmpfs {
        return ramfs(&mut mount);
    }

    // `noswap` is younger than the kernels this may run on, and a kernel that
    // does not know it rejects the whole mount with EINVAL. A tmpfs without it
    // can be swapped to disk, which ramfs cannot, so the fallback is ramfs.
    match mount("tmpfs", c"noswap,mode=0751") {
        Ok(()) => Ok("tmpfs"),
        Err(rustix::io::Errno::INVAL) => ramfs(&mut mount),
        Err(cause) => Err(failed("tmpfs", cause)),
    }
}

/// Refuse a store symlink path something that is not a symlink already holds.
///
/// Read before anything is mounted, decrypted or written: publication refuses
/// such a destination anyway, and a run that only discovered it at the swap
/// would have mounted a store and written a generation of plaintext first.
/// The path is left exactly as it was found — removing it is how another
/// component's store gets deleted by this one.
fn refuse_occupied_store(symlink_path: &Path) -> Result<()> {
    match std::fs::symlink_metadata(symlink_path) {
        Ok(found) if !found.is_symlink() => Err(non_symlink_destination(symlink_path)),
        _ => Ok(()),
    }
}

/// The refusal a destination that exists and is not a symlink carries.
fn non_symlink_destination(destination: &Path) -> Error {
    layout_error(&format!(
        "installation refuses to replace a non-symlink destination: {}",
        destination.display()
    ))
}

/// The number the next generation directory is named.
///
/// Start at one without a recognized counter; never reuse an exhausted counter.
fn next_generation(symlink_path: &Path) -> Result<u64> {
    let previous = match std::fs::read_link(symlink_path) {
        Ok(target) => generation_of(&target).unwrap_or(0),
        Err(error) if error.kind() == io::ErrorKind::NotFound => 0,
        Err(error) => return Err(unwritable(symlink_path, error)),
    };
    previous
        .checked_add(1)
        .ok_or_else(|| layout_error("the generation counter is exhausted"))
}

/// The generation number a symlink target names, if it names one.
fn generation_of(target: &Path) -> Option<u64> {
    target.file_name()?.to_str()?.parse().ok()
}

/// A directory at exactly this mode, whatever the umask is.
fn make_directory(path: &Path, mode: u32) -> Result<()> {
    if !path.is_dir() {
        DirBuilder::new()
            .recursive(true)
            .mode(mode)
            .create(path)
            .map_err(|cause| unwritable(path, cause))?;
    }
    std::fs::set_permissions(path, Permissions::from_mode(mode))
        .map_err(|cause| unwritable(path, cause))
}

/// One entry's file, at exactly its declared mode.
fn write_entry(destination: &Path, value: &Secret, mode: u32) -> Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(mode)
        .open(destination)
        .map_err(|cause| unwritable(destination, cause))?;
    value
        .write_to(&mut file)
        .and_then(|()| io::Write::flush(&mut file))
        .map_err(|cause| unwritable(destination, cause))?;
    std::fs::set_permissions(destination, Permissions::from_mode(mode))
        .map_err(|cause| unwritable(destination, cause))
}

/// `chown`, through a safe wrapper.
fn own(path: &Path, uid: u32, gid: u32) -> Result<()> {
    rustix::fs::chown(path, Some(Uid::from_raw(uid)), Some(Gid::from_raw(gid)))
        .map_err(|cause| unwritable(path, io::Error::from(cause)))
}

/// Whether the previous generation held something other than this value.
///
/// A path with nothing at it is a new entry, which counts as changed; a value
/// that reads back identically is not, and neither restarts nor reloads
/// anything.
fn differs(previous: &Path, value: &Secret) -> bool {
    let Ok(mut file) = File::open(previous) else {
        return true;
    };
    Secret::read_from(&mut file).map_or(true, |held| !held.equals(value))
}

/// The units the changed entries name, or nothing at all when there is no
/// previous generation to have changed from.
///
/// `previous_exists` is whether the store's symlink is there, and the early
/// return on it is the stage-2-init case: on a first install every entry is
/// new, so every entry reads as changed, and a run that propagated from that
/// would restart every unit the manifest names on a machine that is still
/// coming up. There is nothing to restart because nothing was running.
fn units_of(
    changed: &[&ManifestSecret],
    previous_exists: bool,
) -> (BTreeSet<String>, BTreeSet<String>) {
    if !previous_exists {
        return (BTreeSet::new(), BTreeSet::new());
    }
    let collect = |units: fn(&ManifestSecret) -> &Vec<String>| -> BTreeSet<String> {
        changed
            .iter()
            .flat_map(|entry| units(entry).iter().cloned())
            .collect()
    };
    let restart = collect(|entry| &entry.restart_units);
    let mut reload = collect(|entry| &entry.reload_units);
    reload.retain(|unit| !restart.contains(unit));
    (restart, reload)
}

/// Restart and reload the units named.
///
/// Two mechanisms, selected by [`RESTART_VIA_SYSTEMCTL`] and nothing else: the
/// unit sets it and the activation script does not, so the same code serves
/// both registration paths.
#[cfg(not(target_os = "macos"))]
pub(crate) fn propagate(
    restart: &BTreeSet<String>,
    reload: &BTreeSet<String>,
    user_mode: bool,
) -> Result<()> {
    if restart.is_empty() && reload.is_empty() {
        return Ok(());
    }
    if user_mode || std::env::var_os(RESTART_VIA_SYSTEMCTL).is_some() {
        let systemctl = PathBuf::from(
            std::env::var_os("SAFIX_SYSTEMCTL").unwrap_or_else(|| "systemctl".into()),
        );
        return systemctl_hooks(&systemctl, restart, reload, user_mode);
    }

    for (list, units) in [(RESTART_LIST, restart), (RELOAD_LIST, reload)] {
        if units.is_empty() {
            continue;
        }
        let path = Path::new(list);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|cause| unwritable(parent, cause))?;
        }
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .map_err(|cause| unwritable(path, cause))?;
        for unit in units {
            io::Write::write_all(&mut file, format!("{unit}\n").as_bytes())
                .map_err(|cause| unwritable(path, cause))?;
        }
    }
    Ok(())
}

/// `systemctl --no-block restart` or `reload` for each unit, one unit to a
/// run, in the user manager at user scope.
///
/// This runs after the new generation is published, so a failure cannot undo
/// anything: every unit is still attempted, and one refusal names each unit
/// that was not restarted or reloaded, with systemctl's exit status or the
/// reason it could not be run at all, so an operator knows which units still
/// hold old values. One unit to a run is what lets the refusal name the unit:
/// systemctl's status for a run naming several does not say which one failed.
///
/// The program is handed in so that a test can stand a recording script in for
/// systemd.
#[cfg(any(not(target_os = "macos"), test))]
pub(crate) fn systemctl_hooks(
    systemctl: &Path,
    restart: &BTreeSet<String>,
    reload: &BTreeSet<String>,
    user_mode: bool,
) -> Result<()> {
    let failed: Vec<String> = [("restart", restart), ("reload", reload)]
        .into_iter()
        .flat_map(|(verb, units)| units.iter().map(move |unit| (verb, unit)))
        .filter_map(|(verb, unit)| {
            let mut command = Command::new(systemctl);
            if user_mode {
                command.arg("--user");
            }
            match command
                .arg("--no-block")
                .arg(verb)
                .arg("--")
                .arg(unit)
                .stdin(Stdio::null())
                .status()
            {
                Ok(status) if status.success() => None,
                Ok(status) => Some(format!("{verb} '{unit}' ({status})")),
                Err(cause) => Some(format!(
                    "{verb} '{unit}' ({} could not be run: {cause})",
                    systemctl.display()
                )),
            }
        })
        .collect();
    if failed.is_empty() {
        return Ok(());
    }
    Err(hook_refusal(
        "these units were not restarted or reloaded",
        &failed,
    ))
}

/// The one refusal for a post-publication hook that did not take, whatever the
/// service manager: it says the new values are published, then names what was
/// left on old values.
fn hook_refusal(left: &str, failed: &[String]) -> Error {
    layout_error(&format!(
        "service manager refused a post-publication hook; the new values are published, and {left}: {}",
        failed.join(", ")
    ))
}

/// Restart the launchd jobs named, on darwin.
///
/// launchd has no reload: a manifest naming a reload hook is refused before
/// anything is mounted ([`refuse_reload_hooks`]), and one reaching here is
/// refused too rather than dropped.
#[cfg(target_os = "macos")]
pub(crate) fn propagate(
    restart: &BTreeSet<String>,
    reload: &BTreeSet<String>,
    user_mode: bool,
) -> Result<()> {
    if !reload.is_empty() {
        return Err(layout_error("launchd has no reload verb for a reload hook"));
    }
    kickstart(
        Path::new(LAUNCHCTL),
        restart,
        user_mode,
        rustix::process::getuid().as_raw(),
    )
}

/// `launchctl kickstart -k` for each label, which stops a running job and
/// starts it again.
///
/// This runs after the new generation is published, so a failure cannot undo
/// anything: every label is still attempted, and one refusal names each label
/// that was not restarted, with launchctl's exit status or the reason it could
/// not be run at all, so an operator knows which jobs still hold old values.
///
/// The program is handed in so that a test can stand a recording script in for
/// launchd on any platform.
#[cfg(any(target_os = "macos", test))]
fn kickstart(launchctl: &Path, labels: &BTreeSet<String>, user_mode: bool, uid: u32) -> Result<()> {
    let failed: Vec<String> = labels
        .iter()
        .filter_map(|label| {
            let target = launchd_target(user_mode, uid, label);
            match Command::new(launchctl)
                .arg("kickstart")
                .arg("-k")
                .arg(&target)
                .stdin(Stdio::null())
                .status()
            {
                Ok(status) if status.success() => None,
                Ok(status) => Some(format!("'{target}' ({status})")),
                Err(cause) => Some(format!(
                    "'{target}' ({} could not be run: {cause})",
                    launchctl.display()
                )),
            }
        })
        .collect();
    if failed.is_empty() {
        return Ok(());
    }
    Err(hook_refusal("these jobs were not restarted", &failed))
}

/// A label in the launchd domain the installation's scope belongs to: the
/// system domain, or at user scope the user's gui domain, which is where
/// home-manager loads its agents.
#[cfg(any(target_os = "macos", test))]
fn launchd_target(user_mode: bool, uid: u32, label: &str) -> String {
    if user_mode {
        format!("gui/{uid}/{label}")
    } else {
        format!("system/{label}")
    }
}

/// Refuse a manifest naming a reload hook, before anything is mounted or
/// decrypted, on a platform whose service manager has no reload.
#[cfg(any(target_os = "macos", test))]
fn refuse_reload_hooks<'a>(mut entries: impl Iterator<Item = &'a ManifestSecret>) -> Result<()> {
    entries
        .find(|entry| !entry.reload_units.is_empty())
        .map_or(Ok(()), |entry| {
            Err(layout_error(&format!(
                "'{}' names reloadUnits, which launchd has no verb for; name its label in restartUnits instead",
                entry.name
            )))
        })
}

/// Roll back unpublished generations and external symlink changes on ordinary errors.
struct PendingGeneration<'a> {
    path: &'a Path,
    published: bool,
}

impl Drop for PendingGeneration<'_> {
    fn drop(&mut self) {
        if !self.published {
            let _ = std::fs::remove_dir_all(self.path);
        }
    }
}

/// What a prepared placement puts at its destination.
enum Candidate<'t> {
    /// A symbolic link to this target.
    Link(&'t Path),
    /// A regular file holding the bytes of this generation file, at the
    /// entry's own mode and, at system scope, its owner and group.
    Copy {
        source: PathBuf,
        resolved: Resolved,
        ownership: bool,
    },
}

/// One destination outside the store, made ready beside itself in a private
/// directory so that publishing it is one rename and undoing it is another.
struct PreparedLink<'a> {
    directory: PathBuf,
    destination: &'a Path,
    previous: bool,
    published: bool,
    committed: bool,
}

impl<'a> PreparedLink<'a> {
    /// Prepare `candidate` for `destination`, or `None` where the destination
    /// already is the link asked for.
    ///
    /// The destination may hold nothing, a symbolic link, or a regular file
    /// the last installation placed as a copy; anything else is refused and
    /// left as it was found. What it holds is kept in the private directory
    /// as `previous` — the link re-made, the file hard-linked — until the
    /// installation commits.
    fn prepare(
        candidate: Candidate<'_>,
        destination: &'a Path,
        ordinal: usize,
        placed: &CopyRecord,
    ) -> Result<Option<Self>> {
        enum Previous {
            Link(PathBuf),
            Copy,
        }
        let previous = match std::fs::symlink_metadata(destination) {
            Ok(metadata) if metadata.is_symlink() => Some(Previous::Link(
                std::fs::read_link(destination).map_err(|cause| unwritable(destination, cause))?,
            )),
            Ok(metadata) if metadata.is_file() && placed.placed(destination) => {
                Some(Previous::Copy)
            }
            Ok(_) => return Err(non_symlink_destination(destination)),
            Err(cause) if cause.kind() == io::ErrorKind::NotFound => None,
            Err(cause) => return Err(unwritable(destination, cause)),
        };
        if let (Candidate::Link(target), Some(Previous::Link(previous))) = (&candidate, &previous)
            && previous == target
        {
            return Ok(None);
        }
        let parent = destination
            .parent()
            .ok_or_else(|| layout_error("installation path has no parent"))?;
        std::fs::create_dir_all(parent).map_err(|cause| unwritable(parent, cause))?;
        let directory = parent.join(format!(".safix-link-{}-{ordinal}", std::process::id()));
        let mut builder = std::fs::DirBuilder::new();
        std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
        builder
            .create(&directory)
            .map_err(|cause| unwritable(&directory, cause))?;
        let prepared = Self {
            directory,
            destination,
            previous: previous.is_some(),
            published: false,
            committed: false,
        };
        let kept = prepared.directory.join("previous");
        match previous {
            Some(Previous::Link(previous)) => {
                symlink(previous, &kept).map_err(|cause| unwritable(destination, cause))?;
            }
            Some(Previous::Copy) => {
                std::fs::hard_link(destination, &kept)
                    .map_err(|cause| unwritable(destination, cause))?;
            }
            None => {}
        }
        let staged = prepared.directory.join("candidate");
        match candidate {
            Candidate::Link(target) => {
                symlink(target, &staged).map_err(|cause| unwritable(destination, cause))?;
            }
            Candidate::Copy {
                source,
                resolved,
                ownership,
            } => {
                let value = Secret::read_from(&mut File::open(&source).map_err(|cause| {
                    Error::FileUnreadable {
                        path: source.display().to_string(),
                        cause,
                    }
                })?)?;
                write_entry(&staged, &value, resolved.mode)?;
                if ownership {
                    own(&staged, resolved.uid, resolved.gid)?;
                }
            }
        }
        Ok(Some(prepared))
    }

    fn publish(&mut self) -> Result<()> {
        std::fs::rename(self.directory.join("candidate"), self.destination)
            .map_err(|cause| unwritable(self.destination, cause))?;
        self.published = true;
        Ok(())
    }
}

impl Drop for PreparedLink<'_> {
    fn drop(&mut self) {
        if self.published && !self.committed {
            let restored = if self.previous {
                std::fs::rename(self.directory.join("previous"), self.destination)
            } else {
                std::fs::remove_file(self.destination)
            };
            if restored.is_err() {
                // Keep the private backup if the filesystem also refuses rollback.
                return;
            }
        }
        let _ = std::fs::remove_dir_all(&self.directory);
    }
}

/// Remove every generation directory but the last `keep`, and never the one
/// the store's symlink names.
///
/// `keep` counts from the generation just written, which is the newest by
/// construction: a run that wrote generation 7 with `keepGenerations = 2`
/// leaves 6 and 7.
///
/// The symlink's own target is kept whatever the arithmetic says, and that is
/// a guard rather than a redundancy: the generation a reader is reading
/// through right now is the one file set the store cannot lose, and any
/// future path that writes a generation without swapping onto it — a dry run
/// did exactly this — turns a count into a deletion of the live store.
fn prune(mount_point: &Path, keep: usize, symlink_path: &Path, newest: u64) -> Result<()> {
    if keep == 0 {
        return Ok(());
    }
    let Ok(entries) = std::fs::read_dir(mount_point) else {
        return Ok(());
    };
    let live = std::fs::read_link(symlink_path)
        .ok()
        .and_then(|target| generation_of(&target));
    let oldest_kept = newest.saturating_sub(keep.try_into().unwrap_or(u64::MAX).saturating_sub(1));
    for found in entries.flatten() {
        let path = found.path();
        let Some(generation) = generation_of(&path) else {
            continue;
        };
        if generation < oldest_kept && Some(generation) != live {
            std::fs::remove_dir_all(&path).map_err(|cause| unwritable(&path, cause))?;
        }
    }
    Ok(())
}

/// The refusal a filesystem step that failed carries.
fn unwritable(path: &Path, cause: io::Error) -> Error {
    Error::FileUnwritable {
        path: path.display().to_string(),
        cause,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::progress::Recorded;

    /// The manifest every test here mutates one field of.
    ///
    /// A real one: the fleet is `alice` and `bob`, the paths are the store's
    /// own defaults, and the document names are the ones the resolver mints.
    fn manifest_json() -> serde_json::Value {
        serde_json::json!({
            "version": 1,
            "secrets": [ secret_json() ],
            "secretsMountPoint": "/run/safix.d",
            "symlinkPath": "/run/safix",
            "keepGenerations": 1,
            "ageKeyFile": "/var/lib/safix/keys.txt",
            "ageSshKeyPaths": [ "/etc/ssh/ssh_host_ed25519_key" ],
            "useTmpfs": false,
            "userMode": false,
            "logging": { "keyImport": false, "secretChanges": false },
            "manifestInputHash": "0000000000000000000000000000000000000000000000000000000000000000"
        })
    }

    fn secret_json() -> serde_json::Value {
        serde_json::json!({
            "name": "alice-alone",
            "key": "alice-alone",
            "path": "/run/safix/alice-alone",
            "owner": null,
            "group": null,
            "uid": 0,
            "gid": 0,
            "sopsFile": "/nix/store/xxx-secrets.yaml",
            "format": "yaml",
            "mode": "0400",
            "restartUnits": [],
            "reloadUnits": []
        })
    }

    #[test]
    fn continuous_ciphertext_keeps_consumer_evidence_until_replaced() {
        use crate::host::Installation;
        let mut input = manifest_json();
        set(
            &mut input,
            "/templates",
            serde_json::json!([{
                "name":"env", "content":"TOKEN=<safix:alice-alone>", "path":"/run/safix/env",
                "uid":0, "gid":0, "mode":"0400", "restartUnits":["app.service"], "reloadUnits":[]
            }]),
        );
        let manifest: Manifest = serde_json::from_value(input).expect("valid template");
        let publish = |hash: &str, previous: Option<&Installation>| {
            let mut record =
                Installation::new(BTreeMap::from([("alice.yaml".into(), hash.into())]), None)
                    .expect("receipt");
            record
                .track(&manifest, previous, |_| Ok("alice.yaml"))
                .expect("evidence");
            record
        };
        let hash = "a".repeat(64);
        let mut first = publish(&hash, None);
        first.pending(&BTreeSet::from(["app.service".into()]), &BTreeSet::new());
        first.actions.first_mut().expect("listener").result = "failed".into();
        first.sync_actions();
        let same = publish(&hash, Some(&first));
        assert!(same.entry("other.yaml", &hash).is_none());
        let receipt = same.entry("alice.yaml", &hash).expect("matching document");
        assert_eq!(receipt.since, first.generation);
        assert_eq!(receipt.actions.first().expect("template").result, "failed");
        let changed = publish(&"b".repeat(64), Some(&same));
        assert!(changed.entry("alice.yaml", &hash).is_none());
        let restored = publish(&hash, Some(&changed));
        let now = restored.entry("alice.yaml", &hash).expect("restored");
        assert_ne!(now.since, receipt.since);
        assert_eq!(now.actions.first().expect("template").result, "pending");
    }

    /// One field of a fixture, set by JSON pointer, whether or not the
    /// fixture already carries it.
    ///
    /// A pointer rather than `json["secrets"][0]["mode"]`, because indexing a
    /// `serde_json::Value` panics on a path that is not there and this
    /// workspace denies the construction that can. Adding a field the fixture
    /// does not have is deliberate rather than accidental here: several tests
    /// are about exactly that — a manifest carrying `templates`, an entry
    /// carrying `neededFor` — so a missing pointer means the parent
    /// object, and only a missing parent is the fixture having drifted.
    fn set(json: &mut serde_json::Value, pointer: &str, value: serde_json::Value) {
        if let Some(slot) = json.pointer_mut(pointer) {
            *slot = value;
            return;
        }
        let (parent, field) = pointer.rsplit_once('/').unwrap_or(("", pointer));
        match json
            .pointer_mut(parent)
            .and_then(serde_json::Value::as_object_mut)
        {
            Some(object) => {
                object.insert(field.to_owned(), value);
            }
            None => unreachable!("the fixture has no object at '{parent}'"),
        }
    }

    fn entry_named(name: &str, key: &str) -> ManifestSecret {
        let mut json = secret_json();
        set(
            &mut json,
            "/name",
            serde_json::Value::String(name.to_owned()),
        );
        set(&mut json, "/key", serde_json::Value::String(key.to_owned()));
        serde_json::from_value(json).expect("the fixture entry parses")
    }

    fn document_of(json: &serde_json::Value) -> Secret {
        let text = json.to_string();
        Secret::read_from(&mut text.as_bytes()).expect("a document reads")
    }

    fn rendered(value: &Secret) -> String {
        let mut bytes = Vec::new();
        value.write_to(&mut bytes).expect("a value writes");
        String::from_utf8(bytes).expect("the fixture value is text")
    }

    #[test]
    fn a_version_this_binary_does_not_know_is_refused_naming_both() {
        let mut json = manifest_json();
        set(&mut json, "/version", serde_json::json!(2));
        let manifest: Manifest = serde_json::from_value(json).expect("it parses");
        let refusal = manifest
            .validate_version()
            .expect_err("version 2 is not read");
        assert_eq!(refusal.code().as_str(), "safix::manifest_version_unknown");
        assert!(refusal.to_string().contains("version 2"));
        assert!(refusal.to_string().contains("version 1"));
    }

    #[test]
    fn an_unknown_entry_field_is_refused_rather_than_ignored() {
        let mut json = manifest_json();
        set(
            &mut json,
            "/secrets/0/neededForUser",
            serde_json::json!(true),
        );
        let refusal = serde_json::from_value::<Manifest>(json)
            .expect_err("an entry field this runtime does not declare is refused");
        assert!(refusal.to_string().contains("neededForUser"));
    }

    #[test]
    fn an_unknown_top_level_field_is_refused_rather_than_ignored() {
        let mut json = manifest_json();
        set(&mut json, "/template", serde_json::json!([]));
        let refusal = serde_json::from_value::<Manifest>(json)
            .expect_err("a top-level field this runtime does not declare is refused");
        assert!(refusal.to_string().contains("template"));
    }

    #[test]
    fn a_format_outside_the_enum_is_refused() {
        let mut json = manifest_json();
        set(&mut json, "/secrets/0/format", serde_json::json!("toml"));
        assert!(serde_json::from_value::<Manifest>(json).is_err());
    }

    #[test]
    fn a_manifest_that_is_not_there_is_refused_naming_the_path() {
        let refusal = load(Path::new("/nonexistent/safix-manifest.json"))
            .expect_err("nothing is there to read");
        assert_eq!(refusal.code().as_str(), "safix::manifest_unreadable");
        assert!(
            refusal
                .to_string()
                .contains("/nonexistent/safix-manifest.json")
        );
    }

    #[test]
    fn a_manifest_that_is_not_json_is_refused_naming_the_path() {
        let directory = scratch("unparsable");
        let path = directory.join("manifest.json");
        std::fs::write(&path, "not json at all").expect("the fixture writes");
        let refusal = load(&path).expect_err("that is not a manifest");
        assert_eq!(refusal.code().as_str(), "safix::manifest_unparsable");
        assert!(refusal.to_string().contains("manifest.json"));
    }

    /// A sops document as sops writes one: the mapping keys in the clear, the
    /// leaf values enciphered. Nothing here is a real ciphertext and nothing
    /// decrypts it — the point is that the key names are readable without an
    /// identity, which is what the document check mode rests on.
    fn ciphertext_document(directory: &Path, name: &str) -> PathBuf {
        let path = directory.join(name);
        std::fs::write(
            &path,
            "alice-alone: ENC[AES256_GCM,data:ZmFrZQ==,iv:aXY=,tag:dGFn,type:str]\n\
             services:\n\
             \x20   nginx:\n\
             \x20       token: ENC[AES256_GCM,data:ZGVlcA==,iv:aXY=,tag:dGFn,type:str]\n\
             sops:\n\
             \x20   age: []\n",
        )
        .expect("the fixture writes");
        path
    }

    #[test]
    fn the_document_check_resolves_every_key_without_decrypting_anything() {
        let directory = scratch("document-check");
        let document = ciphertext_document(&directory, "secrets.yaml");

        let mut json = manifest_json();
        set(
            &mut json,
            "/secrets/0/sopsFile",
            serde_json::json!(document.display().to_string()),
        );
        set(
            &mut json,
            "/secrets/0/key",
            serde_json::json!("services/nginx/token"),
        );
        let manifest: Manifest = serde_json::from_value(json).expect("it parses");

        // No identity is named anywhere and no sops is reachable: a check that
        // decrypted could not pass this.
        check_documents(&manifest, CheckMode::Document)
            .expect("the key is in the document's cleartext structure");
    }

    #[test]
    fn the_document_check_refuses_a_key_the_document_does_not_hold() {
        let directory = scratch("document-absent-key");
        let document = ciphertext_document(&directory, "secrets.yaml");

        let mut json = manifest_json();
        set(
            &mut json,
            "/secrets/0/sopsFile",
            serde_json::json!(document.display().to_string()),
        );
        set(
            &mut json,
            "/secrets/0/key",
            serde_json::json!("services/nginx/absent"),
        );
        let manifest: Manifest = serde_json::from_value(json).expect("it parses");

        let refusal =
            check_documents(&manifest, CheckMode::Document).expect_err("that key is not in it");
        assert_eq!(refusal.code().as_str(), "safix::manifest_key_missing");
        assert!(refusal.to_string().contains("services/nginx/absent"));
        assert!(refusal.to_string().contains("secrets.yaml"));
    }

    #[test]
    fn the_document_check_refuses_a_document_that_is_not_there_naming_it() {
        let mut json = manifest_json();
        set(
            &mut json,
            "/secrets/0/sopsFile",
            serde_json::json!("/nowhere/at/all.yaml"),
        );
        let manifest: Manifest = serde_json::from_value(json).expect("it parses");

        let refusal =
            check_documents(&manifest, CheckMode::Document).expect_err("nothing is there to open");
        assert_eq!(refusal.code().as_str(), "safix::file_unreadable");
        assert!(refusal.to_string().contains("/nowhere/at/all.yaml"));
    }

    #[test]
    fn a_user_mode_manifest_checks_without_a_runtime_directory_to_expand_against() {
        let directory = scratch("check-user-mode");
        let document = ciphertext_document(&directory, "secrets.yaml");

        let mut json = manifest_json();
        set(&mut json, "/userMode", serde_json::json!(true));
        set(
            &mut json,
            "/secretsMountPoint",
            serde_json::json!("%r/safix.d"),
        );
        set(&mut json, "/symlinkPath", serde_json::json!("%r/safix"));
        set(
            &mut json,
            "/secrets/0/path",
            serde_json::json!("%r/safix/alice-alone"),
        );
        set(
            &mut json,
            "/secrets/0/sopsFile",
            serde_json::json!(document.display().to_string()),
        );
        let path = directory.join("manifest.json");
        std::fs::write(&path, json.to_string()).expect("the fixture writes");

        // `%r` is a session's runtime directory and a check mode runs where
        // there is no session: the manifest derivation's own check phase is a
        // nix build. Expansion is step 1 of the installation and of nothing
        // else, so neither mode may reach it — a user-scope manifest that
        // refused here would refuse in every sandbox.
        for mode in [CheckMode::Manifest, CheckMode::Document] {
            let options = Options {
                check_mode: mode,
                ignore_passwd: true,
                dry_run: false,
                managed: false,
            };
            run(&path, &options, &Recorded::default())
                .expect("a check mode validates the manifest as written");
        }
    }

    #[test]
    fn a_mode_that_is_not_octal_is_refused_naming_the_entry() {
        let mut json = manifest_json();
        set(&mut json, "/secrets/0/mode", serde_json::json!("0o400"));
        let manifest: Manifest = serde_json::from_value(json).expect("it parses");
        let refusal = validate(&manifest, false).expect_err("that is not a mode");
        assert_eq!(refusal.code().as_str(), "safix::manifest_mode_unparsable");
        assert!(refusal.to_string().contains("alice-alone"));
    }

    #[test]
    fn an_owner_this_host_does_not_declare_is_refused_naming_the_entry() {
        let mut json = manifest_json();
        set(
            &mut json,
            "/secrets/0/owner",
            serde_json::json!("nobody-by-that-name"),
        );
        let manifest: Manifest = serde_json::from_value(json).expect("it parses");
        let refusal = validate(&manifest, false).expect_err("no such user");
        assert_eq!(refusal.code().as_str(), "safix::manifest_owner_unknown");
        assert!(refusal.to_string().contains("nobody-by-that-name"));
    }

    #[test]
    fn a_group_this_host_does_not_declare_is_refused_naming_the_entry() {
        let mut json = manifest_json();
        set(
            &mut json,
            "/secrets/0/group",
            serde_json::json!("no-such-group-here"),
        );
        let manifest: Manifest = serde_json::from_value(json).expect("it parses");
        let refusal = validate(&manifest, false).expect_err("no such group");
        assert_eq!(refusal.code().as_str(), "safix::manifest_group_unknown");
        assert!(refusal.to_string().contains("no-such-group-here"));
    }

    #[test]
    fn a_numeric_owner_needs_no_database_and_ignore_passwd_forces_zero() {
        let mut json = manifest_json();
        set(&mut json, "/secrets/0/owner", serde_json::json!("4242"));
        set(&mut json, "/secrets/0/group", serde_json::json!("4243"));
        let manifest: Manifest = serde_json::from_value(json).expect("it parses");

        let resolved = validate(&manifest, false).expect("a numeric owner resolves to itself");
        assert_eq!(
            resolved.first().map(|one| (one.uid, one.gid)),
            Some((4242, 4243))
        );

        let forced = validate(&manifest, true).expect("ignore-passwd looks nothing up");
        assert_eq!(forced.first().map(|one| (one.uid, one.gid)), Some((0, 0)));
        assert_eq!(forced.first().map(|one| one.mode), Some(0o400));
    }

    #[test]
    fn a_flat_key_resolves() {
        let document = document_of(&serde_json::json!({ "alice-alone": "a value" }));
        let value = extract_key(&document, &entry_named("alice-alone", "alice-alone"))
            .expect("the key is there");
        assert_eq!(rendered(&value), "a value");
    }

    #[test]
    fn a_nested_key_resolves_through_every_segment() {
        let document = document_of(&serde_json::json!({
            "services": { "nginx": { "token": "deep" } }
        }));
        let value = extract_key(&document, &entry_named("token", "services/nginx/token"))
            .expect("the nested key is there");
        assert_eq!(rendered(&value), "deep");
    }

    /// An extraction that must refuse, unwrapped.
    ///
    /// A `let ... else` rather than `expect_err`, which would need the
    /// success type to implement `Debug`: [`Secret`] deliberately does not,
    /// and `secret.rs` asserts that absence at compile time.
    macro_rules! refusal_of {
        ($outcome:expr, $why:literal) => {
            match $outcome {
                Ok(_) => unreachable!($why),
                Err(refusal) => refusal,
            }
        };
    }

    #[test]
    fn a_missing_leaf_is_refused_naming_the_key_and_the_document() {
        let document = document_of(&serde_json::json!({ "services": { "nginx": {} } }));
        let refusal = refusal_of!(
            extract_key(&document, &entry_named("token", "services/nginx/token")),
            "the leaf is absent"
        );
        assert_eq!(refusal.code().as_str(), "safix::manifest_key_missing");
        assert!(refusal.to_string().contains("services/nginx/token"));
        assert!(refusal.to_string().contains("secrets.yaml"));
    }

    #[test]
    fn a_segment_that_is_not_an_object_is_refused_rather_than_walked_into() {
        let document = document_of(&serde_json::json!({ "services": "a string" }));
        let refusal = refusal_of!(
            extract_key(&document, &entry_named("token", "services/nginx/token")),
            "a string has no members"
        );
        assert_eq!(refusal.code().as_str(), "safix::manifest_key_missing");
    }

    #[test]
    fn a_leaf_that_is_not_a_scalar_is_refused() {
        let document = document_of(&serde_json::json!({ "block": { "inner": "x" } }));
        let refusal = refusal_of!(
            extract_key(&document, &entry_named("block", "block")),
            "an object is not a value"
        );
        assert_eq!(refusal.code().as_str(), "safix::manifest_key_missing");
    }

    /// The no-plaintext-string claim, as a compile-time fact rather than a
    /// sentence: the extraction's result is the crate's own zeroizing type,
    /// which has no `Display`, no `ToString` and no accessor returning its
    /// bytes, so a caller cannot hold the plaintext as a `String` even
    /// carelessly.
    #[test]
    fn the_extraction_returns_the_zeroizing_type_rather_than_a_string() {
        let document = document_of(&serde_json::json!({ "alice-alone": "a value" }));
        let value: Secret = extract_key(&document, &entry_named("alice-alone", "alice-alone"))
            .expect("the key is there");
        let mut sink = Vec::new();
        value
            .write_to(&mut sink)
            .expect("its only egress is a write");
        assert_eq!(sink, b"a value");
    }

    #[test]
    fn a_number_and_a_boolean_leaf_render_as_they_are_written() {
        let document = document_of(&serde_json::json!({ "port": 8080, "on": true }));
        let port = extract_key(&document, &entry_named("port", "port")).expect("a number resolves");
        assert_eq!(rendered(&port), "8080");
        let flag = extract_key(&document, &entry_named("on", "on")).expect("a boolean resolves");
        assert_eq!(rendered(&flag), "true");
    }

    #[test]
    fn the_runtime_directory_is_substituted_and_doubling_is_a_literal_percent() {
        assert_eq!(
            expand_runtime_dir("%r/safix.d", "/run/user/1000"),
            "/run/user/1000/safix.d"
        );
        assert_eq!(
            expand_runtime_dir("100%% sure", "/run/user/1000"),
            "100% sure"
        );
        assert_eq!(
            expand_runtime_dir("%%r/literal", "/run/user/1000"),
            "%r/literal",
            "a doubled percent is a literal one, so %%r is not an expansion"
        );
        assert_eq!(
            expand_runtime_dir("/run/safix", "/run/user/1000"),
            "/run/safix"
        );
    }

    #[test]
    fn expansion_reaches_both_roots_and_every_entry_path() {
        let mut json = manifest_json();
        set(&mut json, "/userMode", serde_json::json!(true));
        set(
            &mut json,
            "/secretsMountPoint",
            serde_json::json!("%r/safix.d"),
        );
        set(&mut json, "/symlinkPath", serde_json::json!("%r/safix"));
        set(
            &mut json,
            "/secrets/0/path",
            serde_json::json!("%r/safix/alice-alone"),
        );
        let mut manifest: Manifest = serde_json::from_value(json).expect("it parses");
        expand_user_paths(&mut manifest, "/run/user/1000");

        assert_eq!(manifest.secrets_mount_point, "/run/user/1000/safix.d");
        assert_eq!(manifest.symlink_path, "/run/user/1000/safix");
        assert_eq!(
            manifest.secrets.first().map(|one| one.path.clone()),
            Some("/run/user/1000/safix/alice-alone".to_owned())
        );
    }

    #[test]
    fn the_generation_number_is_the_symlink_target_s_basename_incremented() {
        let directory = scratch("generations");
        let link = directory.join("safix");

        assert_eq!(
            next_generation(&link).expect("first generation"),
            1,
            "no store yet is generation 1"
        );

        symlink(directory.join("7"), &link).expect("the fixture links");
        assert_eq!(next_generation(&link).expect("next generation"), 8);

        std::fs::remove_file(&link).expect("the fixture unlinks");
        symlink(directory.join("not-a-number"), &link).expect("the fixture links");
        assert_eq!(
            next_generation(&link).expect("unrecognized counter"),
            1,
            "a target that names no generation is not a counter to continue from"
        );

        assert_eq!(generation_of(Path::new("/run/safix.d/12")), Some(12));
        assert_eq!(generation_of(Path::new("/run/safix.d/-1")), None);
    }

    #[test]
    fn pruning_never_removes_the_generation_the_symlink_names() {
        let mount_point = scratch("prune-live");
        let link = scratch("prune-live-store").join("safix");
        for generation in 1..=3_u64 {
            std::fs::create_dir_all(mount_point.join(generation.to_string()))
                .expect("the fixture makes a generation");
        }
        symlink(mount_point.join("1"), &link).expect("the fixture links");
        prune(&mount_point, 0, &link, 3).expect("unlimited retention");
        assert!(
            mount_point.join("2").is_dir(),
            "zero keeps even unlinked generations"
        );

        // keepGenerations = 1 against a newest of 3 would leave 3 alone, and
        // the live store is 1: an arithmetic prune deletes what a reader is
        // reading. It is not a hypothetical — a dry run writes a generation
        // it does not swap onto, which is exactly this shape.
        prune(&mount_point, 1, &link, 3).expect("the prune");

        assert!(
            mount_point.join("1").is_dir(),
            "the generation the symlink names survives whatever the count says"
        );
        assert!(
            !mount_point.join("2").is_dir(),
            "and the one nothing names does not"
        );
        assert!(mount_point.join("3").is_dir(), "nor does the newest go");
    }

    #[test]
    fn a_first_install_restarts_nothing_because_nothing_was_running() {
        let mut named = entry_named("alice-alone", "alice-alone");
        named.restart_units = vec!["nginx.service".to_owned()];
        named.reload_units = vec!["sshd.service".to_owned()];
        let changed = vec![&named];

        let (restart, reload) = units_of(&changed, false);
        assert!(
            restart.is_empty() && reload.is_empty(),
            "with no previous generation every entry reads as changed, and a \
             machine still coming up has nothing to restart"
        );

        let (restart, reload) = units_of(&changed, true);
        assert!(restart.contains("nginx.service"));
        assert!(reload.contains("sshd.service"));
    }

    #[test]
    fn an_absent_age_key_file_is_a_refusal_naming_the_path() {
        let directory = scratch("identity-absent");
        let mut json = manifest_json();
        set(&mut json, "/ageSshKeyPaths", serde_json::json!([]));
        set(
            &mut json,
            "/ageKeyFile",
            serde_json::json!(directory.join("nowhere.txt").display().to_string()),
        );
        let manifest: Manifest = serde_json::from_value(json).expect("it parses");

        let refusal = assemble_identity(&manifest, &directory, &Recorded::default())
            .expect_err("a named key file that is not there is fatal");
        assert_eq!(
            refusal.code().as_str(),
            "safix::identity_key_file_unreadable"
        );
        assert!(refusal.to_string().contains("nowhere.txt"));
    }

    #[test]
    fn a_present_key_file_is_appended_and_the_assembled_file_is_private() {
        let directory = scratch("identity-present");
        let key_file = directory.join("keys.txt");
        std::fs::write(&key_file, "AGE-SECRET-KEY-FIXTURE\n").expect("the fixture writes");

        let mut json = manifest_json();
        set(&mut json, "/ageSshKeyPaths", serde_json::json!([]));
        set(
            &mut json,
            "/ageKeyFile",
            serde_json::json!(key_file.display().to_string()),
        );
        let manifest: Manifest = serde_json::from_value(json).expect("it parses");

        let assembled = assemble_identity(&manifest, &directory, &Recorded::default())
            .expect("the key file is readable");
        let held = std::fs::read_to_string(&assembled).expect("the assembled file reads");
        assert!(held.contains("AGE-SECRET-KEY-FIXTURE"));

        let mode = std::fs::metadata(&assembled)
            .expect("it is there")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, IDENTITY_MODE);
    }

    #[test]
    fn three_ssh_keys_of_which_one_does_not_convert_leave_two_lines_and_one_complaint() {
        let directory = scratch("identity-ssh");
        let converter = directory.join("ssh-to-age");
        // Written by a child, because a test on another thread can fork while
        // a file is open here, and running a file open for writing is refused.
        let script = "#!/bin/sh\n\
             case \"$3\" in\n\
             *bad*) echo 'not an ssh key' >&2; exit 1 ;;\n\
             *) echo \"AGE-SECRET-KEY-$(basename \"$3\")\" ;;\n\
             esac\n";
        let written = Command::new("sh")
            .args(["-c", "printf %s \"$1\" > \"$2\" && chmod 755 \"$2\"", "sh"])
            .arg(script)
            .arg(&converter)
            .status()
            .expect("a shell runs");
        assert!(written.success(), "the fixture writes");

        let mut named = Vec::new();
        for name in ["good-one", "bad-one", "good-two"] {
            let path = directory.join(name);
            std::fs::write(&path, "ssh key material").expect("the fixture writes");
            named.push(path.display().to_string());
        }
        named.push(directory.join("absent-one").display().to_string());

        let mut json = manifest_json();
        set(&mut json, "/ageKeyFile", serde_json::Value::Null);
        set(&mut json, "/ageSshKeyPaths", serde_json::json!(named));
        let manifest: Manifest = serde_json::from_value(json).expect("it parses");

        let recorded = Recorded::default();
        let assembled = assemble_identity_with(&manifest, &directory, &recorded, &converter)
            .expect("an unconvertible key is not fatal");

        let held = std::fs::read_to_string(&assembled).expect("the assembled file reads");
        let lines: Vec<&str> = held.lines().filter(|line| !line.is_empty()).collect();
        assert_eq!(lines.len(), 2, "two of the three converted: {held}");
        assert!(held.contains("AGE-SECRET-KEY-good-one"));
        assert!(held.contains("AGE-SECRET-KEY-good-two"));

        let said = recorded.written();
        assert!(said.contains("bad-one"), "the skip is reported: {said}");
        assert!(
            said.contains("absent-one"),
            "the absence is reported: {said}"
        );
    }

    /// A scripted `mount(2)`: each call is recorded as `(filesystem, data)`
    /// and answered by the next result in turn.
    fn scripted(
        attempts: &mut Vec<(String, String)>,
        answers: Vec<rustix::io::Result<()>>,
    ) -> impl FnMut(&str, &std::ffi::CStr) -> rustix::io::Result<()> {
        let mut answers = answers.into_iter();
        move |filesystem: &str, data: &std::ffi::CStr| {
            attempts.push((filesystem.to_owned(), data.to_string_lossy().into_owned()));
            answers.next().expect("the script answers every attempt")
        }
    }

    fn attempted(filesystem: &str, data: &str) -> (String, String) {
        (filesystem.to_owned(), data.to_owned())
    }

    fn refused_filesystem(refusal: &Error) -> Option<&str> {
        match refusal {
            Error::InstallMountFailed { filesystem, .. } => Some(filesystem),
            _ => None,
        }
    }

    #[test]
    fn a_refused_noswap_falls_back_to_ramfs_not_swappable_tmpfs() {
        let mut attempts = Vec::new();
        let mount = scripted(&mut attempts, vec![Err(rustix::io::Errno::INVAL), Ok(())]);

        let mounted = mount_attempts(Path::new("/run/safix.d"), true, mount)
            .expect("the ramfs fallback mounts");

        assert_eq!(mounted, "ramfs");
        assert_eq!(
            attempts,
            vec![
                attempted("tmpfs", "noswap,mode=0751"),
                attempted("ramfs", "mode=0751"),
            ],
            "no tmpfs without noswap is ever attempted"
        );
    }

    #[test]
    fn a_mount_error_other_than_einval_is_refused() {
        let mut attempts = Vec::new();
        let mount = scripted(&mut attempts, vec![Err(rustix::io::Errno::PERM)]);

        let refusal = mount_attempts(Path::new("/run/safix.d"), true, mount)
            .expect_err("a permission error is not a missing option");

        assert_eq!(refusal.code().as_str(), "safix::install_mount_failed");
        assert_eq!(refused_filesystem(&refusal), Some("tmpfs"));
        assert_eq!(attempts, vec![attempted("tmpfs", "noswap,mode=0751")]);
    }

    #[test]
    fn a_failed_ramfs_fallback_is_refused_naming_ramfs() {
        let mut attempts = Vec::new();
        let mount = scripted(
            &mut attempts,
            vec![Err(rustix::io::Errno::INVAL), Err(rustix::io::Errno::NODEV)],
        );

        let refusal = mount_attempts(Path::new("/run/safix.d"), true, mount)
            .expect_err("a failed fallback is refused");

        assert_eq!(refusal.code().as_str(), "safix::install_mount_failed");
        assert_eq!(refused_filesystem(&refusal), Some("ramfs"));
        assert_eq!(attempts.len(), 2);
    }

    #[test]
    fn an_accepted_noswap_mounts_tmpfs_once() {
        let mut attempts = Vec::new();
        let mount = scripted(&mut attempts, vec![Ok(())]);

        let mounted =
            mount_attempts(Path::new("/run/safix.d"), true, mount).expect("noswap is accepted");

        assert_eq!(mounted, "tmpfs");
        assert_eq!(attempts, vec![attempted("tmpfs", "noswap,mode=0751")]);
    }

    /// A mount table with the root and a tmpfs `/run`, then `store` lines.
    fn mount_table(store: &[&str]) -> String {
        let mut table = String::from(
            "25 1 254:1 / / rw,relatime shared:1 - ext4 /dev/vda rw\n\
             26 25 0:23 / /run rw,nosuid,nodev shared:2 - tmpfs tmpfs rw,size=1024k,mode=755\n",
        );
        for line in store {
            table.push_str(line);
            table.push('\n');
        }
        table
    }

    /// The reuse decision for a request against the store lines of a table.
    fn reused(use_tmpfs: bool, store: &[&str]) -> bool {
        let table = mount_table(store);
        let entry = mount_entry_at(&table, Path::new("/run/safix.d"));
        store_already_mounted(use_tmpfs, entry.as_ref())
    }

    const RAMFS_STORE: &str =
        "40 26 0:40 / /run/safix.d rw,nosuid,nodev,noexec,relatime - ramfs ramfs rw,mode=751";
    const NOSWAP_STORE: &str = "41 26 0:41 / /run/safix.d rw,nosuid,nodev,noexec,relatime - tmpfs tmpfs rw,mode=751,noswap";
    const SWAPPABLE_STORE: &str =
        "42 26 0:42 / /run/safix.d rw,nosuid,nodev,noexec,relatime - tmpfs tmpfs rw,mode=751";

    #[test]
    fn a_directory_on_a_tmpfs_run_is_not_a_store() {
        assert!(
            !reused(true, &[]),
            "a fresh directory under a tmpfs /run is not its own mount"
        );
        assert!(!reused(false, &[]));
    }

    #[test]
    fn a_ramfs_store_is_reused_for_either_request() {
        assert!(
            reused(true, &[RAMFS_STORE]),
            "a fallback store is not mounted over on the next activation"
        );
        assert!(reused(false, &[RAMFS_STORE]));
    }

    #[test]
    fn a_noswap_tmpfs_store_is_reused_for_a_tmpfs_request() {
        assert!(reused(true, &[NOSWAP_STORE]));
    }

    #[test]
    fn a_tmpfs_store_without_noswap_is_mounted_over() {
        assert!(
            !reused(true, &[SWAPPABLE_STORE]),
            "a swappable tmpfs store is never reused"
        );
    }

    #[test]
    fn a_ramfs_request_does_not_accept_a_noswap_tmpfs() {
        assert!(
            !reused(false, &[NOSWAP_STORE]),
            "a ramfs request accepts only ramfs"
        );
        assert!(!reused(false, &[SWAPPABLE_STORE]));
    }

    #[test]
    fn noswap_must_be_a_whole_option() {
        assert!(!reused(
            true,
            &["43 26 0:43 / /run/safix.d rw - tmpfs tmpfs rw,mode=751,noswapfile"]
        ));
    }

    #[test]
    fn the_topmost_of_stacked_mounts_decides() {
        assert!(
            reused(true, &[SWAPPABLE_STORE, NOSWAP_STORE]),
            "a noswap store mounted over a swappable one is reused"
        );
        assert!(!reused(true, &[NOSWAP_STORE, SWAPPABLE_STORE]));
    }

    #[test]
    fn an_escaped_mount_point_is_decoded() {
        let table = mount_table(&[
            "44 26 0:44 / /run/safix\\040store.d rw - ramfs ramfs rw,mode=751",
            "45 26 0:45 / /run/back\\134slash rw - ramfs ramfs rw,mode=751",
        ]);
        let spaced = mount_entry_at(&table, Path::new("/run/safix store.d"));
        assert!(store_already_mounted(false, spaced.as_ref()));
        assert!(mount_entry_at(&table, Path::new("/run/safix\\040store.d")).is_none());
        assert!(mount_entry_at(&table, Path::new("/run/back\\slash")).is_some());
    }

    #[test]
    fn a_line_without_the_separator_is_skipped() {
        assert_eq!(
            parse_mount_entry("40 26 0:40 / /run/safix.d rw ramfs ramfs rw"),
            None
        );
        assert_eq!(
            parse_mount_entry(RAMFS_STORE),
            Some(MountEntry {
                mount_point: "/run/safix.d",
                filesystem: "ramfs",
                super_options: "rw,mode=751",
            })
        );
    }

    // ── darwin, as far as linux can hold it ──

    const DARWIN_POINT: &str = "/private/var/run/safix.d";

    fn darwin_reused(filesystem: &str, mounted_on: &str, flags: u32) -> bool {
        darwin_store_reusable(
            filesystem.bytes(),
            mounted_on.bytes(),
            flags,
            Path::new(DARWIN_POINT),
        )
    }

    #[test]
    fn a_tmpfs_mounted_at_the_point_is_a_darwin_store() {
        assert!(darwin_reused("tmpfs", DARWIN_POINT, 0));
    }

    #[test]
    fn the_volume_holding_an_unmounted_point_is_not_a_darwin_store() {
        // `statfs` on a plain directory names the filesystem containing it,
        // mounted elsewhere: the data volume, or a tmpfs another tool made.
        assert!(!darwin_reused("apfs", "/System/Volumes/Data", 0));
        assert!(
            !darwin_reused("tmpfs", "/private/var/run", 0),
            "a tmpfs containing the point is not a store at the point"
        );
    }

    #[test]
    fn a_disk_image_volume_at_the_point_is_not_a_darwin_store() {
        // What an `hdiutil` RAM device formatted hfs or apfs reports, which is
        // indistinguishable from a disk.
        assert!(!darwin_reused("hfs", DARWIN_POINT, 0));
        assert!(!darwin_reused("apfs", DARWIN_POINT, 0));
    }

    #[test]
    fn a_darwin_store_that_ignores_ownership_is_mounted_over() {
        assert!(!darwin_reused(
            "tmpfs",
            DARWIN_POINT,
            DARWIN_IGNORE_OWNERSHIP
        ));
        assert!(
            darwin_reused("tmpfs", DARWIN_POINT, 0x1c),
            "nodev,nosuid,noexec"
        );
    }

    #[test]
    fn a_filesystem_name_is_compared_whole() {
        assert!(!darwin_reused("tmpfsx", DARWIN_POINT, 0));
        assert!(!darwin_reused("tmpfs", "/private/var/run/safix.d/1", 0));
    }

    #[test]
    fn a_directory_identifier_is_read_on_its_line_or_the_next() {
        let (_, uid) = Accounts::Users.record();
        let (_, gid) = Accounts::Groups.record();
        assert_eq!(directory_identifier("UniqueID: 501\n", uid), Some(501));
        assert_eq!(
            directory_identifier("PrimaryGroupID:\n 20\n", gid),
            Some(20)
        );
        assert_eq!(
            directory_identifier("RecordName: staff\nPrimaryGroupID: 20\n", gid),
            Some(20)
        );
    }

    #[test]
    fn a_directory_answer_without_an_unsigned_identifier_is_none() {
        let (_, uid) = Accounts::Users.record();
        let (_, gid) = Accounts::Groups.record();
        assert_eq!(directory_identifier("PrimaryGroupID: -1\n", gid), None);
        assert_eq!(directory_identifier("No such key: UniqueID\n", uid), None);
        assert_eq!(
            directory_identifier("UniqueIDs: 7\n", uid),
            None,
            "an attribute is matched whole"
        );
        assert_eq!(directory_identifier("UniqueID:\n", uid), None);
    }

    /// A `/bin/sh` stand-in for a service manager client named `name`,
    /// returned only once it can be executed.
    ///
    /// Writing a script holds a writable descriptor to it, and a test thread
    /// forking at that moment carries a copy until its own exec; while any
    /// copy is open, executing the script fails with `ETXTBSY`, which
    /// `kickstart` and `systemctl_hooks` would report as a client that could
    /// not be run. The script therefore opens with a probe guard, and is
    /// executed with the probe set until the exec succeeds: once it has, no
    /// writable copy is left and none can appear, because the descriptor that
    /// could be copied is closed.
    fn program_fixture(directory: &Path, name: &str, body: &str) -> PathBuf {
        let program = directory.join(name);
        std::fs::write(
            &program,
            format!("#!/bin/sh\n[ -z \"${{SAFIX_FIXTURE_PROBE:-}}\" ] || exit 0\n{body}"),
        )
        .expect("the fixture writes");
        std::fs::set_permissions(&program, Permissions::from_mode(0o755))
            .expect("the fixture chmods");
        let probe = (0..400).find_map(|_| {
            match Command::new(&program)
                .env("SAFIX_FIXTURE_PROBE", "1")
                .status()
            {
                Err(cause) if cause.kind() == std::io::ErrorKind::ExecutableFileBusy => {
                    std::thread::sleep(std::time::Duration::from_millis(5));
                    None
                }
                other => Some(other),
            }
        });
        let status = probe
            .expect("the fixture stops being busy within two seconds")
            .expect("the fixture can be executed");
        assert!(status.success(), "the probe exits 0: {status}");
        program
    }

    #[test]
    fn every_systemctl_hook_runs_one_unit_to_a_run_in_the_scope_s_manager() {
        let directory = scratch("systemctl");
        let record = directory.join("argv");
        let systemctl = program_fixture(
            &directory,
            "systemctl",
            &format!(
                "printf '%s ' \"$@\" >> '{}'\necho >> '{}'\n",
                record.display(),
                record.display()
            ),
        );
        let restart = BTreeSet::from(["b.service".to_owned(), "a.service".to_owned()]);
        let reload = BTreeSet::from(["c.service".to_owned()]);
        systemctl_hooks(&systemctl, &restart, &reload, false)
            .expect("the system manager runs them");
        systemctl_hooks(&systemctl, &restart, &BTreeSet::new(), true)
            .expect("the user manager runs them");
        assert_eq!(
            std::fs::read_to_string(&record)
                .expect("the record reads")
                .lines()
                .collect::<Vec<_>>(),
            [
                "--no-block restart -- a.service ",
                "--no-block restart -- b.service ",
                "--no-block reload -- c.service ",
                "--user --no-block restart -- a.service ",
                "--user --no-block restart -- b.service ",
            ]
        );
    }

    #[test]
    fn a_refused_systemctl_hook_names_its_unit_and_the_rest_still_run() {
        let directory = scratch("systemctl-refused");
        let record = directory.join("argv");
        let systemctl = program_fixture(
            &directory,
            "systemctl",
            &format!(
                "echo \"$2 $4\" >> '{}'\ncase \"$4\" in absent*) exit 5 ;; esac\n",
                record.display()
            ),
        );
        let restart = BTreeSet::from(["absent.service".to_owned(), "web.service".to_owned()]);
        let reload = BTreeSet::from(["absent-too.service".to_owned(), "db.service".to_owned()]);
        let refusal =
            systemctl_hooks(&systemctl, &restart, &reload, false).expect_err("5 is a refusal");
        let said = refusal.to_string();
        assert!(said.contains("post-publication hook"), "{said}");
        assert!(said.contains("the new values are published"), "{said}");
        assert!(
            said.contains("restart 'absent.service' (exit status: 5)"),
            "{said}"
        );
        assert!(
            said.contains("reload 'absent-too.service' (exit status: 5)"),
            "{said}"
        );
        for done in ["web.service", "db.service"] {
            assert!(
                !said.contains(done),
                "a unit that took is not named: {said}"
            );
        }
        assert_eq!(
            std::fs::read_to_string(&record).expect("the record reads"),
            "restart absent.service\nrestart web.service\nreload absent-too.service\nreload db.service\n",
            "every unit after the refused one is still attempted"
        );
    }

    #[test]
    fn a_systemctl_that_cannot_be_run_is_the_same_refusal_naming_every_unit() {
        let directory = scratch("systemctl-unrunnable");
        let systemctl = directory.join("absent");
        let restart = BTreeSet::from(["web.service".to_owned()]);
        let reload = BTreeSet::from(["db.service".to_owned()]);
        let refusal =
            systemctl_hooks(&systemctl, &restart, &reload, true).expect_err("nothing ran");
        let said = refusal.to_string();
        assert!(said.contains("post-publication hook"), "{said}");
        assert!(said.contains("the new values are published"), "{said}");
        for unit in ["restart 'web.service'", "reload 'db.service'"] {
            assert!(said.contains(unit), "{unit} is named: {said}");
        }
        assert!(said.contains("could not be run"), "{said}");
    }

    #[test]
    fn a_kickstart_names_the_label_in_the_scope_s_own_domain() {
        let directory = scratch("kickstart");
        let record = directory.join("argv");
        let launchctl = program_fixture(
            &directory,
            "launchctl",
            &format!(
                "printf '%s ' \"$@\" >> '{}'\necho >> '{}'\n",
                record.display(),
                record.display()
            ),
        );

        let labels: BTreeSet<String> = ["org.nixos.web", "org.nixos.db"]
            .into_iter()
            .map(str::to_owned)
            .collect();
        kickstart(&launchctl, &labels, false, 0).expect("the system domain is kickstarted");
        kickstart(&launchctl, &labels, true, 501).expect("the gui domain is kickstarted");

        let said = std::fs::read_to_string(&record).expect("the record reads");
        assert_eq!(
            said.lines().collect::<Vec<_>>(),
            [
                "kickstart -k system/org.nixos.db ",
                "kickstart -k system/org.nixos.web ",
                "kickstart -k gui/501/org.nixos.db ",
                "kickstart -k gui/501/org.nixos.web ",
            ]
        );
    }

    #[test]
    fn a_refused_kickstart_names_its_label_and_the_rest_still_run() {
        let directory = scratch("kickstart-refused");
        let record = directory.join("argv");
        let launchctl = program_fixture(
            &directory,
            "launchctl",
            &format!(
                "echo \"$3\" >> '{}'\ncase \"$3\" in *absent) exit 113 ;; esac\n",
                record.display()
            ),
        );
        let labels = BTreeSet::from(["org.nixos.absent".to_owned(), "org.nixos.web".to_owned()]);
        let refusal = kickstart(&launchctl, &labels, false, 0).expect_err("113 is a refusal");
        let said = refusal.to_string();
        assert!(said.contains("post-publication hook"), "{said}");
        assert!(
            said.contains("'system/org.nixos.absent' (exit status: 113)"),
            "{said}"
        );
        assert!(
            !said.contains("org.nixos.web"),
            "a restarted job is not named: {said}"
        );
        assert_eq!(
            std::fs::read_to_string(&record).expect("the record reads"),
            "system/org.nixos.absent\nsystem/org.nixos.web\n",
            "the job after the refused one is still restarted"
        );
    }

    #[test]
    fn a_launchctl_that_cannot_be_run_is_the_same_refusal_naming_every_label() {
        let directory = scratch("kickstart-unrunnable");
        let launchctl = directory.join("absent");
        let labels = BTreeSet::from(["org.nixos.db".to_owned(), "org.nixos.web".to_owned()]);
        let refusal = kickstart(&launchctl, &labels, true, 501).expect_err("nothing ran");
        let said = refusal.to_string();
        assert!(said.contains("post-publication hook"), "{said}");
        assert!(said.contains("the new values are published"), "{said}");
        for target in ["'gui/501/org.nixos.db'", "'gui/501/org.nixos.web'"] {
            assert!(said.contains(target), "{target} is named: {said}");
        }
        assert!(said.contains("could not be run"), "{said}");
    }

    #[test]
    fn a_reload_hook_is_refused_naming_its_entry() {
        let plain = entry_named("plain", "plain");
        let mut reloading = entry_named("reloading", "reloading");
        reloading.reload_units = vec!["org.nixos.web".to_owned()];
        refuse_reload_hooks([&plain].into_iter()).expect("no reload hook, no refusal");
        let refusal = refuse_reload_hooks([&plain, &reloading].into_iter())
            .expect_err("a reload hook is refused");
        let said = refusal.to_string();
        assert!(said.contains("'reloading'"), "the entry is named: {said}");
        assert!(said.contains("restartUnits"), "the remedy is named: {said}");
    }

    // ── darwin, on darwin ──
    //
    // What only a darwin host can answer: that the `statfs` fields read are
    // the ones the platform fills, and that the local directory node answers
    // the way the parser expects. Run by the darwin build of `safix-rs-test`.

    #[cfg(target_os = "macos")]
    #[test]
    fn a_plain_directory_is_not_a_darwin_store_on_darwin() {
        let directory = scratch("darwin-store");
        let canonical = std::fs::canonicalize(&directory).expect("it canonicalizes");
        assert!(
            !darwin_store_at(&directory, &canonical).expect("statfs answers"),
            "a directory on the data volume is not a store"
        );
        let root = rustix::fs::statfs("/").expect("statfs answers for /");
        assert!(
            c_bytes(&root.f_mntonname).eq(*b"/"),
            "the mounted-on field is read up to its terminator"
        );
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn the_local_directory_resolves_root_wheel_and_staff() {
        assert_eq!(named_identifier(Accounts::Users, "root"), Some(0));
        assert_eq!(named_identifier(Accounts::Groups, "wheel"), Some(0));
        assert_eq!(named_identifier(Accounts::Groups, "staff"), Some(20));
        assert_eq!(
            named_identifier(Accounts::Users, "safix-no-such-user"),
            None
        );
        assert_eq!(named_identifier(Accounts::Users, "../Groups/wheel"), None);
        assert_eq!(keys_group(false), 0, "no keys group, and nogroup is -1");
    }

    /// A scratch directory of this module's own, removed by nothing: the tests
    /// write no plaintext and the harness's tmpfs discipline is for the values
    /// a run decrypts, which none of these do.
    fn scratch(name: &str) -> PathBuf {
        let directory = std::env::temp_dir().join(format!("safix-install-{name}"));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).expect("the fixture directory is made");
        directory
    }

    /// A mount table line of the documented shape, for the filesystem tests.
    fn mount_line(id: u32, point: &str, filesystem: &str, options: &str) -> String {
        format!(
            "{id} 1 0:{id} / {point} rw,relatime shared:{id} - {filesystem} {filesystem} {options}"
        )
    }

    #[test]
    fn the_mount_holding_a_path_is_the_deepest_and_of_stacked_ones_the_last() {
        let table = [
            mount_line(1, "/", "ext4", "rw"),
            mount_line(2, "/run", "tmpfs", "rw,mode=755"),
            mount_line(3, "/run/keys", "ramfs", "rw"),
            mount_line(4, "/run/keys", "tmpfs", "rw,noswap"),
            mount_line(5, "/run/keyset", "ext4", "rw"),
        ]
        .join("\n");
        let at = |path: &str| {
            mount_entry_containing(&table, Path::new(path))
                .map(|entry| (entry.filesystem, entry.super_options))
        };
        assert_eq!(at("/run/keys/app/token"), Some(("tmpfs", "rw,noswap")));
        assert_eq!(at("/run/keyset-not/token"), Some(("tmpfs", "rw,mode=755")));
        assert_eq!(at("/run/keyset/token"), Some(("ext4", "rw")));
        assert_eq!(at("/var/lib/token"), Some(("ext4", "rw")));
    }

    #[test]
    fn a_copy_outside_the_store_needs_a_filesystem_no_weaker_than_the_store() {
        let entry = |filesystem, super_options| MountEntry {
            mount_point: "/run/keys",
            filesystem,
            super_options,
        };
        for (filesystem, options, system, user) in [
            ("ramfs", "rw", true, true),
            ("tmpfs", "rw,noswap", true, true),
            ("tmpfs", "rw,size=10%", false, true),
            ("ext4", "rw", false, false),
            ("btrfs", "rw,noswap", false, false),
        ] {
            assert_eq!(
                copy_filesystem_acceptable(false, &entry(filesystem, options)),
                system,
                "system scope, {filesystem} {options}"
            );
            assert_eq!(
                copy_filesystem_acceptable(true, &entry(filesystem, options)),
                user,
                "user scope, {filesystem} {options}"
            );
        }
    }

    fn layout_refusal(edit: impl FnOnce(&mut serde_json::Value)) -> String {
        let mut json = manifest_json();
        edit(&mut json);
        let manifest: Manifest = serde_json::from_value(json).expect("it parses");
        validate_layout(&manifest, manifest.secrets.iter())
            .expect_err("the layout is refused")
            .to_string()
    }

    #[test]
    fn a_copy_at_its_own_store_path_or_outside_the_link_is_accepted() {
        for path in ["/run/safix.d/copy/alice-alone", "/run/keys/alice-alone"] {
            let mut json = manifest_json();
            set(&mut json, "/secrets/0/delivery", serde_json::json!("copy"));
            set(&mut json, "/secrets/0/path", serde_json::json!(path));
            let manifest: Manifest = serde_json::from_value(json).expect("it parses");
            assert_eq!(
                validate_layout(&manifest, manifest.secrets.iter())
                    .err()
                    .map(|refusal| refusal.to_string()),
                None,
                "{path}"
            );
        }
    }

    #[test]
    fn a_copy_inside_the_generation_link_is_refused() {
        let refusal = layout_refusal(|json| {
            set(json, "/secrets/0/delivery", serde_json::json!("copy"));
        });
        assert!(
            refusal.contains("a copied output must be placed outside the current-generation link"),
            "{refusal}"
        );
    }

    #[test]
    fn a_copy_elsewhere_in_the_store_is_refused() {
        let refusal = layout_refusal(|json| {
            set(json, "/secrets/0/delivery", serde_json::json!("copy"));
            set(
                json,
                "/secrets/0/path",
                serde_json::json!("/run/safix.d/1/alice-alone"),
            );
        });
        assert!(
            refusal.contains("output path collides with another location inside the secret stores"),
            "{refusal}"
        );
    }

    #[test]
    fn outputs_of_two_phases_in_one_manifest_are_refused() {
        let refusal = layout_refusal(|json| {
            let mut early = secret_json();
            set(&mut early, "/name", serde_json::json!("early"));
            set(&mut early, "/path", serde_json::json!("/run/safix/early"));
            set(&mut early, "/neededFor", serde_json::json!("activation"));
            json.pointer_mut("/secrets")
                .and_then(serde_json::Value::as_array_mut)
                .expect("the fixture has a secrets list")
                .push(early);
        });
        assert!(
            refusal.contains("outputs of different phases require separate installation manifests"),
            "{refusal}"
        );
    }

    #[test]
    fn a_phase_before_services_needs_root_ownership_and_owner_only_bits() {
        for (field, value) in [
            ("/secrets/0/owner", serde_json::json!("alice")),
            ("/secrets/0/mode", serde_json::json!("0440")),
        ] {
            for phase in ["users", "activation", "initrd", "bootloader"] {
                let refusal = layout_refusal(|json| {
                    set(json, "/secrets/0/neededFor", serde_json::json!(phase));
                    set(json, field, value.clone());
                });
                assert!(refusal.contains("root"), "{phase} {field}: {refusal}");
            }
        }
    }

    #[test]
    fn a_user_installation_refuses_a_phase_before_services() {
        let refusal = layout_refusal(|json| {
            set(json, "/userMode", serde_json::json!(true));
            set(
                json,
                "/secrets/0/neededFor",
                serde_json::json!("activation"),
            );
        });
        assert!(
            refusal.contains(
                "user installations cannot override ownership or request a phase before services"
            ),
            "{refusal}"
        );
    }

    #[test]
    fn an_ssh_key_command_named_by_a_relative_program_is_refused() {
        let refusal = layout_refusal(|json| {
            set(
                json,
                "/ageSshKeyCommand",
                serde_json::json!(["cat", "/etc/ssh/key"]),
            );
        });
        assert!(refusal.contains("absolute path"), "{refusal}");
    }

    #[test]
    fn an_ssh_key_command_that_fails_or_prints_nothing_is_a_refusal() {
        let converter = Path::new("/nonexistent/ssh-to-age");
        for (command, reason) in [
            (vec!["/bin/sh", "-c", "exit 3"], "exited 3"),
            (vec!["/bin/sh", "-c", "true"], "printed nothing"),
            (vec!["/nonexistent/key-command"], "could not be run"),
        ] {
            let command: Vec<String> = command.into_iter().map(str::to_owned).collect();
            let result = convert_commanded_ssh_key(converter, &command);
            assert!(
                result.is_err(),
                "{command:?}: the command's failure is refused"
            );
            let Err(refusal) = result else { return };
            assert_eq!(
                refusal.code().as_str(),
                "safix::install_ssh_key_command_failed"
            );
            assert!(refusal.to_string().contains(reason), "{refusal}");
        }
    }

    #[test]
    fn the_copy_record_lists_what_was_placed_and_retires_what_is_gone() {
        let directory =
            std::env::temp_dir().join(format!("safix-copy-record-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).expect("the fixture directory is made");
        let kept = directory.join("kept");
        let retired = directory.join("retired");
        let replaced = directory.join("replaced");
        let foreign = directory.join("foreign");
        for path in [&kept, &retired, &replaced] {
            std::fs::write(path, b"value").expect("a copy is placed");
        }
        std::os::unix::fs::symlink(&kept, &foreign).expect("a link is made");
        let as_string = |path: &Path| path.display().to_string();

        let record = CopyRecord::read(&directory).expect("an absent record reads as empty");
        record
            .write(
                &[&kept, &retired, &replaced, &foreign]
                    .map(|path| as_string(path))
                    .into(),
            )
            .expect("the record is written");
        let record = CopyRecord::read(&directory).expect("the record reads");
        assert!(record.placed(&retired));

        let copies = BTreeSet::from([as_string(&kept)]);
        let replaced_text = as_string(&replaced);
        let destinations = BTreeSet::from([replaced_text.as_str()]);
        retire_copies(&record, &copies, &destinations).expect("the stale copy is removed");

        assert!(kept.is_file(), "a copy still installed stays");
        assert!(!retired.exists(), "a copy no longer installed is removed");
        assert!(
            replaced.is_file(),
            "a path another entry now owns is left to it"
        );
        assert!(
            std::fs::symlink_metadata(&foreign).is_ok_and(|found| found.is_symlink()),
            "what is no longer a regular file is not the copy, and is left"
        );
        let after = CopyRecord::read(&directory).expect("the record reads");
        assert_eq!(
            after.paths, copies,
            "the record lists only what is installed"
        );
        std::fs::remove_dir_all(&directory).expect("the fixture is removed");
    }
}
