//! The resolved installer inputs, before the bundle chooses its store paths.

use std::path::PathBuf;

use crate::install::{ManifestLogging, ManifestSecret, ManifestTemplate};

/// Everything installed for one system or one person on it.
/// Ciphertext paths are relative to the repository; an empty output path
/// requests the store default for that phase.
#[derive(Debug, Clone, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
#[expect(
    clippy::struct_excessive_bools,
    reason = "the independent installer switches are not states of one another"
)]
pub struct MachineInstall {
    /// Encrypted entries and conversions.
    pub secrets: Vec<ManifestSecret>,
    /// Public text rendered at installation.
    pub templates: Vec<ManifestTemplate>,
    /// The machine must first enroll a recipient.
    pub pending: bool,
    /// The selected subject's public key, if enrolled.
    pub recipient: Option<String>,
    /// The public key of the dedicated subject selected for early boot.
    pub initrd_recipient: Option<String>,
    /// Every bootloader entry consents to an unencrypted boot partition.
    pub accept_unencrypted_boot: bool,
    /// This machine accepts an identity on unencrypted storage.
    pub accept_unencrypted_identity: bool,
    /// This machine accepts hibernation to disk.
    pub accept_hibernation: bool,
    /// Age identity on the destination.
    pub age_key_file: Option<String>,
    /// SSH identity files, or the platform default.
    pub age_ssh_key_paths: Option<Vec<String>>,
    /// Absolute executable and arguments supplying the SSH identity.
    pub age_ssh_key_command: Option<Vec<String>>,
    /// Destination keyring for `OpenPGP`.
    pub gnupg_home: Option<PathBuf>,
    /// Number of generations retained; zero keeps all.
    pub keep_generations: usize,
    /// Request a non-swappable tmpfs instead of ramfs.
    pub use_tmpfs: bool,
    /// Installer reporting controls.
    pub logging: ManifestLogging,
}

use super::expand::{Entry, Registry};
use super::fleet::{Machine, Override};
use super::resolve::{Refuse, entry_file, entry_key};
use crate::Result;
use crate::ciphertext::Format;
use crate::install::{Delivery, ManifestConversion, Phase};
use crate::key_format::{KeyEncoding, KeyType};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::path::Path;

#[derive(Debug, Default, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(super) struct Identity {
    key_file: Option<String>,
    ssh_key_paths: Option<Vec<String>>,
    ssh_key_command: Option<Vec<String>>,
    gnupg_home: Option<String>,
}
#[derive(Debug, Default, Clone, PartialEq, Eq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(super) struct Installer {
    keep_generations: Option<usize>,
    use_tmpfs: bool,
    accept_unencrypted_identity: bool,
    pub(super) initrd_identity: Option<String>,
    accept_hibernation: bool,
    log: Vec<Log>,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Log {
    KeyImport,
    SecretChanges,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Template {
    content: String,
    path: Option<String>,
    owner: Option<String>,
    group: Option<String>,
    mode: Option<String>,
    #[serde(default)]
    uid: u32,
    #[serde(default)]
    gid: u32,
    #[serde(default)]
    restart_units: Vec<String>,
    #[serde(default)]
    reload_units: Vec<String>,
    #[serde(default)]
    delivery: Delivery,
}
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Conversion {
    from: String,
    #[serde(rename = "type")]
    kind: KeyType,
    #[serde(default)]
    format: KeyEncoding,
    path: Option<String>,
    owner: Option<String>,
    group: Option<String>,
    mode: Option<String>,
    #[serde(default)]
    uid: u32,
    #[serde(default)]
    gid: u32,
    #[serde(default)]
    restart_units: Vec<String>,
    #[serde(default)]
    reload_units: Vec<String>,
    #[serde(default)]
    delivery: Delivery,
    #[serde(default)]
    needed_for: Phase,
    #[serde(default)]
    accept_unencrypted_boot: bool,
}

fn mode(value: Option<&str>) -> String {
    value.unwrap_or("0400").to_owned()
}
impl Template {
    fn manifest(&self, name: &str) -> ManifestTemplate {
        ManifestTemplate {
            name: name.to_owned(),
            content: self.content.clone(),
            path: self.path.clone().unwrap_or_default(),
            owner: self.owner.clone(),
            group: self.group.clone(),
            uid: self.uid,
            gid: self.gid,
            mode: mode(self.mode.as_deref()),
            restart_units: self.restart_units.clone(),
            reload_units: self.reload_units.clone(),
            delivery: self.delivery,
        }
    }
}
impl Conversion {
    fn manifest(&self, name: &str, source: &ManifestSecret) -> ManifestSecret {
        ManifestSecret {
            name: name.to_owned(),
            key: source.key.clone(),
            sops_file: source.sops_file.clone(),
            format: source.format,
            path: self.path.clone().unwrap_or_default(),
            owner: self.owner.clone(),
            group: self.group.clone(),
            uid: self.uid,
            gid: self.gid,
            mode: mode(self.mode.as_deref()),
            restart_units: self.restart_units.clone(),
            reload_units: self.reload_units.clone(),
            delivery: self.delivery,
            needed_for: self.needed_for,
            conversion: Some(ManifestConversion {
                kind: self.kind,
                format: self.format,
            }),
        }
    }
}
impl Machine {
    pub(super) fn requires_action(&self, output: &str) -> bool {
        let active =
            |restart: &[String], reload: &[String]| !restart.is_empty() || !reload.is_empty();
        let converted = |name: &str| {
            self.converted_secrets
                .get(name)
                .is_some_and(|c| c.from == output)
        };
        self.converted_secrets
            .values()
            .any(|c| c.from == output && active(&c.restart_units, &c.reload_units))
            || self.templates.values().any(|t| {
                active(&t.restart_units, &t.reload_units)
                    && t.content
                        .split("<safix:")
                        .skip(1)
                        .filter_map(|part| part.split_once('>'))
                        .any(|(name, _)| name == output || converted(name))
            })
    }

    pub(super) fn validate(&self, refuse: &Refuse<'_>, at: &str) -> Result<()> {
        let id = &self.identity;
        if id
            .key_file
            .iter()
            .chain(id.ssh_key_paths.iter().flatten())
            .chain(id.gnupg_home.iter())
            .any(|path| !path.starts_with('/') || Path::new(path).starts_with("/nix/store"))
        {
            return Err(refuse.at(
                at,
                "identity paths must be absolute and outside the Nix store",
            ));
        }
        if id
            .ssh_key_command
            .as_ref()
            .is_some_and(|args| args.first().is_none_or(|p| !p.starts_with('/')))
        {
            return Err(refuse.at(at, "ssh_key_command needs an absolute program path"));
        }
        for (n, mode, path) in self
            .templates
            .iter()
            .map(|(n, t)| (n, &t.mode, &t.path))
            .chain(
                self.converted_secrets
                    .iter()
                    .map(|(n, c)| (n, &c.mode, &c.path)),
            )
        {
            if mode.as_ref().is_some_and(|s| {
                !(3..=4).contains(&s.len()) || !s.bytes().all(|b| matches!(b, b'0'..=b'7'))
            }) {
                return Err(refuse.at(at, format!("'{n}' needs a three- or four-digit octal mode")));
            }
            if path.as_ref().is_some_and(|s| {
                !s.starts_with('/')
                    || s.split('/')
                        .skip(1)
                        .any(|part| matches!(part, "" | "." | ".."))
            }) {
                return Err(refuse.at(
                    at,
                    format!("'{n}' needs an absolute path without traversal"),
                ));
            }
        }
        for c in self.converted_secrets.values() {
            if c.format == KeyEncoding::Der
                && matches!(c.kind, KeyType::IssuerChain | KeyType::CertificateChain)
            {
                return Err(refuse.at(at, "a certificate chain needs pem"));
            }
        }
        Ok(())
    }
    fn install(
        &self,
        secrets: Vec<ManifestSecret>,
        accept_unencrypted_boot: bool,
    ) -> MachineInstall {
        MachineInstall {
            initrd_recipient: None,
            accept_unencrypted_identity: self.installer.accept_unencrypted_identity,
            accept_hibernation: self.installer.accept_hibernation,
            secrets,
            templates: self
                .templates
                .iter()
                .map(|(name, t)| t.manifest(name))
                .collect(),
            recipient: self.recipient.clone(),
            pending: self.pending,
            accept_unencrypted_boot,
            age_key_file: self.identity.key_file.clone(),
            age_ssh_key_paths: self.identity.ssh_key_paths.clone(),
            age_ssh_key_command: self.identity.ssh_key_command.clone(),
            gnupg_home: self.identity.gnupg_home.as_ref().map(PathBuf::from),
            keep_generations: self.installer.keep_generations.unwrap_or(1),
            use_tmpfs: self.installer.use_tmpfs,
            logging: ManifestLogging {
                key_import: self.installer.log.contains(&Log::KeyImport),
                secret_changes: self.installer.log.contains(&Log::SecretChanges),
            },
        }
    }
}

struct Selection<'a> {
    registry: &'a Registry,
    refuse: Refuse<'a>,
    entries: BTreeMap<String, ManifestSecret>,
    accept_boot: bool,
}
impl Selection<'_> {
    fn place(
        &mut self,
        owner: &str,
        name: &str,
        entry: &Entry,
        service: Option<&str>,
        adjust: Option<&Override>,
    ) -> Result<()> {
        let r = self.registry;
        if entry.intermediary || r.published(name, &r.sources(owner)) {
            return Ok(());
        }
        let output = service.map_or_else(|| name.to_owned(), |s| format!("{s}/{name}"));
        let svc = service.and_then(|s| r.fleet.services.get(s));
        let logical = entry_file(&r.audience_file(&r.audience_of(owner, name)), entry, name);
        let key = r.field(&logical, &entry_key(entry, name));
        let sops_file = PathBuf::from(r.document(&logical, &entry.format));
        let needed_for: Phase = serde_json::from_value(serde_json::json!(entry.needed_for))
            .map_err(|_| self.refuse.at(name, "unknown phase"))?;
        if needed_for == Phase::Bootloader {
            self.accept_boot &= entry.accept_unencrypted_boot;
        }
        let secret = ManifestSecret {
            name: output.clone(),
            key,
            format: Format::from_path(&sops_file)?,
            sops_file,
            path: adjust
                .and_then(|o| o.path.clone())
                .or_else(|| entry.path.clone())
                .unwrap_or_default(),
            owner: svc
                .and_then(|s| s.user.clone())
                .or_else(|| entry.owner.clone()),
            group: svc
                .and_then(|s| s.group.clone())
                .or_else(|| entry.group.clone()),
            uid: 0,
            gid: 0,
            mode: adjust
                .and_then(|o| o.mode.clone())
                .unwrap_or_else(|| mode(entry.mode.as_deref())),
            restart_units: entry.restart_units.clone(),
            reload_units: entry.reload_units.clone(),
            needed_for,
            delivery: if entry.delivery == "copy" {
                Delivery::Copy
            } else {
                Delivery::Link
            },
            conversion: None,
        };
        self.entries.insert(output, secret);
        Ok(())
    }
    fn system(&mut self, machine: &str, host: &Machine) -> Result<()> {
        let r = self.registry;
        for (owner, p) in &r.users {
            for (reference, granted) in &p.shared_with {
                for (leaf, service) in r.fleet.routes(reference) {
                    if leaf == machine {
                        for n in granted {
                            let entry = r
                                .own_entry(owner, n)
                                .ok_or_else(|| self.refuse.at(n, "grant names no owned entry"))?;
                            self.place(owner, n, entry, service, None)?;
                        }
                    }
                }
            }
        }
        for (name, c) in &host.converted_secrets {
            let source = self
                .entries
                .get(&c.from)
                .filter(|s| s.conversion.is_none())
                .ok_or_else(|| {
                    self.refuse
                        .at(name, "converted_secrets.from must name an installed source")
                })?;
            if self.entries.contains_key(name) {
                return Err(self.refuse.at(name, "conversion replaces a secret"));
            }
            if c.needed_for == Phase::Bootloader {
                self.accept_boot &= c.accept_unencrypted_boot;
            }
            self.entries.insert(name.clone(), c.manifest(name, source));
        }
        Ok(())
    }
    fn personal(
        &mut self,
        name: &str,
        profile: &super::parse::User,
        machine: &str,
        tags: &[String],
    ) -> Result<()> {
        let r = self.registry;
        let sources = r.sources(name);
        let mut selected: BTreeMap<_, _> = sources.keys().map(|n| (*n, None)).collect();
        let scopes = profile
            .per_host
            .get(machine)
            .into_iter()
            .chain(tags.iter().filter_map(|t| profile.per_tag.get(t)));
        for s in scopes.clone() {
            selected.extend(s.add.iter().map(|(k, v)| (k, Some(v))));
        }
        for s in scopes.clone() {
            for n in s.omit.keys() {
                selected.remove(n);
            }
        }
        for s in scopes {
            selected.extend(s.force.iter().map(|(k, v)| (k, Some(v))));
        }
        for (n, adjust) in selected {
            if r.is_shared(name, n) && r.own_entry(name, n).is_none() {
                return Err(self.refuse.at(
                    n,
                    "a shared entry needs carried_by, not a host-scoped grant",
                ));
            }
            let owner = sources.get(n).map_or(name, |(_, owner)| owner.as_str());
            let entry = r
                .own_entry(owner, n)
                .or_else(|| r.catalogue.get(n))
                .ok_or_else(|| self.refuse.at(n, "scope names no catalogue entry"))?;
            if entry.retirement.is_some() {
                return Err(self.refuse.at(n, format!("machine_stores_only excludes the personal installation of {owner}/{n} for {name} on {machine}. Use safix rotate --retire instead.")));
            }
            if entry.owner.is_some() || entry.group.is_some() || entry.needed_for != "services" {
                return Err(self.refuse.at(
                    n,
                    "a home installation cannot request ownership or a phase before services",
                ));
            }
            self.place(owner, n, entry, None, adjust)?;
        }
        Ok(())
    }
}

/// Resolve a machine's system entries, or a person's selection on that machine.
/// Passing the person's name for both arguments selects a user without a machine.
///
/// # Errors
/// Refuses invalid declarations, unknown subjects and unresolved conversion sources.
pub fn resolve_machine(root: &Path, machine: &str, user: Option<&str>) -> Result<MachineInstall> {
    let path = super::find(root, root)?.unwrap_or_else(|| root.join(super::FILE_NAME));
    let declarations = super::load(&path, root)?;
    select_machine(&declarations, machine, user)
}

pub(crate) fn select_machine(
    declarations: &super::Declarations,
    machine: &str,
    user: Option<&str>,
) -> Result<MachineInstall> {
    let registry = super::expand::registry(declarations);
    let resolved = super::resolve::resolve(&declarations.file, &registry)?;
    let mut placements = resolved.placements();
    let stores = super::stores::project(declarations, &placements)?;
    super::fallback::annotate(declarations, &mut placements, &stores)?;
    let mut selection = Selection {
        registry: &registry,
        refuse: Refuse {
            file: &declarations.file,
        },
        entries: BTreeMap::new(),
        accept_boot: true,
    };
    let blank = Machine::default();
    let host = if user == Some(machine) {
        &blank
    } else {
        registry.fleet.machines.get(machine).ok_or_else(|| {
            selection
                .refuse
                .at("[machines]", format!("unknown machine '{machine}'"))
        })?
    };
    if let Some(name) = user {
        let profile = declarations.users.get(name).ok_or_else(|| {
            selection
                .refuse
                .at("[users]", format!("unknown user '{name}'"))
        })?;
        selection.personal(name, profile, machine, &host.tags)?;
        let mut install = blank.install(
            selection.entries.into_values().collect(),
            selection.accept_boot,
        );
        install.recipient.clone_from(&profile.recipient);
        Ok(install)
    } else {
        selection.system(machine, host)?;
        let mut install = host.install(
            selection.entries.into_values().collect(),
            selection.accept_boot,
        );
        if let Some(name) = &host.installer.initrd_identity {
            install.initrd_recipient = registry.boot_recipient(name).map(str::to_owned);
        }
        Ok(install)
    }
}
