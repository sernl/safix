//! The transport accepts a closed set of content-addressed files, not an archive.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};

use rustix::fs::{Mode, OFlags, open, openat};
use serde::{Deserialize, Serialize};

use super::{Result, fail, io, json, write_new};
use crate::ciphertext::Format;
use crate::declaration_file::MachineInstall;
use crate::digest::sha256_hex;
use crate::install::{self, CheckMode, Delivery, Manifest, Options, Phase};
use crate::progress::{Progress, Silent, log};

const VERSION: u32 = 2;
pub(super) const LIMIT: u64 = 512 * 1024 * 1024;
const HEADER: &str = "bundle.json";
const MANIFEST: &str = "manifest.json";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "Independent consent flags in the wire format"
)]
struct Header {
    version: u32,
    subject: String,
    machine: String,
    recipient: Option<String>,
    default_ssh: bool,
    accept_unencrypted_boot: bool,
    accept_unencrypted_identity: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    initrd_recipient: Option<String>,
    accept_hibernation: bool,
    manifest_sha256: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    proof: Option<Box<super::proof::Proof>>,
}

pub(super) type Ciphertext = std::sync::Arc<Vec<u8>>;
pub(super) type Documents = BTreeMap<String, Ciphertext>;

pub(super) struct Bundle {
    header: Header,
    pub manifest: Manifest,
    pub(super) documents: Documents,
    pub(super) verified: Option<super::proof::Verified>,
}

fn document(bytes: &[u8], format: Format) -> Result<()> {
    if format == Format::Age {
        crate::age_header::stanzas(bytes)?;
        return Ok(());
    }
    let invalid = || fail("expected an encrypted SOPS document without plaintext fields");
    let text = std::str::from_utf8(bytes).map_err(|_| invalid())?;
    if !crate::sops::document::fully_encrypted(text).map_err(|_| invalid())? {
        return Err(invalid());
    }
    Ok(())
}

fn destination(name: &str, delivery: Delivery, phase: Phase, user: bool) -> String {
    let (mount, link) = roots(phase, user);
    match delivery {
        Delivery::Copy => format!("{mount}/copy/{name}"),
        Delivery::Link => format!("{link}/{name}"),
    }
}

pub(super) fn roots(phase: Phase, user: bool) -> (String, String) {
    let prefix = if user { "%r" } else { "/run" };
    let suffix = match phase {
        Phase::Services => "",
        Phase::Users => "-for-users",
        Phase::Activation => "-for-activation",
        Phase::Bootloader => "-for-bootloader",
        Phase::Initrd => "-for-initrd",
    };
    (
        format!("{prefix}/safix.d{suffix}"),
        format!("{prefix}/safix{suffix}"),
    )
}

impl Bundle {
    pub(super) fn resolve(
        mut resolved: MachineInstall,
        subject: &str,
        machine: Option<&str>,
        user: bool,
    ) -> Result<Self> {
        let host = machine.unwrap_or(subject);
        for entry in &mut resolved.secrets {
            if entry.sops_file.to_str().is_none() {
                return Err(fail("invalid ciphertext path"));
            }
            if entry.path.is_empty() {
                entry.path = destination(&entry.name, entry.delivery, entry.needed_for, user);
            }
        }
        for template in &mut resolved.templates {
            if template.path.is_empty() {
                template.path =
                    destination(&template.name, template.delivery, Phase::Services, user);
            }
        }
        let (secrets_mount_point, symlink_path) = roots(Phase::Services, user);
        let default_ssh = resolved.age_ssh_key_paths.is_none();
        let manifest = Manifest {
            version: install::MANIFEST_VERSION,
            secrets: resolved.secrets,
            templates: resolved.templates,
            gnupg_home: resolved.gnupg_home,
            secrets_mount_point,
            symlink_path,
            keep_generations: resolved.keep_generations,
            age_key_file: resolved.age_key_file,
            age_ssh_key_paths: resolved.age_ssh_key_paths.unwrap_or_default(),
            age_ssh_key_command: resolved.age_ssh_key_command,
            use_tmpfs: resolved.use_tmpfs,
            user_mode: user,
            logging: resolved.logging,
            manifest_input_hash: None,
            pending_machine: resolved.pending.then(|| host.to_owned()),
            report: None,
        };
        let header = Header {
            version: if resolved.initrd_recipient.is_some() { VERSION } else { 1 },
            initrd_recipient: resolved.initrd_recipient,
            subject: subject.to_owned(),
            machine: host.to_owned(),
            recipient: resolved.recipient,
            default_ssh,
            accept_unencrypted_boot: resolved.accept_unencrypted_boot,
            accept_unencrypted_identity: resolved.accept_unencrypted_identity,
            accept_hibernation: resolved.accept_hibernation,
            manifest_sha256: String::new(),
            proof: None,
        };
        Ok(Self {
            header,
            manifest,
            documents: BTreeMap::new(),
            verified: None,
        })
    }

    pub(super) fn reviewed(machine: &str, recipient: String, policy: super::Policy) -> Self {
        Self {
            header: Header {
                version: if policy.initrd_recipient.is_some() {
                    VERSION
                } else {
                    1
                },
                initrd_recipient: policy.initrd_recipient,
                subject: machine.into(),
                machine: machine.into(),
                recipient: Some(recipient),
                default_ssh: policy.default_ssh,
                accept_unencrypted_boot: policy.accept_unencrypted_boot,
                accept_unencrypted_identity: policy.accept_unencrypted_identity,
                accept_hibernation: policy.accept_hibernation,
                manifest_sha256: String::new(),
                proof: None,
            },
            manifest: policy.manifest,
            documents: BTreeMap::new(),
            verified: None,
        }
    }

    pub(super) fn target(&self) -> crate::signing::MachineTarget {
        use crate::signing::{MachineScope, MachineTarget};
        MachineTarget {
            subject: self.subject().into(),
            machine: self.machine().into(),
            scope: if self.manifest.user_mode {
                MachineScope::User
            } else {
                MachineScope::System
            },
        }
    }

    pub(super) fn policy(&self, directories: BTreeMap<String, String>) -> super::proof::Policy {
        super::proof::Policy {
            manifest: self.manifest.clone(),
            directories,
            default_ssh: self.default_ssh(),
            accept_unencrypted_boot: self.accepts_boot(),
            accept_unencrypted_identity: self.accepts_identity(),
            initrd_recipient: self.header.initrd_recipient.clone(),
            accept_hibernation: self.header.accept_hibernation,
        }
    }

    pub(super) fn proof(&self) -> Option<&super::proof::Proof> {
        self.header.proof.as_deref()
    }

    pub(super) fn pack(
        mut self,
        proof: Option<super::proof::Proof>,
        read: impl Fn(&str) -> Result<Vec<u8>>,
    ) -> Result<Self> {
        self.header.proof = proof.map(Box::new);
        let mut names = BTreeMap::<String, String>::new();
        for entry in &mut self.manifest.secrets {
            let path = &mut entry.sops_file;
            let relative = path
                .to_str()
                .ok_or_else(|| fail("invalid ciphertext path"))?;
            *path = if let Some(hash) = names.get(relative) {
                PathBuf::from(hash)
            } else {
                let bytes = read(relative)?;
                document(&bytes, entry.format)?;
                let hash = sha256_hex(&bytes);
                names.insert(relative.to_owned(), hash.clone());
                let name = PathBuf::from(&hash);
                self.documents.insert(hash, bytes.into());
                name
            };
        }
        self.header.manifest_sha256 = sha256_hex(&json(&self.manifest)?);
        let mut bundle = self;
        bundle.validate()?;
        if bundle.manifest.age_ssh_key_command.is_some()
            || (!bundle.manifest.age_ssh_key_paths.is_empty()
                && bundle.manifest.age_key_file.is_none()
                && bundle.recipient().is_some_and(|r| r.starts_with("age1")))
        {
            super::runtime::require_converter()?;
        }
        Ok(bundle)
    }

    pub(super) fn preview(&self, progress: &dyn Progress) {
        let manifest = &self.manifest;
        if let Some(command) = &manifest.age_ssh_key_command {
            log(
                progress,
                &format!("Identity command and arguments: {command:?}"),
            );
        }
        let preview =
            |name: &str, path: &str, delivery, phase, restart: &[String], reload: &[String]| {
                if path != destination(name, delivery, phase, manifest.user_mode) {
                    log(
                        progress,
                        &format!("Install {name:?} at {path:?} ({delivery:?})"),
                    );
                }
                for unit in restart {
                    log(progress, &format!("Restart {unit:?} when {name:?} changes"));
                }
                for unit in reload {
                    log(progress, &format!("Reload {unit:?} when {name:?} changes"));
                }
            };
        for entry in &manifest.secrets {
            preview(
                &entry.name,
                &entry.path,
                entry.delivery,
                entry.needed_for,
                &entry.restart_units,
                &entry.reload_units,
            );
        }
        for entry in &manifest.templates {
            preview(
                &entry.name,
                &entry.path,
                entry.delivery,
                Phase::Services,
                &entry.restart_units,
                &entry.reload_units,
            );
        }
    }

    pub(super) fn key(&self, index: usize) -> Result<&str> {
        if let Some(proof) = self.proof() {
            return proof
                .sources
                .get(index)
                .map(String::as_str)
                .ok_or_else(|| fail("missing bundle source"));
        }
        self.manifest
            .secrets
            .get(index)
            .and_then(|item| item.sops_file.to_str())
            .ok_or_else(|| fail("invalid bundle digest"))
    }

    pub(super) fn entries(&self) -> Result<BTreeMap<String, String>> {
        if self
            .proof()
            .is_some_and(|p| p.sources.len() != self.manifest.secrets.len())
        {
            return Err(fail("bundle source count does not match its entries"));
        }
        let mut entries = BTreeMap::new();
        for (i, entry) in self.manifest.secrets.iter().enumerate() {
            let path = self.key(i)?;
            if matches!(entry.needed_for, Phase::Initrd | Phase::Bootloader) {
                continue;
            }
            let digest = entry.sops_file.to_string_lossy();
            if path.is_empty()
                || entries
                    .insert(path.to_owned(), digest.to_string())
                    .is_some_and(|old| old != digest)
            {
                return Err(fail("inconsistent bundle source path"));
            }
        }
        Ok(entries)
    }

    fn validate(&mut self) -> Result<()> {
        self.validate_stage(false)
    }

    fn validate_stage(&mut self, early: bool) -> Result<()> {
        if self.manifest.report.is_some() {
            return Err(fail("standalone bundles cannot write module status"));
        }
        if let Some(proof) = self.proof() {
            self.verified = Some(proof.verify(self, &self.documents, early)?);
        }
        if self.subject().is_empty()
            || self.machine().is_empty()
            || (!self.manifest.user_mode && self.subject() != self.machine())
        {
            return Err(fail("invalid bundle subject or machine"));
        }
        let mut paths = BTreeSet::new();
        for path in self
            .manifest
            .secrets
            .iter()
            .map(|entry| &entry.path)
            .chain(self.manifest.templates.iter().map(|entry| &entry.path))
        {
            if !paths.insert(path) {
                return Err(fail("two bundle outputs name the same destination"));
            }
        }
        for entry in &self.manifest.secrets {
            if early && entry.needed_for != Phase::Initrd {
                continue;
            }
            let bytes = self
                .documents
                .get(entry.sops_file.to_str().unwrap_or_default())
                .ok_or_else(|| fail("ciphertext is missing from the bundle"))?;
            if entry.format != Format::Age {
                let text = std::str::from_utf8(bytes).map_err(|_| fail("invalid SOPS document"))?;
                if !crate::sops::document::holds_key(text, &entry.key)? {
                    return Err(install::missing_key(entry));
                }
            }
        }
        if let Some(key) = self.recipient().filter(|r| r.starts_with("ssh-")) {
            super::runtime::check_ssh(key)?;
        }
        let options = Options {
            check_mode: CheckMode::Manifest,
            ignore_passwd: true,
            dry_run: false,
            managed: false,
        };
        for manifest in self.phases(Path::new("")) {
            install::install(manifest, options, &Silent, None, |_, _, _| Ok(()))?;
        }
        Ok(())
    }

    pub(super) fn covered_by(&self, keys: &[String]) -> Result<bool> {
        let mut checked = BTreeSet::new();
        for entry in &self.manifest.secrets {
            if entry.needed_for == Phase::Initrd || !checked.insert(&entry.sops_file) {
                continue;
            }
            let bytes = self
                .documents
                .get(entry.sops_file.to_str().unwrap_or(""))
                .ok_or_else(|| fail("bundle document missing"))?;
            if entry.format == Format::Age {
                let stanzas = crate::age_header::stanzas(bytes)?;
                if stanzas.iter().any(|stanza| !stanza.is_ssh()) {
                    // Anonymous age stanzas can only be checked by decrypting.
                    continue;
                }
                if !keys
                    .iter()
                    .filter_map(|key| crate::age_header::ssh_tag(key))
                    .any(|(kind, tag)| {
                        stanzas
                            .iter()
                            .any(|s| s.kind == kind && s.first_argument.as_ref() == Some(&tag))
                    })
                {
                    return Ok(false);
                }
            } else {
                let text = std::str::from_utf8(bytes).map_err(|_| fail("invalid SOPS document"))?;
                let audience = crate::sops::document::recipients_of(text)?;
                if !audience.iter().any(|r| {
                    keys.iter().any(|key| {
                        r == key
                            || (r.starts_with("ssh-")
                                && r.split_whitespace()
                                    .take(2)
                                    .eq(key.split_whitespace().take(2)))
                    })
                }) {
                    return Ok(false);
                }
            }
        }
        Ok(true)
    }

    pub(super) fn phases(&self, directory: &Path) -> Vec<Manifest> {
        let mut manifests = Vec::new();
        for phase in [
            Phase::Initrd,
            Phase::Bootloader,
            Phase::Users,
            Phase::Activation,
            Phase::Services,
        ] {
            if phase != Phase::Services && !self.has(phase) {
                continue;
            }
            let mut manifest = self.manifest.clone();
            (manifest.secrets_mount_point, manifest.symlink_path) =
                roots(phase, manifest.user_mode);
            manifest.secrets.retain(|entry| entry.needed_for == phase);
            for entry in &mut manifest.secrets {
                entry.sops_file = directory.join(&entry.sops_file);
            }
            if phase != Phase::Services {
                manifest.templates.clear();
            }
            manifests.push(manifest);
        }
        manifests
    }

    pub(super) fn has(&self, phase: Phase) -> bool {
        self.manifest
            .secrets
            .iter()
            .any(|entry| entry.needed_for == phase)
    }

    pub(super) fn subject(&self) -> &str {
        &self.header.subject
    }
    pub(super) fn machine(&self) -> &str {
        &self.header.machine
    }
    pub(super) fn recipient(&self) -> Option<&str> {
        self.header.recipient.as_deref()
    }
    pub(super) fn initrd_recipient(&self) -> Option<&str> {
        self.header.initrd_recipient.as_deref()
    }
    pub(super) fn default_ssh(&self) -> bool {
        self.header.default_ssh
    }
    pub(super) fn accepts_boot(&self) -> bool {
        self.header.accept_unencrypted_boot
    }
    pub(super) fn accepts_identity(&self) -> bool {
        self.header.accept_unencrypted_identity
    }
    #[cfg(target_os = "linux")]
    pub(super) fn accepts_hibernation(&self) -> bool {
        self.header.accept_hibernation
    }

    fn files(&self, mut put: impl FnMut(&str, &[u8]) -> Result<()>) -> Result<()> {
        put(HEADER, &json(&self.header)?)?;
        put(MANIFEST, &json(&self.manifest)?)?;
        // The receiver reads each distinct document at its first use in the manifest.
        let mut sent = BTreeSet::new();
        for entry in &self.manifest.secrets {
            let name = entry
                .sops_file
                .to_str()
                .ok_or_else(|| fail("invalid bundle file name"))?;
            if sent.insert(name) {
                let bytes = self
                    .documents
                    .get(name)
                    .ok_or_else(|| fail("bundle document missing"))?;
                put(name, bytes)?;
            }
        }
        Ok(())
    }

    pub(super) fn save(&self, directory: &Path) -> Result<()> {
        use std::os::unix::fs::DirBuilderExt as _;
        fs::DirBuilder::new()
            .mode(0o700)
            .create(directory)
            .map_err(io(directory))?;
        let result = self
            .files(|name, bytes| write_new(&directory.join(name), bytes, 0o600))
            .and_then(|()| super::sync(directory));
        if result.is_err() {
            let _ = fs::remove_dir_all(directory);
        }
        result
    }

    pub(super) fn snapshot(&self) -> Result<Option<crate::signing::Directory>> {
        if self.verified.is_none() {
            return Ok(None);
        }
        // Never reopen externally supplied names between validation and decryption.
        let directory = crate::signing::Directory::new()?;
        for (name, bytes) in &self.documents {
            fs::write(directory.0.join(name), bytes.as_slice()).map_err(io(&directory.0))?;
        }
        Ok(Some(directory))
    }

    pub(super) fn save_early(&self, directory: &Path) -> Result<()> {
        write_new(&directory.join(HEADER), &json(&self.header)?, 0o600)?;
        write_new(&directory.join(MANIFEST), &json(&self.manifest)?, 0o600)?;
        write_new(
            &directory.join("accepted"),
            self.fingerprint()?.as_bytes(),
            0o600,
        )
    }

    pub(super) fn open_early(directory: &Path) -> Result<Self> {
        let mut bundle = Self::decode(true, None, |name| {
            let path = directory.join(name);
            read_bounded(File::open(&path).map_err(io(&path))?, &path, LIMIT)
        })?;
        let pin = directory.join("accepted");
        if bundle.fingerprint()? != fs::read_to_string(&pin).map_err(io(&pin))?
            || bundle.proof().is_none()
        {
            return Err(super::proof::refuse(
                "The initrd bundle was not accepted by this machine. Rebuild the image.",
            ));
        }
        bundle.validate_stage(true)?;
        Ok(bundle)
    }

    pub(super) fn fingerprint(&self) -> Result<String> {
        Ok(sha256_hex(&json(&self.header)?))
    }

    pub(super) fn blob(&self, name: &str) -> Result<&[u8]> {
        self.documents
            .get(name)
            .map(|bytes| bytes.as_slice())
            .ok_or_else(|| fail("missing encrypted document"))
    }

    pub(super) fn open(directory: &Path) -> Result<Self> {
        let dir = open(directory, READ_FLAGS | OFlags::DIRECTORY, Mode::empty())
            .map_err(|cause| io(directory)(cause.into()))?;
        let mut remaining = LIMIT;
        let mut bundle = Self::decode(false, None, |name| {
            let path = directory.join(name);
            let file = openat(&dir, name, READ_FLAGS, Mode::empty())
                .map_err(|cause| io(&path)(cause.into()))?;
            let bytes = read_bounded(file.into(), &path, remaining)?;
            remaining = remaining.saturating_sub(bytes.len() as u64);
            Ok(bytes)
        })?;
        for entry in fs::read_dir(directory).map_err(io(directory))? {
            let name = entry.map_err(io(directory))?.file_name();
            if !name.to_str().is_some_and(|name| {
                matches!(name, HEADER | MANIFEST) || bundle.documents.contains_key(name)
            }) {
                return Err(fail("unreferenced file in bundle directory"));
            }
        }
        bundle.validate()?;
        Ok(bundle)
    }

    pub(super) fn download(
        live: Option<&Documents>,
        read: impl FnMut(&str) -> Result<Vec<u8>>,
    ) -> Result<Self> {
        let mut bundle = Self::decode(false, live, read)?;
        bundle.validate()?;
        Ok(bundle)
    }

    fn decode(
        early: bool,
        live: Option<&Documents>,
        mut read: impl FnMut(&str) -> Result<Vec<u8>>,
    ) -> Result<Self> {
        let header_bytes = read(HEADER)?;
        let unsupported = |found| crate::Error::BundleVersionUnknown {
            found,
            supported: VERSION,
        };
        let header: Header = serde_json::from_slice(&header_bytes).map_err(|_| {
            if let Some(found) = crate::records::version(&header_bytes).filter(|v| !(1..=VERSION).contains(v)) {
                return unsupported(found);
            }
            fail("unrecognized bundle header; check the safix version")
        })?;
        if header.version != if header.initrd_recipient.is_some() { VERSION } else { 1 } {
            return Err(unsupported(header.version));
        }
        let bytes = read(MANIFEST)?;
        if sha256_hex(&bytes) != header.manifest_sha256 {
            return Err(fail("bundle manifest digest mismatch"));
        }
        let manifest: Manifest = serde_json::from_slice(&bytes).map_err(|_| {
            install::version_error(&bytes)
                .unwrap_or_else(|| fail("unrecognized bundle manifest; check the safix version"))
        })?;
        manifest.validate_version()?;
        if json(&header)? != header_bytes || json(&manifest)? != bytes {
            return Err(fail("noncanonical or duplicate bundle fields"));
        }
        let mut documents = BTreeMap::new();
        let mut remaining = LIMIT
            .checked_sub(bytes.len() as u64)
            .and_then(|n| n.checked_sub(header_bytes.len() as u64))
            .ok_or_else(|| fail("bundle exceeds 512 MiB"))?;
        for entry in &manifest.secrets {
            let name = entry
                .sops_file
                .to_str()
                .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
                .ok_or_else(|| fail("invalid bundle file name"))?;
            if early && entry.needed_for != Phase::Initrd {
                continue;
            }
            if !documents.contains_key(name) {
                let bytes = if let Some(cached) = live.and_then(|documents| documents.get(name)) {
                    Ciphertext::clone(cached)
                } else {
                    Ciphertext::new(read(name)?)
                };
                remaining = remaining
                    .checked_sub(bytes.len() as u64)
                    .ok_or_else(|| fail("bundle exceeds 512 MiB"))?;
                if sha256_hex(&bytes) != name {
                    return Err(fail("bundle ciphertext digest mismatch"));
                }
                document(&bytes, entry.format)?;
                documents.insert(name.to_owned(), bytes);
            }
        }
        Ok(Self {
            header,
            manifest,
            documents,
            verified: None,
        })
    }

    pub(super) fn receive(mut input: impl Read) -> Result<Self> {
        let mut remaining = LIMIT;
        let broken = |_| fail("incomplete bundle transfer");
        let mut bundle = Self::decode(false, None, |_| {
            let mut size = [0; 8];
            input.read_exact(&mut size).map_err(broken)?;
            let size = u64::from_be_bytes(size);
            remaining = remaining
                .checked_sub(size)
                .ok_or_else(|| fail("bundle exceeds 512 MiB"))?;
            let mut bytes = Vec::new();
            if input
                .by_ref()
                .take(size)
                .read_to_end(&mut bytes)
                .map_err(broken)? as u64
                != size
            {
                return Err(fail("truncated bundle transfer"));
            }
            Ok(bytes)
        })?;
        if input.read(&mut [0]).map_err(broken)? != 0 {
            return Err(fail("unexpected data after bundle"));
        }
        bundle.validate()?;
        Ok(bundle)
    }

    pub(super) fn attach(&mut self, proof: super::proof::Proof) -> Result<()> {
        self.verified = Some(proof.verify(self, &self.documents, false)?);
        self.header.proof = Some(Box::new(proof));
        Ok(())
    }

    pub(super) fn transfer(mut self) -> Result<Vec<Vec<u8>>> {
        let mut files = vec![json(&self.header)?, json(&self.manifest)?];
        for entry in &self.manifest.secrets {
            let hash = entry
                .sops_file
                .to_str()
                .ok_or_else(|| fail("invalid bundle file name"))?;
            if let Some(document) = self.documents.remove(hash) {
                files.push(Ciphertext::unwrap_or_clone(document));
            }
        }
        files.iter().try_fold(LIMIT, |remaining, bytes| {
            remaining
                .checked_sub(bytes.len() as u64)
                .ok_or_else(|| fail("bundle exceeds 512 MiB"))
        })?;
        Ok(files)
    }
}

const READ_FLAGS: OFlags = OFlags::RDONLY
    .union(OFlags::NOFOLLOW)
    .union(OFlags::CLOEXEC)
    .union(OFlags::NONBLOCK);

pub(super) fn read_file(path: &Path) -> Result<Vec<u8>> {
    let file = open(path, READ_FLAGS, Mode::empty()).map_err(|cause| io(path)(cause.into()))?;
    read_bounded(file.into(), path, LIMIT)
}

pub(super) fn read_bounded(file: File, path: &Path, remaining: u64) -> Result<Vec<u8>> {
    let meta = file.metadata().map_err(io(path))?;
    if !meta.is_file() || meta.len() > remaining {
        return Err(fail(
            "expected regular files within the bundle limit of 512 MiB",
        ));
    }
    let mut bytes = Vec::new();
    file.take(remaining.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(io(path))?;
    if bytes.len() as u64 > remaining {
        return Err(fail("bundle exceeds 512 MiB"));
    }
    Ok(bytes)
}
