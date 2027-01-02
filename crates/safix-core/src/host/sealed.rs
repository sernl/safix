//! TPM-only systemd credentials for the separate boot identity.

use std::fs::{self, File};
use std::io::{IsTerminal as _, Read as _};
use std::os::unix::fs::MetadataExt as _;
use std::path::Path;
use std::process::Command;

use zeroize::Zeroizing;

use super::{io, sync, tools, write_new};
use crate::identity::{execute, names_kind_flag};
use crate::{Error, Result, Secret};
use crate::install::{self, Manifest, Phase};

pub(super) const CREDENTIAL: &str = "/etc/safix-initrd/identity.cred";

const NAME: &str = "--name=safix-initrd";
const LIMIT: u64 = 1024 * 1024;
// systemd's CRED_AES256_GCM_BY_TPM2_HMAC and its PINNED_SRK successor.
// --with-key=tpm2 selects encryption; decrypt accepts even a null key.
const TPM: [u8; 16] = 0x0c7c_c07b_1176_4591_9c4b_0bea_08bc_20fe_u128.to_be_bytes();
const PINNED: [u8; 16] = 0xd406_2dfb_71ad_4c86_804b_40ef_1180_f1fc_u128.to_be_bytes();

fn refused(reason: &'static str) -> Error {
    Error::BootIdentity { reason }
}

fn check_host() -> Result<()> {
    if !cfg!(target_os = "linux") || !rustix::process::geteuid().is_root() {
        return Err(refused("Run as root on the Linux machine with the TPM."));
    }
    let swaps = Path::new("/proc/swaps");
    if super::runtime::unprotected_swap(&fs::read_to_string(swaps).map_err(io(swaps))?) {
        return Err(refused("Disable or encrypt disk swap before handling the boot identity."));
    }
    Ok(())
}

fn tool(name: &str) -> Result<Command> {
    let path = tools::lookup(name)?.ok_or_else(|| refused("Install age and systemd-creds."))?;
    let mut command = Command::new(path);
    command.env_clear();
    Ok(command)
}

pub(super) fn recipient(key: &[u8]) -> Result<String> {
    let invalid = || refused("Supply exactly one native age identity.");
    let mut keys = std::str::from_utf8(key)
        .map_err(|_| invalid())?
        .lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'));
    if !keys
        .next()
        .is_some_and(|line| line.starts_with("AGE-SECRET-KEY-"))
        || keys.next().is_some()
    {
        return Err(invalid());
    }
    let mut command = tool("age-keygen")?;
    command.arg("-y");
    let public = execute(command, Some(key)).map_err(|_| invalid())?;
    let public = std::str::from_utf8(&public).map_err(|_| invalid())?.trim();
    if !public.starts_with("age1") || public.chars().any(char::is_whitespace) {
        return Err(invalid());
    }
    Ok(public.to_owned())
}

fn credential(bytes: &[u8]) -> Result<()> {
    let mut data = Zeroizing::new(Vec::with_capacity(bytes.len()));
    data.extend(bytes.iter().copied().filter(|c| !c.is_ascii_whitespace()));
    let valid = crate::base64::decode_bytes(&data)
        .map(Zeroizing::new)
        .is_some_and(|decoded| decoded.starts_with(&TPM) || decoded.starts_with(&PINNED));
    if !valid {
        return Err(refused(
            "Expected a TPM-only systemd credential. Use safix host seal-initrd.",
        ));
    }
    Ok(())
}

fn decrypt(bytes: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    credential(bytes)?;
    let mut command = tool("systemd-creds")?;
    command.args(["decrypt", NAME, "-", "-"]);
    execute(command, Some(bytes)).map_err(|_| refused("Cannot open the boot credential. Check the TPM and credential or use the disk recovery passphrase."))
}

fn parent(path: &Path) -> Result<&Path> {
    let dir = path
        .parent()
        .ok_or_else(|| refused("Name an absolute credential path."))?;
    if tools::resolve(dir, "boot credential", 0)?.starts_with("/nix/store") {
        return Err(refused("Keep the credential outside the Nix store."));
    }
    Ok(dir)
}

pub(super) fn read(path: &Path) -> Result<Secret> {
    parent(path)?;
    let meta = path.symlink_metadata().map_err(io(path))?;
    if !meta.is_file() || meta.uid() != 0 || meta.mode() & 0o022 != 0 || meta.len() > LIMIT {
        return Err(refused(
            "Use a regular root-owned credential not writable by other users.",
        ));
    }
    Secret::read_from(&mut File::open(path).map_err(io(path))?.take(LIMIT + 1))
}

/// Open a TPM credential and return only the public age recipient.
///
/// # Errors
/// Refuses non-TPM credentials, unsafe paths and invalid identities.
pub fn verify_initrd(path: &Path, manifest: Option<&Path>) -> Result<String> {
    check_host()?;
    let key = decrypt(read(path)?.expose())?;
    let public = recipient(&key)?;
    if let Some(source) = manifest {
        let manifest = load(source)?;
        with_key(&key, |key_path| {
            install::decrypt_documents(&manifest, Some(key_path)).map(|_| ())
        })?;
    }
    Ok(public)
}

fn load(source: &Path) -> Result<Manifest> {
    let manifest = install::load(source)?;
    manifest.validate_version()?;
    if manifest.user_mode
        || manifest.pending_machine.is_some()
        || manifest.secrets.is_empty()
        || manifest.secrets.iter().any(|s| s.needed_for != Phase::Initrd)
        || !manifest.templates.is_empty()
        || !manifest.age_ssh_key_paths.is_empty()
        || manifest.age_ssh_key_command.is_some()
        || manifest.gnupg_home.is_some()
        || manifest.age_key_file.is_some()
    {
        return Err(refused("Use an initrd-only manifest without another identity."));
    }
    Ok(manifest)
}

// SOPS opens its key by name. The descriptor lives only for the operation,
// including when a process dies before it could remove a staging file.
#[cfg(target_os = "linux")]
fn with_key<T>(bytes: &[u8], use_key: impl FnOnce(&Path) -> Result<T>) -> Result<T> {
    use std::io::Write as _;
    use std::os::fd::AsRawFd as _;
    use rustix::fs::{MemfdFlags, Mode, fchmod, memfd_create};

    let error = || refused("Cannot prepare the in-memory boot identity.");
    let mut key = File::from(memfd_create("safix", MemfdFlags::CLOEXEC).map_err(|_| error())?);
    fchmod(&key, Mode::RUSR | Mode::WUSR).map_err(|_| error())?;
    key.write_all(bytes).map_err(|_| error())?;
    let path = format!("/proc/{}/fd/{}", std::process::id(), key.as_raw_fd());
    use_key(Path::new(&path))
}

#[cfg(not(target_os = "linux"))]
fn with_key<T>(_: &[u8], _: impl FnOnce(&Path) -> Result<T>) -> Result<T> {
    Err(refused("Only Linux has an initrd."))
}

pub(super) fn public(bytes: &[u8]) -> Result<String> {
    check_host()?;
    recipient(&decrypt(bytes)?)
}

pub(super) fn open<T>(path: &Path, use_key: impl FnOnce(&Path) -> Result<T>) -> Result<T> {
    with_credential(read(path)?.expose(), use_key)
}

pub(super) fn with_credential<T>(bytes: &[u8], use_key: impl FnOnce(&Path) -> Result<T>) -> Result<T> {
    check_host()?;
    with_key(&decrypt(bytes)?, use_key)
}

pub(super) fn usable() -> bool {
    let Ok(mut command) = tool("systemd-creds") else {
        return false;
    };
    command.args(["encrypt", NAME, "--with-key=tpm2", "--tpm2-pcrs=", "-", "-"]);
    execute(command, Some(b"safix TPM probe"))
        .and_then(|bytes| decrypt(&bytes))
        .is_ok_and(|bytes| bytes.as_slice() == b"safix TPM probe")
}

/// Install the NixOS early manifest with the credential inside the boot image.
///
/// # Errors
/// Rejects non-TPM credentials, unavailable hardware and invalid early manifests.
pub fn early_manifest(source: &Path, progress: &dyn crate::progress::Progress) -> Result<()> {
    let mut manifest = load(source)?;
    open(Path::new(CREDENTIAL), |path| {
        manifest.age_key_file = Some(path.display().to_string());
        let options = install::Options { ignore_passwd: true, ..install::Options::default() };
        install::install(manifest, options, progress, None, |_, _, _| Ok(()))
    })
}

fn input(generate: bool) -> Result<Zeroizing<Vec<u8>>> {
    if generate {
        let mut command = tool("age-keygen")?;
        if names_kind_flag(Path::new(command.get_program())) {
            command.arg("-pq=false");
        }
        return execute(command, None);
    }
    let stdin = std::io::stdin();
    if stdin.is_terminal() {
        return Err(refused(
            "Pipe an age identity on standard input or pass --generate.",
        ));
    }
    let mut bytes = Zeroizing::new(Vec::new());
    stdin
        .lock()
        .take(LIMIT + 1)
        .read_to_end(&mut bytes)
        .map_err(|cause| Error::SecretRead { cause })?;
    if bytes.len() as u64 > LIMIT {
        return Err(refused("The boot identity exceeds 1 MiB."));
    }
    Ok(bytes)
}

fn preserve(path: &Path, dir: &Path, public: &str, replace: bool) -> Result<()> {
    if !path.try_exists().map_err(io(path))? {
        return Ok(());
    }
    let previous = read(path)?;
    let old = decrypt(previous.expose()).and_then(|key| recipient(&key));
    if old.as_deref().is_ok_and(|name| name == public) {
        return Ok(());
    }
    let old = old.as_deref().unwrap_or("unavailable");
    crate::terminal::say!(
        "safix: previous recipient: {old}; new recipient: {public}. Existing entries may not open. Update the recipient, run safix fix and deploy again."
    );
    if !replace {
        return Err(refused("Use --replace to keep the old file as PATH.previous and switch identities."));
    }
    let mut backup = path.as_os_str().to_owned();
    backup.push(".previous");
    let backup = Path::new(&backup);
    match fs::hard_link(path, backup) {
        Ok(()) => sync(dir),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            let source = path.symlink_metadata().map_err(io(path))?;
            let saved = backup.symlink_metadata().map_err(io(backup))?;
            if source.ino() == saved.ino() && source.dev() == saved.dev() {
                return Ok(());
            }
            Err(refused("Keep PATH.previous until a successful boot, then move it aside before replacing again."))
        }
        Err(error) => Err(io(backup)(error)),
    }
}

fn unlink_pending(path: &Path) -> Result<()> {
    if path.try_exists().map_err(io(path))? {
        let meta = path.symlink_metadata().map_err(io(path))?;
        if !meta.is_file() || meta.uid() != 0 || meta.mode() & 0o077 != 0 {
            return Err(refused("Review the unexpected file at .safix-seal-pending."));
        }
        super::unlink(path)?;
    }
    Ok(())
}

/// Seal an imported or newly generated boot identity, returning its recipient.
///
/// # Errors
/// Refuses unsafe input, an unavailable TPM or a failed read-back before replacement.
pub fn seal_initrd(path: &Path, generate: bool, replace: bool) -> Result<String> {
    check_host()?;
    let dir = parent(path)?;
    let lock = File::open(dir).map_err(io(dir))?;
    lock.try_lock()
        .map_err(|_| refused("Another enrolment is in progress."))?;
    let next = dir.join(".safix-seal-pending");
    if path.file_name() == next.file_name() {
        return Err(refused("Choose a path other than the reserved staging file."));
    }
    unlink_pending(&next)?;
    let key = input(generate)?;
    let public = recipient(&key)?;
    let mut command = tool("systemd-creds")?;
    command.args(["encrypt", NAME, "--with-key=tpm2", "--tpm2-pcrs=", "-", "-"]);
    let sealed = execute(command, Some(&key)).map_err(|_| {
        refused(
            "Cannot seal the boot identity. Check the TPM 2.0 device and systemd-creds support.",
        )
    })?;
    if recipient(&decrypt(&sealed)?)? != public {
        return Err(refused(
            "The sealed identity did not recover the input recipient.",
        ));
    }
    preserve(path, dir, &public, replace)?;
    write_new(&next, &sealed, 0o600)?;
    if let Err(error) = fs::rename(&next, path) {
        let _ = fs::remove_file(&next);
        return Err(io(path)(error));
    }
    sync(dir)?;
    Ok(public)
}
