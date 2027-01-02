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

const NAME: &str = "--name=safix-initrd";
const LIMIT: u64 = 1024 * 1024;
// systemd's CRED_AES256_GCM_BY_TPM2_HMAC and its PINNED_SRK successor.
// --with-key=tpm2 selects encryption; decrypt accepts even a null key.
const TPM: [u8; 16] = 0x0c7cc07b117645919c4b0bea08bc20fe_u128.to_be_bytes();
const PINNED: [u8; 16] = 0xd4062dfb71ad4c86804b40ef1180f1fc_u128.to_be_bytes();

fn refused(reason: &'static str) -> Error {
    Error::BootIdentity { reason }
}

fn check_host() -> Result<()> {
    if !cfg!(target_os = "linux") || !rustix::process::geteuid().is_root() {
        return Err(refused("Run as root on the Linux machine with the TPM."));
    }
    let swaps = Path::new("/proc/swaps");
    if fs::read_to_string(swaps)
        .map_err(io(swaps))?
        .lines()
        .nth(1)
        .is_some()
    {
        return Err(refused("Disable swap before handling the boot identity."));
    }
    Ok(())
}

fn tool(name: &str) -> Result<Command> {
    let path = tools::lookup(name)?.ok_or_else(|| refused("Install age and systemd-creds."))?;
    let mut command = Command::new(path);
    command.env_clear();
    Ok(command)
}

fn recipient(key: &[u8]) -> Result<String> {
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

fn read(path: &Path) -> Result<Secret> {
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
pub fn verify_initrd(path: &Path) -> Result<String> {
    check_host()?;
    recipient(&decrypt(read(path)?.expose())?)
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

/// Seal an imported or newly generated boot identity, returning its recipient.
///
/// # Errors
/// Refuses unsafe input, an unavailable TPM or a failed read-back before replacement.
pub fn seal_initrd(path: &Path, generate: bool) -> Result<String> {
    check_host()?;
    let dir = parent(path)?;
    let lock = File::open(dir).map_err(io(dir))?;
    lock.try_lock()
        .map_err(|_| refused("Another enrolment is in progress."))?;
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
    if path.try_exists().map_err(io(path))? {
        let previous = read(path)?;
        credential(previous.expose())?;
        if !decrypt(previous.expose())
            .and_then(|old| recipient(&old))
            .is_ok_and(|old| old == public)
        {
            crate::terminal::say!(
                "safix: the previous recipient changed or could not be checked. Existing entries may not open yet. Update the recipient, run safix fix and deploy again."
            );
        }
    }
    let next = dir.join(format!(".safix-seal-{}", std::process::id()));
    write_new(&next, &sealed, 0o600)?;
    if let Err(error) = fs::rename(&next, path) {
        let _ = fs::remove_file(&next);
        return Err(io(path)(error));
    }
    sync(dir)?;
    Ok(public)
}
