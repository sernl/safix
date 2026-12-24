//! A passphrase-encrypted age identity file, unlocked once per run.
//!
//! agenix-rekey and `age -p` keep a person's identity file encrypted with a
//! passphrase, the file `age-keygen | age -p -o identity.age` writes. sops can
//! read such a file itself, but it asks for the passphrase through gpg-agent,
//! which caches it, or through a prompt of its own once per document; age asks
//! once per run on its own terminal prompt. Neither follows the rules safix
//! reads a hidden value under. So safix asks for the passphrase itself, through
//! the [`PassphrasePrompt`] the command installs, and decrypts the file once,
//! with `age --decrypt -j batchpass`, the plugin age ships for a passphrase
//! given by a program. The passphrase reaches that plugin on a pipe the
//! plugin reads as descriptor 3, never an argument or an environment variable.
//!
//! The decrypted identities stay in this process's memory, in a buffer that is
//! wiped when the process ends, and nothing writes them or the passphrase to a
//! disk. A child safix runs to decrypt a document receives the ones its attempt
//! offers, in `SOPS_AGE_KEY` for sops and on its standard input for age; see
//! [`crate::offer`].

use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex, OnceLock};

use zeroize::Zeroizing;

use crate::{Error, Result, Secret};

/// How a passphrase is read for an encrypted identity file.
///
/// The library opens no terminal; the command implements this with its own
/// unechoed prompt.
pub trait PassphrasePrompt: Send + Sync {
    /// The passphrase of `file`, read without echo.
    ///
    /// # Errors
    ///
    /// [`Error::IdentityPassphraseNeedsTerminal`] where there is no terminal to
    /// read it from, and [`Error::EmptyValue`] or [`Error::NoValueRead`] for an
    /// empty or absent answer.
    fn passphrase(&self, file: &Path) -> Result<Secret>;
}

static PROMPT: OnceLock<Box<dyn PassphrasePrompt>> = OnceLock::new();

type Unlocked = Arc<Zeroizing<Vec<u8>>>;

static UNLOCKED: Mutex<Vec<(PathBuf, Unlocked)>> = Mutex::new(Vec::new());

/// Install the prompt every later unlock in this process asks through.
///
/// Returns `false` and keeps the first when one is already installed. Without
/// one, an encrypted identity file is refused as having no terminal.
pub fn install(prompt: Box<dyn PassphrasePrompt>) -> bool {
    PROMPT.set(prompt).is_ok()
}

/// Whether `bytes` are an age-encrypted file, binary or armored, rather than a
/// plaintext identity file.
#[must_use]
pub fn is_encrypted(bytes: &[u8]) -> bool {
    bytes.starts_with(b"age-encryption.org/v1\n")
        || bytes.starts_with(b"-----BEGIN AGE ENCRYPTED FILE-----")
}

/// The decrypted contents of the encrypted identity file at `file`, asking for
/// its passphrase the first time this process needs them.
///
/// # Errors
///
/// [`Error::IdentityPassphraseNeedsTerminal`] where no prompt is installed or
/// it has no terminal, what the prompt refuses with, and what [`decrypt`]
/// refuses with.
pub(crate) fn unlocked(file: &Path) -> Result<Unlocked> {
    let mut held = UNLOCKED
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some((_, contents)) = held.iter().find(|(path, _)| path == file) {
        return Ok(Arc::clone(contents));
    }
    let prompt = PROMPT
        .get()
        .ok_or_else(|| Error::IdentityPassphraseNeedsTerminal {
            file: file.display().to_string(),
        })?;
    let passphrase = prompt.passphrase(file)?;
    let contents = Arc::new(decrypt(file, &passphrase)?);
    held.push((file.to_path_buf(), Arc::clone(&contents)));
    Ok(contents)
}

/// The `age-plugin-batchpass` beside `age`, or on `PATH` when `age` is named
/// without a directory.
fn batchpass(age: &Path) -> Option<PathBuf> {
    const PLUGIN: &str = "age-plugin-batchpass";
    match age.parent().filter(|parent| !parent.as_os_str().is_empty()) {
        Some(directory) => Some(directory.join(PLUGIN)).filter(|path| path.is_file()),
        None => std::env::var_os("PATH").and_then(|path| {
            std::env::split_paths(&path)
                .map(|directory| directory.join(PLUGIN))
                .find(|candidate| candidate.is_file())
        }),
    }
}

/// Decrypt an encrypted identity file with `passphrase`.
///
/// `age` is run under `sh` only to move the passphrase pipe from standard
/// input to descriptor 3, where `AGE_PASSPHRASE_FD` tells the plugin to read
/// it; the descriptor is inherited by the plugin `age` starts.
///
/// # Errors
///
/// [`Error::IdentityPassphraseUnsupported`] where no `age-plugin-batchpass`
/// is found, and [`Error::IdentityPassphraseRejected`] where `age` does not
/// decrypt the file with it or what it decrypts holds no identity.
pub(crate) fn decrypt(file: &Path, passphrase: &Secret) -> Result<Zeroizing<Vec<u8>>> {
    let age = PathBuf::from(crate::ciphertext::executable("SAFIX_AGE", "age"));
    let plugin = batchpass(&age).ok_or_else(|| Error::IdentityPassphraseUnsupported {
        program: age.display().to_string(),
    })?;
    let mut command = Command::new("sh");
    command
        .arg("-c")
        .arg("exec \"$0\" --decrypt -j batchpass -- \"$1\" 3<&0 0</dev/null")
        .arg(&age)
        .arg(file)
        .env_remove("AGE_PASSPHRASE")
        .env("AGE_PASSPHRASE_FD", "3");
    if let Some(directory) = plugin.parent() {
        let mut path = std::ffi::OsString::from(directory);
        if let Some(rest) = std::env::var_os("PATH").filter(|rest| !rest.is_empty()) {
            path.push(":");
            path.push(rest);
        }
        command.env("PATH", path);
    }
    let mut input = Zeroizing::new(Vec::new());
    passphrase
        .write_to(&mut *input)
        .map_err(|cause| Error::SecretRead { cause })?;
    let rejected = || Error::IdentityPassphraseRejected {
        file: file.display().to_string(),
    };
    let contents = crate::identity::execute(command, Some(&input)).map_err(|_| rejected())?;
    if !contents
        .split(|byte| *byte == b'\n')
        .any(|line| line.trim_ascii().starts_with(b"AGE-"))
    {
        return Err(rejected());
    }
    Ok(contents)
}
