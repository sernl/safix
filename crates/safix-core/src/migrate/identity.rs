//! The identities a migration reads under, once any passphrase on them is
//! spent.
//!
//! An age identity file encrypted with a passphrase, the `.age` master
//! identity agenix-rekey documents, is an age file whose one stanza is
//! `scrypt`. `age` opens such a file as an identity itself, asking for the
//! passphrase on the terminal once for every decryption, and `sops` does not
//! open it at all: sops 3.13.3 reads an identity file line by line and knows
//! no encrypted form of one. So the file is decrypted once, here, by `age`
//! asking on the terminal, and the identities it holds are written into a
//! staging root on a memory-backed mount for the run. Every source and every
//! candidate is then read under that one file, by `age` and by `sops` alike,
//! and the staging root is overwritten and removed when the run ends, however
//! it ends.
//!
//! A plugin identity (`AGE-PLUGIN-…`, from `age-plugin-yubikey` or
//! `age-plugin-fido2-hmac`) needs nothing here: `age` and `sops` both hand it
//! to `age-plugin-<name>` found on `PATH`, which asks for its own PIN or touch.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use super::{io_result, refused};
use crate::ciphertext::Identities;
use crate::secret::Secret;
use crate::staging::Staging;
use crate::{Result, age_header};

/// The identities each side of a migration is read under.
pub(super) struct Readers {
    pub(super) source: Identities,
    pub(super) target: Identities,
    /// Holds the unlocked identity files, and removes them when dropped.
    _staging: Option<Staging>,
}

impl Readers {
    /// Unlock any passphrase-protected identity file the plan names.
    ///
    /// # Errors
    ///
    /// The staging refusals of [`Staging::establish`] when an identity has to
    /// be unlocked and no memory-backed mount exists, and a refusal when `age`
    /// cannot open the file: no terminal to ask on, or a wrong passphrase.
    pub(super) fn unlock(source: &Identities, target: &Identities) -> Result<Self> {
        let mut staging = None;
        let mut opened = Vec::new();
        let source = unlocked(source, &mut staging, &mut opened, "source")?;
        let target = unlocked(target, &mut staging, &mut opened, "target")?;
        Ok(Self {
            source,
            target,
            _staging: staging,
        })
    }
}

/// Whether a file is an age file encrypted to a passphrase, which is what an
/// encrypted identity file is.
pub(crate) fn passphrase_protected(path: &Path) -> Result<bool> {
    let bytes = io_result(fs::read(path), "cannot read a migration identity file")?;
    Ok(age_header::stanzas(&bytes)
        .is_ok_and(|stanzas| stanzas.iter().any(|stanza| stanza.kind == "scrypt")))
}

/// `opened` pairs each file already unlocked in this run with its staged copy,
/// so that a file both sides name is asked for once.
fn unlocked(
    identities: &Identities,
    staging: &mut Option<Staging>,
    opened: &mut Vec<(PathBuf, PathBuf)>,
    side: &'static str,
) -> Result<Identities> {
    let mut identities = identities.clone();
    let Some(path) = identities.age_key_file.clone() else {
        return Ok(identities);
    };
    if let Some((_, staged)) = opened.iter().find(|(original, _)| *original == path) {
        identities.age_key_file = Some(staged.clone());
        return Ok(identities);
    }
    if !passphrase_protected(&path)? {
        return Ok(identities);
    }
    let staging = match staging {
        Some(staging) => staging,
        None => staging.insert(Staging::establish(false)?),
    };
    let plain = decrypt_identity(&path)?;
    let staged = staging.write(Path::new(&format!("{side}-identity.txt")), &plain)?;
    opened.push((path, staged.clone()));
    identities.age_key_file = Some(staged);
    Ok(identities)
}

/// The identities inside a passphrase-protected file, decrypted by `age`,
/// which asks for the passphrase on the controlling terminal.
fn decrypt_identity(path: &Path) -> Result<Secret> {
    let program = std::env::var_os("SAFIX_AGE")
        .filter(|value| !value.is_empty())
        .map_or_else(|| PathBuf::from("age"), PathBuf::from);
    let output = Command::new(program)
        .arg("--decrypt")
        .arg(path)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .output()
        .map_err(|_| refused("cannot run age to unlock a migration identity file"))?;
    let bytes = zeroize::Zeroizing::new(output.stdout);
    if !output.status.success() {
        return Err(refused(format!(
            "{} is protected by a passphrase and age could not open it: it asks on the controlling terminal, so the run needs one, and the passphrase has to be the file's; nothing was published",
            path.display()
        )));
    }
    Secret::read_from(&mut bytes.as_slice())
}
