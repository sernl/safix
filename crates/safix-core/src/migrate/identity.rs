//! The passphrases a migration asks for, before any source is read.
//!
//! An age identity file encrypted with a passphrase, the `.age` master
//! identity agenix-rekey documents, is unlocked by [`crate::passphrase`], which
//! holds what it decrypts to in this process's memory under the file's path.
//! Every source and every candidate read afterwards is offered the identities
//! from there, so the passphrase is asked for once however many files are read
//! and whether the plan names the file as its source, its target or both.
//!
//! A plugin identity (`AGE-PLUGIN-…`, from `age-plugin-yubikey` or
//! `age-plugin-fido2-hmac`) needs nothing here: `age` and `sops` both hand it
//! to `age-plugin-<name>` found on `PATH`, which asks for its own PIN or touch.

use std::fs;
use std::path::Path;

use super::io_result;
use crate::Result;
use crate::ciphertext::Identities;

/// Unlock the passphrase-encrypted identity file of each side of a plan.
///
/// # Errors
///
/// What [`crate::passphrase`] refuses with: no terminal to ask on, a wrong
/// passphrase, or an `age` without the plugin that takes one.
pub(super) fn unlock(source: &Identities, target: &Identities) -> Result<()> {
    for path in [&source.age_key_file, &target.age_key_file]
        .into_iter()
        .flatten()
    {
        if passphrase_protected(path)? {
            crate::passphrase::unlocked(path)?;
        }
    }
    Ok(())
}

/// Whether an identity file is encrypted, which for an identity file is always
/// to a passphrase.
pub(super) fn passphrase_protected(path: &Path) -> Result<bool> {
    let bytes = zeroize::Zeroizing::new(io_result(
        fs::read(path),
        "cannot read a migration identity file",
    )?);
    Ok(crate::passphrase::is_encrypted(&bytes))
}
