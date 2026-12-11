//! `ssh_private_key` and `rsa_private_key`, minted by `ssh-keygen` into a
//! directory inside the staging root.
//!
//! The private key is written by the tool to a file mode `0600` under the
//! root, read back into a buffer zeroed on drop, and shredded with the root.
//! The passphrase argument is the empty string, which states that the key is
//! stored unencrypted — its custody is sops's — and is not a value.

use std::ffi::OsString;
use std::path::Path;

use zeroize::Zeroizing;

use super::Minted;
use super::options::Algorithm;
use super::tools::{Tool, read_file};
use crate::error::{Error, Result};
use crate::openssh_key::{PublicKey, public_line};

pub(crate) fn mismatch(generator: &str, role: &str) -> Error {
    Error::TypedGeneratorMismatch {
        generator: generator.to_owned(),
        role: role.to_owned(),
    }
}

/// The `ssh-keygen` arguments that write a key of this algorithm to `file`.
fn keygen_arguments(algorithm: Algorithm, pem: bool, comment: &str, file: &Path) -> Vec<OsString> {
    let mut arguments: Vec<OsString> = vec!["-q".into(), "-t".into()];
    match algorithm {
        Algorithm::Ed25519 => arguments.push("ed25519".into()),
        Algorithm::P256 => {
            arguments.push("ecdsa".into());
            arguments.push("-b".into());
            arguments.push("256".into());
        }
        Algorithm::Rsa(bits) => {
            arguments.push("rsa".into());
            arguments.push("-b".into());
            arguments.push(bits.to_string().into());
        }
    }
    if pem {
        arguments.push("-m".into());
        arguments.push("PEM".into());
    }
    arguments.extend([
        "-N".into(),
        OsString::new(),
        "-C".into(),
        comment.into(),
        "-f".into(),
    ]);
    arguments.push(file.as_os_str().to_owned());
    arguments
}

/// A key `ssh-keygen` wrote, and its public line, checked against each other.
pub(crate) struct Written {
    /// The private key file's bytes.
    pub(crate) private: Zeroizing<Vec<u8>>,
    /// The `.pub` file's bytes.
    pub(crate) public: Vec<u8>,
    /// What the public line states.
    pub(crate) key: PublicKey,
    /// Where the public line is, for a further `ssh-keygen` call.
    pub(crate) public_file: std::path::PathBuf,
}

/// Have `ssh-keygen` write a key into `work`, then check that the public key
/// `ssh-keygen -y` derives from the private file is the one in the `.pub`
/// file.
///
/// # Errors
///
/// [`Error::GeneratorToolFailed`] when the tool fails,
/// [`Error::StagingUnusable`] when a file cannot be read, and
/// [`Error::TypedGeneratorMismatch`] when the halves disagree.
pub(crate) fn write_key(
    tool: &Tool,
    generator: &str,
    work: &Path,
    algorithm: Algorithm,
    pem: bool,
    comment: &str,
) -> Result<Written> {
    let file = work.join("key");
    tool.run(
        generator,
        keygen_arguments(algorithm, pem, comment, &file),
        None,
        None,
    )?;
    let public_file = work.join("key.pub");
    let private = read_file(&file)?;
    let public = read_file(&public_file)?.to_vec();
    let key = std::str::from_utf8(&public)
        .ok()
        .and_then(public_line)
        .ok_or_else(|| mismatch(generator, "public"))?;
    let derived = tool.run(
        generator,
        [
            OsString::from("-y"),
            OsString::from("-f"),
            file.into_os_string(),
        ],
        None,
        None,
    )?;
    let agrees = std::str::from_utf8(&derived)
        .ok()
        .and_then(public_line)
        .is_some_and(|derived| derived == key);
    if !agrees {
        return Err(mismatch(generator, "public"));
    }
    Ok(Written {
        private,
        public,
        key,
        public_file,
    })
}

/// An OpenSSH private key and its `authorized_keys` line.
///
/// # Errors
///
/// As [`write_key`].
pub(crate) fn ssh(
    tool: &Tool,
    generator: &str,
    work: &Path,
    algorithm: Algorithm,
    comment: Option<&str>,
) -> Result<Minted> {
    let written = write_key(
        tool,
        generator,
        work,
        algorithm,
        false,
        comment.unwrap_or(""),
    )?;
    Ok(Minted {
        primary: written.private,
        roles: vec![("public", Zeroizing::new(written.public))],
    })
}

/// A PKCS#1 RSA private key and its `SubjectPublicKeyInfo` PEM.
///
/// # Errors
///
/// As [`write_key`].
pub(crate) fn rsa(tool: &Tool, generator: &str, work: &Path, bits: u32) -> Result<Minted> {
    let written = write_key(tool, generator, work, Algorithm::Rsa(bits), true, "")?;
    if !written
        .private
        .starts_with(b"-----BEGIN RSA PRIVATE KEY-----")
    {
        return Err(mismatch(generator, "primary"));
    }
    let public = tool.run(
        generator,
        [
            OsString::from("-e"),
            OsString::from("-m"),
            OsString::from("PKCS8"),
            OsString::from("-f"),
            written.public_file.into_os_string(),
        ],
        None,
        None,
    )?;
    if !public.starts_with(b"-----BEGIN PUBLIC KEY-----") {
        return Err(mismatch(generator, "public"));
    }
    Ok(Minted {
        primary: written.private,
        roles: vec![("public", public)],
    })
}
