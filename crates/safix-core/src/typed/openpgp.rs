//! `openpgp_private_key`: a key `gpg` mints in a home directory inside the
//! staging root.
//!
//! A certification-only primary key carries the User ID, and signing and
//! encryption sit on subkeys of their own, as secretspec's do: Ed25519 and
//! Curve25519 by default, RSA of one size throughout with `algorithm = "rsa"`.
//! The key has no passphrase and no expiry; its custody is sops's.
//!
//! The home directory is the staging root's, so the agent `gpg` starts for it
//! puts its sockets there too, and nothing about the key is written anywhere
//! the root's shredding does not reach. The agent is not stopped here: it holds
//! no key between operations, since a key without a passphrase leaves nothing
//! in its cache, and it shuts itself down when its socket or its home directory
//! is removed, which the root's removal does as this mint returns.

use std::ffi::OsString;
use std::os::unix::fs::DirBuilderExt as _;
use std::path::Path;

use zeroize::Zeroizing;

use super::Minted;
use super::options::Algorithm;
use super::ssh::mismatch;
use super::tools::Tool;
use crate::error::{Error, Result};

/// The fingerprint `--with-colons` output names first.
fn fingerprint(listing: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(listing).ok()?;
    let fpr = text
        .lines()
        .find_map(|line| line.strip_prefix("fpr:"))?
        .split(':')
        .find(|field| !field.is_empty())?;
    (fpr.len() == 40 && fpr.bytes().all(|byte| byte.is_ascii_hexdigit()))
        .then(|| fpr.to_ascii_uppercase())
}

/// An armored transferable secret key, its armored certificate, and its
/// fingerprint.
///
/// # Errors
///
/// [`Error::GeneratorToolFailed`] when `gpg` fails,
/// [`Error::StagingUnusable`] when its home cannot be made, and
/// [`Error::TypedGeneratorMismatch`] when the certificate's fingerprint is not
/// the key's.
pub(crate) fn openpgp(
    gpg: &Tool,
    generator: &str,
    work: &Path,
    user_id: &str,
    algorithm: Algorithm,
    capabilities: (bool, bool),
) -> Result<Minted> {
    let home = work.join("gnupg");
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&home)
        .map_err(|cause| Error::StagingUnusable {
            path: home.display().to_string(),
            cause,
        })?;
    let run = |arguments: &[&str], input: Option<&[u8]>| {
        let mut all: Vec<OsString> = [
            "--batch",
            "--no-options",
            "--no-tty",
            "--quiet",
            "--pinentry-mode",
            "loopback",
            "--passphrase",
            "",
            "--homedir",
        ]
        .iter()
        .map(OsString::from)
        .collect();
        all.push(home.clone().into_os_string());
        all.extend(arguments.iter().map(OsString::from));
        gpg.run(generator, all, input, Some(work))
    };

    let (primary, sign, encrypt) = match algorithm {
        Algorithm::Rsa(bits) => {
            let name = format!("rsa{bits}");
            (name.clone(), name.clone(), name)
        }
        Algorithm::Ed25519 | Algorithm::P256 => (
            "ed25519".to_owned(),
            "ed25519".to_owned(),
            "cv25519".to_owned(),
        ),
    };
    run(
        &["--quick-generate-key", user_id, &primary, "cert", "never"],
        None,
    )?;
    let listing = run(&["--with-colons", "--list-secret-keys"], None)?;
    let fpr = fingerprint(&listing).ok_or_else(|| mismatch(generator, "fingerprint"))?;
    let (wants_sign, wants_encrypt) = capabilities;
    if wants_sign {
        run(&["--quick-add-key", &fpr, &sign, "sign", "never"], None)?;
    }
    if wants_encrypt {
        run(&["--quick-add-key", &fpr, &encrypt, "encr", "never"], None)?;
    }
    let secret = run(&["--armor", "--export-secret-keys", &fpr], None)?;
    let certificate = run(&["--armor", "--export", &fpr], None)?;
    let shown = run(
        &["--with-colons", "--import-options", "show-only", "--import"],
        Some(&certificate),
    )?;
    if fingerprint(&shown).as_deref() != Some(fpr.as_str())
        || !secret.starts_with(b"-----BEGIN PGP PRIVATE KEY BLOCK-----")
    {
        return Err(mismatch(generator, "fingerprint"));
    }
    Ok(Minted {
        primary: secret,
        roles: vec![
            ("public", certificate),
            ("fingerprint", Zeroizing::new(fpr.into_bytes())),
        ],
    })
}

#[cfg(test)]
mod tests {
    use super::fingerprint;

    #[test]
    fn the_first_fingerprint_is_read() {
        let listing = b"sec:u:255:22:ABCDEF0123456789:1:::u:::cC:::+:::23::0:\nfpr:::::::::0123456789ABCDEF0123456789ABCDEF01234567:\nuid:u::::1::X::Bot::::::::::0:\nssb:u:255:22:1111:1::::::s:::+:::23:\nfpr:::::::::1111111111111111111111111111111111111111:\n";
        assert_eq!(
            fingerprint(listing).unwrap(),
            "0123456789ABCDEF0123456789ABCDEF01234567"
        );
        assert!(fingerprint(b"fpr:::::::::ABC:\n").is_none());
    }
}
