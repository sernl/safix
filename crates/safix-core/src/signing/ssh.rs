//! Only the SSH tools touch signing identities or interpret signatures.

use std::fs;
use std::io::Write as _;
use std::os::unix::fs::DirBuilderExt as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use super::{Result, Signers, fail, repository_id};
use crate::base64;

pub(crate) struct Directory(pub(crate) PathBuf);

impl Directory {
    pub(crate) fn new() -> Result<Self> {
        // SOPS matches the file relative to the rules' directory. Its working
        // directory is physical even when TMPDIR goes through /tmp on macOS.
        let path = std::env::temp_dir()
            .canonicalize()
            .map_err(|_| fail("Cannot resolve the verification directory. Check TMPDIR."))?
            .join(format!("safix-verify-{}", repository_id()?));
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .map_err(|_| fail("Cannot create a private verification directory. Check TMPDIR."))?;
        Ok(Self(path))
    }
}

impl Drop for Directory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

pub(super) fn principal(name: &str) -> bool {
    name.as_bytes()
        .first()
        .is_some_and(u8::is_ascii_alphanumeric)
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-.".contains(&b))
}

fn run(command: &mut Command, bytes: &[u8]) -> Result<Output> {
    let error = |_| fail("Cannot run ssh-keygen. Install OpenSSH with SSH signature support.");
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .env("LC_ALL", "C")
        .env("SSH_ASKPASS_REQUIRE", "never")
        .stderr(Stdio::piped())
        .spawn()
        .map_err(error)?;
    let sent = child
        .stdin
        .take()
        .is_some_and(|mut stream| stream.write_all(bytes).is_ok());
    let out = child.wait_with_output().map_err(error)?;
    if !sent && out.status.success() {
        return Err(fail(
            "ssh-keygen did not read the complete input. Check OpenSSH.",
        ));
    }
    Ok(out)
}

pub(crate) const SSH_KEYGEN: &str = match option_env!("SAFIX_SSH_KEYGEN") {
    Some(program) => program,
    None => "ssh-keygen",
};

fn program() -> Command {
    Command::new(SSH_KEYGEN)
}

fn public(key: &str) -> Result<String> {
    let bad = || {
        fail(
            "Expected one SSH public key (Ed25519, ECDSA, security key or RSA of at least 3072 bits), without options.",
        )
    };
    if key.chars().any(char::is_control) || key.len() > 16384 {
        return Err(bad());
    }
    let mut words = key.split_ascii_whitespace();
    let kind = words.next().ok_or_else(bad)?;
    if !matches!(
        kind,
        "ssh-ed25519"
            | "sk-ssh-ed25519@openssh.com"
            | "sk-ecdsa-sha2-nistp256@openssh.com"
            | "ecdsa-sha2-nistp256"
            | "ecdsa-sha2-nistp384"
            | "ecdsa-sha2-nistp521"
            | "ssh-rsa"
    ) {
        return Err(bad());
    }
    let blob = words.next().ok_or_else(bad)?;
    if base64::decode(blob).is_none_or(|b| base64::encode(&b) != blob) {
        return Err(bad());
    }
    Ok(format!("{kind} {blob}"))
}

/// The OpenSSH SHA-256 fingerprint of one allowed public key.
///
/// # Errors
/// Refuses options, certificates, unsupported algorithms and short RSA keys.
pub fn fingerprint(key: &str) -> Result<String> {
    Ok(CheckedKey::new(key)?.fingerprint)
}

pub(super) struct CheckedKey {
    text: String,
    pub(super) fingerprint: String,
}

impl CheckedKey {
    pub(super) fn new(key: &str) -> Result<Self> {
        let text = public(key)?;
        let fingerprint = fingerprint_of(&text)?;
        Ok(Self { text, fingerprint })
    }
}

fn fingerprint_of(text: &str) -> Result<String> {
    let out = run(
        program().args(["-E", "sha256", "-l", "-f", "-"]),
        format!("{text}\n").as_bytes(),
    )?;
    let bad = || {
        fail(
            "Invalid signing key. Use Ed25519, ECDSA, a security key or RSA of at least 3072 bits.",
        )
    };
    let line = std::str::from_utf8(&out.stdout).map_err(|_| bad())?;
    let mut words = line.split_ascii_whitespace();
    let bits: u32 = words.next().and_then(|s| s.parse().ok()).ok_or_else(bad)?;
    if !out.status.success() || (text.starts_with("ssh-rsa ") && bits < 3072) {
        return Err(bad());
    }
    words
        .next()
        .filter(|s| s.starts_with("SHA256:"))
        .map(str::to_owned)
        .ok_or_else(bad)
}

pub(super) fn verify(
    namespace: &str,
    name: &str,
    key: &str,
    body: &[u8],
    signature: &[u8],
) -> Result<()> {
    verify_checked(namespace, name, &CheckedKey::new(key)?, body, signature)
}

pub(super) fn verify_checked(
    namespace: &str,
    name: &str,
    key: &CheckedKey,
    body: &[u8],
    signature: &[u8],
) -> Result<()> {
    if !principal(name) {
        return Err(fail(
            "Invalid signer name. Use a literal principal, not a pattern.",
        ));
    }
    let dir = Directory::new()?;
    let allowed = dir.0.join("allowed");
    let sig = dir.0.join("signature");
    let line = format!("{name} namespaces=\"{namespace}\" {}\n", key.text);
    fs::write(&allowed, line)
        .and_then(|()| fs::write(&sig, signature))
        .map_err(|_| fail("Cannot prepare SSH verification. Check TMPDIR."))?;
    let out = run(
        program()
            .args(["-Y", "verify", "-I", name, "-n", namespace, "-f"])
            .arg(allowed)
            .arg("-s")
            .arg(sig),
        body,
    )?;
    if !out.status.success() {
        return Err(fail(format!(
            "SSH signature by {name} does not verify. Restore the signed version or review it with safix sign."
        )));
    }
    Ok(())
}

fn sign(path: &Path, namespace: &str, body: &[u8], hardware: bool) -> Result<Vec<u8>> {
    if hardware {
        crate::terminal::say!("safix: touch your SSH security key if prompted.");
    }
    let out = run(
        program()
            .args(["-Y", "sign", "-n", namespace, "-f"])
            .arg(path),
        body,
    )?;
    if !out.status.success() || crate::scratch::interrupted().is_some() {
        let diagnostic = String::from_utf8_lossy(&out.stderr).to_ascii_lowercase();
        let message = if diagnostic.contains("no such file") {
            "SSH signing key not found. Check SAFIX_SIGNING_KEY."
        } else if diagnostic.contains("passphrase") {
            "SSH signing passphrase was incorrect or unavailable. Retry in a terminal or load the key into your agent."
        } else if diagnostic.contains("agent refused") {
            "The SSH agent refused to sign. Unlock it and check the loaded keys."
        } else if diagnostic.contains("timed out") || diagnostic.contains("timeout") {
            "SSH security key touch timed out. Retry and touch the key when prompted."
        } else {
            "SSH signing failed or was interrupted. Check SAFIX_SIGNING_KEY and your agent or hardware key."
        };
        return Err(fail(message));
    }
    Ok(out.stdout)
}

/// A local key that signed the preflight challenge as a declared signer.
pub struct Author {
    path: PathBuf,
    name: String,
    hardware: bool,
}

impl Author {
    /// Select an identity from the caller's environment or personal configuration.
    ///
    /// # Errors
    /// Refuses paths inside either repository, relative paths and unknown keys.
    pub fn local(root: &Path, vault: &Path, signers: &Signers) -> Result<Self> {
        let path = if let Some(path) = std::env::var_os("SAFIX_SIGNING_KEY") {
            PathBuf::from(path)
        } else {
            let config = crate::access::config::load(Some(root))?;
            if config
                .location
                .as_ref()
                .and_then(|p| p.canonicalize().ok())
                .is_some_and(|p| p.starts_with(vault))
            {
                return Err(fail("Move your signing configuration outside the vault."));
            }
            config.signing_key.ok_or_else(|| {
                fail("Set SAFIX_SIGNING_KEY or [signing] key in your personal config.toml.")
            })?
        };
        if !path.is_absolute()
            || !path
                .canonicalize()
                .is_ok_and(|p| !p.starts_with(root) && !p.starts_with(vault))
        {
            return Err(fail(
                "Set SAFIX_SIGNING_KEY to an existing absolute key path outside both repositories.",
            ));
        }
        Self::probe(&path, signers)
    }

    /// Try the chosen identity before asking for or generating a value.
    ///
    /// # Errors
    /// Refuses a failed signature or a key not in `signers`.
    pub fn probe(path: &Path, signers: &Signers) -> Result<Self> {
        let namespace = "safix-probe@safix";
        let body = b"safix signing key check\n";
        let signature = sign(
            path,
            namespace,
            body,
            signers
                .values()
                .any(|s| s.key.trim_start().starts_with("sk-")),
        )?;
        for (name, signer) in signers {
            if verify(namespace, name, &signer.key, body, &signature).is_ok() {
                return Ok(Self {
                    path: path.to_owned(),
                    name: name.clone(),
                    hardware: signer.key.trim_start().starts_with("sk-"),
                });
            }
        }
        Err(fail(
            "No declared signer matches SAFIX_SIGNING_KEY. Check the key and trusted roster.",
        ))
    }

    /// The principal the probe authenticated.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    pub(super) fn sign(&self, namespace: &str, body: &[u8]) -> Result<Vec<u8>> {
        sign(&self.path, namespace, body, self.hardware)
    }
}
