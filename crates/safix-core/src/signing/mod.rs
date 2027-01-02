//! Repository-independent signed records. Callers supply the trust anchor,
//! logical path and actual bytes, not a path for the verifier to reopen.

mod commands;
pub(crate) mod declarations;
mod history;
mod holders;
mod inventory;
mod merging;
pub(crate) use merging::Merging;
mod session;
mod trust;
use crate::Workspace;
pub use commands::{Action, manage};
pub(crate) use session::{Declaration, Losses, Session, Write, admit_foreign};
pub use session::{Options, Scope};
mod machine;
pub(crate) mod plans;
pub(crate) use commands::describe;
pub use machine::{MachinePlan, MachineScope, MachineTarget};
pub(crate) use trust::{Chain, local_path, lock as lock_trust};
pub(crate) use trust::{place, uncommitted};
mod ssh;
pub(crate) use ssh::{Directory, SSH_KEYGEN};
#[cfg(test)]
mod tests;

use crate::digest::sha256_hex;
use crate::{Error, Result};
use history::Version;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
pub use ssh::{Author, fingerprint};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

const FILE: &str = "safix-statement@safix";
const ROSTER: &str = "safix-roster@safix";
const BEGIN: &str = "-----BEGIN SSH SIGNATURE-----\n";
const END: &str = "-----END SSH SIGNATURE-----\n";

fn fail(reason: impl Into<String>) -> Error {
    Error::SigningRefused {
        reason: reason.into(),
    }
}

fn read(root: &Path, path: &str) -> Result<Option<Vec<u8>>> {
    if !relative(path) {
        return Err(malformed());
    }
    let absolute = crate::workspace::beneath(root, path, false)?;
    match std::fs::read(absolute) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(cause) => Err(Error::FileUnreadable {
            path: path.to_owned(),
            cause,
        }),
    }
}

fn malformed() -> Error {
    fail(
        "Invalid signed record. If a newer release wrote it, upgrade safix. Otherwise restore the original statement or roster; use safix merge for a conflict.",
    )
}

fn digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn relative(path: &str) -> bool {
    !path.chars().any(char::is_control)
        && path
            .split('/')
            .all(|part| !matches!(part, "" | "." | ".." | ".git"))
}

/// Generate an independent repository identifier.
///
/// # Errors
/// Refuses if operating system randomness is unavailable.
pub fn repository_id() -> Result<String> {
    let mut random = [0; 32];
    crate::random::fill(&mut random)?;
    Ok(sha256_hex(&random))
}

/// A public SSH key and its permitted repository-relative directories.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Signer {
    /// A public key, never a path or an allowed-signers line.
    pub key: String,
    /// Omitted for unrestricted signers. Only unrestricted keys may sign rosters.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub directories: Option<BTreeSet<String>>,
}

/// Principals are literal names, never SSH patterns.
pub type Signers = BTreeMap<String, Signer>;

/// Reuse OpenSSH key checks within one build, never authorization or signatures.
pub(crate) struct Verifier<'a> {
    trusted: &'a Signers,
    keys: BTreeMap<&'a str, ssh::CheckedKey>,
}

impl<'a> Verifier<'a> {
    pub(crate) fn new(trusted: &'a Signers) -> Self {
        Self {
            trusted,
            keys: BTreeMap::new(),
        }
    }

    fn key(&mut self, key: &'a str) -> Result<&ssh::CheckedKey> {
        use std::collections::btree_map::Entry;
        Ok(match self.keys.entry(key) {
            Entry::Occupied(entry) => entry.into_mut(),
            Entry::Vacant(entry) => entry.insert(ssh::CheckedKey::new(key)?),
        })
    }
}

/// Location in the ciphertext root. A vault's stored name is already opaque.
#[must_use]
pub fn statement_path(stored_file: &str) -> String {
    format!(".safix/statements/{stored_file}.sig")
}

fn permitted<'a>(signers: &'a Signers, name: &str, directory: Option<&str>) -> Result<&'a str> {
    let signer = signers.get(name).ok_or_else(|| {
        fail(format!(
            "Unknown signer {name}. Check safix trust or have an authorized signer review the file."
        ))
    })?;
    if signer.directories.as_ref().is_none_or(|allowed| {
        directory.is_some_and(|p| {
            relative(p)
                && allowed
                    .iter()
                    .any(|d| relative(d) && Path::new(p).starts_with(d))
        })
    }) {
        return Ok(&signer.key);
    }
    Err(fail(format!(
        "{name} is not authorized for {}. Use an authorized signing key.",
        directory.unwrap_or("a repository-wide change")
    )))
}

fn canonical(value: &impl Serialize) -> Result<Vec<u8>> {
    let mut bytes = serde_json::to_vec(value).map_err(|_| malformed())?;
    bytes.push(b'\n');
    Ok(bytes)
}

fn decode<T: DeserializeOwned + Serialize>(bytes: &[u8]) -> Result<(T, &[u8], &[u8])> {
    let text = std::str::from_utf8(bytes).map_err(|_| malformed())?;
    let (line, sig) = text.split_once('\n').ok_or_else(malformed)?;
    let raw = sig
        .strip_prefix(BEGIN)
        .and_then(|s| s.strip_suffix(END))
        .and_then(|s| s.strip_suffix('\n'))
        .ok_or_else(malformed)?;
    if raw.is_empty()
        || raw.len() > 65536
        || !raw.split('\n').all(|l| {
            !l.is_empty()
                && l.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"+/=".contains(&b))
        })
    {
        return Err(malformed());
    }
    let value: T = serde_json::from_str(line).map_err(|_| malformed())?;
    let (body, signature) = bytes.split_at(line.len().saturating_add(1));
    if canonical(&value)? != body {
        return Err(malformed());
    }
    Ok((value, body, signature))
}

fn signed(value: &impl Serialize, author: &Author, namespace: &str) -> Result<Vec<u8>> {
    let mut body = canonical(value)?;
    let signature = author.sign(namespace, &body)?;
    body.extend(signature);
    Ok(body)
}

/// A signed inventory of the ciphertext, its public outputs and its records.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Statement {
    version: u8,
    /// Repository identifier from the trusted roster.
    pub repository: String,
    /// Stored ciphertext path, opaque in a vault.
    pub path: String,
    /// One greater than the highest previous serial.
    pub serial: u64,
    /// Digests of the complete previous signed statements, and of the version
    /// the branch started from, which keeps the link when commits are squashed.
    pub parents: BTreeSet<String>,
    /// Each path holds either a ciphertext or public digest, or explicit absence.
    pub files: BTreeMap<String, Option<String>>,
    /// The entries whose values the file holds, each named by the path of its
    /// definition record, which is opaque in a vault. Declaring another entry
    /// does not add it here; only a write does.
    pub entries: BTreeSet<String>,
    /// Principal in the trusted roster.
    pub signer: String,
}

impl Statement {
    /// Start a record from previously verified statements.
    ///
    /// # Errors
    /// Refuses malformed parents or an exhausted serial.
    pub fn new(repository: &str, path: &str, author: &Author, parents: &[&[u8]]) -> Result<Self> {
        let parents = parents
            .iter()
            .map(|bytes| {
                let parent = Self::parse(bytes)?;
                if parent.repository != repository {
                    return Err(malformed());
                }
                Ok(Version::of(&parent, bytes))
            })
            .collect::<Result<Vec<_>>>()?;
        Self::after(repository, path, author, &parents)
    }

    fn after(repository: &str, path: &str, author: &Author, parents: &[Version]) -> Result<Self> {
        let serial = parents.iter().map(|p| p.serial).max().unwrap_or_default();
        Ok(Self {
            version: 1,
            repository: repository.to_owned(),
            path: path.to_owned(),
            serial: serial.checked_add(1).ok_or_else(malformed)?,
            parents: parents.iter().map(|p| p.digest.clone()).collect(),
            files: BTreeMap::new(),
            entries: BTreeSet::new(),
            signer: author.name().to_owned(),
        })
    }

    /// Cover public or encrypted bytes; `None` records an absent path.
    pub fn cover(&mut self, path: &str, bytes: Option<&[u8]>) {
        self.files.insert(path.to_owned(), bytes.map(sha256_hex));
    }

    /// Decode untrusted metadata. This does not authenticate it.
    ///
    /// # Errors
    /// Refuses unsupported versions, noncanonical text or invalid fields.
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        Self::read(bytes).map(|r| r.0)
    }

    fn read(bytes: &[u8]) -> Result<(Self, &[u8], &[u8])> {
        let (v, body, sig) = decode::<Self>(bytes)?;
        if v.version != 1
            || !digest(&v.repository)
            || !ssh::principal(&v.signer)
            || !relative(&v.path)
            || v.serial == 0
            || (v.serial == 1) != v.parents.is_empty()
            || !v.parents.iter().all(|p| digest(p))
            || !v.files.contains_key(&v.path)
            || !v.files.values().any(Option::is_some)
            || !v
                .files
                .iter()
                .all(|(p, h)| relative(p) && h.as_deref().is_none_or(digest))
            || !v.entries.iter().all(|e| relative(e))
        {
            return Err(malformed());
        }
        Ok((v, body, sig))
    }

    /// Sign, then verify before a caller publishes the result.
    ///
    /// # Errors
    /// Refuses a malformed statement, unauthorized writer or failed signature.
    pub fn sign(
        &self,
        author: &Author,
        signers: &Signers,
        logical_directory: &str,
    ) -> Result<Vec<u8>> {
        permitted(signers, author.name(), Some(logical_directory))?;
        let bytes = signed(self, author, FILE)?;
        Self::verify(
            &bytes,
            &self.repository,
            signers,
            &self.path,
            logical_directory,
        )?;
        Ok(bytes)
    }

    /// Authenticate the inventory before looking up its covered paths.
    ///
    /// # Errors
    /// Refuses another repository, path, signer or invalid signature.
    pub fn verify(
        bytes: &[u8],
        repository: &str,
        signers: &Signers,
        path: &str,
        logical_directory: &str,
    ) -> Result<Self> {
        Self::verify_with(
            bytes,
            repository,
            &mut Verifier::new(signers),
            path,
            logical_directory,
        )
    }

    pub(crate) fn verify_with(
        bytes: &[u8],
        repository: &str,
        verifier: &mut Verifier<'_>,
        path: &str,
        logical_directory: &str,
    ) -> Result<Self> {
        let (record, body, signature) = Self::read(bytes)?;
        if record.repository != repository || record.path != path {
            return Err(fail(format!(
                "Statement names another repository or file. Restore the signed copy of {path}."
            )));
        }
        let key = permitted(verifier.trusted, &record.signer, Some(logical_directory))?;
        ssh::verify_checked(FILE, &record.signer, verifier.key(key)?, body, signature)?;
        Ok(record)
    }

    /// Compare a declared member with the exact bytes the caller will use.
    ///
    /// A member the statement does not name is one declared since it was
    /// signed. It holds no value yet, so it must not exist.
    ///
    /// # Errors
    /// Refuses a missing, unexpected or changed member.
    pub fn verify_bytes(&self, path: &str, bytes: Option<&[u8]>) -> Result<()> {
        let Some(signed) = self.files.get(path) else {
            if bytes.is_none() {
                return Ok(());
            }
            return Err(fail(format!(
                "{path} exists, but the signed statement for {} does not cover it. Remove it if you did not expect it, or review with safix sign {}.",
                self.path, self.path
            )));
        };
        if *signed != bytes.map(sha256_hex) {
            return Err(fail(format!(
                "{path} differs from the signed statement for {}. Restore it, use safix merge for a conflict, or review with safix sign {}.",
                self.path, self.path
            )));
        }
        Ok(())
    }
}

/// Verify one supplied document without a checkout, git or network access.
///
/// # Errors
/// Refuses an invalid signature, path, repository, signer scope or digest.
pub fn verify_file(
    statement: &[u8],
    repository: &str,
    signers: &Signers,
    path: &str,
    bytes: &[u8],
    logical_directory: &str,
) -> Result<Statement> {
    let record = Statement::verify(statement, repository, signers, path, logical_directory)?;
    record.verify_bytes(path, Some(bytes))?;
    Ok(record)
}

/// Public authorities and recipient sets approved for a repository.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Roster {
    /// Format version, currently one.
    pub version: u8,
    /// Random repository identifier.
    pub repository: String,
    /// Sequence number, starting at one.
    pub serial: u64,
    /// Digests of the signed rosters this one supersedes.
    pub parents: BTreeSet<String>,
    /// Signers for files and future rosters, not the authority for this one.
    pub signers: Signers,
    /// Public recipients by subject.
    pub recipients: BTreeMap<String, BTreeSet<String>>,
    /// Principal in the preceding roster, or this one at adoption.
    pub signer: String,
}

impl Roster {
    /// Decode untrusted roster metadata without authenticating it.
    ///
    /// # Errors
    /// Refuses malformed or noncanonical text.
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        Self::read(bytes).map(|r| r.0)
    }

    fn read(bytes: &[u8]) -> Result<(Self, &[u8], &[u8])> {
        let (v, body, signature) = decode::<Self>(bytes)?;
        if v.version != 1
            || !digest(&v.repository)
            || !ssh::principal(&v.signer)
            || v.serial == 0
            || (v.serial == 1) != v.parents.is_empty()
            || v.parents.len() > 2
            || !v.parents.iter().all(|p| digest(p))
            || !v.signers.values().any(|s| s.directories.is_none())
            || !v.signers.iter().all(|(name, s)| {
                ssh::principal(name)
                    && s.directories
                        .as_ref()
                        .is_none_or(|dirs| !dirs.is_empty() && dirs.iter().all(|d| relative(d)))
            })
        {
            return Err(malformed());
        }
        Ok((v, body, signature))
    }

    /// Verify with independently trusted keys. The caller checks parent links.
    ///
    /// # Errors
    /// Refuses unknown, restricted, duplicate or invalid keys and bad signatures.
    pub fn verify(bytes: &[u8], trusted: &Signers) -> Result<Self> {
        Self::verify_with(bytes, &mut Verifier::new(trusted))
    }

    pub(crate) fn verify_with(bytes: &[u8], verifier: &mut Verifier<'_>) -> Result<Self> {
        let (v, body, sig) = Self::read(bytes)?;
        let key = permitted(verifier.trusted, &v.signer, None)?;
        ssh::verify_checked(ROSTER, &v.signer, verifier.key(key)?, body, sig)?;
        let mut seen = BTreeSet::new();
        for (name, signer) in &v.signers {
            let id = match verifier.trusted.get(name) {
                Some(declared) if declared.key == signer.key => {
                    verifier.key(&declared.key)?.fingerprint.clone()
                }
                _ => fingerprint(&signer.key)?,
            };
            if !seen.insert(id) {
                return Err(fail(
                    "A signing key has multiple names. Declare each signing key once.",
                ));
            }
        }
        Ok(v)
    }

    /// Sign a transition and verify it with the previous authority.
    ///
    /// # Errors
    /// Refuses unauthorized keys, invalid rosters and failed signatures.
    pub fn sign(&self, author: &Author, trusted: &Signers) -> Result<Vec<u8>> {
        let previous = permitted(trusted, author.name(), None)?;
        let successor = permitted(&self.signers, author.name(), None);
        if !successor.is_ok_and(|key| {
            key.split_ascii_whitespace()
                .take(2)
                .eq(previous.split_ascii_whitespace().take(2))
        }) {
            return Err(fail(format!(
                "{} must remain an unrestricted signer with the same key in the new roster. Ask another unrestricted signer to remove or restrict them or replace their key.",
                author.name()
            )));
        }
        let bytes = signed(self, author, ROSTER)?;
        Self::verify(&bytes, trusted)?;
        Ok(bytes)
    }
}
