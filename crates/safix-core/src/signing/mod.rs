//! Repository-independent signed records. Callers supply the trust anchor,
//! logical path and actual bytes, not a path for the verifier to reopen.

mod ssh;
#[cfg(test)]
mod tests;

use crate::digest::sha256_hex;
use crate::{Error, Result};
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

fn malformed() -> Error {
    fail(
        "Invalid signed record. Restore the original statement or roster; use safix merge for a conflict.",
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
    /// Empty for unrestricted signers. Only unrestricted keys may sign rosters.
    #[serde(default)]
    pub directories: BTreeSet<String>,
}

/// Principals are literal names, never SSH patterns.
pub type Signers = BTreeMap<String, Signer>;

fn permitted<'a>(signers: &'a Signers, name: &str, path: Option<&str>) -> Result<&'a str> {
    let signer = signers.get(name).ok_or_else(|| {
        fail(format!(
            "Unknown signer {name}. Check safix trust or have an authorized signer review the file."
        ))
    })?;
    if signer.directories.is_empty()
        || path.is_some_and(|p| {
            signer.directories.iter().any(|d| {
                relative(d)
                    && Path::new(p)
                        .parent()
                        .is_some_and(|parent| parent.starts_with(d))
            })
        })
    {
        return Ok(&signer.key);
    }
    Err(fail(format!(
        "{name} is not authorized for {}. Use an authorized signing key.",
        path.unwrap_or("the roster")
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
    /// Logical ciphertext path, not a store path or staging path.
    pub path: String,
    /// One greater than the highest previous serial.
    pub serial: u64,
    /// Digests of the complete previous signed statements.
    pub parents: BTreeSet<String>,
    /// Each path holds either a ciphertext or public digest, or explicit absence.
    pub files: BTreeMap<String, Option<String>>,
    /// Principal in the trusted roster.
    pub signer: String,
}

impl Statement {
    /// Start a record from zero, one or two previously verified statements.
    ///
    /// # Errors
    /// Refuses malformed parents or an exhausted serial.
    pub fn new(repository: &str, path: &str, author: &Author, parents: &[&[u8]]) -> Result<Self> {
        let mut serial = 0;
        let mut previous = BTreeSet::new();
        for bytes in parents {
            let parent = Self::parse(bytes)?;
            if parent.repository != repository {
                return Err(malformed());
            }
            serial = serial.max(parent.serial);
            previous.insert(sha256_hex(bytes));
        }
        Ok(Self {
            version: 1,
            repository: repository.to_owned(),
            path: path.to_owned(),
            serial: serial.checked_add(1).ok_or_else(malformed)?,
            parents: previous,
            files: BTreeMap::new(),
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
            || v.parents.len() > 2
            || !v.parents.iter().all(|p| digest(p))
            || !matches!(v.files.get(&v.path), Some(Some(_)))
            || !v
                .files
                .iter()
                .all(|(p, h)| relative(p) && h.as_deref().is_none_or(digest))
        {
            return Err(malformed());
        }
        Ok((v, body, sig))
    }

    /// Sign, then verify before a caller publishes the result.
    ///
    /// # Errors
    /// Refuses a malformed statement, unauthorized writer or failed signature.
    pub fn sign(&self, author: &Author, signers: &Signers) -> Result<Vec<u8>> {
        permitted(signers, author.name(), Some(&self.path))?;
        let bytes = signed(self, author, FILE)?;
        Self::verify(&bytes, &self.repository, signers, &self.path)?;
        Ok(bytes)
    }

    /// Authenticate the inventory before looking up its covered paths.
    ///
    /// # Errors
    /// Refuses another repository, path, signer or invalid signature.
    pub fn verify(bytes: &[u8], repository: &str, signers: &Signers, path: &str) -> Result<Self> {
        let (record, body, signature) = Self::read(bytes)?;
        if record.repository != repository || record.path != path {
            return Err(fail(format!(
                "Statement names another repository or file. Restore the signed copy of {path}."
            )));
        }
        let key = permitted(signers, &record.signer, Some(path))?;
        ssh::verify(FILE, &record.signer, key, body, signature)?;
        Ok(record)
    }

    /// Compare a covered member with the exact bytes the caller will use.
    ///
    /// # Errors
    /// Refuses a missing, unexpected or changed member.
    pub fn verify_bytes(&self, path: &str, bytes: Option<&[u8]>) -> Result<()> {
        if self.files.get(path) != Some(&bytes.map(sha256_hex)) {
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
) -> Result<Statement> {
    let record = Statement::verify(statement, repository, signers, path)?;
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
            || !v.signers.values().any(|s| s.directories.is_empty())
            || !v
                .signers
                .iter()
                .all(|(name, s)| ssh::principal(name) && s.directories.iter().all(|d| relative(d)))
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
        let (v, body, sig) = Self::read(bytes)?;
        ssh::verify(
            ROSTER,
            &v.signer,
            permitted(trusted, &v.signer, None)?,
            body,
            sig,
        )?;
        let mut seen = BTreeSet::new();
        for signer in v.signers.values() {
            if !seen.insert(fingerprint(&signer.key)?) {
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
        permitted(trusted, author.name(), None)?;
        let bytes = signed(self, author, ROSTER)?;
        Self::verify(&bytes, trusted)?;
        Ok(bytes)
    }
}
