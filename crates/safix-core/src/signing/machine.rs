//! A plan binds the installation policy, independent of the current ciphertext.

use super::{
    Author, Result, Signers, decode, digest, fail, malformed, permitted, sha256_hex, signed, ssh,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

const NAMESPACE: &str = "safix-machine@safix";

/// The installation authority being exercised, even when the names coincide.
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum MachineScope {
    /// A system installation.
    System,
    /// A person's installation.
    User,
}

/// The expected target comes from the host's setup record, not from the bundle.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct MachineTarget {
    /// The installation authority.
    pub scope: MachineScope,
    /// Machine whose overrides apply, or the user if no machine applies.
    pub machine: String,
    /// The user for a personal installation, the machine otherwise.
    pub subject: String,
}

impl MachineTarget {
    fn valid(&self) -> bool {
        ssh::principal(&self.machine)
            && ssh::principal(&self.subject)
            && (self.scope == MachineScope::User || self.machine == self.subject)
    }
}

/// Signed digest of the normalized plan. Sources in that plan are stored
/// document paths, never the bundle's content-addressed blob names.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct MachinePlan {
    version: u8,
    /// Identifier of the trusted repository.
    pub repository: String,
    /// System or user and both names.
    #[serde(flatten)]
    pub target: MachineTarget,
    /// One above the highest parent serial.
    pub serial: u64,
    /// Digests of the prior signed plans.
    pub parents: BTreeSet<String>,
    /// Digest of the caller's normalized plan.
    pub plan: String,
    /// Name of the signer in the roster.
    pub signer: String,
}

impl MachinePlan {
    /// Prepare a plan from previously verified parent records.
    ///
    /// # Errors
    /// Refuses malformed targets, cross-target parents and serial overflow.
    pub fn new(
        repository: &str,
        target: &MachineTarget,
        normalized: &[u8],
        author: &Author,
        parents: &[&[u8]],
    ) -> Result<Self> {
        if !target.valid() || !digest(repository) || parents.len() > 2 {
            return Err(malformed());
        }
        let mut serial = 0;
        let mut previous = BTreeSet::new();
        for bytes in parents {
            let parent = Self::parse(bytes)?;
            if parent.repository != repository || &parent.target != target {
                return Err(malformed());
            }
            serial = serial.max(parent.serial);
            previous.insert(sha256_hex(bytes));
        }
        Ok(Self {
            version: 1,
            repository: repository.into(),
            target: target.clone(),
            serial: serial.checked_add(1).ok_or_else(malformed)?,
            parents: previous,
            plan: sha256_hex(normalized),
            signer: author.name().into(),
        })
    }

    fn read(bytes: &[u8]) -> Result<(Self, &[u8], &[u8])> {
        let (v, body, signature) = decode::<Self>(bytes)?;
        if v.version != 1
            || !digest(&v.repository)
            || !v.target.valid()
            || !digest(&v.plan)
            || !ssh::principal(&v.signer)
            || v.serial == 0
            || (v.serial == 1) != v.parents.is_empty()
            || v.parents.len() > 2
            || !v.parents.iter().all(|p| digest(p))
        {
            return Err(malformed());
        }
        Ok((v, body, signature))
    }

    /// Decode for inspection, without establishing trust.
    ///
    /// # Errors
    /// Refuses malformed or noncanonical records.
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        Self::read(bytes).map(|r| r.0)
    }

    /// Sign a plan with a repository-wide key.
    ///
    /// # Errors
    /// Refuses a restricted key, a failed signature or a different author.
    pub fn sign(&self, author: &Author, signers: &Signers) -> Result<Vec<u8>> {
        let key = permitted(signers, author.name(), None)?;
        let bytes = signed(self, author, NAMESPACE)?;
        let (record, body, signature) = Self::read(&bytes)?;
        if record.signer != author.name() {
            return Err(malformed());
        }
        ssh::verify(NAMESPACE, &record.signer, key, body, signature)?;
        Ok(bytes)
    }

    /// Authenticate a normalized plan for the host's independently known target.
    ///
    /// # Errors
    /// Refuses any change of repository, machine, scope, subject or plan and
    /// any signature not made by an unrestricted member of the trusted roster.
    pub fn verify(
        bytes: &[u8],
        repository: &str,
        signers: &Signers,
        target: &MachineTarget,
        normalized: &[u8],
    ) -> Result<Self> {
        let record = Self::authenticate(bytes, signers)?;
        if record.repository != repository
            || &record.target != target
            || record.plan != sha256_hex(normalized)
        {
            return Err(fail(
                "Machine plan or target differs. Review the plan with safix sign --machine before deploying.",
            ));
        }
        Ok(record)
    }

    pub(super) fn authenticate(bytes: &[u8], signers: &Signers) -> Result<Self> {
        let (record, body, signature) = Self::read(bytes)?;
        let key = permitted(signers, &record.signer, None)?;
        ssh::verify(NAMESPACE, &record.signer, key, body, signature)?;
        Ok(record)
    }
}
