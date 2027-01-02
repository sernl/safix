//! Evidence of publication, never a digest of an installed value.
use super::{
    Bundle, Host, LOCK_PATIENCE, Result, fail, io, json, private, sync, unlink, write_new,
};
use crate::progress::Silent;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::time::{SystemTime, UNIX_EPOCH};

/// A service manager operation on a changed entry.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UnitAction {
    /// Service name or launchd label.
    pub unit: String,
    /// `restart` or `reload`.
    pub action: String,
    /// `pending`, `succeeded` or `failed`.
    pub result: String,
}

/// A single publication, independent of the rotating ciphertext slot number.
#[derive(Debug, Serialize, Deserialize)]
pub struct Installation {
    /// Fresh identifier, including on rollback and reinstallation.
    pub generation: String,
    /// Seconds since the Unix epoch.
    pub installed_at: u64,
    /// Stored path to ciphertext SHA-256, keyed by digest for unsigned v1 bundles.
    pub entries: BTreeMap<String, String>,
    /// Continuous installation evidence by the same key as `entries`.
    pub(crate) evidence: BTreeMap<String, super::EntryEvidence>,
    pub(crate) published: u64,
    /// One result per service operation.
    pub actions: Vec<UnitAction>,
    /// Complete standalone bundle identity, including the plan.
    pub(crate) bundle: Option<String>,
    pub(super) lineage: Option<super::proof::Lineage>,
}

pub(super) fn now() -> Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .map_err(|_| fail("clock precedes the Unix epoch; correct the clock"))
}

impl Installation {
    pub(crate) fn new(entries: BTreeMap<String, String>, bundle: Option<String>) -> Result<Self> {
        let mut nonce = [0; 16];
        crate::random::fill(&mut nonce)?;
        Ok(Self {
            generation: crate::digest::sha256_hex(&nonce),
            installed_at: now()?,
            entries,
            evidence: BTreeMap::new(),
            published: 0,
            actions: Vec::new(),
            bundle,
            lineage: None,
        })
    }

    pub(crate) fn pending(&mut self, restart: &BTreeSet<String>, reload: &BTreeSet<String>) {
        for (action, units) in [("restart", restart), ("reload", reload)] {
            for unit in units {
                if action == "reload" && restart.contains(unit) {
                    continue;
                }
                self.actions.retain(|a| a.unit != *unit);
                self.actions.push(UnitAction {
                    unit: unit.clone(),
                    action: action.into(),
                    result: "pending".into(),
                });
            }
        }
        self.sync_actions();
    }

    pub(super) fn for_bundle(bundle: &Bundle, previous: Option<&Self>) -> Result<Self> {
        let mut record = Self::new(bundle.entries()?, Some(bundle.fingerprint()?))?;
        record.lineage = super::proof::Lineage::of(bundle)?;
        record.track(&bundle.manifest, previous, |i| bundle.key(i))?;
        Ok(record)
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Attempt {
    version: u32,
    at: u64,
    result: String,
}

impl Host<'_> {
    pub(super) fn attempt(&self, result: &str) -> Result<()> {
        let attempt = Attempt {
            version: 1,
            at: now()?,
            result: result.into(),
        };
        let temp = self.root.join("attempt.tmp");
        unlink(&temp)?;
        write_new(&temp, &json(&attempt)?, 0o600)?;
        fs::rename(&temp, self.root.join("attempt.json")).map_err(io(&temp))?;
        sync(&self.root)
    }

    pub(super) fn last_attempt(&self) -> Result<Option<Attempt>> {
        let path = self.root.join("attempt.json");
        match fs::read(&path) {
            Ok(bytes) => serde_json::from_slice::<Attempt>(&bytes)
                .ok()
                .filter(|attempt| attempt.version == 1)
                .map(Some)
                .ok_or_else(|| fail("unrecognized update attempt; check the safix version")),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(error) => Err(io(&path)(error)),
        }
    }
}

/// The observed state of a machine, without transport metadata.
#[derive(Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct HostStatus {
    pub(super) machine: Option<String>,
    pub(super) user: bool,
    pub(super) interrupted: bool,
    pub(super) installation: Option<Installation>,
    pub(super) last_attempt: Option<Attempt>,
    pub(super) fetch: Option<super::fetch::Freshness>,
}

/// Read the selected installation under the same lock as publication.
///
/// # Errors
/// Refuses unreadable configuration, corrupted state and unverified bundles.
pub fn status(user: bool) -> Result<HostStatus> {
    let host = Host {
        root: super::state_root(user)?,
        user,
        progress: &Silent,
    };
    if !host.configured()? {
        if let Some((machine, installation)) = crate::install::managed_status(user)? {
            return Ok(HostStatus {
                machine,
                user,
                installation: Some(installation),
                ..HostStatus::default()
            });
        }
        return Ok(HostStatus {
            user,
            ..HostStatus::default()
        });
    }
    // Only the standalone report can run external verification tools.
    super::secure_cli(user, &super::Action::Status)?;
    private(&host.root)?;
    let _lock = host.lock(false, LOCK_PATIENCE)?;
    let config = host.config()?;
    super::units::check(&config.files, false)?;
    if user && config.manager == super::units::Manager::OpenRc {
        super::cron::check()?;
    }
    host.report(&config)
}

/// Failure to obtain usable evidence from the named machine.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ObservationError {
    /// Connection or SSH authentication failure.
    Unreachable,
    /// The reply cannot establish what this machine installed.
    Unknown,
}

#[derive(Deserialize)]
struct Reply {
    schema: String,
    ok: bool,
    machine: String,
    user: bool,
    interrupted: bool,
    installation: Installation,
}

pub(super) fn digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

fn decode(machine: &str, user: bool, bytes: &[u8]) -> Option<Installation> {
    let reply: Reply = serde_json::from_slice(bytes).ok()?;
    let installation = reply.installation;
    if reply.schema != "host-status/1"
        || !reply.ok
        || reply.machine != machine
        || reply.user != user
        || reply.interrupted
        || !digest(&installation.generation)
        || installation.installed_at == 0
        || !installation.complete()
        || installation.bundle.as_deref().is_some_and(|id| !digest(id))
        || installation
            .entries
            .iter()
            .any(|(path, hash)| path.is_empty() || !digest(hash))
        || installation.actions.iter().any(|action| !action.valid())
    {
        return None;
    }
    Some(installation)
}

/// Ask one machine over SSH without interpreting diagnostics as evidence.
///
/// # Errors
/// Distinguishes a failed connection from missing or inconsistent evidence.
pub fn observe(
    machine: &str,
    address: &str,
    user: bool,
) -> std::result::Result<Installation, ObservationError> {
    if !super::valid_address(address) {
        return Err(ObservationError::Unknown);
    }
    let bytes = super::deploy::ssh::query(address, user)?;
    decode(machine, user, &bytes).ok_or(ObservationError::Unknown)
}
