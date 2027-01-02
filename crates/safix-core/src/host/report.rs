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
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(crate) processes: BTreeMap<String, u32>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub(crate) early: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    pub(crate) channel: bool,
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
            processes: BTreeMap::new(),
            early: BTreeMap::new(),
            channel: false,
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
pub(crate) struct Attempt {
    version: u32,
    at: u64,
    pub(super) result: String,
}

impl Attempt {
    pub(crate) fn new(result: &str) -> Result<Self> {
        Ok(Self {
            version: 1,
            at: now()?,
            result: result.into(),
        })
    }

    pub(crate) fn decode(bytes: &[u8]) -> Result<Self> {
        serde_json::from_slice::<Self>(bytes)
            .ok()
            .filter(|attempt| {
                attempt.version == 1
                    && matches!(attempt.result.as_str(), "pending" | "succeeded" | "failed")
            })
            .ok_or_else(|| fail("unrecognized update attempt; check the safix version"))
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct BootAttempt {
    version: u32,
    boot: String,
    attempt: Attempt,
}

// Replacing the index invalidates this receipt even if an older release
// later restores exactly the same bytes and ciphertext slots.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Receipt<T> {
    version: u32,
    boot: String,
    stamp: crate::install::Stamp,
    index: String,
    #[serde(default)]
    openrc: BTreeMap<String, Option<crate::install::Stamp>>,
    installation: T,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Rejection {
    version: u32,
    fingerprint: String,
}

fn boot_session() -> Result<String> {
    let unavailable = || fail("cannot determine the current boot session; check kernel access");
    #[cfg(target_os = "linux")]
    let id = fs::read_to_string("/proc/sys/kernel/random/boot_id").map_err(|_| unavailable())?;
    #[cfg(target_os = "macos")]
    let id = {
        let output = std::process::Command::new("/usr/sbin/sysctl")
            .args(["-n", "kern.bootsessionuuid"])
            .output()
            .map_err(|_| unavailable())?;
        if !output.status.success() {
            return Err(unavailable());
        }
        String::from_utf8(output.stdout).map_err(|_| unavailable())?
    };
    if id.trim().is_empty() {
        return Err(unavailable());
    }
    Ok(id)
}

impl Host<'_> {
    pub(super) fn receipt(&self, index: &[u8], booting: bool) -> Option<Installation> {
        let bytes = super::bundle::read_file(&self.root.join("installation.json")).ok()?;
        let mut receipt: Receipt<Installation> = serde_json::from_slice(&bytes).ok()?;
        let current_boot = receipt.boot == boot_session().ok()?;
        let path = self.root.join("index.json");
        if receipt.version != 2
            || !(booting || current_boot)
            || (current_boot && !crate::install::live(self.user, &receipt.installation.generation))
            || !(if current_boot {
                receipt.stamp.matches(&path)
            } else {
                receipt.stamp.matches_after_boot(&path)
            })
            || receipt.index != crate::digest::sha256_hex(index)
            || !receipt.installation.complete()
        {
            return None;
        }
        if current_boot && !receipt.openrc.is_empty() {
            receipt.installation.confirm_openrc(&receipt.openrc);
        }
        Some(receipt.installation)
    }

    pub(super) fn save_receipt(&self, installation: &Installation) -> Result<()> {
        let path = self.root.join("index.json");
        self.save_report(
            "installation.json",
            &Receipt {
                version: 2,
                boot: boot_session()?,
                stamp: crate::install::Stamp::of(&path)?,
                index: crate::digest::sha256_hex(&fs::read(&path).map_err(io(&path))?),
                openrc: installation.openrc_markers(self.user),
                installation,
            },
        )?;
        crate::install::mark_live(self.user, &installation.generation)
    }

    pub(super) fn reject(&self, fingerprint: &str) -> Result<()> {
        self.save_report(
            "rejected.json",
            &Rejection {
                version: 1,
                fingerprint: fingerprint.into(),
            },
        )
    }

    pub(super) fn rejected(&self) -> Result<Option<String>> {
        let path = self.root.join("rejected.json");
        if !path.try_exists().map_err(io(&path))? {
            return Ok(None);
        }
        serde_json::from_slice::<Rejection>(&super::bundle::read_file(&path)?)
            .ok()
            .filter(|r| r.version == 1 && digest(&r.fingerprint))
            .map(|r| Some(r.fingerprint))
            .ok_or_else(|| fail("invalid rejected deployment record"))
    }

    pub(super) fn clear_reports(&self) -> Result<()> {
        for name in [
            "installation.json",
            "rejected.json",
            "attempt.json",
            "attempt.tmp",
        ] {
            unlink(&self.root.join(name))?;
        }
        Ok(())
    }

    pub(super) fn attempt(&self, result: &str) -> Result<()> {
        self.save_report(
            "attempt.json",
            &BootAttempt {
                version: 2,
                boot: boot_session()?,
                attempt: Attempt::new(result)?,
            },
        )
    }

    fn save_report(&self, name: &str, report: &impl Serialize) -> Result<()> {
        let temp = self.root.join("attempt.tmp");
        unlink(&temp)?;
        write_new(&temp, &json(report)?, 0o600)?;
        fs::rename(&temp, self.root.join(name)).map_err(io(&temp))?;
        sync(&self.root)
    }

    pub(super) fn last_attempt(&self) -> Result<Option<Attempt>> {
        let path = self.root.join("attempt.json");
        match fs::read(&path) {
            Ok(bytes) => {
                if let Ok(record) = serde_json::from_slice::<BootAttempt>(&bytes) {
                    if record.version != 2
                        || record.attempt.version != 1
                        || !matches!(
                            record.attempt.result.as_str(),
                            "pending" | "succeeded" | "failed"
                        )
                    {
                        return Err(fail(
                            "invalid installation attempt; check the safix version",
                        ));
                    }
                    Ok((record.boot == boot_session()?).then_some(record.attempt))
                } else {
                    Attempt::decode(&bytes).map(|_| None)
                }
            }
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
    pub(super) rejected: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) boot: Option<super::boot::Status>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) updates: Option<super::managed::Notice>,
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
        if super::managed::enabled(&host)? {
            super::secure_cli(user, &super::Action::Status)?;
            private(&host.root)?;
            let _lock = host.lock(false, LOCK_PATIENCE)?;
            return super::managed::status(&host);
        }
        let last_attempt = crate::install::managed_attempt(user)?;
        let interrupted = last_attempt.as_ref().is_some_and(|a| a.result == "pending");
        let (machine, installation) = if interrupted {
            (None, None)
        } else {
            crate::install::managed_status(user)?
                .map_or((None, None), |(machine, record)| (machine, Some(record)))
        };
        return Ok(HostStatus {
            machine,
            user,
            interrupted,
            installation,
            last_attempt,
            ..HostStatus::default()
        });
    }
    // Only the standalone report can run external verification tools.
    super::secure_cli(user, &super::Action::Status)?;
    private(&host.root)?;
    let _lock = host.lock(false, LOCK_PATIENCE)?;
    let config = host.checked_config(true)?;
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
    /// No installation receipt exists for this boot.
    NotInstalled,
    /// The current boot's installation attempt failed.
    AttemptFailed,
    /// The current boot's installation attempt never finished.
    AttemptInterrupted,
}

impl ObservationError {
    /// Public explanation when the receiver has a specific installation result.
    #[must_use]
    pub fn reason(self) -> Option<&'static str> {
        match self {
            Self::NotInstalled => Some("not installed since startup"),
            Self::AttemptFailed => Some("last attempt failed"),
            Self::AttemptInterrupted => Some("last attempt interrupted"),
            Self::Unknown | Self::Unreachable => None,
        }
    }
}

#[derive(Deserialize)]
struct Reply {
    schema: String,
    ok: bool,
    machine: String,
    user: bool,
    interrupted: bool,
    installation: Option<Installation>,
    #[serde(rename = "lastAttempt")]
    last_attempt: Option<Attempt>,
    updates: Option<super::managed::Notice>,
}

pub(super) fn digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

fn decode(
    machine: &str,
    user: bool,
    bytes: &[u8],
) -> std::result::Result<Installation, ObservationError> {
    use ObservationError::{AttemptFailed, AttemptInterrupted, NotInstalled, Unknown};
    let reply: Reply = serde_json::from_slice(bytes).map_err(|_| Unknown)?;
    if reply.schema != "host-status/1"
        || !reply.ok
        || reply.machine != machine
        || reply.user != user
    {
        return Err(Unknown);
    }
    let Some(installation) = reply.installation else {
        return Err(
            match reply.last_attempt.as_ref().map(|a| a.result.as_str()) {
                Some("failed") => AttemptFailed,
                Some("pending") => AttemptInterrupted,
                None => NotInstalled,
                _ => Unknown,
            },
        );
    };
    if reply.interrupted
        || installation.channel != reply.updates.is_some()
        || reply.updates.is_some_and(|notice| {
            notice.older_configuration
                || notice.stale_configuration
                || !notice.refused_entries.is_empty()
        })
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
        return Err(Unknown);
    }
    Ok(installation)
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
    observe_until(
        machine,
        address,
        user,
        std::time::Instant::now()
            .checked_add(std::time::Duration::from_secs(30))
            .ok_or(ObservationError::Unknown)?,
    )
}

pub(crate) fn observe_until(
    machine: &str,
    address: &str,
    user: bool,
    deadline: std::time::Instant,
) -> std::result::Result<Installation, ObservationError> {
    if !super::valid_address(address) {
        return Err(ObservationError::Unknown);
    }
    let bytes = super::deploy::ssh::query(address, user, deadline)?;
    decode(machine, user, &bytes)
}
