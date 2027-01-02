//! Machine-local update source and scheduling state. No authority comes from HTTPS.
mod https;
mod timer;

use super::{Bundle, Config, Error, Host, Result, io, json, report::now, sync, unlink, write_new};
use serde::{Deserialize, Serialize};
use std::{fs, path::PathBuf};

pub(super) fn refused(reason: &'static str) -> Error {
    Error::MachineUpdate { reason }
}

/// Public source settings; the credential is a path, not a token.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Fetch {
    version: u32,
    url: String,
    every: u64,
    max_age: Option<u64>,
    credential: Option<PathBuf>,
    configured: u64,
}

fn duration(text: &str) -> Result<u64> {
    let invalid = || refused("choose an interval from 30s through 365d using s, m, h or d");
    let (number, unit) = text
        .split_at_checked(text.len().saturating_sub(1))
        .ok_or_else(invalid)?;
    let scale = match unit {
        "s" => 1,
        "m" => 60,
        "h" => 3600,
        "d" => 86400,
        _ => return Err(invalid()),
    };
    number
        .parse::<u64>()
        .ok()
        .and_then(|n| n.checked_mul(scale))
        .filter(|n| (30..=31_536_000).contains(n))
        .ok_or_else(invalid)
}

fn valid(url: &str) -> bool {
    let Some(origin) = url.strip_prefix("https://") else {
        return false;
    };
    let (server, path) = origin.split_once('/').unwrap_or((origin, ""));
    let host = if let Some((host, port)) = server.split_once(':') {
        if !port.parse::<u16>().is_ok_and(|n| n != 0) {
            return false;
        }
        host
    } else {
        server
    };
    host.split('.').all(|part| {
        !part.is_empty() && part.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
    }) && (path.is_empty() || path.split('/').all(super::publish::safe_name))
}

impl Fetch {
    /// Decode host setup flags without ever echoing a rejected URL.
    ///
    /// # Errors
    /// Refuses unsafe URLs, invalid intervals and inconsistent options.
    pub fn parse(
        url: &str,
        every: Option<&str>,
        max_age: Option<&str>,
        credential: Option<PathBuf>,
    ) -> Result<Self> {
        let url = url.trim_end_matches('/');
        if !valid(url) {
            return Err(refused(
                "use an HTTPS directory URL without credentials, query or fragment",
            ));
        }
        let every = duration(every.unwrap_or("1h"))?;
        let max_age = max_age.map(duration).transpose()?;
        if max_age.is_some_and(|limit| limit < every) {
            return Err(refused("--max-age must be at least --every"));
        }
        Ok(Self {
            version: 1,
            url: url.into(),
            every,
            max_age,
            credential,
            configured: now()?,
        })
    }

    pub(super) fn check(&self, name: &str, trusted: bool) -> Result<()> {
        if !trusted || !super::publish::safe_name(name) {
            return Err(refused(
                "use a signed machine bundle with --from DIR and establish trust before enabling fetch",
            ));
        }
        if self.version != 1 || !valid(&self.url) {
            return Err(refused("unrecognized fetch configuration"));
        }
        https::check(self)
    }

    pub(super) fn download(&self, machine: &str, live: Option<&Bundle>) -> Result<Bundle> {
        if self.version != 1 || !valid(&self.url) || !super::publish::safe_name(machine) {
            return Err(refused("unrecognized fetch configuration"));
        }
        https::download(self, machine, live).map_err(|error| match error {
            Error::MachineUpdate { .. } => error,
            _ => refused(
                "incomplete or unverified machine bundle; check its publication and signatures",
            ),
        })
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Record {
    version: u32,
    attempted: u64,
    success: Option<u64>,
    failures: u32,
    next: u64,
    result: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Freshness {
    record: Record,
    age_seconds: Option<u64>,
    stale: bool,
    clock_error: bool,
}

impl Host<'_> {
    fn record(&self, fetch: &Fetch) -> Result<Record> {
        let path = self.root.join("fetch.json");
        match fs::read(&path) {
            Ok(data) => serde_json::from_slice::<Record>(&data)
                .ok()
                .filter(|r| r.version == 1)
                .ok_or_else(|| refused("unknown fetch record; check the safix version")),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Record {
                version: 1,
                attempted: fetch.configured,
                success: None,
                failures: 0,
                next: fetch.configured,
                result: "never".into(),
            }),
            Err(e) => Err(io(&path)(e)),
        }
    }

    fn save_fetch(&self, record: &Record) -> Result<()> {
        let path = self.root.join("fetch.tmp");
        unlink(&path)?;
        write_new(&path, &json(record)?, 0o600)?;
        fs::rename(&path, self.root.join("fetch.json")).map_err(io(&path))?;
        sync(&self.root)
    }

    pub(super) fn freshness(&self, fetch: &Fetch) -> Result<Freshness> {
        let record = self.record(fetch)?;
        let time = now()?;
        let age_seconds = record.success.and_then(|at| time.checked_sub(at));
        let clock_error = time < record.attempted || time < fetch.configured;
        let stale = clock_error
            || fetch.max_age.is_some_and(|limit| {
                time.saturating_sub(record.success.unwrap_or(fetch.configured)) > limit
            });
        Ok(Freshness {
            record,
            age_seconds,
            stale,
            clock_error,
        })
    }

    pub(super) fn fetch(&self, config: &Config, scheduled: bool) -> Result<()> {
        let fetch = config
            .fetch
            .as_ref()
            .ok_or_else(|| refused("run host setup with --fetch first"))?;
        let result = self.tick(config, fetch, scheduled);
        if result.is_err()
            && let Some(argv) = &config.notify
        {
            let failure = serde_json::json!({"schema":"fetch-failure/1", "machine": config.subject,
                "fetch": self.freshness(fetch).ok()});
            if !crate::notify::send(argv, &failure) {
                crate::progress::log(self.progress, "fetch failure notification failed");
            }
        }
        result
    }

    fn tick(&self, config: &Config, fetch: &Fetch, scheduled: bool) -> Result<()> {
        let state = self.freshness(fetch)?;
        if state.clock_error {
            return Err(refused("clock moved backwards; correct the machine clock"));
        }
        let time = now()?;
        let mut record = state.record;
        if scheduled && time < record.next {
            if state.stale {
                return Err(refused("last successful fetch exceeds --max-age"));
            }
            return Ok(());
        }
        record.attempted = time;
        record.result = "pending".into();
        self.save_fetch(&record)?;
        self.attempt("pending")?;
        let result = self.apply(config, super::Action::Fetch { scheduled });
        let finished = now()?;
        if finished < time {
            return Err(refused("clock moved backwards during fetch"));
        }
        let delay = if result.is_ok() {
            record.success = Some(finished);
            record.failures = 0;
            record.result = "succeeded".into();
            fetch.every
        } else {
            record.failures = record.failures.saturating_add(1);
            record.result = "failed".into();
            fetch
                .every
                .min(15_u64.saturating_mul(2_u64.saturating_pow(record.failures.min(8))))
        };
        let jitter = crate::random::uniform_index(31, &mut crate::random::Os)?;
        record.next = finished.saturating_add(delay).saturating_add(jitter as u64);
        self.save_fetch(&record)?;
        self.attempt(&record.result)?;
        result
    }
}
