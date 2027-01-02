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
    let invalid = || refused("choose an interval from 5m through 365d using s, m, h or d");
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
        .filter(|n| (300..=31_536_000).contains(n))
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

    pub(super) fn download(
        &self,
        machine: &str,
        live: Option<&super::bundle::Documents>,
    ) -> Result<Bundle> {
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

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
enum Health {
    Healthy,
    Failed,
    Stale,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Record {
    version: u32,
    window_start: u64,
    health: Health,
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
                window_start: fetch.configured,
                health: Health::Healthy,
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
        let clock_error = record.future(time);
        let stale = clock_error || record.expired(fetch, time);
        Ok(Freshness {
            record,
            age_seconds,
            stale,
            clock_error,
        })
    }

    pub(super) fn fetch(&self, config: &Config, scheduled: bool, lock: fs::File) -> Result<()> {
        let fetch = config
            .fetch
            .as_ref()
            .ok_or_else(|| refused("run host setup with --fetch first"))?;
        self.schedule(
            fetch,
            &config.subject,
            config.notify.as_deref(),
            scheduled,
            lock,
            || self.apply(config, super::Action::Fetch { scheduled }),
        )
    }

    pub(super) fn schedule(
        &self,
        fetch: &Fetch,
        machine: &str,
        notify: Option<&[String]>,
        scheduled: bool,
        lock: fs::File,
        apply: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        let mut record = self.record(fetch)?;
        let time = now()?;
        let previous = record.health;
        let jumped = record.future(time);
        if jumped {
            self.reset_schedule(&mut record, time);
        }
        let due = !scheduled || time >= record.next;
        let result = if due {
            self.tick(fetch, &mut record, time, apply)
        } else {
            Ok(())
        };
        let event = record.transition(fetch, now()?, previous);
        if due || event.is_some() {
            self.save_fetch(&record)?;
        }
        if due {
            self.attempt(&record.result)?;
        }
        if let (Some(event), Some(argv)) = (event, notify) {
            let report = serde_json::json!({"schema":"fetch-event/1", "machine":machine,
                "event": event, "fetch": self.freshness(fetch)?});
            drop(lock);
            if !crate::notify::send(argv, &report) {
                crate::progress::log(self.progress, "fetch notification failed");
            }
        }
        result
    }

    fn reset_schedule(&self, record: &mut Record, time: u64) {
        crate::progress::log(
            self.progress,
            "clock moved backwards; discarding the old fetch schedule",
        );
        record.window_start = time;
        record.success = None;
        record.failures = 0;
        record.next = time;
    }

    fn tick(
        &self,
        fetch: &Fetch,
        record: &mut Record,
        time: u64,
        apply: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        record.attempted = time;
        record.result = "pending".into();
        self.save_fetch(record)?;
        self.attempt("pending")?;
        let result = apply();
        let finished = now()?;
        if finished < time {
            self.reset_schedule(record, finished);
            record.attempted = finished;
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
                .min(150_u64.saturating_mul(2_u64.pow(record.failures.min(8))))
        };
        let jitter = crate::random::uniform_index(31, &mut crate::random::Os)?;
        record.next = finished.saturating_add(delay).saturating_add(jitter as u64);
        result
    }
}

impl Record {
    fn future(&self, time: u64) -> bool {
        self.attempted > time
            || self.window_start > time
            || self.success.is_some_and(|at| at > time)
    }

    fn expired(&self, fetch: &Fetch, time: u64) -> bool {
        fetch.max_age.is_some_and(|limit| {
            time.saturating_sub(self.success.unwrap_or(self.window_start)) > limit
        })
    }

    fn transition(&mut self, fetch: &Fetch, time: u64, previous: Health) -> Option<&'static str> {
        self.health = if self.expired(fetch, time) {
            Health::Stale
        } else if self.failures > 0 {
            Health::Failed
        } else {
            Health::Healthy
        };
        match (previous, self.health) {
            (Health::Healthy, Health::Failed) => Some("failure"),
            (Health::Failed | Health::Healthy, Health::Stale) => Some("stale"),
            (Health::Failed | Health::Stale, Health::Healthy) => Some("recovery"),
            _ => None,
        }
    }
}
