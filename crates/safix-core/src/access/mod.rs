//! The reason a value is revealed, and the user's own record of it.
//!
//! The record is for the cooperative case: a person reviewing what their
//! coding agent read, and an agent asked to say why before it reads. It is not
//! a control. The log is a file its user owns, so that user, or anything
//! running as that user, can edit or delete it, and can decrypt without safix
//! and so leave no record at all.
//!
//! A record is appended and flushed before the decryption it describes, so a
//! run killed after the decryption still left its record, and a record that
//! cannot be written refuses before any plaintext exists, unless the user's
//! own config says to warn instead.

mod agent;
pub mod config;
pub mod log;
pub mod reason;

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU32, Ordering};

pub use agent::{Detected, OPT_IN, VARIABLES, detect};
pub use config::{OnFailure, UserConfig};
pub use reason::{Level, REASON_VARIABLE, ReasonSource, Supplied};

use crate::progress::Progress;
use crate::{Code, Error, Result, Workspace};

/// A verb whose purpose is revealing or delivering a value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Verb {
    /// `get`: one value to standard output.
    Get,
    /// `view`: one value to the terminal, or a choice of one.
    View,
    /// `edit`: one value into the operator's editor.
    Edit,
    /// `run`: values into a child process.
    Run,
    /// `env`: values printed for a shell, a file or a pipeline.
    Env,
    /// The provider endpoint another tool resolves through.
    Provider,
    /// `identity backup`: the private identity written to a package.
    IdentityBackup,
    /// `credential`: a credential answered to a tool's helper protocol.
    Credential,
}

impl Verb {
    /// The verb as a record names it: one word, as `safix log --verb` takes it.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Get => "get",
            Self::View => "view",
            Self::Edit => "edit",
            Self::Run => "run",
            Self::Env => "env",
            Self::Provider => "provider",
            Self::IdentityBackup => "identity-backup",
            Self::Credential => "credential",
        }
    }

    /// The verb as it is typed, which is how a refusal names it.
    #[must_use]
    pub const fn command(self) -> &'static str {
        match self {
            Self::IdentityBackup => "identity backup",
            other => other.as_str(),
        }
    }

    /// Whether one record names several entries.
    const fn delivers_several(self) -> bool {
        matches!(self, Self::Run | Self::Env | Self::Credential)
    }
}

/// How a value came to be decrypted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// The caller named it.
    Named,
    /// A selection previewed it under the cursor.
    Preview,
    /// A selection's chosen entry.
    Chosen,
}

impl Mode {
    /// The mode as a record names it.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Named => "named",
            Self::Preview => "preview",
            Self::Chosen => "chosen",
        }
    }
}

/// One run of a value-revealing verb whose reason has been settled.
#[derive(Debug)]
pub struct Access {
    verb: Verb,
    config: UserConfig,
    supplied: Option<Supplied>,
    detected: Option<Detected>,
    repository: String,
    run: String,
    seq: AtomicU32,
}

impl Access {
    /// Settle the reason for one run, before anything is decrypted or offered.
    ///
    /// `supplied` is the reason the caller stated, by flag or by protocol;
    /// where it is `None`, `SAFIX_REASON` is read. `holder` and `named` are
    /// what a refusal's record names; `named` is empty when the entry is still
    /// to be chosen.
    ///
    /// # Errors
    ///
    /// [`Error::ReasonUnusable`] for a reason that cannot be recorded,
    /// [`Error::UserConfigUnusable`] for a config that cannot be trusted,
    /// whatever reading the repository's level refuses, and
    /// [`Error::ReasonRequired`] when the level in force asks for a reason this
    /// run did not give; that refusal is recorded first where the log allows.
    pub fn begin(
        workspace: &Workspace,
        verb: Verb,
        supplied: Option<Supplied>,
        holder: &str,
        named: &[&str],
        progress: &dyn Progress,
    ) -> Result<Self> {
        let supplied = settled_reason(supplied)?;
        let config = config::load(Some(workspace.root()))?;
        let repository_level = workspace.require_reason()?;
        Self::settle(
            Begun {
                verb,
                config,
                supplied,
                repository: workspace.root().display().to_string(),
                repository_level,
            },
            holder,
            named,
            progress,
        )
    }

    /// Settle the reason for a run that resolves against no repository, such
    /// as `identity backup` outside one: only the user's own level applies.
    ///
    /// # Errors
    ///
    /// As [`Access::begin`], less what reading a repository refuses.
    pub fn begin_without_repository(
        verb: Verb,
        supplied: Option<Supplied>,
        holder: &str,
        named: &[&str],
        progress: &dyn Progress,
    ) -> Result<Self> {
        let supplied = settled_reason(supplied)?;
        let config = config::load(None)?;
        Self::settle(
            Begun {
                verb,
                config,
                supplied,
                repository: String::new(),
                repository_level: Level::Never,
            },
            holder,
            named,
            progress,
        )
    }

    fn settle(begun: Begun, holder: &str, named: &[&str], progress: &dyn Progress) -> Result<Self> {
        let level = reason::effective(begun.config.require, begun.repository_level);
        let access = Self {
            verb: begun.verb,
            config: begun.config,
            supplied: begun.supplied,
            detected: detect(|name| std::env::var_os(name)),
            repository: begun.repository,
            run: run_id(),
            seq: AtomicU32::new(0),
        };
        if reason::satisfied(level, access.detected.as_ref(), access.supplied.as_ref()) {
            return Ok(access);
        }
        let refusal = access.refusal(level, begun.repository_level);
        let _ = access.append(
            progress,
            Mode::Named,
            holder,
            named,
            None,
            Some(refusal.code()),
        );
        Err(refusal)
    }

    /// Record one decryption, before it happens.
    ///
    /// `command` is the first word of the command `run` starts, and nothing
    /// after it; `None` for every other verb.
    ///
    /// # Errors
    ///
    /// [`Error::AccessLogUnwritable`] when the log is enabled, the record
    /// cannot be appended, and the user's config does not say to warn.
    pub fn record(
        &self,
        progress: &dyn Progress,
        mode: Mode,
        holder: &str,
        entries: &[&str],
        command: Option<&str>,
    ) -> Result<()> {
        self.append(progress, mode, holder, entries, command, None)
    }

    /// [`Access::record`] for a delivery that took values from elsewhere than
    /// safix: `answered` is the mapped store each came from, by entry, and
    /// `asked` the entries a run asked its operator for and kept nowhere. The
    /// record names them and nothing about the values, and with neither it is
    /// the one [`Access::record`] writes.
    ///
    /// # Errors
    ///
    /// As [`Access::record`].
    pub fn record_supplied(
        &self,
        progress: &dyn Progress,
        holder: &str,
        entries: &[&str],
        command: Option<&str>,
        answered: BTreeMap<String, String>,
        asked: Vec<String>,
    ) -> Result<()> {
        if !self.config.enabled {
            return Ok(());
        }
        let mut record = self.entry(Mode::Named, holder, entries, command, None);
        record.fallback = (!answered.is_empty()).then_some(answered);
        record.asked = (!asked.is_empty()).then_some(asked);
        self.write(progress, &[record])
    }

    /// The refusal for a reason this run did not give.
    fn refusal(&self, level: Level, repository: Level) -> Error {
        let whom = match level {
            Level::Always => "every caller",
            Level::Agents | Level::Never => "coding agents",
        };
        let mut required = if repository > self.config.require {
            format!(
                "the repository's declarations (flake.safix.requireReason, or [project] \
                 require_reason in safix.toml) require one from {whom}"
            )
        } else if self
            .config
            .location
            .as_ref()
            .is_some_and(|path| path.exists())
        {
            format!(
                "{} requires one from {whom} ([reason] require = \"{}\")",
                self.config.location_text(),
                level.as_str()
            )
        } else {
            format!(
                "safix requires one from {whom} by default; [reason] require in {} changes that",
                self.config.location_text()
            )
        };
        if let Some(detected) = &self.detected {
            required.push_str(", and ");
            required.push_str(detected.variable);
            required.push_str(" is set, so this run is an agent session");
            if self
                .supplied
                .as_ref()
                .is_some_and(|supplied| supplied.source() == ReasonSource::Environment)
            {
                required.push_str("; SAFIX_REASON is not taken from an agent session");
            }
        }
        let remedy = if self.detected.is_some() {
            "Give one with --reason \"<why you need it>\"; in an agent session the flag is the only way."
        } else {
            "Give one with --reason \"<why you need it>\", or set SAFIX_REASON."
        };
        Error::ReasonRequired {
            verb: self.verb.command(),
            required,
            remedy,
        }
    }

    /// One record per entry of `entries`, each naming that entry alone, written
    /// before any of them is decrypted: appended together under one hold of the
    /// lock and flushed once, so a batch's records cost one wait on the disk
    /// rather than one per entry.
    ///
    /// # Errors
    ///
    /// As [`Access::record`].
    pub fn record_each(
        &self,
        progress: &dyn Progress,
        mode: Mode,
        holder: &str,
        entries: &[&str],
    ) -> Result<()> {
        if !self.config.enabled {
            return Ok(());
        }
        let records: Vec<log::Record> = entries
            .iter()
            .map(|entry| self.entry(mode, holder, &[entry], None, None))
            .collect();
        self.write(progress, &records)
    }

    fn append(
        &self,
        progress: &dyn Progress,
        mode: Mode,
        holder: &str,
        entries: &[&str],
        command: Option<&str>,
        refused: Option<Code>,
    ) -> Result<()> {
        if !self.config.enabled {
            return Ok(());
        }
        let record = self.entry(mode, holder, entries, command, refused);
        self.write(progress, &[record])
    }

    /// The record of one access, numbered next in this run.
    fn entry(
        &self,
        mode: Mode,
        holder: &str,
        entries: &[&str],
        command: Option<&str>,
        refused: Option<Code>,
    ) -> log::Record {
        let several = self.verb.delivers_several();
        log::Record {
            schema: log::SCHEMA.to_owned(),
            time: log::rfc3339(now()),
            run: self.run.clone(),
            seq: self.seq.fetch_add(1, Ordering::Relaxed),
            verb: self.verb.as_str().to_owned(),
            mode: mode.as_str().to_owned(),
            holder: holder.to_owned(),
            entry: match entries {
                [only] if !several => Some((*only).to_owned()),
                _ => None,
            },
            entries: (several || entries.len() > 1)
                .then(|| entries.iter().map(|entry| (*entry).to_owned()).collect()),
            fallback: None,
            asked: None,
            command: command.map(str::to_owned),
            outcome: if refused.is_some() {
                "refused"
            } else {
                "allowed"
            }
            .to_owned(),
            code: refused.map(|code| code.as_str().to_owned()),
            reason: self
                .supplied
                .as_ref()
                .map(|supplied| supplied.text().to_owned()),
            reason_source: self
                .supplied
                .as_ref()
                .map(|supplied| supplied.source().as_str().to_owned()),
            actor: log::Actor {
                uid: rustix::process::getuid().as_raw(),
                user: std::env::var("USER").ok().filter(|user| !user.is_empty()),
                agent: self
                    .detected
                    .as_ref()
                    .map(|detected| detected.agent.clone()),
                agent_variable: self
                    .detected
                    .as_ref()
                    .map(|detected| detected.variable.to_owned()),
            },
            ppid: rustix::process::Pid::as_raw(rustix::process::getppid()),
            repository: self.repository.clone(),
        }
    }

    /// Append `records` and flush them, or settle a failure as the user's
    /// config says.
    fn write(&self, progress: &dyn Progress, records: &[log::Record]) -> Result<()> {
        let path = self.config.log_path();
        let written = match &path {
            None => Err(
                "no state directory: neither XDG_STATE_HOME nor HOME names an absolute path"
                    .to_owned(),
            ),
            Some(path) => records
                .iter()
                .map(log::Record::line)
                .collect::<std::result::Result<Vec<String>, _>>()
                .map_err(|cause| cause.to_string())
                .and_then(|lines| {
                    let lines: Vec<&str> = lines.iter().map(String::as_str).collect();
                    log::append(path, self.config.max_size, &lines)
                }),
        };
        let shown = path.as_ref().map_or_else(
            || "$XDG_STATE_HOME/safix/access.jsonl".to_owned(),
            |path| path.display().to_string(),
        );
        match written {
            Ok(appended) => {
                if appended.first {
                    progress.write(&format!(
                        "safix: recording each value revealed in {shown}; read it with safix log. \
                         [access_log] in {} turns it off.\n",
                        self.config.location_text()
                    ));
                }
                Ok(())
            }
            Err(cause) => match self.config.on_failure {
                OnFailure::Refuse => Err(Error::AccessLogUnwritable {
                    path: shown,
                    cause,
                    config: self.config.location_text(),
                }),
                OnFailure::Warn => {
                    progress.write(&format!(
                        "safix: warning: the access log {shown} could not be written: {cause}; \
                         revealing without a record, as on_failure = \"warn\" in {} says.\n",
                        self.config.location_text()
                    ));
                    Ok(())
                }
            },
        }
    }
}

/// What both constructors settle before the requirement is judged.
struct Begun {
    verb: Verb,
    config: UserConfig,
    supplied: Option<Supplied>,
    repository: String,
    repository_level: Level,
}

/// The reason the caller stated, else `SAFIX_REASON`, held to the shape a
/// record carries.
fn settled_reason(supplied: Option<Supplied>) -> Result<Option<Supplied>> {
    let supplied = match supplied {
        Some(supplied) => Some(supplied),
        None => reason::from_environment()?,
    };
    if let Some(supplied) = &supplied {
        reason::validate(supplied.text())?;
    }
    Ok(supplied)
}

/// Seconds since the epoch, or the epoch on a clock set before it.
fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

/// The start time in nanoseconds and the process id: unique enough to group
/// one invocation's records without a random number.
fn run_id() -> String {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_nanos());
    format!("{nanos}-{}", std::process::id())
}
