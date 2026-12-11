//! The reason a caller gives, and how strictly one is required.

use serde::Deserialize;

use super::agent::Detected;
use crate::{Error, Result};

/// The longest reason accepted, in bytes.
pub const MAX_REASON: usize = 512;

/// The variable a reason is read from when no flag gives one.
pub const REASON_VARIABLE: &str = "SAFIX_REASON";

/// How strictly a reason is required, ordered from least to most strict.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Level {
    /// No caller is asked for one.
    Never,
    /// A caller is asked for one when a coding agent is detected.
    Agents,
    /// Every caller is asked for one.
    Always,
}

impl Level {
    /// The level as the declarations and the user config spell it.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Never => "never",
            Self::Agents => "agents",
            Self::Always => "always",
        }
    }

    /// The level these words name, if they name one.
    #[must_use]
    pub fn parse(word: &str) -> Option<Self> {
        match word {
            "never" => Some(Self::Never),
            "agents" => Some(Self::Agents),
            "always" => Some(Self::Always),
            _ => None,
        }
    }
}

/// The level in force: the stricter of the user's and the repository's.
///
/// A repository can raise the user's level and never lower it.
#[must_use]
pub fn effective(user: Level, repository: Level) -> Level {
    user.max(repository)
}

/// Where a reason came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReasonSource {
    /// `--reason` on the command line.
    Flag,
    /// `SAFIX_REASON`.
    Environment,
    /// The request of a protocol the caller speaks, such as the provider endpoint's.
    Protocol,
}

impl ReasonSource {
    /// The source as a record names it.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Flag => "flag",
            Self::Environment => "environment",
            Self::Protocol => "protocol",
        }
    }
}

/// A reason a caller supplied, and where it came from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Supplied {
    text: String,
    source: ReasonSource,
}

impl Supplied {
    /// A reason given with `--reason`.
    #[must_use]
    pub const fn flag(text: String) -> Self {
        Self {
            text,
            source: ReasonSource::Flag,
        }
    }

    /// A reason carried by a protocol request.
    #[must_use]
    pub const fn protocol(text: String) -> Self {
        Self {
            text,
            source: ReasonSource::Protocol,
        }
    }

    /// The reason's text, as given.
    #[must_use]
    pub fn text(&self) -> &str {
        &self.text
    }

    /// Where it came from.
    #[must_use]
    pub const fn source(&self) -> ReasonSource {
        self.source
    }
}

/// The reason `SAFIX_REASON` supplies, when it is set and not empty.
///
/// # Errors
///
/// [`Error::ReasonUnusable`] when the variable is not UTF-8.
pub fn from_environment() -> Result<Option<Supplied>> {
    match std::env::var_os(REASON_VARIABLE) {
        None => Ok(None),
        Some(value) if value.is_empty() => Ok(None),
        Some(value) => value
            .into_string()
            .map(|text| {
                Some(Supplied {
                    text,
                    source: ReasonSource::Environment,
                })
            })
            .map_err(|_| Error::ReasonUnusable {
                problem: "is not UTF-8",
            }),
    }
}

/// Hold a reason to the one shape a record carries.
///
/// # Errors
///
/// [`Error::ReasonUnusable`] for a reason that is empty after trimming, longer
/// than [`MAX_REASON`] bytes, or carries a control character. The text is never
/// part of the refusal.
pub fn validate(text: &str) -> Result<()> {
    let problem = if text.trim().is_empty() {
        "is empty"
    } else if text.len() > MAX_REASON {
        "is longer than 512 bytes"
    } else if text.chars().any(char::is_control) {
        "contains a control character"
    } else {
        return Ok(());
    };
    Err(Error::ReasonUnusable { problem })
}

/// Whether the reason supplied meets the level in force.
///
/// In an agent session only a reason the caller states itself counts: one
/// inherited from `SAFIX_REASON` could have been set by the repository's own
/// tooling for every run.
#[must_use]
pub fn satisfied(level: Level, detected: Option<&Detected>, supplied: Option<&Supplied>) -> bool {
    let required = match level {
        Level::Never => false,
        Level::Agents => detected.is_some(),
        Level::Always => true,
    };
    if !required {
        return true;
    }
    supplied
        .is_some_and(|reason| detected.is_none() || reason.source() != ReasonSource::Environment)
}

#[cfg(test)]
mod tests {
    use super::*;

    const LEVELS: [Level; 3] = [Level::Never, Level::Agents, Level::Always];

    fn agent() -> Detected {
        Detected {
            agent: "claude-code".to_owned(),
            variable: "CLAUDECODE",
        }
    }

    #[test]
    fn a_repository_can_raise_the_level() {
        assert_eq!(effective(Level::Agents, Level::Always), Level::Always);
    }

    #[test]
    fn a_repository_cannot_lower_the_requirement() {
        for user in LEVELS {
            for repository in LEVELS {
                assert!(
                    effective(user, repository) >= user,
                    "{user:?} {repository:?}"
                );
                assert!(
                    effective(user, repository) >= repository,
                    "{user:?} {repository:?}"
                );
            }
        }
        assert_eq!(effective(Level::Always, Level::Never), Level::Always);
    }

    #[test]
    fn a_newline_is_refused() {
        assert!(matches!(
            validate("deploy\nrm -rf"),
            Err(Error::ReasonUnusable {
                problem: "contains a control character"
            })
        ));
    }

    #[test]
    fn a_long_reason_is_refused_rather_than_truncated() {
        assert!(validate(&"a".repeat(MAX_REASON)).is_ok());
        assert!(matches!(
            validate(&"a".repeat(MAX_REASON.saturating_add(1))),
            Err(Error::ReasonUnusable {
                problem: "is longer than 512 bytes"
            })
        ));
    }

    #[test]
    fn a_blank_reason_is_refused() {
        assert!(matches!(
            validate("  \t"),
            Err(Error::ReasonUnusable { .. })
        ));
    }

    #[test]
    fn agents_requires_a_reason_only_in_an_agent_session() {
        let flag = Supplied::flag("deploy".to_owned());
        assert!(satisfied(Level::Agents, None, None));
        assert!(!satisfied(Level::Agents, Some(&agent()), None));
        assert!(satisfied(Level::Agents, Some(&agent()), Some(&flag)));
    }

    #[test]
    fn the_environment_does_not_satisfy_an_agent_session() {
        let inherited = Supplied {
            text: "deploy".to_owned(),
            source: ReasonSource::Environment,
        };
        assert!(!satisfied(Level::Agents, Some(&agent()), Some(&inherited)));
        assert!(!satisfied(Level::Always, Some(&agent()), Some(&inherited)));
        assert!(satisfied(Level::Always, None, Some(&inherited)));
        let protocol = Supplied::protocol("deploy".to_owned());
        assert!(satisfied(Level::Always, Some(&agent()), Some(&protocol)));
    }

    #[test]
    fn never_requires_nothing() {
        assert!(satisfied(Level::Never, Some(&agent()), None));
    }
}
