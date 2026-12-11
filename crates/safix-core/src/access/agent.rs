//! Whether a coding agent is the caller, read from the environment it sets.
//!
//! A heuristic, not an identity: any caller can unset these variables, and a
//! person's shell can inherit one. A false positive costs a person a
//! `--reason`; a false negative costs the requirement for that agent, which is
//! why the `always` level and `SAFIX_AGENT` exist.
//!
//! The rows follow GitHub CLI's `internal/agents/detect.go` on `trunk`, read on
//! 2026-12-11, which cites each tool's own source where one exists. Left out on
//! purpose: `CURSOR_TRACE_ID`, set in an editor terminal a person types in;
//! `REPL_ID` and `GOOSE_PROVIDER`, which describe an environment rather than an
//! agent driving the command; and rules that search `PATH`.

use std::ffi::OsString;

/// The explicit opt-in: set non-empty, the run is an agent session.
pub const OPT_IN: &str = "SAFIX_AGENT";

/// What a variable must hold for its row to match.
#[derive(Clone, Copy)]
enum Condition {
    /// Set and not empty.
    NonEmpty,
    /// Exactly this value.
    Equals(&'static str),
}

/// The agent a matching row names.
#[derive(Clone, Copy)]
enum Named {
    /// A fixed name.
    Fixed(&'static str),
    /// The variable's own value, when it is a plain identifier.
    Value,
}

/// One row of the table: the variable, what it must hold, the agent it names.
struct Row {
    variable: &'static str,
    condition: Condition,
    agent: Named,
}

const fn row(variable: &'static str, condition: Condition, agent: Named) -> Row {
    Row {
        variable,
        condition,
        agent,
    }
}

/// Every row, in the order they are tried.
const TABLE: [Row; 14] = [
    row(OPT_IN, Condition::NonEmpty, Named::Fixed("unknown")),
    row("AI_AGENT", Condition::NonEmpty, Named::Value),
    row("AGENT", Condition::Equals("amp"), Named::Fixed("amp")),
    row("CODEX_SANDBOX", Condition::NonEmpty, Named::Fixed("codex")),
    row("CODEX_CI", Condition::NonEmpty, Named::Fixed("codex")),
    row(
        "CODEX_THREAD_ID",
        Condition::NonEmpty,
        Named::Fixed("codex"),
    ),
    row(
        "GEMINI_CLI",
        Condition::NonEmpty,
        Named::Fixed("gemini-cli"),
    ),
    row(
        "COPILOT_CLI",
        Condition::NonEmpty,
        Named::Fixed("copilot-cli"),
    ),
    row("OPENCODE", Condition::NonEmpty, Named::Fixed("opencode")),
    row("OMPCODE", Condition::NonEmpty, Named::Fixed("omp")),
    row(
        "CLAUDECODE",
        Condition::NonEmpty,
        Named::Fixed("claude-code"),
    ),
    row(
        "CLAUDE_CODE",
        Condition::NonEmpty,
        Named::Fixed("claude-code"),
    ),
    row(
        "CURSOR_AGENT",
        Condition::NonEmpty,
        Named::Fixed("cursor-cli"),
    ),
    row(
        "CURSOR_EXTENSION_HOST_ROLE",
        Condition::Equals("agent-exec"),
        Named::Fixed("cursor-cli"),
    ),
];

/// Every variable detection reads, and nothing else.
///
/// A caller that passes an allowlisted environment to safix, and the test
/// harness that removes them, read this rather than keep a copy. A test holds
/// it to the table, row for row.
pub const VARIABLES: [&str; 14] = [
    OPT_IN,
    "AI_AGENT",
    "AGENT",
    "CODEX_SANDBOX",
    "CODEX_CI",
    "CODEX_THREAD_ID",
    "GEMINI_CLI",
    "COPILOT_CLI",
    "OPENCODE",
    "OMPCODE",
    "CLAUDECODE",
    "CLAUDE_CODE",
    "CURSOR_AGENT",
    "CURSOR_EXTENSION_HOST_ROLE",
];

/// An agent session, and what showed it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Detected {
    /// The agent's name, or `unknown` for the explicit opt-in.
    pub agent: String,
    /// The variable that matched.
    pub variable: &'static str,
}

/// The agent session `env` describes, if any.
#[must_use]
pub fn detect(env: impl Fn(&str) -> Option<OsString>) -> Option<Detected> {
    TABLE.iter().find_map(|row| {
        let value = env(row.variable)?;
        let value = value.to_str()?;
        let matched = match row.condition {
            Condition::NonEmpty => !value.is_empty(),
            Condition::Equals(expected) => value == expected,
        };
        if !matched {
            return None;
        }
        let agent = match row.agent {
            Named::Fixed(name) => name.to_owned(),
            Named::Value => {
                if !value
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
                {
                    return None;
                }
                value.to_owned()
            }
        };
        Some(Detected {
            agent,
            variable: row.variable,
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn only(pairs: &[(&str, &str)]) -> impl Fn(&str) -> Option<OsString> {
        let pairs: Vec<(String, String)> = pairs
            .iter()
            .map(|(name, value)| ((*name).to_owned(), (*value).to_owned()))
            .collect();
        move |name| {
            pairs
                .iter()
                .find(|(held, _)| held == name)
                .map(|(_, value)| OsString::from(value))
        }
    }

    #[test]
    fn every_row_detects_its_agent() {
        for row in &TABLE {
            let value = match row.condition {
                Condition::NonEmpty => "1",
                Condition::Equals(value) => value,
            };
            let detected = detect(only(&[(row.variable, value)])).expect(row.variable);
            assert_eq!(detected.variable, row.variable);
        }
    }

    #[test]
    fn the_explicit_opt_in_names_no_agent() {
        let detected = detect(only(&[("SAFIX_AGENT", "1")])).unwrap();
        assert_eq!(detected.agent, "unknown");
        assert_eq!(detected.variable, "SAFIX_AGENT");
    }

    #[test]
    fn a_known_variable_names_its_agent() {
        let detected = detect(only(&[("CODEX_SANDBOX", "seatbelt")])).unwrap();
        assert_eq!(detected.agent, "codex");
        assert_eq!(detected.variable, "CODEX_SANDBOX");
    }

    #[test]
    fn an_empty_variable_does_not_match() {
        assert_eq!(detect(only(&[("CLAUDECODE", "")])), None);
    }

    #[test]
    fn agent_must_say_amp() {
        assert_eq!(detect(only(&[("AGENT", "someone")])), None);
        assert_eq!(detect(only(&[("AGENT", "amp")])).unwrap().agent, "amp");
    }

    #[test]
    fn a_named_agent_must_be_a_plain_identifier() {
        assert_eq!(detect(only(&[("AI_AGENT", "bad name\u{1b}")])), None);
        assert_eq!(
            detect(only(&[("AI_AGENT", "my-agent")])).unwrap().agent,
            "my-agent"
        );
    }

    #[test]
    fn environment_signals_that_are_not_agents_detect_nothing() {
        assert_eq!(
            detect(only(&[
                ("CURSOR_TRACE_ID", "abc"),
                ("REPL_ID", "abc"),
                ("GOOSE_PROVIDER", "openai"),
                ("PATH", "/home/a/.pi/agent/bin"),
            ])),
            None
        );
    }

    #[test]
    fn variables_lists_every_row() {
        let rows: Vec<&str> = TABLE.iter().map(|row| row.variable).collect();
        assert_eq!(rows, VARIABLES);
    }
}
