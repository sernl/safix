//! Doppler, through the `doppler` command-line interface.
//!
//! The invocations, and no others, each with `--project` and `--config` from
//! the declaration so neither the environment nor a directory's own setup
//! decides them:
//!
//! - preflight: `doppler configs get <config> --json`, which answers only with
//!   a token the service accepts, and names the project and config it answered
//!   about.
//! - read: `doppler secrets get <NAME> --raw --json --no-exit-on-missing-secret`.
//!   `raw` is the stored text; `computed` has `${OTHER}` references expanded,
//!   and a mapping compares what is stored.
//! - write: `doppler secrets set <NAME> --no-interactive --silent`, the value
//!   on standard input.
//! - list: `doppler secrets --only-names --json`, which never carries a value.
//!
//! `doppler secrets delete` is never run.
//!
//! # The value channel
//!
//! `doppler secrets set <NAME>` with one argument reads standard input, the
//! form its own help recommends
//! (<https://github.com/DopplerHQ/cli/blob/3.77.1/pkg/cmd/secrets.go>,
//! `setSecrets`). It reads with Go's `bufio.Scanner` and joins the lines with a
//! newline, so what arrives is every line without its terminator. Every line
//! here is therefore sent with one, the last included, and the joined text is
//! the value, a trailing newline of its own included. What that channel cannot
//! carry is refused before anything is sent: a carriage return at the end of a
//! line, which the scanner drops as part of the terminator, and a line longer
//! than 65535 bytes, which overruns its buffer. Observed with doppler 3.77.1
//! against a loopback stand-in for the API, which received the exact text.
//!
//! `doppler secrets upload /dev/stdin` also reads standard input, but sends
//! the document unparsed for the service to interpret, and how it decides
//! between JSON and dotenv and what it does with names the document leaves out
//! is not documented by the client, so it is not used.
//!
//! # No condition on a write
//!
//! The API takes an `originalValue`; the client never sends one
//! (`models.ChangeRequest`, same version). See [`super::unconditional`].

use std::collections::BTreeMap;
use std::path::PathBuf;

use serde::de::IgnoredAny;
use zeroize::Zeroizing;

use super::unconditional::{self, Seen};
use super::{Backend, Held, Location, StoreTarget, json, process};
use crate::error::{Error, Result};
use crate::secret::Secret;

/// The environment variable naming the Doppler client.
pub const DOPPLER_OVERRIDE: &str = "SAFIX_DOPPLER";

/// The suffix of the companion secret, in the characters every Doppler naming
/// mode admits.
pub const STATE_SUFFIX: &str = "_SAFIX_SYNC_STATE";

/// The longest line the client's scanner reads.
const LONGEST_LINE: usize = 65_535;

const KIND: StoreTarget = StoreTarget::Doppler;

/// One config of one Doppler project.
pub struct Doppler {
    program: PathBuf,
    project: String,
    config: String,
    prefix: Option<String>,
    seen: Seen,
}

impl Doppler {
    /// The config, with the client's token checked against it.
    ///
    /// # Errors
    ///
    /// [`Error::StoreDeclarationUnreadable`] when no project or config is
    /// declared, [`Error::SecretStoreUnavailable`] when the client cannot be
    /// run, [`Error::SecretStoreSignedOut`] when it holds no token the service
    /// accepts, [`Error::SecretStoreAnswerUnreadable`] when it answers about
    /// another config, and [`Error::SecretStoreCommandFailed`] otherwise.
    pub(crate) fn open(location: &Location) -> Result<Self> {
        let doppler = Self {
            program: super::program(DOPPLER_OVERRIDE, "doppler"),
            project: unconditional::required(KIND, "project", location.project.as_ref())?,
            config: unconditional::required(KIND, "config", location.config.as_ref())?,
            prefix: location.prefix.clone(),
            seen: Seen::new(KIND),
        };
        let place = format!("{}/{}", doppler.project, doppler.config);
        let answer = doppler.run(&place, &["configs", "get", &doppler.config, "--json"], None)?;
        // A service token belongs to one config, so what it answered about is
        // checked rather than assumed.
        for (member, declared) in [("project", &doppler.project), ("name", &doppler.config)] {
            let answered =
                json::text(&answer, &[member]).map_err(|reason| unreadable(&place, reason))?;
            if !answered.is_some_and(|answered| is(&answered, declared)) {
                return Err(unreadable(
                    &place,
                    format!(
                        "the client's token answered about another {}, so it would read \
                         and write there; declare the project's identifier and the config \
                         that token is for, or use a token for the declared ones",
                        if member == "name" {
                            "config"
                        } else {
                            "project"
                        }
                    ),
                ));
            }
        }
        Ok(doppler)
    }

    /// Run one verb in the declared project and config, returning its standard
    /// output.
    fn run(&self, address: &str, verb: &[&str], body: Option<&[u8]>) -> Result<Zeroizing<Vec<u8>>> {
        let arguments: Vec<String> = verb
            .iter()
            .copied()
            .chain([
                "--project",
                &self.project,
                "--config",
                &self.config,
                "--no-check-version",
            ])
            .map(str::to_owned)
            .collect();
        let answer = process::run(
            KIND.word(),
            DOPPLER_OVERRIDE,
            &self.program,
            &arguments,
            &[],
            body,
        )?;
        if answer.success {
            return Ok(answer.stdout);
        }
        if signed_out(&answer.stderr) {
            return Err(Error::SecretStoreSignedOut {
                target: KIND.word(),
                remedy: String::from("doppler login"),
                output: answer.stderr,
            });
        }
        Err(Error::SecretStoreCommandFailed {
            target: KIND.word(),
            address: address.to_owned(),
            arguments: arguments.join(" "),
            output: answer.stderr,
        })
    }

    fn look(&self, name: &str) -> Result<Option<Held>> {
        unconditional::one_name(KIND, name)?;
        let answer = self.run(
            name,
            &[
                "secrets",
                "get",
                name,
                "--raw",
                "--json",
                "--no-exit-on-missing-secret",
            ],
            None,
        )?;
        let refused = |reason: String| unreadable(name, reason);
        if matches!(
            json::leaf(&answer, &[name]).map_err(refused)?,
            json::Leaf::Missing
        ) {
            return Ok(None);
        }
        match json::text(&answer, &[name, "raw"]).map_err(refused)? {
            Some(value) => Ok(Some(Held { value: Some(value) })),
            None => Err(refused(String::from(
                "the secret's visibility is restricted, so Doppler returns no value for it \
                 to compare or to verify a write with",
            ))),
        }
    }
}

impl Backend for Doppler {
    fn location(&self) -> String {
        format!("Doppler project {}, config {}", self.project, self.config)
    }

    fn read(&self, name: &str) -> Result<Option<Held>> {
        let held = self.look(name)?;
        self.seen
            .note(name, held.as_ref().and_then(|held| held.value.as_ref()));
        Ok(held)
    }

    fn write(&mut self, name: &str, value: &Secret) -> Result<()> {
        unconditional::one_name(KIND, name)?;
        let body = as_lines(name, value)?;
        self.seen.replace(
            name,
            value,
            || self.look(name),
            || {
                self.run(
                    name,
                    &["secrets", "set", name, "--no-interactive", "--silent"],
                    Some(&body),
                )
                .map(drop)
            },
        )
    }

    fn companion(&self, name: &str) -> String {
        format!("{name}{STATE_SUFFIX}")
    }

    fn is_companion(&self, listed: &str) -> bool {
        listed.ends_with(STATE_SUFFIX)
    }

    fn list(&self) -> Result<Vec<String>> {
        let Some(prefix) = &self.prefix else {
            return Ok(Vec::new());
        };
        let place = format!("{}/{}", self.project, self.config);
        let answer = self.run(&place, &["secrets", "--only-names", "--json"], None)?;
        let names: BTreeMap<String, IgnoredAny> = serde_json::from_slice(&answer)
            .map_err(|cause| unreadable(&place, cause.to_string()))?;
        Ok(names
            .into_keys()
            .filter(|name| name.starts_with(prefix.as_str()) && !provided(name))
            .collect())
    }

    fn claimed(&self, name: &str) -> Vec<String> {
        vec![name.to_owned()]
    }
}

/// The names Doppler puts in every config itself.
fn provided(name: &str) -> bool {
    ["DOPPLER_PROJECT", "DOPPLER_ENVIRONMENT", "DOPPLER_CONFIG"].contains(&name)
}

fn unreadable(address: &str, reason: impl Into<String>) -> Error {
    Error::SecretStoreAnswerUnreadable {
        target: KIND.word(),
        address: address.to_owned(),
        reason: reason.into(),
    }
}

/// Whether a member of an answer, which names a place and is not a value, is
/// the declared one.
fn is(answered: &Secret, declared: &str) -> bool {
    Secret::read_from(&mut declared.as_bytes()).is_ok_and(|declared| answered.equals(&declared))
}

/// The value as the lines the client joins back into it, or a refusal where
/// it would not join back exactly.
fn as_lines(name: &str, value: &Secret) -> Result<Zeroizing<Vec<u8>>> {
    if !value.is_utf8() {
        return Err(Error::SecretStoreValueNotText {
            target: KIND.word(),
            address: name.to_owned(),
        });
    }
    let mut body = Zeroizing::new(Vec::with_capacity(value.len().saturating_add(1)));
    value
        .write_to(&mut *body)
        .map_err(|cause| Error::SecretRead { cause })?;
    let altered = |bytes| Error::SecretStoreValueAltered {
        target: KIND.word(),
        address: name.to_owned(),
        channel: "the Doppler client's line-by-line reading of standard input",
        bytes,
    };
    for line in body.split(|byte| *byte == b'\n') {
        if line.ends_with(b"\r") {
            return Err(altered("a carriage return at the end of a line"));
        }
        if line.len() > LONGEST_LINE {
            return Err(altered("a line longer than 65535 bytes"));
        }
    }
    body.push(b'\n');
    Ok(body)
}

/// Whether the client's refusal says it holds no token the service accepts:
/// its own words without one, and the API's for one it refuses.
fn signed_out(output: &str) -> bool {
    let output = output.to_lowercase();
    output.contains("you must provide a token")
        || (output.contains("token")
            && ["invalid", "expired", "revoked"]
                .iter()
                .any(|said| output.contains(said)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn value(text: &str) -> Secret {
        Secret::read_from(&mut text.as_bytes()).unwrap()
    }

    /// What `setSecrets` makes of standard input: `bufio.ScanLines`, joined.
    fn joined(body: &[u8]) -> Vec<u8> {
        let text = body.strip_suffix(b"\n").unwrap_or(body);
        text.split(|byte| *byte == b'\n')
            .map(|line| line.strip_suffix(b"\r").unwrap_or(line))
            .collect::<Vec<_>>()
            .join(&b'\n')
    }

    #[test]
    fn a_value_joins_back_exactly_or_is_refused() {
        for exact in [
            "",
            "one",
            "one\n",
            "\n",
            "a\n\nb\n\n",
            "mid\rline",
            "${REF}",
        ] {
            let body = as_lines("A", &value(exact)).unwrap();
            assert_eq!(joined(&body), exact.as_bytes(), "{exact:?}");
        }
        for altered in ["a\r\nb", "a\r", "\r"] {
            assert!(
                matches!(
                    as_lines("A", &value(altered)),
                    Err(Error::SecretStoreValueAltered { .. })
                ),
                "{altered:?}"
            );
        }
    }

    #[test]
    fn a_line_the_scanner_cannot_hold_is_refused() {
        let longest = "x".repeat(LONGEST_LINE);
        assert!(as_lines("A", &value(&format!("{longest}\n{longest}"))).is_ok());
        assert!(as_lines("A", &value(&format!("{longest}x"))).is_err());
    }

    #[test]
    fn a_refused_token_is_signed_out_and_a_denial_is_not() {
        assert!(signed_out(r#"{"error":"you must provide a token"}"#));
        assert!(signed_out(r#"{"error":"Invalid Auth token"}"#));
        assert!(!signed_out(
            r#"{"error":"This token does not have access to requested project 'backend'"}"#
        ));
    }
}
