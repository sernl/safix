//! Infisical, through the `infisical` command-line interface.
//!
//! The invocations, and no others, each with the project, environment, folder
//! and instance from the declaration, so neither the environment nor a
//! repository's `.infisical.json` or `.infisical.yaml` decides them:
//!
//! - preflight: `infisical secrets folders get`, which needs a token the
//!   instance accepts and returns no value.
//! - read: `infisical secrets get <NAME> --plain --expand=false
//!   --include-imports=false --secret-overriding=false --recursive=false`: the
//!   stored text of the shared secret in that folder, with references left
//!   unexpanded. It prints the value and one newline, and nothing at all where
//!   there is no such secret.
//! - write: `infisical secrets set --file <a link to /dev/stdin> --type shared`.
//! - list: `infisical secrets --output json`, of which only names are parsed.
//!
//! `infisical secrets delete` is never run.
//!
//! # A token, and never the client's login session
//!
//! Without a token in its environment the client uses its login session, and
//! where there is none it starts a browser login on its own
//! (`packages/util/auth.go`, `EstablishUserLoginSession`, infisical 0.44.2;
//! observed). With a session it also answers from a local backup when the
//! instance is unreachable (`packages/util/secrets.go`,
//! `GetAllEnvironmentVariables`), which would let a sync compare against an old
//! value. With a token it does neither. So a run needs
//! `INFISICAL_UNIVERSAL_AUTH_ACCESS_TOKEN` or `INFISICAL_TOKEN`, and is refused
//! before the client is started where neither is set. A service token (`st.`)
//! is refused too: a read with one uses the token's own project and ignores
//! `--projectId` (`GetPlainTextSecretsViaServiceToken`). The token stays in the
//! environment the client inherits; only its presence and its kind are looked
//! at here.
//!
//! # The value channel
//!
//! The client documents `--file` as a dotenv or YAML file to set secrets from
//! and reads it with `os.ReadFile` (`SetRawSecrets`, same version). It picks
//! the format by the file's name: anything not ending in `.yaml` or `.yml` is
//! dotenv, one line a value, which cannot carry a newline. So the file named is
//! a link called `value.yaml` to `/dev/stdin`, in a directory only this user
//! can enter; the value travels the pipe and no file holds it. The document is
//! one double-quoted YAML scalar with everything but printable ASCII escaped,
//! which the client's parser turns back into the exact text. Observed with
//! infisical 0.44.2 against a loopback stand-in for the API.
//!
//! The documented `NAME=@<file>` is not used: with a token the client passes
//! the arguments on unread (`runSecretsSet` hands `args`, not `processedArgs`,
//! to `SetRawSecrets`) and stores the literal text `@<file>`. Observed.
//!
//! The server trims a value and keeps at most one final newline
//! (`backend/src/server/routes/v3/deprecated-secret-router.ts`, Infisical
//! v0.167.31), and the client refuses one that is only white space, so a value
//! either would change is refused before anything is sent.
//!
//! # No condition on a write
//!
//! Neither the client nor the route it calls takes a version. See
//! [`super::unconditional`].

use std::fmt::Write as _;
use std::os::unix::fs::{DirBuilderExt as _, symlink};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use serde::Deserialize;
use zeroize::Zeroizing;

use super::unconditional::{self, Seen};
use super::{Backend, Held, Location, StoreTarget, process};
use crate::error::{Error, Result};
use crate::secret::Secret;

/// The environment variable naming the Infisical client.
pub const INFISICAL_OVERRIDE: &str = "SAFIX_INFISICAL";

/// The suffix of the companion secret.
pub const STATE_SUFFIX: &str = "_SAFIX_SYNC_STATE";

/// Where the client reads its token, in its own order.
const TOKENS: [&str; 2] = ["INFISICAL_UNIVERSAL_AUTH_ACCESS_TOKEN", "INFISICAL_TOKEN"];

/// What a machine identity runs to put a token there, its client id and
/// secret being in the environment already.
const REMEDY: &str =
    "export INFISICAL_TOKEN=\"$(infisical login --method=universal-auth --silent --plain)\"";

/// What the server returns in place of a value the token may not read
/// (`INFISICAL_SECRET_VALUE_HIDDEN_MASK`, Infisical v0.167.31).
const HIDDEN: &str = "<hidden-by-infisical>";

const KIND: StoreTarget = StoreTarget::Infisical;

/// One folder of one environment of one Infisical project.
pub struct Infisical {
    program: PathBuf,
    domain: String,
    project: String,
    environment: String,
    folder: String,
    prefix: Option<String>,
    seen: Seen,
}

impl Infisical {
    /// The folder, with the token checked against the instance.
    ///
    /// # Errors
    ///
    /// [`Error::StoreDeclarationUnreadable`] when a setting is missing,
    /// [`Error::SecretStoreSignedOut`] when there is no token, a service token,
    /// or one the instance refuses, [`Error::SecretStoreUnavailable`] when the
    /// client cannot be run, and [`Error::SecretStoreCommandFailed`] otherwise.
    pub(crate) fn open(location: &Location) -> Result<Self> {
        let setting = |name, declared: &Option<String>| {
            unconditional::required(KIND, name, declared.as_ref())
        };
        let infisical = Self {
            program: super::program(INFISICAL_OVERRIDE, "infisical"),
            domain: setting("address", &location.address)?,
            project: setting("project", &location.project)?,
            environment: setting("environment", &location.environment)?,
            folder: setting("path", &location.path)?,
            prefix: location.prefix.clone(),
            seen: Seen::new(KIND),
        };
        let token = TOKENS
            .iter()
            .find_map(|name| std::env::var_os(name).filter(|token| !token.is_empty()));
        match token {
            None => {
                return Err(signed_out(String::from(
                    "nothing: safix did not run it, because neither INFISICAL_TOKEN nor\n\
                     INFISICAL_UNIVERSAL_AUTH_ACCESS_TOKEN is set, and without a token the client\n\
                     would start a login of its own",
                )));
            }
            Some(token) if token.as_encoded_bytes().starts_with(b"st.") => {
                return Err(signed_out(String::from(
                    "nothing: safix did not run it, because the token set is a service token,\n\
                     which reads the project it was made for whatever project is declared; use a\n\
                     machine identity's access token",
                )));
            }
            Some(_) => {}
        }
        infisical.run(
            &infisical.folder,
            &["secrets", "folders", "get", "--output", "json"],
            None,
        )?;
        Ok(infisical)
    }

    /// Run one verb in the declared place, returning its standard output.
    fn run(&self, address: &str, verb: &[&str], body: Option<&[u8]>) -> Result<Zeroizing<Vec<u8>>> {
        let arguments: Vec<String> = verb
            .iter()
            .copied()
            .chain([
                "--domain",
                &self.domain,
                "--projectId",
                &self.project,
                "--env",
                &self.environment,
                "--path",
                &self.folder,
                "--silent",
                "--telemetry=false",
                "--log-destination",
                "stderr",
            ])
            .map(str::to_owned)
            .collect();
        let answer = process::run(
            KIND.word(),
            INFISICAL_OVERRIDE,
            &self.program,
            &arguments,
            &[],
            body,
        )?;
        if answer.success {
            return Ok(answer.stdout);
        }
        if refused_token(&answer.stderr) {
            return Err(signed_out(answer.stderr));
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
                "--plain",
                "--expand=false",
                "--include-imports=false",
                "--secret-overriding=false",
                "--recursive=false",
            ],
            None,
        )?;
        if answer.is_empty() {
            return Ok(None);
        }
        let unreadable = |reason: &str| Error::SecretStoreAnswerUnreadable {
            target: KIND.word(),
            address: name.to_owned(),
            reason: reason.to_owned(),
        };
        let Some(text) = answer.strip_suffix(b"\n") else {
            return Err(unreadable("the client's answer has no final newline"));
        };
        if text == HIDDEN.as_bytes() {
            return Err(unreadable(
                "the token may see that the secret exists and may not read its value",
            ));
        }
        let mut text = text;
        Ok(Some(Held {
            value: Some(Secret::read_from(&mut text)?),
        }))
    }
}

/// One member of the client's JSON listing. Its value is skipped unread.
#[derive(Deserialize)]
struct Listed {
    #[serde(rename = "secretKey")]
    name: String,
}

impl Backend for Infisical {
    fn location(&self) -> String {
        format!(
            "Infisical project {}, environment {}, folder {} at {}",
            self.project, self.environment, self.folder, self.domain
        )
    }

    fn read(&self, name: &str) -> Result<Option<Held>> {
        let held = self.look(name)?;
        self.seen
            .note(name, held.as_ref().and_then(|held| held.value.as_ref()));
        Ok(held)
    }

    fn write(&mut self, name: &str, value: &Secret) -> Result<()> {
        unconditional::one_name(KIND, name)?;
        let body = document(name, value)?;
        self.seen.replace(
            name,
            value,
            || self.look(name),
            || {
                let link = Link::to_standard_input(name)?;
                self.run(
                    name,
                    &["secrets", "set", "--file", &link.path(), "--type", "shared"],
                    Some(body.as_bytes()),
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
        let answer = self.run(
            &self.folder,
            &[
                "secrets",
                "--output",
                "json",
                "--expand=false",
                "--include-imports=false",
                "--secret-overriding=false",
                "--recursive=false",
            ],
            None,
        )?;
        // An empty folder is printed as `null`.
        let listed: Option<Vec<Listed>> = serde_json::from_slice(&answer).map_err(|cause| {
            Error::SecretStoreAnswerUnreadable {
                target: KIND.word(),
                address: self.folder.clone(),
                reason: cause.to_string(),
            }
        })?;
        Ok(listed
            .unwrap_or_default()
            .into_iter()
            .map(|secret| secret.name)
            .filter(|name| name.starts_with(prefix.as_str()))
            .collect())
    }

    fn claimed(&self, name: &str) -> Vec<String> {
        vec![name.to_owned()]
    }
}

/// A link named as a YAML file to this run's pipe, in a directory of its own.
struct Link {
    directory: PathBuf,
}

impl Link {
    fn to_standard_input(name: &str) -> Result<Self> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let directory = std::env::temp_dir().join(format!(
            "safix-infisical-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let refused = |cause: std::io::Error| Error::SecretStoreCommandFailed {
            target: KIND.word(),
            address: name.to_owned(),
            arguments: String::from("secrets set --file"),
            output: format!(
                "nothing: safix did not run it, because it could not make {}, where it links \
                 the client's --file to standard input: {cause}",
                directory.display()
            ),
        };
        // Not recursive, so a directory someone else made first is refused.
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&directory)
            .map_err(refused)?;
        let link = Self {
            directory: directory.clone(),
        };
        symlink("/dev/stdin", directory.join("value.yaml")).map_err(refused)?;
        Ok(link)
    }

    fn path(&self) -> String {
        self.directory
            .join("value.yaml")
            .to_string_lossy()
            .into_owned()
    }
}

impl Drop for Link {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(self.directory.join("value.yaml"));
        let _ = std::fs::remove_dir(&self.directory);
    }
}

fn signed_out(output: String) -> Error {
    Error::SecretStoreSignedOut {
        target: KIND.word(),
        remedy: String::from(REMEDY),
        output,
    }
}

/// Whether the instance refused the token itself rather than something it
/// may not do.
fn refused_token(output: &str) -> bool {
    [
        "401 Unauthorized",
        "Your token has expired",
        "The provided access token is malformed",
        "The access token is signed with an invalid algorithm",
        "invalid signature",
    ]
    .iter()
    .any(|said| output.contains(said))
}

/// The YAML document that sets `name` to exactly `value`, or a refusal where
/// the client or the server would change it.
fn document(name: &str, value: &Secret) -> Result<Zeroizing<String>> {
    let mut bytes = Zeroizing::new(Vec::with_capacity(value.len()));
    value
        .write_to(&mut *bytes)
        .map_err(|cause| Error::SecretRead { cause })?;
    let Ok(text) = std::str::from_utf8(&bytes) else {
        return Err(Error::SecretStoreValueNotText {
            target: KIND.word(),
            address: name.to_owned(),
        });
    };
    // What the server trims is what JavaScript's `trim` does, which counts the
    // byte order mark as white space where Rust does not.
    let trimmed = |character: char| character.is_whitespace() || character == '\u{feff}';
    let kept = text.strip_suffix('\n').unwrap_or(text);
    if kept.is_empty() || kept.starts_with(trimmed) || kept.ends_with(trimmed) {
        return Err(Error::SecretStoreValueAltered {
            target: KIND.word(),
            address: name.to_owned(),
            channel: "Infisical, which trims a value and keeps at most one final newline,",
            bytes: "leading or trailing white space, or nothing else",
        });
    }
    // Sized for the longest escape of every byte, so the text never moves and
    // leaves a copy behind.
    let capacity = text
        .len()
        .saturating_mul(10)
        .saturating_add(name.len())
        .saturating_add(8);
    let mut document = Zeroizing::new(String::with_capacity(capacity));
    let _ = write!(document, "\"{name}\": \"");
    for character in text.chars() {
        match character {
            '"' | '\\' => {
                document.push('\\');
                document.push(character);
            }
            ' '..='~' => document.push(character),
            other => {
                let _ = write!(document, "\\U{:08X}", u32::from(other));
            }
        }
    }
    document.push_str("\"\n");
    Ok(document)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn value(text: &str) -> Secret {
        Secret::read_from(&mut text.as_bytes()).unwrap()
    }

    #[test]
    fn a_document_escapes_what_yaml_would_fold_or_refuse() {
        assert_eq!(
            document("A", &value("a\r\n\"b\\\u{2028}c\n"))
                .unwrap()
                .as_str(),
            "\"A\": \"a\\U0000000D\\U0000000A\\\"b\\\\\\U00002028c\\U0000000A\"\n"
        );
    }

    #[test]
    fn a_value_the_server_would_trim_is_refused() {
        for kept in ["x", "x\n", "a b", "a\n\nb"] {
            assert!(document("A", &value(kept)).is_ok(), "{kept:?}");
        }
        for changed in ["", "\n", " x", "x ", "x\n\n", "x\r\n", "\u{feff}x", " \n"] {
            assert!(
                matches!(
                    document("A", &value(changed)),
                    Err(Error::SecretStoreValueAltered { .. })
                ),
                "{changed:?}"
            );
        }
    }

    #[test]
    fn a_refused_token_is_signed_out_and_a_denial_is_not() {
        assert!(refused_token(
            "Response Code: 401 Unauthorized\nMessage: Token missing"
        ));
        assert!(refused_token(
            "Response Code: 403 Forbidden\nMessage: Your token has expired. Please re-authenticate."
        ));
        assert!(!refused_token(
            "Response Code: 403 Forbidden\nMessage: You are not allowed to read on secrets"
        ));
    }
}
