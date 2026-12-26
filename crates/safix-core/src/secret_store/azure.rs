//! Azure Key Vault secrets, through the Azure CLI.
//!
//! Every invocation names the vault, and no other operation is run:
//!
//! - preflight: `az account show`, which prints the subscription and never a
//!   token. It reads the CLI's own profile, so an expired session is found by
//!   the first read instead and refused the same way.
//! - read, recheck and read-back: `az keyvault secret show --name <name>`, the
//!   read-back with `--version`.
//! - create and change: `az keyvault secret set --name <name> --file
//!   /dev/stdin --encoding utf-8`.
//! - list: `az keyvault secret list`, only where a prefix is declared.
//!
//! `delete`, `purge`, `recover`, `restore` and `set-attributes` are never run.
//!
//! # The value channel, from the CLI's source
//!
//! Read in azure-cli 2.91.0. With `--encoding utf-8` the CLI opens the file
//! named by `--file` in Python's text mode (`keyvault/_validators.py`'s
//! `process_secret_set_namespace`), which decodes it in the locale's encoding
//! and turns a carriage return, alone or before a newline, into a newline. So a
//! value that is not UTF-8 or holds a carriage return is refused before
//! anything is sent. `--encoding base64` reads bytes, but stores the base64
//! text itself as the secret's value, line breaks included, which every reader
//! of the vault but `az keyvault secret download` would then receive; it is not
//! used.
//!
//! The child's encoding is pinned twice. `PYTHONUTF8=1` is enough for the
//! nixpkgs package; the Debian package starts Python with `-I`
//! (`scripts/release/debian/prepare.sh`), which ignores every `PYTHON*`
//! variable, and there `LC_ALL=C.UTF-8` decides. An encoding other than UTF-8
//! would garble the value on the way in and restore it on the way out, so the
//! read-back would not catch it.
//!
//! With `logging.enable_log_file` set the CLI writes request and response
//! bodies, the value among them, to a file in its configuration directory
//! (`core/sdk/policies.py`), so that is turned off for the child.
//!
//! The answer is read as JSON: `--query value --output tsv` appends a newline.
//!
//! # Neither a create nor a change is conditional
//!
//! `set` creates a secret or adds a version to one, and the service takes no
//! condition. So both are preceded by a recheck of what this run read, which
//! narrows the race with another writer and does not close it.
//!
//! A version carries its own tags, content type and expiry. `set` gives the new
//! version a `file-encoding` tag and nothing else, so what an operator attached
//! to an earlier version stays on that version.

use std::cell::RefCell;
use std::collections::BTreeMap;

use super::cloud::{Client, STATE_SUFFIX};
use super::{Backend, Held, Location, StoreTarget, json};
use crate::error::{Error, Result};
use crate::secret::Secret;

/// The environment variable naming the Azure CLI.
pub const AZ_OVERRIDE: &str = "SAFIX_AZ";

/// One vault.
pub struct Azure {
    client: Client,
    vault: String,
    subscription: Option<String>,
    prefix: Option<String>,
    /// The version each name was read at, or none where it held no secret.
    observed: RefCell<BTreeMap<String, Option<String>>>,
}

impl Azure {
    /// The vault, with the CLI checked to be signed in.
    ///
    /// # Errors
    ///
    /// [`Error::SecretStoreUnavailable`] when the CLI cannot be run,
    /// [`Error::SecretStoreSignedOut`] when it is signed out and
    /// [`Error::SecretStoreCommandFailed`] otherwise.
    pub(crate) fn open(kind: StoreTarget, location: &Location) -> Result<Self> {
        let azure = Self {
            client: Client {
                kind,
                variable: AZ_OVERRIDE,
                program: super::program(AZ_OVERRIDE, "az"),
                environment: &[
                    ("PYTHONUTF8", "1"),
                    ("LC_ALL", "C.UTF-8"),
                    ("AZURE_LOGGING_ENABLE_LOG_FILE", "false"),
                ],
                remedy: String::from("az login"),
                signed_out: &["az login"],
                quotes_a_credential: None,
            },
            vault: Client::required(kind, location.vault.as_ref(), "vault")?,
            subscription: location.subscription.clone(),
            prefix: location.prefix.clone(),
            observed: RefCell::new(BTreeMap::new()),
        };
        let arguments = azure.finished(vec![String::from("account"), String::from("show")]);
        azure.client.ask("<the subscription>", &arguments, &[])?;
        Ok(azure)
    }

    fn finished(&self, mut arguments: Vec<String>) -> Vec<String> {
        if let Some(subscription) = &self.subscription {
            arguments.extend([String::from("--subscription"), subscription.clone()]);
        }
        arguments.extend(["--only-show-errors", "--output", "json"].map(String::from));
        arguments
    }

    fn secret(&self, verb: &str, rest: &[&str]) -> Vec<String> {
        let mut arguments: Vec<String> = ["keyvault", "secret", verb, "--vault-name", &self.vault]
            .map(String::from)
            .to_vec();
        arguments.extend(rest.iter().map(|word| (*word).to_owned()));
        self.finished(arguments)
    }

    /// The version an answer's identifier ends in, holding the answer to the
    /// secret that was asked about. Key Vault compares names without case.
    fn version(&self, name: &str, answer: &[u8]) -> Result<String> {
        let id = self.client.named(name, answer, &["id"])?;
        let mut segments = id.rsplit('/');
        match (segments.next(), segments.next(), segments.next()) {
            (Some(version), Some(answered), Some("secrets")) => {
                if answered.eq_ignore_ascii_case(name) {
                    Ok(version.to_owned())
                } else {
                    Err(self.client.ambiguous(name, 2))
                }
            }
            _ => Err(self
                .client
                .unreadable(name, format!("'{id}' names no secret version"))),
        }
    }

    /// A version and its value, the newest where none is named.
    fn show(&self, name: &str, version: Option<&str>) -> Result<Option<(String, Option<Secret>)>> {
        let mut rest = vec!["--name", name];
        if let Some(version) = version {
            rest.extend(["--version", version]);
        }
        let arguments = self.secret("show", &rest);
        let Some(answer) = self.client.ask(name, &arguments, &["SecretNotFound"])? else {
            return Ok(None);
        };
        let version = self.version(name, &answer)?;
        let value = json::text(&answer, &["value"])
            .map_err(|reason| self.client.unreadable(name, reason))?;
        Ok(Some((version, value)))
    }

    /// Refuse a value the CLI's text-mode reader would not carry exactly.
    fn carried_exactly(kind: StoreTarget, name: &str, value: &Secret) -> Result<()> {
        if !value.is_utf8() {
            return Err(Error::SecretStoreValueNotText {
                target: kind.word(),
                address: name.to_owned(),
            });
        }
        if value.contains_byte(b'\r') {
            return Err(Error::SecretStoreValueAltered {
                target: kind.word(),
                address: name.to_owned(),
                channel: "the Azure CLI's --file, read in text mode with newline translation,",
                bytes: "a carriage return",
            });
        }
        Ok(())
    }

    fn note(&self, name: &str, version: Option<String>) {
        self.observed.borrow_mut().insert(name.to_owned(), version);
    }

    /// The version this run read at a name, reading it where it has not yet.
    fn noted(&self, name: &str) -> Result<Option<String>> {
        if !self.observed.borrow().contains_key(name) {
            self.read(name)?;
        }
        Ok(self.observed.borrow().get(name).cloned().flatten())
    }
}

impl Backend for Azure {
    fn location(&self) -> String {
        format!("Azure Key Vault {}", self.vault)
    }

    fn read(&self, name: &str) -> Result<Option<Held>> {
        let (version, held) = match self.show(name, None)? {
            Some((version, value)) => (Some(version), Some(Held { value })),
            None => (None, None),
        };
        self.note(name, version);
        Ok(held)
    }

    fn write(&mut self, name: &str, value: &Secret) -> Result<()> {
        Self::carried_exactly(self.client.kind, name, value)?;
        let seen = self.noted(name)?;
        let now = self.show(name, None)?.map(|(version, _)| version);
        if seen != now {
            return Err(self.client.moved(name));
        }
        let arguments = self.secret(
            "set",
            &[
                "--name",
                name,
                "--file",
                "/dev/stdin",
                "--encoding",
                "utf-8",
            ],
        );
        let answer = self.client.send(name, &arguments, value, &[])?;
        let version = self.version(name, &answer)?;
        let held = self.show(name, Some(&version))?.and_then(|(_, held)| held);
        self.client.confirm(name, value, held.as_ref())?;
        self.note(name, Some(version));
        Ok(())
    }

    fn companion(&self, name: &str) -> String {
        format!("{name}{STATE_SUFFIX}")
    }

    fn is_companion(&self, listed: &str) -> bool {
        listed.ends_with(STATE_SUFFIX)
    }

    /// The vault's names in lower case, which is how `claimed` spells
    /// them: the vault keeps the case a secret was created with and
    /// ignores it when it looks one up.
    fn list(&self) -> Result<Vec<String>> {
        let Some(prefix) = &self.prefix else {
            return Ok(Vec::new());
        };
        let arguments = self.secret("list", &[]);
        let Some(answer) = self.client.ask(prefix, &arguments, &[])? else {
            return Ok(Vec::new());
        };
        let prefix = prefix.to_ascii_lowercase();
        Ok(self
            .client
            .listing(&prefix, &answer)?
            .iter()
            .filter_map(|secret| secret.get("name")?.as_str())
            .map(str::to_ascii_lowercase)
            .filter(|name| name.starts_with(&prefix))
            .collect())
    }

    fn claimed(&self, name: &str) -> Vec<String> {
        vec![name.to_ascii_lowercase()]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn refusal(bytes: &[u8]) -> Option<Error> {
        let value = Secret::read_from(&mut &*bytes).unwrap();
        Azure::carried_exactly(StoreTarget::AzureKeyVault, "db", &value).err()
    }

    #[test]
    fn a_value_text_mode_would_change_is_refused_and_a_newline_is_not_one() {
        assert!(refusal("l\u{ed}ne\n\0".as_bytes()).is_none());
        assert!(matches!(
            refusal(b"one\rtwo"),
            Some(Error::SecretStoreValueAltered { .. })
        ));
        assert!(matches!(
            refusal(b"\xff\xfe"),
            Some(Error::SecretStoreValueNotText { .. })
        ));
    }
}
