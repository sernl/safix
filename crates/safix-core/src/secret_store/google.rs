//! Google Secret Manager, through the Google Cloud CLI.
//!
//! Every invocation names the project, and no other operation is run:
//!
//! - preflight: `gcloud auth list`, which prints accounts and never a token.
//! - read: `gcloud secrets versions access latest --secret=<name>`; where that
//!   finds nothing, `gcloud secrets describe <name>`, which tells a secret
//!   without versions from no secret.
//! - recheck: `gcloud secrets versions describe latest --secret=<name>`, which
//!   names the version and does not carry the value.
//! - create: `gcloud secrets create <name> --data-file=-`.
//! - change: `gcloud secrets versions add <name> --data-file=-`.
//! - read-back: `gcloud secrets versions access <number> --secret=<name>`.
//! - list: `gcloud secrets list`, only where a prefix is declared.
//!
//! `delete`, `versions destroy`, `versions disable`, `versions enable` and
//! `update` are never run.
//!
//! # The value channel, from the CLI's source
//!
//! Read in google-cloud-sdk 591.0.0. `--data-file=-` reads standard input as
//! bytes (`command_lib/secrets/util.py`'s `ReadFileOrStdin`, `is_binary=True`)
//! and refuses more than 65536 of them, and the CLI sends a CRC32C with the
//! payload. The default output of `versions access` decodes the payload as
//! UTF-8, which its own help says corrupts a binary value
//! (`surface/secrets/versions/access.py`), so the read asks for JSON and
//! decodes `payload.data`, which `apitools` encodes in the URL-safe base64
//! alphabet.
//!
//! The CLI writes a copy of its standard output to a log file under its
//! configuration directory (`core/log.py`'s `_ConsoleWriter`). The `private`
//! attribute of a format turns that off
//! (`core/resource/resource_printer_base.py`), and the CLI's own format for
//! this command carries it; `--format=json` alone would not, and would leave
//! the payload in the log. So every invocation asks for `json[private]`, and
//! `core/log_http`, which prints request bodies, is turned off for the child.
//!
//! # A change is not conditional
//!
//! `AddSecretVersion` takes a payload and nothing else
//! (`api_lib/secrets/api.py`'s `AddVersion`); `--etag` exists on `update`,
//! `delete` and the version-state commands and not on `versions add`. So a
//! change is preceded by a recheck of the version this run read, which narrows
//! the race with another writer and does not close it. A create is
//! conditional: the service refuses a name that exists.
//!
//! `secrets create --data-file` is two requests, the secret and then its first
//! version, so a run stopped between them leaves a secret without a version.
//! The next run finds that and adds the version.

use std::cell::RefCell;
use std::collections::BTreeMap;

use super::cloud::{Client, STATE_SUFFIX, decoded, flag};
use super::{Backend, Held, Location, StoreTarget, json};
use crate::error::Result;
use crate::secret::Secret;

/// The environment variable naming the Google Cloud CLI.
pub const GCLOUD_OVERRIDE: &str = "SAFIX_GCLOUD";

/// The most bytes the CLI sends, which is also the service's limit.
const LIMIT: usize = 65_536;

const NOT_FOUND: &[&str] = &["NOT_FOUND"];

/// What a read observed of one name.
#[derive(Clone, PartialEq, Eq)]
enum Observed {
    /// No secret by that name.
    Absent,
    /// A secret without a version.
    Empty,
    /// The latest version's number.
    Current(String),
}

/// Secret Manager in one project, global or in one location.
pub struct Google {
    client: Client,
    project: String,
    location: Option<String>,
    account: Option<String>,
    prefix: Option<String>,
    observed: RefCell<BTreeMap<String, Observed>>,
}

impl Google {
    /// The project's secrets, with an account checked to be active.
    ///
    /// # Errors
    ///
    /// [`crate::error::Error::SecretStoreUnavailable`] when the CLI cannot be
    /// run and [`crate::error::Error::SecretStoreSignedOut`] when it holds no
    /// credentialed account to act as.
    pub(crate) fn open(kind: StoreTarget, location: &Location) -> Result<Self> {
        let account = location.account.clone();
        let google = Self {
            client: Client {
                kind,
                variable: GCLOUD_OVERRIDE,
                program: super::program(GCLOUD_OVERRIDE, "gcloud"),
                environment: &[
                    ("CLOUDSDK_CORE_DISABLE_PROMPTS", "1"),
                    ("CLOUDSDK_CORE_LOG_HTTP", "false"),
                ],
                remedy: match &account {
                    Some(account) => format!("gcloud auth login {account}"),
                    None => String::from("gcloud auth login"),
                },
                signed_out: &[
                    "gcloud auth login",
                    "You do not currently have an active account selected",
                    "UNAUTHENTICATED",
                ],
                quotes_a_credential: None,
            },
            project: Client::required(kind, location.project.as_ref(), "project")?,
            location: location.location.clone(),
            account,
            prefix: location.prefix.clone(),
            observed: RefCell::new(BTreeMap::new()),
        };
        google.preflight()?;
        Ok(google)
    }

    /// Refuse a CLI with no account to act as: `auth list` exits zero and
    /// prints an empty list when there is none.
    fn preflight(&self) -> Result<()> {
        let place = "<the project>";
        let arguments: Vec<String> = ["auth", "list", "--format=json[private]"]
            .map(String::from)
            .to_vec();
        let answer = self.client.run(&arguments, None)?;
        if !answer.success {
            return Err(self.client.failed(place, &arguments, answer.stderr));
        }
        let accounts = self.client.listing(place, &answer.stdout)?;
        let member = |account: &serde_json::Value, name: &str| {
            account
                .get(name)
                .and_then(serde_json::Value::as_str)
                .map(str::to_owned)
        };
        let ready = accounts.iter().any(|listed| match &self.account {
            Some(account) => member(listed, "account").as_ref() == Some(account),
            None => member(listed, "status").as_deref() == Some("ACTIVE"),
        });
        if ready {
            return Ok(());
        }
        Err(self.client.signed_out(match &self.account {
            Some(account) => format!("gcloud auth list names no credentialed account {account}"),
            None => String::from("gcloud auth list names no active account"),
        }))
    }

    fn arguments(&self, verb: &[&str]) -> Vec<String> {
        let mut arguments: Vec<String> = verb.iter().map(|word| (*word).to_owned()).collect();
        flag(&mut arguments, "--project", Some(&self.project));
        flag(&mut arguments, "--location", self.location.as_ref());
        flag(&mut arguments, "--account", self.account.as_ref());
        arguments.push(String::from("--format=json[private]"));
        arguments
    }

    fn versioned(&self, verb: &str, version: &str, name: &str) -> Vec<String> {
        self.arguments(&[
            "secrets",
            "versions",
            verb,
            version,
            &format!("--secret={name}"),
        ])
    }

    /// The version number an answer's resource name ends in, holding the
    /// answer to the secret that was asked about.
    fn version(&self, name: &str, answer: &[u8]) -> Result<String> {
        let resource = self.client.named(name, answer, &["name"])?;
        let mut segments = resource.rsplit('/');
        match (
            segments.next(),
            segments.next(),
            segments.next(),
            segments.next(),
        ) {
            (Some(version), Some("versions"), Some(answered), Some("secrets")) => {
                if answered == name {
                    Ok(version.to_owned())
                } else {
                    Err(self.client.ambiguous(name, 2))
                }
            }
            _ => Err(self
                .client
                .unreadable(name, format!("'{resource}' names no secret version"))),
        }
    }

    /// One version's number and payload, or none where there is no version.
    fn access(&self, name: &str, version: &str) -> Result<Option<(String, Option<Secret>)>> {
        let arguments = self.versioned("access", version, name);
        let Some(answer) = self.client.ask(name, &arguments, NOT_FOUND)? else {
            return Ok(None);
        };
        let number = self.version(name, &answer)?;
        let payload = json::text(&answer, &["payload", "data"])
            .map_err(|reason| self.client.unreadable(name, reason))?;
        let value = match payload {
            None => None,
            Some(encoded) => Some(
                decoded(&encoded, crate::base64::decode_url)
                    .ok_or_else(|| self.client.unreadable(name, "the payload is not base64"))?,
            ),
        };
        Ok(Some((number, value)))
    }

    fn without_a_version(&self, name: &str) -> Result<Observed> {
        let arguments = self.arguments(&["secrets", "describe", name]);
        Ok(match self.client.ask(name, &arguments, NOT_FOUND)? {
            Some(_) => Observed::Empty,
            None => Observed::Absent,
        })
    }

    /// The latest version now, without its value.
    fn latest(&self, name: &str) -> Result<Observed> {
        let arguments = self.versioned("describe", "latest", name);
        match self.client.ask(name, &arguments, NOT_FOUND)? {
            Some(answer) => Ok(Observed::Current(self.version(name, &answer)?)),
            None => self.without_a_version(name),
        }
    }

    fn note(&self, name: &str, observed: Observed) {
        self.observed.borrow_mut().insert(name.to_owned(), observed);
    }

    /// What this run read at a name, reading it where it has not yet.
    fn noted(&self, name: &str) -> Result<Observed> {
        if !self.observed.borrow().contains_key(name) {
            self.read(name)?;
        }
        Ok(self
            .observed
            .borrow()
            .get(name)
            .cloned()
            .unwrap_or(Observed::Absent))
    }
}

impl Backend for Google {
    fn location(&self) -> String {
        match &self.location {
            Some(location) => format!(
                "Google Secret Manager in project {}, location {location}",
                self.project
            ),
            None => format!("Google Secret Manager in project {}", self.project),
        }
    }

    fn read(&self, name: &str) -> Result<Option<Held>> {
        if let Some((version, value)) = self.access(name, "latest")? {
            self.note(name, Observed::Current(version));
            return Ok(Some(Held { value }));
        }
        let observed = self.without_a_version(name)?;
        let held = (observed == Observed::Empty).then_some(Held { value: None });
        self.note(name, observed);
        Ok(held)
    }

    fn write(&mut self, name: &str, value: &Secret) -> Result<()> {
        self.client.within(name, value, LIMIT)?;
        let observed = self.noted(name)?;
        let version = if observed == Observed::Absent {
            let arguments = self.arguments(&["secrets", "create", name, "--data-file=-"]);
            self.client
                .send(name, &arguments, value, &["ALREADY_EXISTS"])?;
            // The answer to a create describes the secret and not its version;
            // the service numbers a secret's versions from 1.
            String::from("1")
        } else {
            if self.latest(name)? != observed {
                return Err(self.client.moved(name));
            }
            let arguments = self.arguments(&["secrets", "versions", "add", name, "--data-file=-"]);
            let answer = self.client.send(name, &arguments, value, &[])?;
            self.version(name, &answer)?
        };
        // By number: the service documents reading a numbered version as
        // strongly consistent, and `latest` as eventually so.
        let held = self.access(name, &version)?.and_then(|(_, held)| held);
        self.client.confirm(name, value, held.as_ref())?;
        self.note(name, Observed::Current(version));
        Ok(())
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
        let arguments = self.arguments(&["secrets", "list"]);
        let Some(answer) = self.client.ask(prefix, &arguments, &[])? else {
            return Ok(Vec::new());
        };
        Ok(self
            .client
            .listing(prefix, &answer)?
            .iter()
            .filter_map(|secret| secret.get("name")?.as_str()?.rsplit('/').next())
            .filter(|name| name.starts_with(prefix.as_str()))
            .map(str::to_owned)
            .collect())
    }

    fn claimed(&self, name: &str) -> Vec<String> {
        vec![name.to_owned()]
    }
}
