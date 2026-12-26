//! Scaleway Secret Manager, through the Scaleway CLI.
//!
//! Every invocation names the region, a lookup and a create name the project,
//! and no other operation is run:
//!
//! - preflight: `scw secret secret list` for a name nothing uses, which answers
//!   only with an API key the service accepts for this project.
//! - lookup: `scw secret secret list name=<name> path=<path>`, then `scw secret
//!   version get <id> revision=latest`, which names the revision and does not
//!   carry the value.
//! - read and read-back: `scw secret version access <id> revision=<number>`.
//! - create: `scw secret secret create name=<name> path=<path>`, then the first
//!   version.
//! - create a version: `scw secret version create <id> data=@/dev/stdin`.
//!
//! `delete`, `disable`, `enable` and `update` are never run, and a version is
//! created without `disable-previous`.
//!
//! # The value channel, from the CLI's source
//!
//! Read in scaleway-cli 2.62.0. An argument that may load a file reads
//! `@<path>` with `os.ReadFile` into the request's bytes
//! (`core/arg_file_content.go`), and `data` is such an argument
//! (`internal/namespaces/secret/v1beta1/custom_secret_version.go`), so
//! `data=@/dev/stdin` carries standard input byte for byte. An access answers
//! with the payload in standard base64 (`AccessSecretVersionResponse.Data`, a
//! Go `[]byte`).
//!
//! `SCW_DEBUG` prints requests to standard error, bodies included, so it is
//! turned off for the child. The CLI's refusal of a malformed secret key quotes
//! the key (`internal/platform/terminal/terminal_client.go`), so that message
//! is replaced rather than relayed.
//!
//! # A path and a name name one secret, or the mapping is refused
//!
//! The service addresses a secret by an id. A mapping declares a path and a
//! name, and the lookup has to find exactly one secret holding both in the
//! project: more than one is refused as ambiguous, before a value is read and
//! again before the first version is sent to a secret this run created.
//!
//! A secret whose versions expire once accessed is refused before it is read,
//! because reading would spend it.
//!
//! # A change is not conditional
//!
//! Creating a version takes no expected revision, so it is preceded by a
//! recheck of the revision this run read, which narrows the race with another
//! writer and does not close it.

use std::cell::RefCell;
use std::collections::BTreeMap;

use super::cloud::{Client, STATE_SUFFIX, decoded, flag};
use super::{Backend, Held, Location, StoreTarget, json};
use crate::error::Result;
use crate::secret::Secret;

/// The environment variable naming the Scaleway CLI.
pub const SCW_OVERRIDE: &str = "SAFIX_SCW";

/// The path a secret is at when a mapping names none.
pub const DEFAULT_PATH: &str = "/";

/// The most bytes the service stores in one version, as its documentation
/// states.
const LIMIT: usize = 65_536;

const NOT_FOUND: &[&str] = &["is not found", "not_found"];

/// What the CLI says before quoting the secret key it was configured with.
const QUOTES_THE_KEY: &str = "invalid secret key format";

/// How an address spells a path and a name.
#[must_use]
pub fn address(path: &str, name: &str) -> String {
    format!("{}/{name}", path.trim_end_matches('/'))
}

/// The path and the name of an address.
fn parts(address: &str) -> (&str, &str) {
    match address.rsplit_once('/') {
        Some(("", name)) => (DEFAULT_PATH, name),
        Some((path, name)) => (path, name),
        None => (DEFAULT_PATH, address),
    }
}

/// One secret, as the lookup found it.
#[derive(Clone, PartialEq, Eq)]
struct Found {
    id: String,
    /// The latest revision, or none where the secret has no version.
    revision: Option<u64>,
}

/// Secret Manager in one project and region.
pub struct Scaleway {
    client: Client,
    project: String,
    region: String,
    profile: Option<String>,
    prefix: Option<String>,
    /// What each address was read as, or none where nothing was there.
    observed: RefCell<BTreeMap<String, Option<Found>>>,
}

impl Scaleway {
    /// The project's secrets in one region, with the API key checked.
    ///
    /// # Errors
    ///
    /// [`crate::error::Error::SecretStoreUnavailable`] when the CLI cannot be
    /// run, [`crate::error::Error::SecretStoreSignedOut`] when it holds no API
    /// key the service accepts and
    /// [`crate::error::Error::SecretStoreCommandFailed`] otherwise.
    pub(crate) fn open(kind: StoreTarget, location: &Location) -> Result<Self> {
        let profile = location.profile.clone();
        let scaleway = Self {
            client: Client {
                kind,
                variable: SCW_OVERRIDE,
                program: super::program(SCW_OVERRIDE, "scw"),
                environment: &[("SCW_DEBUG", "false")],
                remedy: match &profile {
                    Some(profile) => format!("scw --profile={profile} login"),
                    None => String::from("scw login"),
                },
                signed_out: &[
                    "no credentials provided",
                    "access key is required",
                    "secret key is required",
                    "invalid access key format",
                    QUOTES_THE_KEY,
                    "denied authentication",
                ],
                quotes_a_credential: Some(QUOTES_THE_KEY),
            },
            project: Client::required(kind, location.project.as_ref(), "project")?,
            region: Client::required(kind, location.region.as_ref(), "region")?,
            profile,
            prefix: location.prefix.clone(),
            observed: RefCell::new(BTreeMap::new()),
        };
        scaleway.secrets(&["name=safix-preflight"], "<the project>")?;
        Ok(scaleway)
    }

    fn arguments(&self, words: &[&str]) -> Vec<String> {
        let mut arguments = vec![String::from("secret")];
        arguments.extend(words.iter().map(|word| (*word).to_owned()));
        arguments.push(format!("region={}", self.region));
        flag(&mut arguments, "--profile", self.profile.as_ref());
        arguments.push(String::from("--output=json"));
        arguments
    }

    /// The project's secrets a filter selects, as the service describes them.
    fn secrets(&self, filter: &[&str], address: &str) -> Result<Vec<serde_json::Value>> {
        let project = format!("project-id={}", self.project);
        let mut words = vec!["secret", "list", project.as_str()];
        words.extend(filter);
        let arguments = self.arguments(&words);
        let answer = self.client.run(&arguments, None)?;
        if !answer.success {
            return Err(self.client.failed(address, &arguments, answer.stderr));
        }
        self.client.listing(address, &answer.stdout)
    }

    /// The one secret at an address now, or none.
    fn look(&self, address: &str) -> Result<Option<Found>> {
        let (path, name) = parts(address);
        let mut matching =
            self.secrets(&[&format!("name={name}"), &format!("path={path}")], address)?;
        matching.retain(|secret| text(secret, "name") == name && at(secret) == path);
        if matching.len() > 1 {
            return Err(self.client.ambiguous(address, matching.len()));
        }
        let Some(secret) = matching.pop() else {
            return Ok(None);
        };
        self.not_spent_by_reading(address, &secret, "ephemeral_policy")?;
        let id = text(&secret, "id").to_owned();
        if id.is_empty() {
            return Err(self.client.unreadable(address, "the secret has no id"));
        }
        let arguments = self.arguments(&["version", "get", &id, "revision=latest"]);
        let Some(answer) = self.client.ask(address, &arguments, NOT_FOUND)? else {
            return Ok(Some(Found { id, revision: None }));
        };
        let version: serde_json::Value = serde_json::from_slice(&answer)
            .map_err(|cause| self.client.unreadable(address, cause.to_string()))?;
        self.not_spent_by_reading(address, &version, "ephemeral_properties")?;
        let status = text(&version, "status");
        if status != "enabled" {
            return Err(self.client.unreadable(
                address,
                format!("its latest version is {status}, so there is no value to compare"),
            ));
        }
        let revision = version
            .get("revision")
            .and_then(serde_json::Value::as_u64)
            .ok_or_else(|| {
                self.client
                    .unreadable(address, "the version has no revision")
            })?;
        Ok(Some(Found {
            id,
            revision: Some(revision),
        }))
    }

    fn not_spent_by_reading(
        &self,
        address: &str,
        described: &serde_json::Value,
        policy: &str,
    ) -> Result<()> {
        let spent = described
            .get(policy)
            .and_then(|policy| policy.get("expires_once_accessed"))
            .and_then(serde_json::Value::as_bool)
            == Some(true);
        if spent {
            return Err(self.client.unreadable(
                address,
                "its versions expire once accessed, so reading one to compare it would spend it",
            ));
        }
        Ok(())
    }

    fn access(&self, address: &str, id: &str, revision: u64) -> Result<Option<Secret>> {
        let arguments = self.arguments(&["version", "access", id, &format!("revision={revision}")]);
        let Some(answer) = self.client.ask(address, &arguments, &[])? else {
            return Ok(None);
        };
        if self.client.named(address, &answer, &["secret_id"])? != id {
            return Err(self.client.ambiguous(address, 2));
        }
        json::text(&answer, &["data"])
            .map_err(|reason| self.client.unreadable(address, reason))?
            .map(|encoded| {
                decoded(&encoded, crate::base64::decode_bytes)
                    .ok_or_else(|| self.client.unreadable(address, "the payload is not base64"))
            })
            .transpose()
    }

    /// Create the secret an address names, without a version.
    fn create(&self, address: &str) -> Result<String> {
        let (path, name) = parts(address);
        let arguments = self.arguments(&[
            "secret",
            "create",
            &format!("project-id={}", self.project),
            &format!("name={name}"),
            &format!("path={path}"),
            "type=opaque",
        ]);
        let answer = self.client.run(&arguments, None)?;
        if !answer.success {
            return Err(self.client.failed(address, &arguments, answer.stderr));
        }
        let id = self.client.named(address, &answer.stdout, &["id"])?;
        // Another writer may have created the same path and name since the
        // lookup; this refuses before a value is sent to either.
        self.look(address)?;
        Ok(id)
    }

    fn note(&self, address: &str, found: Option<Found>) {
        self.observed.borrow_mut().insert(address.to_owned(), found);
    }

    /// What this run read at an address, reading it where it has not yet.
    fn noted(&self, address: &str) -> Result<Option<Found>> {
        if !self.observed.borrow().contains_key(address) {
            self.read(address)?;
        }
        Ok(self.observed.borrow().get(address).cloned().flatten())
    }
}

impl Backend for Scaleway {
    fn location(&self) -> String {
        format!(
            "Scaleway Secret Manager in {}, project {}",
            self.region, self.project
        )
    }

    fn read(&self, address: &str) -> Result<Option<Held>> {
        let found = self.look(address)?;
        let held = match &found {
            None => None,
            Some(Found { revision: None, .. }) => Some(Held { value: None }),
            Some(Found {
                id,
                revision: Some(revision),
            }) => Some(Held {
                value: self.access(address, id, *revision)?,
            }),
        };
        self.note(address, found);
        Ok(held)
    }

    fn write(&mut self, address: &str, value: &Secret) -> Result<()> {
        self.client.within(address, value, LIMIT)?;
        let seen = self.noted(address)?;
        let now = self.look(address)?;
        if seen != now {
            return Err(self.client.moved(address));
        }
        let id = match now {
            Some(found) => found.id,
            None => self.create(address)?,
        };
        let arguments = self.arguments(&["version", "create", &id, "data=@/dev/stdin"]);
        let answer = self.client.send(address, &arguments, value, &[])?;
        let revision = match json::leaf(&answer, &["revision"]) {
            Ok(json::Leaf::Number(revision)) => revision,
            Ok(_) => {
                return Err(self
                    .client
                    .unreadable(address, "the write's answer names no revision"));
            }
            Err(reason) => return Err(self.client.unreadable(address, reason)),
        };
        let held = self.access(address, &id, revision)?;
        self.client.confirm(address, value, held.as_ref())?;
        self.note(
            address,
            Some(Found {
                id,
                revision: Some(revision),
            }),
        );
        Ok(())
    }

    fn companion(&self, address: &str) -> String {
        format!("{address}{STATE_SUFFIX}")
    }

    fn is_companion(&self, listed: &str) -> bool {
        listed.ends_with(STATE_SUFFIX)
    }

    fn list(&self) -> Result<Vec<String>> {
        let Some(prefix) = &self.prefix else {
            return Ok(Vec::new());
        };
        Ok(self
            .secrets(&[], prefix)?
            .iter()
            .map(|secret| address(at(secret), text(secret, "name")))
            .filter(|listed| listed.starts_with(prefix.as_str()))
            .collect())
    }

    fn claimed(&self, address: &str) -> Vec<String> {
        vec![address.to_owned()]
    }
}

fn text<'a>(described: &'a serde_json::Value, member: &str) -> &'a str {
    described
        .get(member)
        .and_then(serde_json::Value::as_str)
        .unwrap_or_default()
}

/// The path a described secret is at, without a trailing slash.
fn at(secret: &serde_json::Value) -> &str {
    match text(secret, "path").trim_end_matches('/') {
        "" => DEFAULT_PATH,
        path => path,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_address_joins_a_path_and_a_name_and_splits_back() {
        assert_eq!(address("/", "db"), "/db");
        assert_eq!(address("/app/prod/", "db"), "/app/prod/db");
        assert_eq!(parts("/db"), ("/", "db"));
        assert_eq!(parts("/app/prod/db"), ("/app/prod", "db"));
    }
}
