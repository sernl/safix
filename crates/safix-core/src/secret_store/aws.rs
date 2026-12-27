//! AWS Secrets Manager and AWS Systems Manager Parameter Store, through the
//! AWS command-line interface.
//!
//! One backend for two kinds, because both are reached through `aws` with the
//! same credential chain, the same location options and the same value
//! channel. The invocations, and no others:
//!
//! - preflight: `aws sts get-caller-identity`, which answers only with
//!   credentials the service accepts.
//! - Secrets Manager: `secretsmanager get-secret-value --secret-id <name>` to
//!   read; `secretsmanager describe-secret --secret-id <name>` to recheck the
//!   current version before a change; `secretsmanager create-secret --name
//!   <name> --secret-string file:///dev/stdin` to create;
//!   `secretsmanager put-secret-value --secret-id <name> --secret-string
//!   file:///dev/stdin` to change; `secretsmanager list-secrets` with a name
//!   filter to list; `secretsmanager get-secret-value --secret-id <name>
//!   --version-id <version>` to read a write back.
//! - Parameter Store: `ssm get-parameter --name <name> --with-decryption` to
//!   read; `ssm get-parameter --name <name>` without decryption to recheck the
//!   version; `ssm put-parameter --name <name> --type SecureString --value
//!   file:///dev/stdin` to create; `ssm put-parameter --name <name> --overwrite
//!   --value file:///dev/stdin` to change, keeping the parameter's own type;
//!   `ssm describe-parameters` with a path filter to list, which returns names
//!   and never values; `ssm get-parameter --name <name>:<version>
//!   --with-decryption` to read a write back.
//!
//! `delete-secret`, `delete-parameter`, `delete-parameters` and every
//! `restore`/`rotate` verb are never run.
//!
//! # The value channel
//!
//! The AWS CLI loads any parameter from a file named with `file://`
//! (<https://docs.aws.amazon.com/cli/latest/userguide/cli-usage-parameters-file.html>,
//! AWS CLI version 2, fetched 2026-12-24). The file named here is
//! `/dev/stdin`, so the value travels the child's standard input, a pipe only
//! this process holds, and the argument vector carries the literal
//! `file:///dev/stdin`. The CLI opens that file in Python's text mode
//! (`awscli/paramfile.py`'s `get_file` through `compat.py`'s `compat_open`,
//! awscli2 2.36.31), which decodes it in the locale's encoding and turns a
//! carriage return, alone or before a newline, into a newline. So the child
//! runs with `PYTHONUTF8=1` and `LC_ALL=C.UTF-8`, and a value holding a carriage return is refused
//! before anything is sent. The CLI documents no `-` for standard input (the
//! request is open as <https://github.com/aws/aws-cli/issues/5982>), which is
//! why the device path is used. Measured against `awscli2` 2.36.31 and `moto`
//! 5.2.3: the bytes arrive as given, a trailing newline included. A platform
//! without `/dev/stdin` cannot run this backend.
//!
//! # A change never lands on a change it did not see, within the store's means
//!
//! Neither service offers check-and-set on a value. So a change is preceded by
//! a recheck of the version the run's own read observed (Secrets Manager's
//! `AWSCURRENT` version id, Parameter Store's version number), and refused as
//! [`Error::SecretStoreMoved`] where it moved. That narrows the window to the
//! time between the recheck and the write; it does not close it, and the
//! documentation says so. A create cannot overwrite: `create-secret` refuses an
//! existing name, and `put-parameter` without `--overwrite` refuses an existing
//! parameter, both reported as moved.
//!
//! # A write is sent once, or repeated without a second effect
//!
//! The CLI repeats a request whose answer it did not get, up to three times in
//! all, and a request it gave up waiting for may still have landed. For Secrets
//! Manager that is harmless: the API marks `ClientRequestToken` an idempotency
//! token on `CreateSecret` and `PutSecretValue`, and the CLI sends one token on
//! every repeat of a call, so the service answers a repeat with the version the
//! first one made. `PutParameter` has no such token: a repeated create meets the
//! parameter the first one made and reads as another writer's, and a repeated
//! change lands a second time, past the recheck. So a write to Parameter Store
//! runs with `AWS_MAX_ATTEMPTS=1`, which the CLI documents as counting the
//! first attempt. A write whose answer is lost is then reported as failed, and
//! the next run reads what the store holds.
//!
//! # Every write is read back
//!
//! The version a write answers with is read again by that version, and one that
//! does not hold the value sent is [`Error::SecretStoreWriteUnverified`].
//!
//! # Old versions stay readable
//!
//! Secrets Manager keeps the version a write supersedes under the
//! `AWSPREVIOUS` label, and Parameter Store keeps a parameter's history. A
//! write deletes neither; after a rotation the old value stays readable to
//! anyone allowed to read those versions, until it ages out of the store.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use super::{Backend, Held, Location, StoreTarget, json, process};
use crate::error::{Error, Result};
use crate::secret::Secret;

/// The environment variable naming the AWS CLI.
pub const AWS_OVERRIDE: &str = "SAFIX_AWS";

/// The suffix of the companion secret or parameter.
pub const STATE_SUFFIX: &str = ".safix-sync-state";

/// The file the CLI reads the value from: this process's pipe.
const FROM_STDIN: &str = "file:///dev/stdin";

/// What Secrets Manager says of a secret that exists without a current version,
/// under the code it gives a name it does not hold.
const NO_CURRENT_VERSION: &str = "secret value for staging label";

/// What a read observed of one name.
#[derive(Clone)]
enum Observed {
    /// Nothing by that name.
    Absent,
    /// The current version, as the service names it.
    Current(String),
}

/// Which of the two services.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Service {
    SecretsManager,
    ParameterStore,
}

/// One service in one account and region.
pub struct Aws {
    kind: StoreTarget,
    service: Service,
    program: PathBuf,
    region: Option<String>,
    profile: Option<String>,
    endpoint: Option<String>,
    prefix: Option<String>,
    observed: RefCell<BTreeMap<String, Observed>>,
    /// The secrets a read found to exist with no current version.
    unvalued: RefCell<BTreeSet<String>>,
}

impl Aws {
    /// The service, with the credentials checked.
    ///
    /// # Errors
    ///
    /// [`Error::SecretStoreUnavailable`] when the CLI cannot be run,
    /// [`Error::SecretStoreSignedOut`] when it holds no credentials the
    /// service accepts, and [`Error::SecretStoreCommandFailed`] otherwise.
    pub(crate) fn open(kind: StoreTarget, location: &Location) -> Result<Self> {
        let service = match kind {
            StoreTarget::AwsParameterStore => Service::ParameterStore,
            _ => Service::SecretsManager,
        };
        let aws = Self {
            kind,
            service,
            program: super::program(AWS_OVERRIDE, "aws"),
            region: location.region.clone(),
            profile: location.profile.clone(),
            endpoint: location.endpoint.clone(),
            prefix: location.prefix.clone(),
            observed: RefCell::new(BTreeMap::new()),
            unvalued: RefCell::new(BTreeSet::new()),
        };
        let arguments = aws.arguments(&["sts", "get-caller-identity"]);
        let answer = aws.run(&arguments, None)?;
        if !answer.success {
            return Err(aws.failed("<the account>", &arguments, answer.stderr));
        }
        Ok(aws)
    }

    /// An invocation: the verb, then where, then `--output json`.
    fn arguments(&self, verb: &[&str]) -> Vec<String> {
        let mut arguments: Vec<String> = verb.iter().map(|word| (*word).to_owned()).collect();
        if let Some(region) = &self.region {
            arguments.extend([String::from("--region"), region.clone()]);
        }
        if let Some(profile) = &self.profile {
            arguments.extend([String::from("--profile"), profile.clone()]);
        }
        if let Some(endpoint) = &self.endpoint {
            arguments.extend([String::from("--endpoint-url"), endpoint.clone()]);
        }
        arguments.extend([String::from("--output"), String::from("json")]);
        arguments
    }

    fn run(&self, arguments: &[String], body: Option<&[u8]>) -> Result<process::Answer> {
        // No pager: the CLI would otherwise hand a long answer to one. UTF-8
        // mode: the CLI decodes a `file://` parameter and encodes its answer in
        // the locale's encoding otherwise. The locale as well, for a CLI whose
        // Python is started with `-I` and so reads no `PYTHON*` variable.
        let mut environment = vec![
            ("AWS_PAGER", ""),
            ("PYTHONUTF8", "1"),
            ("LC_ALL", "C.UTF-8"),
        ];
        if self.service == Service::ParameterStore && body.is_some() {
            environment.push(("AWS_MAX_ATTEMPTS", "1"));
        }
        process::run(
            self.kind.word(),
            AWS_OVERRIDE,
            &self.program,
            arguments,
            &environment,
            body,
        )
    }

    /// What the operator runs: the CLI's own suggestion, as `awscli2` 2.36.31
    /// prints it when it finds no credentials.
    fn remedy(&self) -> String {
        match &self.profile {
            Some(profile) => format!("aws login --profile {profile}"),
            None => String::from("aws login"),
        }
    }

    fn failed(&self, address: &str, arguments: &[String], output: String) -> Error {
        if signed_out(&output) {
            return Error::SecretStoreSignedOut {
                target: self.kind.word(),
                remedy: self.remedy(),
                output,
            };
        }
        Error::SecretStoreCommandFailed {
            target: self.kind.word(),
            address: address.to_owned(),
            arguments: arguments.join(" "),
            output,
        }
    }

    fn unreadable(&self, address: &str, reason: impl Into<String>) -> Error {
        Error::SecretStoreAnswerUnreadable {
            target: self.kind.word(),
            address: address.to_owned(),
            reason: reason.into(),
        }
    }

    fn moved(&self, address: &str) -> Error {
        Error::SecretStoreMoved {
            target: self.kind.word(),
            address: address.to_owned(),
        }
    }

    /// Refuse a value the CLI's `file://` reader would not carry exactly:
    /// bytes that are not UTF-8, and a carriage return it turns into a newline.
    fn carried_exactly(&self, name: &str, value: &Secret) -> Result<()> {
        if !value.is_utf8() {
            return Err(Error::SecretStoreValueNotText {
                target: self.kind.word(),
                address: name.to_owned(),
            });
        }
        if value.contains_byte(b'\r') {
            return Err(Error::SecretStoreValueAltered {
                target: self.kind.word(),
                address: name.to_owned(),
                channel: "the AWS CLI's file:// parameter, read in text mode with newline translation,",
                bytes: "a carriage return",
            });
        }
        Ok(())
    }

    /// The current version as the service names it now, or none where the
    /// name is gone.
    fn current(&self, name: &str) -> Result<Option<String>> {
        let (arguments, pointer, absent): (Vec<String>, &[&str], &str) = match self.service {
            Service::SecretsManager => (
                self.arguments(&["secretsmanager", "describe-secret", "--secret-id", name]),
                &[],
                "ResourceNotFoundException",
            ),
            Service::ParameterStore => (
                self.arguments(&["ssm", "get-parameter", "--name", name]),
                &["Parameter", "Version"],
                "ParameterNotFound",
            ),
        };
        let answer = self.run(&arguments, None)?;
        if !answer.success {
            if answer.stderr.contains(absent) {
                return Ok(None);
            }
            return Err(self.failed(name, &arguments, answer.stderr));
        }
        match self.service {
            Service::SecretsManager => current_version_id(&answer.stdout)
                .map(Some)
                .map_err(|reason| self.unreadable(name, reason)),
            Service::ParameterStore => match json::leaf(&answer.stdout, pointer) {
                Ok(json::Leaf::Number(version)) => Ok(Some(version.to_string())),
                Ok(_) => Err(self.unreadable(name, "the parameter's answer names no version")),
                Err(reason) => Err(self.unreadable(name, reason)),
            },
        }
    }

    /// What one version of a name holds, or none where the service has no such
    /// version or it holds no text.
    fn held_at(&self, name: &str, version: &str) -> Result<Option<Secret>> {
        let selected = format!("{name}:{version}");
        let (arguments, pointer): (Vec<String>, &[&str]) = match self.service {
            Service::SecretsManager => (
                self.arguments(&[
                    "secretsmanager",
                    "get-secret-value",
                    "--secret-id",
                    name,
                    "--version-id",
                    version,
                ]),
                &["SecretString"],
            ),
            Service::ParameterStore => (
                self.arguments(&[
                    "ssm",
                    "get-parameter",
                    "--name",
                    &selected,
                    "--with-decryption",
                ]),
                &["Parameter", "Value"],
            ),
        };
        let answer = self.run(&arguments, None)?;
        if !answer.success {
            if [
                "ResourceNotFoundException",
                "ParameterNotFound",
                "ParameterVersionNotFound",
            ]
            .iter()
            .any(|absent| answer.stderr.contains(absent))
            {
                return Ok(None);
            }
            return Err(self.failed(name, &arguments, answer.stderr));
        }
        json::text(&answer.stdout, pointer).map_err(|reason| self.unreadable(name, reason))
    }
}

impl Backend for Aws {
    fn vouch(&self, address: &str, _found: bool) -> Result<()> {
        if self.unvalued.borrow().contains(address) {
            return Err(self.unreadable(address, "the secret exists and has no current value"));
        }
        Ok(())
    }

    fn location(&self) -> String {
        let region = self
            .region
            .clone()
            .unwrap_or_else(|| String::from("the configured region"));
        let mut location = match self.service {
            Service::SecretsManager => format!("AWS Secrets Manager in {region}"),
            Service::ParameterStore => format!("AWS Parameter Store in {region}"),
        };
        if let Some(profile) = &self.profile {
            location = format!("{location}, profile {profile}");
        }
        location
    }

    fn read(&self, name: &str) -> Result<Option<Held>> {
        let (arguments, absent) = match self.service {
            Service::SecretsManager => (
                self.arguments(&["secretsmanager", "get-secret-value", "--secret-id", name]),
                "ResourceNotFoundException",
            ),
            Service::ParameterStore => (
                self.arguments(&["ssm", "get-parameter", "--name", name, "--with-decryption"]),
                "ParameterNotFound",
            ),
        };
        let answer = self.run(&arguments, None)?;
        if !answer.success {
            if answer.stderr.contains(absent) {
                self.observed
                    .borrow_mut()
                    .insert(name.to_owned(), Observed::Absent);
                if answer.stderr.contains(NO_CURRENT_VERSION) {
                    self.unvalued.borrow_mut().insert(name.to_owned());
                }
                return Ok(None);
            }
            return Err(self.failed(name, &arguments, answer.stderr));
        }
        let (value, version) = match self.service {
            Service::SecretsManager => {
                if !matches!(
                    json::leaf(&answer.stdout, &["SecretBinary"]),
                    Ok(json::Leaf::Missing | json::Leaf::Null)
                ) {
                    return Err(self.unreadable(
                        name,
                        "the secret holds a binary value, and safix syncs a secret string",
                    ));
                }
                // `--secret-id` also resolves a partial ARN, so a name ending
                // in what reads as a random suffix may answer with another
                // secret; evaluation refuses such names, and this refuses an
                // answer about any secret but the one named.
                if !matches!(
                    json::text(&answer.stdout, &["Name"]),
                    Ok(Some(answered)) if plain(&answered) == name
                ) {
                    return Err(Error::SecretStoreAddressAmbiguous {
                        target: self.kind.word(),
                        address: name.to_owned(),
                        matched: 2,
                    });
                }
                let value = json::text(&answer.stdout, &["SecretString"])
                    .map_err(|reason| self.unreadable(name, reason))?;
                let version = json::text(&answer.stdout, &["VersionId"])
                    .map_err(|reason| self.unreadable(name, reason))?
                    .ok_or_else(|| self.unreadable(name, "the answer names no version"))?;
                (value, plain(&version))
            }
            Service::ParameterStore => {
                let value = json::text(&answer.stdout, &["Parameter", "Value"])
                    .map_err(|reason| self.unreadable(name, reason))?;
                let version = match json::leaf(&answer.stdout, &["Parameter", "Version"]) {
                    Ok(json::Leaf::Number(version)) => version.to_string(),
                    Ok(_) => return Err(self.unreadable(name, "the answer names no version")),
                    Err(reason) => return Err(self.unreadable(name, reason)),
                };
                (value, version)
            }
        };
        self.observed
            .borrow_mut()
            .insert(name.to_owned(), Observed::Current(version));
        Ok(Some(Held { value }))
    }

    fn write(&mut self, name: &str, value: &Secret) -> Result<()> {
        self.carried_exactly(name, value)?;
        let observed = self.observed.borrow().get(name).cloned();
        let observed = if let Some(observed) = observed {
            observed
        } else {
            self.read(name)?;
            self.observed
                .borrow()
                .get(name)
                .cloned()
                .unwrap_or(Observed::Absent)
        };
        let (arguments, exists) = match (&observed, self.service) {
            (Observed::Absent, Service::SecretsManager) => (
                self.arguments(&[
                    "secretsmanager",
                    "create-secret",
                    "--name",
                    name,
                    "--secret-string",
                    FROM_STDIN,
                ]),
                "ResourceExistsException",
            ),
            (Observed::Absent, Service::ParameterStore) => (
                self.arguments(&[
                    "ssm",
                    "put-parameter",
                    "--name",
                    name,
                    "--type",
                    "SecureString",
                    "--value",
                    FROM_STDIN,
                ]),
                "ParameterAlreadyExists",
            ),
            (Observed::Current(seen), service) => {
                if self.current(name)?.as_deref() != Some(seen.as_str()) {
                    return Err(self.moved(name));
                }
                let arguments = match service {
                    Service::SecretsManager => self.arguments(&[
                        "secretsmanager",
                        "put-secret-value",
                        "--secret-id",
                        name,
                        "--secret-string",
                        FROM_STDIN,
                    ]),
                    Service::ParameterStore => self.arguments(&[
                        "ssm",
                        "put-parameter",
                        "--name",
                        name,
                        "--overwrite",
                        "--value",
                        FROM_STDIN,
                    ]),
                };
                (arguments, "")
            }
        };
        let mut body = zeroize::Zeroizing::new(Vec::new());
        value
            .write_to(&mut *body)
            .map_err(|cause| Error::SecretRead { cause })?;
        let answer = self.run(&arguments, Some(&body))?;
        if !answer.success {
            if !exists.is_empty() && answer.stderr.contains(exists) {
                return Err(self.moved(name));
            }
            return Err(self.failed(name, &arguments, answer.stderr));
        }
        // The service's answer to a write names the new version; record it so
        // the companion, or a later write in the same run, rechecks against it.
        let version = match self.service {
            Service::SecretsManager => json::text(&answer.stdout, &["VersionId"])
                .ok()
                .flatten()
                .map(|version| plain(&version)),
            Service::ParameterStore => match json::leaf(&answer.stdout, &["Version"]) {
                Ok(json::Leaf::Number(version)) => Some(version.to_string()),
                _ => None,
            },
        };
        let version =
            version.ok_or_else(|| self.unreadable(name, "the write's answer names no version"))?;
        self.observed
            .borrow_mut()
            .insert(name.to_owned(), Observed::Current(version.clone()));
        let held = self.held_at(name, &version)?;
        super::confirm(self.kind, name, value, held.as_ref())
    }

    fn companion(&self, name: &str) -> String {
        format!("{name}{STATE_SUFFIX}")
    }

    fn list(&self) -> Result<Vec<String>> {
        let Some(prefix) = &self.prefix else {
            return Ok(Vec::new());
        };
        let (arguments, items, member): (Vec<String>, &str, &str) = match self.service {
            Service::SecretsManager => (
                self.arguments(&[
                    "secretsmanager",
                    "list-secrets",
                    "--filters",
                    &format!("Key=name,Values={prefix}"),
                ]),
                "SecretList",
                "Name",
            ),
            Service::ParameterStore => (
                self.arguments(&[
                    "ssm",
                    "describe-parameters",
                    "--parameter-filters",
                    &format!("Key=Path,Option=Recursive,Values={prefix}"),
                ]),
                "Parameters",
                "Name",
            ),
        };
        let answer = self.run(&arguments, None)?;
        if !answer.success {
            return Err(self.failed(prefix, &arguments, answer.stderr));
        }
        let listing: serde_json::Map<String, serde_json::Value> =
            serde_json::from_slice(&answer.stdout)
                .map_err(|cause| self.unreadable(prefix, cause.to_string()))?;
        Ok(listing
            .get(items)
            .and_then(serde_json::Value::as_array)
            .map(|found| {
                found
                    .iter()
                    .filter_map(|item| item.get(member).and_then(serde_json::Value::as_str))
                    .filter(|name| name.starts_with(prefix.as_str()))
                    .map(str::to_owned)
                    .collect()
            })
            .unwrap_or_default())
    }

    fn is_companion(&self, listed: &str) -> bool {
        listed.ends_with(STATE_SUFFIX)
    }

    fn claimed(&self, name: &str) -> Vec<String> {
        vec![name.to_owned()]
    }
}

/// A version id read out of an answer, as an ordinary string: it names a
/// version and is not a value.
fn plain(version: &Secret) -> String {
    let mut bytes = zeroize::Zeroizing::new(Vec::new());
    if version.write_to(&mut *bytes).is_err() {
        return String::new();
    }
    String::from_utf8_lossy(&bytes).into_owned()
}

/// The version id `describe-secret` labels `AWSCURRENT`.
fn current_version_id(answer: &[u8]) -> std::result::Result<String, String> {
    let described: serde_json::Map<String, serde_json::Value> =
        serde_json::from_slice(answer).map_err(|cause| cause.to_string())?;
    described
        .get("VersionIdsToStages")
        .and_then(serde_json::Value::as_object)
        .and_then(|stages| {
            stages.iter().find_map(|(version, labels)| {
                labels
                    .as_array()
                    .is_some_and(|labels| {
                        labels
                            .iter()
                            .any(|label| label.as_str() == Some("AWSCURRENT"))
                    })
                    .then(|| version.clone())
            })
        })
        .ok_or_else(|| String::from("the secret has no version labelled AWSCURRENT"))
}

/// Whether the CLI's refusal says it holds no credentials the service
/// accepts.
fn signed_out(output: &str) -> bool {
    [
        "Unable to locate credentials",
        "ExpiredToken",
        "Token has expired",
        "The SSO session associated with this profile has expired",
        "Error loading SSO Token",
        "InvalidClientTokenId",
        "UnrecognizedClientException",
        "NoCredentials",
        "The security token included in the request is invalid",
    ]
    .iter()
    .any(|said| output.contains(said))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_current_version_is_the_one_labelled_current() {
        let answer = br#"{"Name":"app/db","VersionIdsToStages":{"old":["AWSPREVIOUS"],"new":["AWSCURRENT"]}}"#;
        assert_eq!(current_version_id(answer).unwrap(), "new");
        assert!(current_version_id(br#"{"VersionIdsToStages":{}}"#).is_err());
    }

    #[test]
    fn expired_and_missing_credentials_are_signed_out_and_a_denial_is_not() {
        assert!(signed_out(
            "Unable to locate credentials. You can configure credentials by running \"aws configure\"."
        ));
        assert!(signed_out(
            "An error occurred (ExpiredToken) when calling the GetCallerIdentity operation"
        ));
        assert!(!signed_out(
            "An error occurred (AccessDeniedException) when calling the GetSecretValue operation"
        ));
    }
}
