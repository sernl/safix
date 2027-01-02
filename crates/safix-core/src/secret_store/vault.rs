//! `OpenBao` and `HashiCorp` Vault, through their KV version 2 engine.
//!
//! One backend for two kinds: `OpenBao` is a fork of Vault that kept the KV
//! version 2 engine and its client's `kv` commands, so the two differ here in
//! the program run and the word the operator types, and in nothing a write or
//! a read does. Six invocations and no others:
//!
//! - preflight: `<client> token lookup -format=json`, which answers only for an
//!   authenticated client.
//! - read: `<client> kv get -format=json -mount=<mount> <path>`.
//! - create: `<client> kv put -format=json -cas=0 -mount=<mount> <path> <key>=-`,
//!   the value on standard input.
//! - change: `<client> kv patch -format=json -cas=<version> -mount=<mount>
//!   <path> <key>=-`, the value on standard input, merged into the secret's
//!   other keys by the server; or, where the secret's newest version was
//!   deleted and so holds no data to merge into, `kv put` with the same
//!   check-and-set version.
//! - read back: `<client> kv get -format=json -version=<version>
//!   -mount=<mount> <path>`, for the version the write answered with.
//! - list: `<client> kv list -format=json -mount=<mount> <prefix>`, recursively,
//!   only where a prefix is declared.
//!
//! `kv delete`, `kv destroy`, `kv metadata delete` and `kv rollback` are never
//! run.
//!
//! # The value channel, from the clients' own documentation
//!
//! `<key>=-` makes the client read that key's value from standard input: the
//! `kv put` and `kv patch` pages of both projects document it
//! (<https://openbao.org/docs/commands/kv/put/> and
//! <https://developer.hashicorp.com/vault/docs/commands/kv/patch> for Vault 2.x,
//! fetched 2026-12-24). The key's name is in the argument vector and the value
//! is not. Measured against `bao` 2.7.2: the bytes are stored as given, a
//! trailing newline included.
//!
//! # Check-and-set, so a write never lands on a change it did not see
//!
//! Every write carries the version the run's own read observed, and the
//! server refuses it if the secret moved since: `-cas=0` for a secret that did
//! not exist, the observed version otherwise. A refusal there is
//! [`Error::SecretStoreMoved`]. After its own write the backend records the
//! version the server answered with, so a second mapping onto another key of
//! the same secret writes on top of the first rather than being refused by it.
//!
//! `kv patch` sends only the mapping's key: the server merges it into the
//! secret's other keys, so a mapping never removes a key it does not name and
//! never holds the others' values. It needs the `patch` capability on the
//! secret's data path, which the documented `-method=rw` fallback would avoid
//! only by reading and rewriting every key; that fallback ignores `-cas`, so it
//! is not used.
//!
//! # Every write is read back
//!
//! The version a write answers with is read again by its number, and a version
//! that does not hold the value sent is [`Error::SecretStoreWriteUnverified`].
//! Reading by number keeps another writer's later version out of the
//! comparison. Check-and-set says which version a write landed on, and not
//! what that version holds.
//!
//! # Old versions stay readable
//!
//! KV version 2 keeps each version a write supersedes, up to the engine's
//! `max_versions`. That is not a delete, and safix does not trim it: after a
//! rotation the old value is still readable by anyone allowed to read old
//! versions, until the operator destroys those versions with `kv destroy`.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::path::PathBuf;

use super::{Backend, Held, Location, StoreTarget, json, process};
use crate::error::{Error, Result};
use crate::secret::Secret;

/// The key a mapping names when it names none.
pub const DEFAULT_KEY: &str = "value";

/// The suffix the companion secret of a two-way mapping is named with.
///
/// The same string `modules/flake/safix/secret-stores.nix` reserves.
pub const STATE_SUFFIX: &str = ".safix-sync-state";

/// The environment variable naming `OpenBao`'s client.
pub const OPENBAO_OVERRIDE: &str = "SAFIX_OPENBAO";

/// The environment variable naming `HashiCorp` Vault's client.
pub const HASHICORP_VAULT_OVERRIDE: &str = "SAFIX_HASHICORP_VAULT";

/// How an address spells a path and a key.
#[must_use]
pub fn address(path: &str, key: &str) -> String {
    format!("{path}#{key}")
}

/// The path and key of an address; an address without a key names the
/// default one.
fn parts(address: &str) -> (&str, &str) {
    address.rsplit_once('#').unwrap_or((address, DEFAULT_KEY))
}

/// How many ways an address splits into a path and a key: one, unless a `#`
/// sits in the path or the key as well as between them.
fn readings(address: &str) -> usize {
    address.matches('#').count().max(1)
}

/// What a read observed of a secret's newest version.
#[derive(Clone, Copy)]
enum Observed {
    /// No secret at the path.
    Absent,
    /// A secret whose newest version holds data, to merge into.
    Live(u64),
    /// A secret whose newest version was deleted or destroyed.
    Emptied(u64),
}

/// One KV version 2 mount, through one client.
pub struct Kv {
    budget: crate::store_process::Budget,
    kind: StoreTarget,
    program: PathBuf,
    variable: &'static str,
    address: Option<String>,
    namespace: Option<String>,
    mount: String,
    prefix: Option<String>,
    observed: RefCell<BTreeMap<String, Observed>>,
}

impl Kv {
    /// The mount, with the client checked to be authenticated.
    ///
    /// # Errors
    ///
    /// [`Error::SecretStoreUnavailable`] when the client cannot be run,
    /// [`Error::SecretStoreSignedOut`] when it holds no token the server
    /// accepts, and [`Error::SecretStoreCommandFailed`] for any other refusal.
    pub(crate) fn open(kind: StoreTarget, location: &Location) -> Result<Self> {
        let verification =
            if kind == StoreTarget::OpenBao && std::env::var_os("BAO_SKIP_VERIFY").is_some() {
                ("BAO_SKIP_VERIFY", "BAO_CACERT")
            } else {
                ("VAULT_SKIP_VERIFY", "VAULT_CACERT")
            };
        let (skip, ca) = verification;
        if let Some(setting) = std::env::var_os(skip)
            && !matches!(
                setting.to_str(),
                Some("" | "0" | "f" | "F" | "false" | "False" | "FALSE")
            )
        {
            return Err(Error::StoreUnusable {
                target: kind.word(),
                place: String::from("the TLS configuration"),
                reason: format!("{skip} must not disable certificate verification"),
                remedy: format!("Unset {skip} and set {ca} to the certificate authority file."),
            });
        }
        let (variable, default) = match kind {
            StoreTarget::OpenBao => (OPENBAO_OVERRIDE, "bao"),
            _ => (HASHICORP_VAULT_OVERRIDE, "vault"),
        };
        let kv = Self {
            budget: crate::store_process::Budget::new(kind.word()),
            kind,
            program: super::program(variable, default),
            variable,
            address: location.address.clone(),
            namespace: location.namespace.clone(),
            mount: location
                .mount
                .clone()
                .unwrap_or_else(|| String::from("secret")),
            prefix: location.prefix.clone(),
            observed: RefCell::new(BTreeMap::new()),
        };
        kv.preflight()?;
        Ok(kv)
    }

    fn client(&self) -> &'static str {
        match self.kind {
            StoreTarget::OpenBao => "bao",
            _ => "vault",
        }
    }

    /// The flags every invocation carries: where the server is, never who is
    /// asking.
    fn connection(&self) -> Vec<String> {
        let mut flags = vec![String::from("-format=json")];
        if let Some(address) = &self.address {
            flags.push(format!("-address={address}"));
        }
        if let Some(namespace) = &self.namespace {
            flags.push(format!("-namespace={namespace}"));
        }
        flags
    }

    fn kv(&self, verb: &str, extra: &[String], path: &str) -> Vec<String> {
        let mut arguments = vec![String::from("kv"), verb.to_owned()];
        arguments.extend(self.connection());
        arguments.extend(extra.iter().cloned());
        arguments.push(format!("-mount={}", self.mount));
        arguments.push(path.to_owned());
        arguments
    }

    fn run(&self, arguments: &[String], body: Option<&[u8]>) -> Result<process::Answer> {
        let mut command = std::process::Command::new(&self.program);
        command.args(arguments);
        let reply = self
            .budget
            .run(&mut command, body.as_slice())
            .map_err(|cause| {
                self.budget.failure(cause, body.is_some(), |cause| {
                    Error::SecretStoreUnavailable {
                        target: self.kind.word(),
                        program: self.program.display().to_string(),
                        variable: self.variable,
                        cause,
                    }
                })
            })?;
        Ok(process::Answer {
            success: reply.status.success(),
            stdout: reply.stdout,
            stderr: String::from_utf8_lossy(&reply.stderr).trim_end().to_owned(),
        })
    }

    fn preflight(&self) -> Result<()> {
        let mut arguments = vec![String::from("token"), String::from("lookup")];
        arguments.extend(self.connection());
        let answer = self.run(&arguments, None)?;
        if answer.success {
            return Ok(());
        }
        if sealed(&answer.stderr) {
            return Err(self.sealed(answer.stderr));
        }
        if signed_out(&answer.stderr) {
            return Err(Error::SecretStoreSignedOut {
                target: self.kind.word(),
                remedy: self.login(),
                output: answer.stderr,
            });
        }
        Err(Error::SecretStoreCommandFailed {
            target: self.kind.word(),
            address: self.location(),
            arguments: arguments.join(" "),
            output: answer.stderr,
        })
    }

    fn login(&self) -> String {
        match &self.address {
            Some(address) => format!("{} login -address={address}", self.client()),
            None => format!("{} login", self.client()),
        }
    }

    fn failed(&self, address: &str, arguments: &[String], output: String) -> Error {
        if sealed(&output) {
            return self.sealed(output);
        }
        if signed_out(&output) && !output.contains("permission denied") {
            return Error::SecretStoreSignedOut {
                target: self.kind.word(),
                remedy: self.login(),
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

    /// The path and key of an address that names exactly one of each.
    fn split<'a>(&self, address: &'a str) -> Result<(&'a str, &'a str)> {
        match readings(address) {
            1 => Ok(parts(address)),
            matched => Err(Error::SecretStoreAddressAmbiguous {
                target: self.kind.word(),
                address: address.to_owned(),
                matched,
            }),
        }
    }

    fn sealed(&self, output: String) -> Error {
        let remedy = match &self.address {
            Some(address) => format!("{} operator unseal -address={address}", self.client()),
            None => format!("{} operator unseal", self.client()),
        };
        Error::SecretStoreSealed {
            target: self.kind.word(),
            remedy,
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

    /// Record the version a write's answer names, and return it.
    fn settle(&self, address: &str, path: &str, answer: &[u8]) -> Result<u64> {
        match json::leaf(answer, &["data", "version"]) {
            Ok(json::Leaf::Number(version)) => {
                self.observed
                    .borrow_mut()
                    .insert(path.to_owned(), Observed::Live(version));
                Ok(version)
            }
            Ok(_) => Err(self.unreadable(address, "the write's answer names no version")),
            Err(reason) => Err(self.unreadable(address, reason)),
        }
    }

    /// What one version of a secret holds under `key`, or none where the
    /// server has no such version or it holds no such key.
    fn held_at(
        &self,
        address: &str,
        path: &str,
        key: &str,
        version: u64,
    ) -> Result<Option<Secret>> {
        let arguments = self.kv("get", &[format!("-version={version}")], path);
        let answer = self.run(&arguments, None)?;
        if !answer.success {
            if answer.stderr.contains("No value found at") {
                return Ok(None);
            }
            return Err(self.failed(address, &arguments, answer.stderr));
        }
        json::text(&answer.stdout, &["data", "data", key])
            .map_err(|reason| self.unreadable(address, reason))
    }

    fn list_under(&self, prefix: &str, found: &mut Vec<String>) -> Result<()> {
        let arguments = self.kv("list", &[], prefix);
        let answer = self.run(&arguments, None)?;
        if !answer.success {
            // An empty prefix answers with an empty object and a non-zero exit,
            // measured against `bao` 2.7.2.
            if answer.stdout.trim_ascii() == b"{}" {
                return Ok(());
            }
            return Err(self.failed(prefix, &arguments, answer.stderr));
        }
        let names: Vec<String> = serde_json::from_slice(&answer.stdout)
            .map_err(|cause| self.unreadable(prefix, cause.to_string()))?;
        for name in names {
            let full = format!("{prefix}{name}");
            if full.ends_with('/') {
                self.list_under(&full, found)?;
            } else {
                found.push(full);
            }
        }
        Ok(())
    }
}

impl Backend for Kv {
    fn location(&self) -> String {
        let server = self
            .address
            .clone()
            .unwrap_or_else(|| format!("the server {} is configured for", self.client()));
        match &self.namespace {
            Some(namespace) => format!("{server}, namespace {namespace}, mount {}", self.mount),
            None => format!("{server}, mount {}", self.mount),
        }
    }

    fn read(&self, address: &str) -> Result<Option<Held>> {
        let (path, key) = self.split(address)?;
        let arguments = self.kv("get", &[], path);
        let answer = self.run(&arguments, None)?;
        if !answer.success {
            if answer.stderr.contains("No value found at") {
                self.observed
                    .borrow_mut()
                    .insert(path.to_owned(), Observed::Absent);
                return Ok(None);
            }
            return Err(self.failed(address, &arguments, answer.stderr));
        }
        let version = match json::leaf(&answer.stdout, &["data", "metadata", "version"]) {
            Ok(json::Leaf::Number(version)) => version,
            Ok(_) => {
                return Err(self.unreadable(
                    address,
                    format!(
                        "the mount {} answered without a version, which is how a KV version 1 \
                         engine answers; safix syncs with KV version 2 only",
                        self.mount
                    ),
                ));
            }
            Err(reason) => return Err(self.unreadable(address, reason)),
        };
        let data = json::leaf(&answer.stdout, &["data", "data"])
            .map_err(|reason| self.unreadable(address, reason))?;
        if matches!(data, json::Leaf::Null) {
            self.observed
                .borrow_mut()
                .insert(path.to_owned(), Observed::Emptied(version));
            return Ok(Some(Held { value: None }));
        }
        let value = json::text(&answer.stdout, &["data", "data", key])
            .map_err(|reason| self.unreadable(address, reason))?;
        self.observed
            .borrow_mut()
            .insert(path.to_owned(), Observed::Live(version));
        Ok(Some(Held { value }))
    }

    fn write(&mut self, address: &str, value: &Secret) -> Result<()> {
        if !value.is_utf8() {
            return Err(Error::SecretStoreValueNotText {
                target: self.kind.word(),
                address: address.to_owned(),
            });
        }
        let (path, key) = self.split(address)?;
        let observed = self.observed.borrow().get(path).copied();
        let observed = if let Some(observed) = observed {
            observed
        } else {
            self.read(address)?;
            self.observed
                .borrow()
                .get(path)
                .copied()
                .unwrap_or(Observed::Absent)
        };
        let (verb, version) = match observed {
            Observed::Absent => ("put", 0),
            Observed::Live(version) => ("patch", version),
            Observed::Emptied(version) => ("put", version),
        };
        let mut arguments = self.kv(verb, &[format!("-cas={version}")], path);
        arguments.push(format!("{key}=-"));
        let mut body = zeroize::Zeroizing::new(Vec::new());
        value
            .write_to(&mut *body)
            .map_err(|cause| Error::SecretRead { cause })?;
        let answer = self.run(&arguments, Some(&body))?;
        if !answer.success {
            if answer
                .stderr
                .contains("check-and-set parameter did not match")
            {
                return Err(Error::SecretStoreMoved {
                    target: self.kind.word(),
                    address: address.to_owned(),
                });
            }
            return Err(self.failed(address, &arguments, answer.stderr));
        }
        let version = self.settle(address, path, &answer.stdout)?;
        let held = self.held_at(address, path, key, version)?;
        super::confirm(self.kind, address, value, held.as_ref())
    }

    fn companion(&self, address: &str) -> String {
        let (path, key) = parts(address);
        self::address(&format!("{path}{STATE_SUFFIX}"), key)
    }

    fn list(&self) -> Result<Vec<String>> {
        let Some(prefix) = &self.prefix else {
            return Ok(Vec::new());
        };
        let mut prefix = prefix.clone();
        if !prefix.ends_with('/') {
            prefix.push('/');
        }
        let mut found = Vec::new();
        self.list_under(&prefix, &mut found)?;
        Ok(found)
    }

    fn is_companion(&self, listed: &str) -> bool {
        listed.ends_with(STATE_SUFFIX)
    }

    fn claimed(&self, address: &str) -> Vec<String> {
        vec![parts(address).0.to_owned()]
    }
}

/// Whether a client's refusal says the server is sealed: `bao` and `vault`
/// relay the server's 503 with its error, which names the seal.
fn sealed(output: &str) -> bool {
    output.contains("Code: 503") && output.contains("sealed")
}

/// Whether a client's refusal says it holds no token the server accepts.
///
/// A forbidden path on an accepted token is also `permission denied`, which
/// is why a read's refusal is a signed-out one only when the preflight never
/// passed; [`Kv::failed`] keeps the two apart after it has.
fn signed_out(output: &str) -> bool {
    output.contains("permission denied")
        || output.contains("missing client token")
        || output.contains("invalid token")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_address_spells_its_key_and_the_companion_keeps_it() {
        assert_eq!(address("app/db", "password"), "app/db#password");
        assert_eq!(parts("app/db#password"), ("app/db", "password"));
        assert_eq!(parts("app/db"), ("app/db", DEFAULT_KEY));
    }

    #[test]
    fn an_address_with_a_second_separator_reads_two_ways() {
        assert_eq!(readings("app/db#password"), 1);
        assert_eq!(readings("app/db"), 1);
        assert_eq!(readings("app#db#password"), 2);
    }
}
