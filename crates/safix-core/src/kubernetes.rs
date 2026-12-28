//! One key of a Kubernetes Secret, through `kubectl`.
//!
//! Four invocations and no others, each naming the declared context, and all
//! but the first the mapping's namespace. Held with kubectl 1.37.2 against
//! an API double by `crates/safix/tests/kubernetes_cli.rs`:
//!
//! - `kubectl get --raw=/version`, once, so a context that is not there or a
//!   server that does not answer refuses the run before any Secret is read;
//! - `kubectl get secret <name> -o json --ignore-not-found`, which prints
//!   nothing and exits 0 for an absent Secret. It prints every key's value, so
//!   the buffer is wiped and one key is taken from it;
//! - `kubectl create --validate=false -f -`, a manifest holding the one key on
//!   standard input, where the Secret is absent. The schema check it skips is
//!   the client's; the server checks what it is sent;
//! - `kubectl patch secret <name> --type=merge --patch-file=/dev/stdin`, a merge
//!   patch naming the one key and the `metadata.resourceVersion` this run read
//!   on standard input, where the Secret is there. A merge patch leaves every
//!   key it does not name, so the Secret's other keys, labels and type stay, and
//!   the server answers `Conflict` rather than apply one whose version is no
//!   longer the Secret's.
//!
//! A value never travels an argument vector: `--from-literal` and `--patch` are
//! never used, and `delete`, `replace` and `apply` are never run.
//!
//! # Which cluster
//!
//! The context is declared and has no default. `kubectl`'s own default is
//! whatever context the operator's last command left current, and a secret
//! written to the wrong cluster cannot be taken back.
//!
//! # The two-way memory
//!
//! In a Secret of its own beside the mapped one, `<name>.safix-sync-state`,
//! under the same key. Not a key of the mapped Secret, which every pod mounting
//! it whole would see, and not an annotation, which `kubectl describe` prints.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::{Command, Output};

use serde::Deserialize;
use zeroize::Zeroizing;

use crate::ciphertext::{self, Selected};
use crate::endpoint::{Capabilities, Channel, Endpoint, Existing, Reading, Record, ResolvedFields};
use crate::enroll::custody::named;
use crate::error::{Error, Result};
use crate::secret::Secret;
use crate::target_report::{
    StoreDeclared, StoreEndpoint, StoreMapping, StoreTarget, bytes_of, said, same,
};

/// The variable naming the `kubectl` to run.
pub const KUBECTL_OVERRIDE: &str = "SAFIX_KUBECTL";

/// What follows a Secret's name in the name of the one remembering its two-way
/// agreements. `modules/flake/safix/kubernetes.nix` refuses a declaration naming
/// one.
pub const STATE_SUFFIX: &str = ".safix-sync-state";

const TARGET: &str = StoreTarget::Kubernetes.word();

/// The target's settings, as `flake.safix.kubernetes` declares them.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings {
    /// The kubeconfig context every invocation names.
    context: Option<String>,
}

/// One mapping's store half.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(deny_unknown_fields)]
struct Side {
    namespace: String,
    secret: String,
    key: String,
}

impl Side {
    fn address(&self) -> String {
        format!("{}/{}#{}", self.namespace, self.secret, self.key)
    }

    fn companion(&self) -> Self {
        Self {
            secret: format!("{}{STATE_SUFFIX}", self.secret),
            ..self.clone()
        }
    }
}

/// The declared cluster, for the length of one run.
pub struct Kubernetes {
    program: PathBuf,
    context: String,
    sides: BTreeMap<String, Side>,
    addresses: BTreeMap<String, Side>,
    /// What this run's own read found under each declared key, by address.
    judged: RefCell<BTreeMap<String, Option<Secret>>>,
    /// Each Secret's data as JSON, by namespace and name, or none for an absent
    /// one, so one run asks for a Secret once however many mappings name it.
    held: RefCell<BTreeMap<(String, String), Option<Secret>>>,
}

impl Kubernetes {
    /// The declared cluster, checked to answer.
    ///
    /// # Errors
    ///
    /// [`Error::StoreDeclarationUnreadable`] for a declaration the projection
    /// does not carry in this shape or one with no context,
    /// [`Error::StoreToolUnavailable`] when `kubectl` cannot be run and
    /// [`Error::StoreUnusable`] when the cluster does not answer.
    pub fn open(declared: &StoreDeclared) -> Result<Self> {
        let settings: Settings = declared.settings(StoreTarget::Kubernetes)?;
        let Some(context) = settings.context else {
            return Err(Error::StoreDeclarationUnreadable {
                option: StoreTarget::Kubernetes.option(),
                mapping: None,
                cause: String::from("no context is declared, and safix never uses the current one"),
            });
        };
        let mut sides = BTreeMap::new();
        let mut addresses = BTreeMap::new();
        for mapping in &declared.mappings {
            let side: Side = mapping.side(StoreTarget::Kubernetes)?;
            addresses.insert(side.address(), side.clone());
            sides.insert(mapping.id.clone(), side);
        }
        let cluster = Self {
            program: named(KUBECTL_OVERRIDE, "kubectl"),
            context,
            sides,
            addresses,
            judged: RefCell::new(BTreeMap::new()),
            held: RefCell::new(BTreeMap::new()),
        };
        let finished = cluster.run(None, &["get", "--raw=/version"], None)?;
        if finished.status.success() {
            return Ok(cluster);
        }
        Err(Error::StoreUnusable {
            target: TARGET,
            place: cluster.location(),
            reason: format!("the cluster did not answer ({})", said(&finished)),
            remedy: format!(
                "Check that kubectl --context {} get --raw=/version answers, and sign in the way \
                 your cluster asks. safix uses the session kubectl has and never opens one.",
                cluster.context
            ),
        })
    }

    fn declared(&self, address: &str) -> Result<&Side> {
        self.addresses
            .get(address)
            .ok_or_else(|| Error::StoreDeclarationUnreadable {
                option: StoreTarget::Kubernetes.option(),
                mapping: None,
                cause: format!("no mapping declares {address}"),
            })
    }

    /// One invocation, with `body` on its standard input.
    fn run(
        &self,
        namespace: Option<&str>,
        arguments: &[&str],
        body: Option<&[u8]>,
    ) -> Result<Output> {
        let mut command = Command::new(&self.program);
        command.arg("--context").arg(&self.context);
        if let Some(namespace) = namespace {
            command.arg("--namespace").arg(namespace);
        }
        command.args(arguments);
        crate::target_report::run(TARGET, KUBECTL_OVERRIDE, &mut command, body)
    }

    fn failure(&self, address: &str, arguments: &[&str], finished: &Output) -> Error {
        Error::StoreToolFailed {
            target: TARGET,
            address: address.to_owned(),
            command: format!("kubectl --context {} {}", self.context, arguments.join(" ")),
            output: said(finished),
        }
    }

    /// What `look` finds in one Secret's JSON, or none where it is absent.
    fn with_secret<T>(
        &self,
        side: &Side,
        look: impl Fn(&[u8]) -> Result<Option<T>>,
    ) -> Result<Option<T>> {
        let name = (side.namespace.clone(), side.secret.clone());
        if !self.held.borrow().contains_key(&name) {
            let arguments = [
                "get",
                "secret",
                side.secret.as_str(),
                "--output=json",
                "--ignore-not-found",
            ];
            let mut finished = self.run(Some(&side.namespace), &arguments, None)?;
            let shown = Zeroizing::new(std::mem::take(&mut finished.stdout));
            if !finished.status.success() {
                return Err(Error::StoreUnusable {
                    target: TARGET,
                    place: side.address(),
                    reason: format!("the Secret could not be read ({})", said(&finished)),
                    remedy: format!(
                        "Check that you may read it: kubectl --context {} --namespace {} auth \
                         can-i get secret/{}.",
                        self.context, side.namespace, side.secret
                    ),
                });
            }
            let held = if shown.trim_ascii().is_empty() {
                None
            } else {
                Some(Secret::read_from(&mut shown.as_slice())?)
            };
            self.held.borrow_mut().insert(name.clone(), held);
        }
        let held = self.held.borrow();
        let Some(Some(document)) = held.get(&name) else {
            return Ok(None);
        };
        look(&bytes_of(document)?)
    }

    /// The value one key holds.
    fn value(&self, side: &Side) -> Result<Option<Secret>> {
        self.with_secret(side, |document| {
            let key = [String::from("data"), side.key.clone()];
            let unreadable = || Error::StoreUnusable {
                target: TARGET,
                place: side.address(),
                reason: String::from("kubectl did not answer with a Secret's data"),
                remedy: String::from("Check which kubectl safix runs; SAFIX_KUBECTL names one."),
            };
            match ciphertext::select(document, &key) {
                Selected::Absent => Ok(None),
                Selected::NotOneValue => Err(unreadable()),
                Selected::Value(encoded) => {
                    let text = bytes_of(&encoded)?;
                    let decoded = std::str::from_utf8(&text)
                        .ok()
                        .and_then(crate::base64::decode)
                        .map(Zeroizing::new)
                        .ok_or_else(unreadable)?;
                    Secret::read_from(&mut decoded.as_slice()).map(Some)
                }
            }
        })
    }

    /// The version of the Secret this run last read, or none where it is
    /// absent.
    fn version(&self, side: &Side) -> Result<Option<Secret>> {
        self.with_secret(side, |document| {
            let path = [String::from("metadata"), String::from("resourceVersion")];
            match ciphertext::select(document, &path) {
                Selected::Value(version) if !version.is_empty() => Ok(Some(version)),
                _ => Err(Error::StoreUnusable {
                    target: TARGET,
                    place: side.address(),
                    reason: String::from(
                        "the Secret came without a resourceVersion, so a change cannot be made \
                         conditional on it",
                    ),
                    remedy: String::from(
                        "Check which kubectl safix runs; SAFIX_KUBECTL names one.",
                    ),
                }),
            }
        })
    }

    /// Write one key on top of what this run read, and read it back.
    fn put(&self, side: &Side, value: &Secret) -> Result<()> {
        let address = side.address();
        let immutable = self.with_secret(side, |document| {
            Ok(Some(matches!(
                ciphertext::select(document, &[String::from("immutable")]),
                Selected::Value(flag) if flag.equals(&Secret::read_from(&mut b"true".as_slice())?)
            )))
        })?;
        if immutable == Some(true) {
            return Err(Error::StoreWriteRefused {
                target: TARGET,
                address,
                reason: String::from("the Secret is marked immutable, so no key of it can change"),
                remedy: String::from(
                    "Kubernetes replaces such a Secret by a new one under a new name. Name the \
                     new one in the mapping; safix creates it.",
                ),
            });
        }
        let moved = |reason: &str| Error::StoreMoved {
            target: TARGET,
            address: side.address(),
            reason: reason.to_owned(),
        };
        let now = self.value(side)?;
        if self
            .judged
            .borrow()
            .get(&address)
            .is_some_and(|judged| !same(judged.as_ref(), now.as_ref()))
        {
            return Err(moved("the key changed after this run read it"));
        }
        let version = self.version(side)?;
        let body = manifest(side, value, version.as_ref())?;
        let arguments: Vec<&str> = if immutable.is_none() {
            vec![
                "create",
                "--validate=false",
                "--filename=-",
                "--output=name",
            ]
        } else {
            vec![
                "patch",
                "secret",
                side.secret.as_str(),
                "--type=merge",
                "--patch-file=/dev/stdin",
                "--output=name",
            ]
        };
        let finished = self.run(Some(&side.namespace), &arguments, Some(&body))?;
        self.held
            .borrow_mut()
            .remove(&(side.namespace.clone(), side.secret.clone()));
        if !finished.status.success() {
            let said = String::from_utf8_lossy(&finished.stderr);
            let refused = |reason: &str| said.contains(&format!("Error from server ({reason})"));
            return Err(if version.is_none() && refused("AlreadyExists") {
                moved(
                    "the Secret was not there when this run read it, and another writer has \
                     created it since",
                )
            } else if version.is_some() && refused("Conflict") {
                moved(
                    "another writer changed the Secret after this run read it, and the server \
                     refused safix's change",
                )
            } else if version.is_some() && refused("NotFound") {
                moved("the Secret was removed after this run read it")
            } else {
                self.failure(&address, &arguments, &finished)
            });
        }
        if self.value(side)?.is_some_and(|held| held.equals(value)) {
            Ok(())
        } else {
            Err(Error::StoreWriteNotHeld {
                target: TARGET,
                address,
            })
        }
    }
}

/// The JSON one write sends: a merge patch naming one key and the version of the
/// Secret it is made on top of, or, without one, the whole of a new Secret
/// holding the key.
fn manifest(side: &Side, value: &Secret, version: Option<&Secret>) -> Result<Zeroizing<Vec<u8>>> {
    let encoded = Zeroizing::new(crate::base64::encode(&bytes_of(value)?));
    let quoted = |text: &str| serde_json::Value::from(text).to_string();
    let mut body = Zeroizing::new(Vec::with_capacity(
        encoded
            .len()
            .saturating_add(side.key.len())
            .saturating_add(512),
    ));
    body.push(b'{');
    if let Some(version) = version {
        body.extend_from_slice(br#""metadata":{"resourceVersion":"#);
        version
            .write_json_to(&mut *body)
            .map_err(|cause| Error::SecretRead { cause })?;
        body.extend_from_slice(b"},");
    } else {
        body.extend_from_slice(
            format!(
                r#""apiVersion":"v1","kind":"Secret","type":"Opaque","metadata":{{"name":{},"namespace":{}}},"#,
                quoted(&side.secret),
                quoted(&side.namespace),
            )
            .as_bytes(),
        );
    }
    body.extend_from_slice(format!(r#""data":{{{}:""#, quoted(&side.key)).as_bytes());
    body.extend_from_slice(encoded.as_bytes());
    body.extend_from_slice(br#""}}"#);
    Ok(body)
}

impl Endpoint for Kubernetes {
    fn target(&self) -> &'static str {
        TARGET
    }

    /// No field: a key of a Secret is a name and bytes.
    fn capabilities(&self) -> Capabilities {
        Capabilities {
            username: Channel::Unsupported,
            url: Channel::Unsupported,
            notes: Channel::Unsupported,
            tags: Channel::Unsupported,
            multiline: true,
        }
    }

    fn read(&self, address: &str, _declared: &ResolvedFields) -> Result<Option<Reading>> {
        let value = self.value(self.declared(address)?)?;
        self.judged
            .borrow_mut()
            .insert(address.to_owned(), value.as_ref().map(Secret::duplicate));
        Ok(value.map(|value| Reading {
            record: Record {
                value: if value.is_empty() { None } else { Some(value) },
                fields: ResolvedFields::default(),
            },
            memory: None,
        }))
    }

    fn recall(&self, address: &str) -> Option<Secret> {
        let companion = self.declared(address).ok()?.companion();
        self.value(&companion).ok()?
    }

    fn write(
        &mut self,
        address: &str,
        record: &Record,
        _existing: Existing,
        memory: Option<&Secret>,
    ) -> Result<()> {
        let Some(value) = &record.value else {
            return Err(Error::NoValueRead);
        };
        self.put(self.declared(address)?, value)?;
        match memory {
            Some(memory) => self.remember(address, memory, ResolvedFields::default()),
            None => Ok(()),
        }
    }

    fn remember(
        &mut self,
        address: &str,
        memory: &Secret,
        _declared: ResolvedFields,
    ) -> Result<()> {
        self.put(&self.declared(address)?.companion(), memory)
    }

    /// Nothing: every other Secret in a namespace is somebody else's.
    fn list(&self) -> Result<Vec<String>> {
        Ok(Vec::new())
    }

    fn absent(
        &self,
        mapping: &str,
        address: &str,
        mode: &'static str,
        existing: Existing,
    ) -> Error {
        crate::target_report::absent(TARGET, mapping, address, mode, existing)
    }

    fn refuses(&self, error: &Error) -> bool {
        crate::target_report::refuses(error)
    }

    fn failed(&self, address: &str, output: String) -> Error {
        crate::target_report::failed(TARGET, address, output)
    }
}

impl StoreEndpoint for Kubernetes {
    fn address_of(&self, mapping: &StoreMapping) -> String {
        self.sides
            .get(&mapping.id)
            .map(Side::address)
            .unwrap_or_default()
    }

    fn location(&self) -> String {
        format!("the {} cluster", self.context)
    }
}
