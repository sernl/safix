//! One declaration file, read field by field off the parsed tree.
//!
//! The walk is by hand rather than through a deserializer for one reason: every
//! refusal here names a table and a key and never repeats a value, and a
//! deserializer's type error repeats whatever it was handed. A `default` is a
//! value somebody chose to commit, which is not the same as one they chose to
//! see printed in a terminal or a CI log.

use std::collections::{BTreeMap, BTreeSet};

use toml_edit::{Document, Item, TableLike};

use super::names;
use crate::access::Level;
use crate::key_format::{KeyEncoding, KeyType};
use crate::model::{OptionValue, PromptKind, TypedKind};
use crate::{Error, Result};

/// The vocabulary revision this reader accepts in `[project] revision`.
pub(crate) const REVISION: &str = "1.0";

/// Which resolver serves a declaration file found by the walk.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Resolver {
    /// The resolver in this crate, which needs no nix.
    #[default]
    Rust,
    /// The nix resolver, through the flake that reads the same file.
    Nix,
}

/// What `[project]` declares.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Project {
    pub(crate) name: String,
    pub(crate) revision: String,
    pub(crate) extends: Vec<String>,
    pub(crate) resolver: Resolver,
    /// `require_reason`, as the level it states: `never` when absent or `false`.
    pub(crate) require_reason: Level,
}

/// One recovery identity of a user.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Recovery {
    pub(crate) key: String,
    pub(crate) note: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Signing {
    pub required: bool,
    #[serde(default)]
    pub signers: crate::signing::Signers,
}

/// One `[users.<name>]` table.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct User {
    pub(crate) recipient: Option<String>,
    pub(crate) signing_key: Option<String>,
    pub(crate) signing_directories: Option<BTreeSet<String>>,
    pub(crate) recipient_note: Option<String>,
    pub(crate) recovery: BTreeMap<String, Recovery>,
    pub(crate) escrowed_to: Vec<String>,
    pub(crate) managed_by: Option<String>,
    pub(crate) per_host: BTreeMap<String, super::fleet::Scope>,
    pub(crate) per_tag: BTreeMap<String, super::fleet::Scope>,
}

/// `[storage]`, each field absent until written.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct Storage {
    pub(crate) encrypted: Option<String>,
    pub(crate) plaintext_outputs: Option<String>,
    pub(crate) generator_records: Option<String>,
}

/// A declaration's `required`: a flag, or membership of presence groups.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Required {
    Flag(bool),
    Groups {
        at_least_one: Vec<String>,
        exactly_one: Vec<String>,
    },
}

/// A declaration's `extract`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Extract {
    pub(crate) format: String,
    pub(crate) pointer: String,
    /// The entry name the extraction reads, when it reads another declaration.
    pub(crate) from: Option<String>,
}

/// One further output of a declaration's generator, as `generate.files`
/// writes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct GenerateFile {
    /// The key as written, which is how refusals name it.
    pub(crate) key: String,
    /// The role the output receives, if one is named.
    pub(crate) output: Option<String>,
    /// Whether the output stays encrypted; absent means it does.
    pub(crate) secret: Option<bool>,
}

/// A declaration's `generate`, read off `true` or a table.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct Generate {
    /// Whether `generate` was a table rather than `true`.
    pub(crate) table: bool,
    /// The type's options, as written.
    pub(crate) options: BTreeMap<String, OptionValue>,
    /// Entry name to the further output it receives.
    pub(crate) files: BTreeMap<String, GenerateFile>,
    pub(crate) runtime_inputs: Option<Vec<String>>,
    pub(crate) service: Option<crate::model::Service>,
    pub(crate) script: String,
    pub(crate) dependencies: Vec<String>,
    pub(crate) prompts: BTreeMap<String, super::expand::Prompt>,
    pub(crate) validation: Option<String>,
    pub(crate) network: Option<bool>,
    pub(crate) tags: Option<Vec<String>>,
}

/// A declaration's `prompt`, as written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Prompt {
    /// `prompt = false`, which a profile writes over an inherited prompt.
    Off,
    /// `prompt = true`: `run` asks for the value when none is stored.
    On,
    /// A table saying how the value is asked for.
    Table {
        kind: Option<String>,
        description: Option<String>,
    },
}

/// One declaration as written, every field absent until written.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct Declaration {
    pub(crate) key: String,
    /// The variable the key's own spelling yields.
    pub(crate) derived_variable: String,
    pub(crate) variable: Option<String>,
    pub(crate) description: Option<String>,
    pub(crate) required: Option<Required>,
    pub(crate) default: Option<String>,
    pub(crate) kind: Option<String>,
    pub(crate) generate: Option<Generate>,
    pub(crate) as_path: Option<bool>,
    /// Whether `run` masks the value in its command's output: always, never,
    /// or as the run and its scope ask.
    pub(crate) redact: Option<bool>,
    pub(crate) prompt: Option<Prompt>,
    /// `false` for a value asked for each run and kept nowhere.
    pub(crate) stored: Option<bool>,
    pub(crate) composed: Option<String>,
    pub(crate) encoding: Option<String>,
    pub(crate) extract: Option<Extract>,
    /// The entry name `from` reads without `extract`, which only a conversion
    /// `type` accepts; the type may be inherited, so the merge judges it.
    pub(crate) convert_from: Option<String>,
    pub(crate) held_by: Option<String>,
    pub(crate) shared_with: Option<Vec<String>>,
    pub(crate) carried_by: Option<Vec<String>>,
    /// The recovery keys that open the value besides those who hold it.
    pub(crate) recoverable_by: Option<Vec<String>>,
    pub(crate) shared: Option<bool>,
    /// The ciphertext format, or beside a conversion `type` the encoding it
    /// is delivered in.
    pub(crate) format: Option<String>,
    pub(crate) sops_key: Option<String>,
    pub(crate) rotation: Option<String>,
    pub(crate) expires: Option<String>,
    pub(crate) retirement: Option<crate::model::AutomaticRetirement>,
    pub(crate) mode: Option<String>,
    pub(crate) path: Option<String>,
    pub(crate) owner: Option<String>,
    pub(crate) group: Option<String>,
    pub(crate) needed_for: Option<String>,
    pub(crate) accept_unencrypted_boot: Option<bool>,
    pub(crate) delivery: Option<String>,
    pub(crate) intermediary: Option<bool>,
    pub(crate) fallback: Option<Vec<String>>,
    pub(crate) restart_units: Option<Vec<String>>,
    pub(crate) reload_units: Option<Vec<String>>,
}

/// One `[recovery_keys.<name>]` table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RecoveryKey {
    pub(crate) recipient: String,
    pub(crate) note: String,
}

/// `[profiles.<name>.defaults]`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct Defaults {
    pub(crate) inherit: Option<bool>,
    pub(crate) required: Option<bool>,
    pub(crate) default: Option<String>,
}

/// One `[profiles.<name>]` table.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct Profile {
    pub(crate) defaults: Defaults,
    /// Entry name to declaration.
    pub(crate) declarations: BTreeMap<String, Declaration>,
}

/// One declaration file as written, before `extends` is followed.
///
/// Produced by [`parse`](super::parse); every rule that can be judged from the
/// file alone has been judged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeclarationFile {
    pub(crate) file: String,
    pub(crate) project: Project,
    pub(crate) signing: Signing,
    pub(crate) users: BTreeMap<String, User>,
    pub(crate) fleet: super::fleet::Fleet,
    pub(crate) storage: Storage,
    pub(crate) rotation: BTreeMap<String, crate::model::Interval>,
    pub(crate) age_plugins: BTreeMap<String, crate::recipient::Plugin>,
    pub(crate) recovery_keys: BTreeMap<String, RecoveryKey>,
    pub(crate) profiles: BTreeMap<String, Profile>,
    pub(crate) scopes: BTreeMap<String, Vec<String>>,
    /// The sync tables, as written; `stores` judges them against the
    /// placements the declarations resolve to.
    pub(crate) stores: BTreeMap<String, serde_json::Value>,
    /// The scopes declared `redact = true`.
    pub(crate) redacted_scopes: BTreeSet<String>,
}

impl DeclarationFile {
    /// The resolver `[project] resolver` selects.
    #[must_use]
    pub fn resolver(&self) -> Resolver {
        self.project.resolver
    }

    /// The `extends` targets, as written.
    #[must_use]
    pub fn extends(&self) -> &[String] {
        &self.project.extends
    }
}

const PROVIDERS: &str = "safix is the store, so a declaration names no provider; the value is \
    set with safix set and kept encrypted in the repository, and fallback names the mapped stores \
    a value safix does not hold is read from";
const NIX_CUSTODY: &str = "custody is declared on each secret, with held_by, shared_with and \
    carried_by";
pub(crate) const NO_CONVERSION: &str = "without `extract` it is read only where `type` is \
    x509_certificate, x509_certificate_chain, x509_issuer_chain or pkcs8_private_key and `from` \
    names the entry converted";
const NO_PKCS12: &str = "safix imports no PKCS#12 archive, because decoding containers other tools \
    wrote has a poor security record; extract the certificate and the key as PEM and store those";
const NO_CREDENTIALS: &str = "safix opens no password-protected key or archive, so a declaration \
    binds no password to one";
const NO_SCRIPT: &str = "use generate.script for a script generator";
const NIX_BRIDGE: &str = "the clan bridge reads a clan flake, which only a nix evaluation can open";
const NEEDED_FOR_USERS: &str = "0.7.0 replaced it with needed_for = \"users\"; needed_for_users = false is the default and is removed";

/// The formats a ciphertext document may take.
pub(crate) const FORMATS: [&str; 6] = ["yaml", "json", "dotenv", "ini", "binary", "age"];

/// The phases an entry may be installed in, as `needed_for` names them.
pub(crate) const PHASES: [&str; 5] = ["services", "users", "activation", "initrd", "bootloader"];

/// The two ways an installed value reaches its path, as `delivery` names them.
pub(crate) const DELIVERIES: [&str; 2] = ["link", "copy"];

const ENCODINGS: [&str; 3] = ["base64", "base64url", "hex"];

/// The refusal for a top-level table, or `None` when it is read.
fn refused_top_level(key: &str) -> Option<&'static str> {
    Some(match key {
        "providers" | "defaults" => PROVIDERS,
        "bridge" => NIX_BRIDGE,
        _ => return None,
    })
}

/// Read one file's text. `file` is how refusals name it.
pub(crate) fn parse_named(text: &str, file: &str) -> Result<DeclarationFile> {
    let document = Document::parse(text).map_err(|error| {
        let (line, column) = error
            .span()
            .map_or((1, 1), |span| position(text, span.start));
        Error::DeclarationFileUnparsable {
            file: file.to_owned(),
            line,
            column,
            message: error.message().trim_end().to_owned(),
        }
    })?;
    Reader { file }.file(document.as_table())
}

/// The one-based line and column of a byte offset.
fn position(text: &str, offset: usize) -> (usize, usize) {
    let before = text.get(..offset).unwrap_or(text);
    let line = before.matches('\n').count().saturating_add(1);
    let column = before
        .rsplit('\n')
        .next()
        .map_or(0, |last| last.chars().count())
        .saturating_add(1);
    (line, column)
}

/// The scopes a file declares, and those of them declared `redact = true`.
type Scopes = (BTreeMap<String, Vec<String>>, BTreeSet<String>);

struct Reader<'a> {
    file: &'a str,
}

#[derive(serde::Deserialize)]
#[serde(untagged, deny_unknown_fields)]
enum RuntimeInput {
    Name(String),
    Pair { command: String, package: String },
}

impl Reader<'_> {
    fn decode<T: serde::de::DeserializeOwned>(
        &self,
        item: &Item,
        at: &str,
        key: &str,
    ) -> Result<T> {
        serde_json::from_value(self.json(item, at)?)
            .map_err(|_| self.invalid(at, format!("invalid fields or types in {key}")))
    }

    fn refused(&self, table: &str, field: &str, reason: &str) -> Error {
        Error::DeclarationFieldRefused {
            file: self.file.to_owned(),
            table: table.to_owned(),
            field: field.to_owned(),
            reason: reason.to_owned(),
        }
    }

    fn invalid(&self, table: &str, rule: impl Into<String>) -> Error {
        Error::DeclarationInvalid {
            file: self.file.to_owned(),
            table: table.to_owned(),
            rule: rule.into(),
        }
    }

    fn unknown(&self, table: &str, field: &str) -> Error {
        self.invalid(table, format!("`{field}` is not a field safix reads here"))
    }

    fn table<'i>(&self, item: &'i Item, table: &str) -> Result<&'i dyn TableLike> {
        item.as_table_like()
            .ok_or_else(|| self.invalid(table, "is not a table"))
    }

    fn string(&self, item: &Item, table: &str, field: &str) -> Result<String> {
        item.as_str()
            .map(str::to_owned)
            .ok_or_else(|| self.invalid(table, format!("`{field}` is not a string")))
    }

    /// A string written into the policy as a comment.
    fn note(&self, item: &Item, table: &str, field: &str) -> Result<String> {
        let note = self.string(item, table, field)?;
        if super::policy::leaves_a_comment(&note) {
            return Err(self.invalid(
                table,
                format!(
                    "`{field}` holds a control character or a line break other than a line feed; it is written into .sops.yaml as a comment, which such a character would end"
                ),
            ));
        }
        Ok(note)
    }

    fn flag(&self, item: &Item, table: &str, field: &str) -> Result<bool> {
        item.as_bool()
            .ok_or_else(|| self.invalid(table, format!("`{field}` is not true or false")))
    }

    fn strings(&self, item: &Item, table: &str, field: &str) -> Result<Vec<String>> {
        let not_strings = || self.invalid(table, format!("`{field}` is not an array of strings"));
        let array = item.as_array().ok_or_else(not_strings)?;
        array
            .iter()
            .map(|value| value.as_str().map(str::to_owned).ok_or_else(not_strings))
            .collect()
    }

    /// A string, or an array of strings read as a list.
    fn one_or_many(&self, item: &Item, table: &str, field: &str) -> Result<Vec<String>> {
        match item.as_str() {
            Some(one) => Ok(vec![one.to_owned()]),
            None => self.strings(item, table, field),
        }
    }

    fn name(&self, text: &str, table: &str, what: &str) -> Result<()> {
        if names::is_name(text) {
            Ok(())
        } else {
            Err(self.invalid(
                table,
                format!(
                    "{what} `{text}` is not {} and so cannot reach a path or a recipient rule",
                    names::NAME_PATTERN
                ),
            ))
        }
    }

    fn file(&self, root: &toml_edit::Table) -> Result<DeclarationFile> {
        let mut project = None;
        let mut signing = Signing::default();
        let mut users = BTreeMap::new();
        let mut fleet = super::fleet::Fleet::default();
        let mut storage = Storage::default();
        let mut rotation = BTreeMap::new();
        let mut age_plugins = BTreeMap::new();
        let mut recovery_keys = BTreeMap::new();
        let mut profiles = BTreeMap::new();
        let mut scopes = BTreeMap::new();
        let mut stores = BTreeMap::new();
        let mut redacted_scopes = BTreeSet::new();
        for (key, item) in root {
            match key {
                "project" => project = Some(self.project(item)?),
                "signing" => {
                    signing = self.decode(item, "[signing]", key)?;
                    if signing
                        .signers
                        .values()
                        .any(|s| s.directories.as_ref().is_some_and(BTreeSet::is_empty))
                    {
                        return Err(self.invalid("[signing]", "directories cannot be empty"));
                    }
                }
                "users" => users = self.users(item)?,
                "machines" => fleet.machines = self.decode(item, key, key)?,
                "services" => fleet.services = self.decode(item, key, key)?,
                "groups" => fleet.groups = self.decode(item, key, key)?,
                "organizations" => fleet.organizations = self.decode(item, key, key)?,
                "silos" => fleet.silos = self.decode(item, key, key)?,
                "onboarding_hook" => {
                    fleet.onboarding_hook = Some(self.string(item, "the top level", key)?);
                }
                "enroll_hook" => {
                    fleet.enroll_hook = Some(self.string(item, "the top level", key)?);
                }
                "extra_governed_files" => {
                    fleet.extra_governed_files = Some(self.decode(item, key, key)?);
                }
                "vault" => fleet.vault = Some(self.decode(item, key, key)?),
                "storage" => storage = self.storage(item)?,
                "rotation" => rotation = self.rotation(item)?,
                "age_plugins" => age_plugins = self.age_plugins(item)?,
                "recovery_keys" => recovery_keys = self.recovery_keys(item)?,
                "profiles" => profiles = self.profiles(item)?,
                "scopes" => (scopes, redacted_scopes) = self.scopes(item)?,
                table if super::stores::is_table(table) => {
                    stores.insert(table.to_owned(), self.json(item, &format!("[{table}]"))?);
                }
                other => {
                    return Err(match refused_top_level(other) {
                        Some(reason) => self.refused("the top level", other, reason),
                        None => self.unknown("the top level", other),
                    });
                }
            }
        }
        let project = project.ok_or_else(|| {
            self.invalid(
                "the top level",
                "[project] is missing; it names the project and the revision",
            )
        })?;
        Ok(DeclarationFile {
            file: self.file.to_owned(),
            project,
            signing,
            users,
            fleet,
            storage,
            rotation,
            age_plugins,
            recovery_keys,
            profiles,
            scopes,
            stores,
            redacted_scopes,
        })
    }

    /// A table as the JSON value the nix translator reads it as.
    fn json(&self, item: &Item, table: &str) -> Result<serde_json::Value> {
        use serde_json::Value;
        fn value(this: &Reader<'_>, v: &toml_edit::Value, table: &str) -> Result<Value> {
            Ok(match v {
                toml_edit::Value::String(s) => Value::String(s.value().clone()),
                toml_edit::Value::Boolean(b) => Value::Bool(*b.value()),
                toml_edit::Value::Integer(i) => Value::from(*i.value()),
                toml_edit::Value::Array(items) => Value::Array(
                    items
                        .iter()
                        .map(|item| value(this, item, table))
                        .collect::<Result<_>>()?,
                ),
                toml_edit::Value::InlineTable(t) => Value::Object(
                    t.iter()
                        .map(|(k, v)| Ok((k.to_owned(), value(this, v, table)?)))
                        .collect::<Result<_>>()?,
                ),
                toml_edit::Value::Float(_) | toml_edit::Value::Datetime(_) => {
                    return Err(this.invalid(table, "holds a value that is not a string, a boolean, an integer, an array or a table"));
                }
            })
        }
        match item {
            Item::Value(v) => value(self, v, table),
            Item::Table(t) => Ok(Value::Object(
                t.iter()
                    .map(|(k, item)| Ok((k.to_owned(), self.json(item, table)?)))
                    .collect::<Result<_>>()?,
            )),
            Item::ArrayOfTables(tables) => Ok(Value::Array(
                tables
                    .iter()
                    .map(|t| {
                        Ok(Value::Object(
                            t.iter()
                                .map(|(k, item)| Ok((k.to_owned(), self.json(item, table)?)))
                                .collect::<Result<_>>()?,
                        ))
                    })
                    .collect::<Result<_>>()?,
            )),
            Item::None => Ok(Value::Null),
        }
    }

    fn project(&self, item: &Item) -> Result<Project> {
        const AT: &str = "[project]";
        let table = self.table(item, AT)?;
        let mut name = None;
        let mut revision = None;
        let mut extends = Vec::new();
        let mut resolver = Resolver::default();
        let mut require_reason = Level::Never;
        for (key, item) in table.iter() {
            match key {
                "name" => name = Some(self.string(item, AT, key)?),
                "revision" => revision = Some(self.string(item, AT, key)?),
                "extends" => extends = self.strings(item, AT, key)?,
                "resolver" => {
                    resolver = match self.string(item, AT, key)?.as_str() {
                        "rust" => Resolver::Rust,
                        "nix" => Resolver::Nix,
                        _ => {
                            return Err(
                                self.invalid(AT, "`resolver` is neither \"rust\" nor \"nix\"")
                            );
                        }
                    };
                }
                "require_reason" => {
                    require_reason = match (item.as_bool(), item.as_str()) {
                        (Some(true), _) => Level::Always,
                        (Some(false), _) => Level::Never,
                        (_, Some("agents")) => Level::Agents,
                        _ => {
                            return Err(self
                                .invalid(AT, "`require_reason` is not true, false or \"agents\""));
                        }
                    };
                }
                other => return Err(self.unknown(AT, other)),
            }
        }
        let name = name.ok_or_else(|| self.invalid(AT, "`name` is missing"))?;
        let revision = revision.ok_or_else(|| self.invalid(AT, "`revision` is missing"))?;
        if revision != REVISION {
            return Err(self.invalid(
                AT,
                format!("`revision` is not \"{REVISION}\", the one revision this version reads; if a newer release wrote it, upgrade safix"),
            ));
        }
        Ok(Project {
            name,
            revision,
            extends,
            resolver,
            require_reason,
        })
    }

    fn users(&self, item: &Item) -> Result<BTreeMap<String, User>> {
        let table = self.table(item, "[users]")?;
        let mut users = BTreeMap::new();
        for (name, item) in table.iter() {
            self.name(name, "[users]", "the user name")?;
            let at = format!("[users.{name}]");
            let fields = self.table(item, &at)?;
            let mut user = User::default();
            for (key, item) in fields.iter() {
                match key {
                    "recipient" => user.recipient = Some(self.string(item, &at, key)?),
                    "signing_key" => user.signing_key = Some(self.string(item, &at, key)?),
                    "signing_directories" => {
                        let dirs = self.strings(item, &at, key)?;
                        if dirs.is_empty() {
                            return Err(self.invalid(&at, "signing_directories cannot be empty"));
                        }
                        user.signing_directories = Some(dirs.into_iter().collect());
                    }
                    "recipient_note" => user.recipient_note = Some(self.note(item, &at, key)?),
                    "recovery_recipients" => user.recovery = self.recovery(item, &at)?,
                    "escrowed_to" => user.escrowed_to = self.strings(item, &at, key)?,
                    "managed_by" => user.managed_by = Some(self.string(item, &at, key)?),
                    "carries" | "private" | "shared_with" => {
                        return Err(self.refused(&at, key, NIX_CUSTODY));
                    }
                    "per_host" => user.per_host = self.decode(item, &at, key)?,
                    "per_tag" => user.per_tag = self.decode(item, &at, key)?,
                    other => return Err(self.unknown(&at, other)),
                }
            }
            users.insert(name.to_owned(), user);
        }
        Ok(users)
    }

    fn recovery(&self, item: &Item, user: &str) -> Result<BTreeMap<String, Recovery>> {
        let at = format!("{user} recovery_recipients");
        let table = self.table(item, &at)?;
        let mut recovery = BTreeMap::new();
        for (anchor, item) in table.iter() {
            self.name(anchor, &at, "the recovery anchor")?;
            let here = format!("{at}.{anchor}");
            let fields = self.table(item, &here)?;
            let mut key = None;
            let mut note = None;
            for (field, item) in fields.iter() {
                match field {
                    "key" => key = Some(self.string(item, &here, field)?),
                    "note" => note = Some(self.note(item, &here, field)?),
                    other => return Err(self.unknown(&here, other)),
                }
            }
            let key = key.ok_or_else(|| self.invalid(&here, "`key` is missing"))?;
            recovery.insert(anchor.to_owned(), Recovery { key, note });
        }
        Ok(recovery)
    }

    /// `[age_plugins]`: each plugin a recipient here may name, by the name its
    /// recipients carry.
    fn age_plugins(&self, item: &Item) -> Result<BTreeMap<String, crate::recipient::Plugin>> {
        const AT: &str = "[age_plugins]";
        let table = self.table(item, AT)?;
        let mut plugins = BTreeMap::new();
        for (name, item) in table.iter() {
            if let Some(rule) = crate::recipient::undeclarable_plugin(name) {
                return Err(self.invalid(AT, format!("`{name}` {rule}")));
            }
            let at = format!("[age_plugins.{name}]");
            let fields = self.table(item, &at)?;
            let mut plugin = crate::recipient::Plugin {
                interactive: true,
                generate: None,
            };
            for (key, item) in fields.iter() {
                match key {
                    "interactive" => plugin.interactive = self.flag(item, &at, key)?,
                    "generate" => plugin.generate = Some(self.strings(item, &at, key)?),
                    other => return Err(self.unknown(&at, other)),
                }
            }
            plugins.insert(name.to_owned(), plugin);
        }
        Ok(plugins)
    }

    /// `[recovery_keys]`: each key an entry's `recoverable_by` may name.
    fn recovery_keys(&self, item: &Item) -> Result<BTreeMap<String, RecoveryKey>> {
        const AT: &str = "[recovery_keys]";
        let table = self.table(item, AT)?;
        let mut keys = BTreeMap::new();
        for (name, item) in table.iter() {
            self.name(name, AT, "the recovery key name")?;
            let at = format!("[recovery_keys.{name}]");
            let mut recipient = None;
            let mut note = None;
            for (key, item) in self.table(item, &at)?.iter() {
                match key {
                    "recipient" => recipient = Some(self.string(item, &at, key)?),
                    "note" => note = Some(self.note(item, &at, key)?),
                    other => return Err(self.unknown(&at, other)),
                }
            }
            let recipient = recipient.ok_or_else(|| self.invalid(&at, "`recipient` is missing"))?;
            let note = note.ok_or_else(|| {
                self.invalid(&at, "`note` is missing; it says where the key is kept")
            })?;
            keys.insert(name.to_owned(), RecoveryKey { recipient, note });
        }
        Ok(keys)
    }

    fn storage(&self, item: &Item) -> Result<Storage> {
        const AT: &str = "[storage]";
        let table = self.table(item, AT)?;
        let mut storage = Storage::default();
        for (key, item) in table.iter() {
            let value = Some(self.string(item, AT, key)?);
            match key {
                "encrypted" => storage.encrypted = value,
                "plaintext_outputs" => storage.plaintext_outputs = value,
                "generator_records" => storage.generator_records = value,
                other => return Err(self.unknown(AT, other)),
            }
        }
        Ok(storage)
    }

    fn rotation(&self, item: &Item) -> Result<BTreeMap<String, crate::model::Interval>> {
        let table = self.table(item, "[rotation]")?;
        let mut rotation = BTreeMap::new();
        for (policy, item) in table.iter() {
            let at = format!("[rotation.{policy}]");
            let fields = self.table(item, &at)?;
            let mut every = None;
            let mut warn = None;
            for (key, item) in fields.iter() {
                match key {
                    "every" => every = Some(self.string(item, &at, key)?),
                    "warn" => warn = Some(self.string(item, &at, key)?),
                    other => return Err(self.unknown(&at, other)),
                }
            }
            let every = every.ok_or_else(|| self.invalid(&at, "`every` is missing"))?;
            let seconds = |key: &str, value: &str| {
                super::resolve::interval_seconds(value)
                    .and_then(|seconds| u64::try_from(seconds).ok())
                    .ok_or_else(|| self.invalid(&at, format!("`{key}` is not a positive whole number of hours, days or weeks: <n>h, <n>d or <n>w")))
            };
            rotation.insert(
                policy.to_owned(),
                crate::model::Interval {
                    every_seconds: seconds("every", &every)?,
                    warn_seconds: warn.as_deref().map(|s| seconds("warn", s)).transpose()?,
                },
            );
        }
        Ok(rotation)
    }

    fn scopes(&self, item: &Item) -> Result<Scopes> {
        let table = self.table(item, "[scopes]")?;
        let mut scopes = BTreeMap::new();
        let mut redacted = BTreeSet::new();
        for (scope, item) in table.iter() {
            self.name(scope, "[scopes]", "the scope name")?;
            let at = format!("[scopes.{scope}]");
            let fields = self.table(item, &at)?;
            let mut secrets = None;
            for (key, item) in fields.iter() {
                match key {
                    "secrets" => secrets = Some(self.strings(item, &at, key)?),
                    "redact" => {
                        if self.flag(item, &at, key)? {
                            redacted.insert(scope.to_owned());
                        }
                    }
                    other => return Err(self.unknown(&at, other)),
                }
            }
            let written = secrets.ok_or_else(|| self.invalid(&at, "`secrets` is missing"))?;
            if written.is_empty() {
                return Err(
                    self.invalid(&at, "`secrets` is empty; a scope names at least one secret")
                );
            }
            let mut entries: Vec<String> = Vec::new();
            for key in &written {
                let entry = names::entry_of(key).ok_or_else(|| {
                    self.invalid(
                        &at,
                        format!("`{key}` in `secrets` is not a declaration key"),
                    )
                })?;
                if entries.contains(&entry) {
                    return Err(self.invalid(&at, format!("`secrets` names `{key}` twice")));
                }
                entries.push(entry);
            }
            scopes.insert(scope.to_owned(), entries);
        }
        Ok((scopes, redacted))
    }

    fn profiles(&self, item: &Item) -> Result<BTreeMap<String, Profile>> {
        let table = self.table(item, "[profiles]")?;
        let mut profiles = BTreeMap::new();
        for (name, item) in table.iter() {
            self.name(name, "[profiles]", "the profile name")?;
            let at = format!("[profiles.{name}]");
            let fields = self.table(item, &at)?;
            let mut profile = Profile::default();
            let mut keys: BTreeMap<String, String> = BTreeMap::new();
            for (key, item) in fields.iter() {
                if key == "defaults" {
                    profile.defaults =
                        self.defaults(item, &format!("[profiles.{name}.defaults]"))?;
                    continue;
                }
                let (entry, derived) = names::of_key(key).ok_or_else(|| {
                    self.invalid(
                        &at,
                        format!(
                            "`{key}` is neither [A-Z][A-Z0-9_]* nor {} without `--` or a trailing `-`",
                            names::NAME_PATTERN
                        ),
                    )
                })?;
                if let Some(first) = keys.insert(entry.clone(), key.to_owned()) {
                    return Err(Error::DeclarationNameCollision {
                        at: format!("{}: {at}", self.file),
                        first,
                        second: key.to_owned(),
                        what: "entry name",
                        name: entry,
                    });
                }
                let mut declaration =
                    self.declaration(item, &format!("[profiles.{name}.{key}]"))?;
                key.clone_into(&mut declaration.key);
                declaration.derived_variable = derived;
                profile.declarations.insert(entry, declaration);
            }
            profiles.insert(name.to_owned(), profile);
        }
        Ok(profiles)
    }

    fn defaults(&self, item: &Item, at: &str) -> Result<Defaults> {
        let table = self.table(item, at)?;
        let mut defaults = Defaults::default();
        for (key, item) in table.iter() {
            match key {
                "inherit" => defaults.inherit = Some(self.flag(item, at, key)?),
                "required" => defaults.required = Some(self.flag(item, at, key)?),
                "default" => defaults.default = Some(self.string(item, at, key)?),
                "providers" => return Err(self.refused(at, key, PROVIDERS)),
                other => return Err(self.unknown(at, other)),
            }
        }
        Ok(defaults)
    }

    fn required(&self, item: &Item, at: &str) -> Result<Required> {
        if let Some(flag) = item.as_bool() {
            return Ok(Required::Flag(flag));
        }
        let table = item.as_table_like().ok_or_else(|| {
            self.invalid(
                at,
                "`required` is neither true, false nor a table of presence groups",
            )
        })?;
        let mut at_least_one = Vec::new();
        let mut exactly_one = Vec::new();
        for (key, item) in table.iter() {
            let groups = self.one_or_many(item, at, key)?;
            for group in &groups {
                self.name(group, at, "the presence group")?;
            }
            match key {
                "at_least_one" => at_least_one = groups,
                "exactly_one" => exactly_one = groups,
                other => return Err(self.unknown(at, &format!("required.{other}"))),
            }
        }
        if at_least_one.is_empty() && exactly_one.is_empty() {
            return Err(self.invalid(at, "`required` names no presence group"));
        }
        at_least_one.sort();
        at_least_one.dedup();
        exactly_one.sort();
        exactly_one.dedup();
        Ok(Required::Groups {
            at_least_one,
            exactly_one,
        })
    }

    fn extract(&self, item: &Item, at: &str) -> Result<Extract> {
        let table = item
            .as_table_like()
            .ok_or_else(|| self.invalid(at, "`extract` is not a table"))?;
        let mut format = None;
        let mut pointer = None;
        for (key, item) in table.iter() {
            match key {
                "format" => format = Some(self.string(item, at, "extract.format")?),
                "pointer" => pointer = Some(self.string(item, at, "extract.pointer")?),
                other => return Err(self.unknown(at, &format!("extract.{other}"))),
            }
        }
        let format = format.ok_or_else(|| self.invalid(at, "`extract.format` is missing"))?;
        let pointer = pointer.ok_or_else(|| self.invalid(at, "`extract.pointer` is missing"))?;
        match format.as_str() {
            "json" if json_pointer(&pointer) => {}
            "ini" if ini_pointer(&pointer) => {}
            "json" | "ini" => {
                return Err(
                    self.invalid(at, format!("`extract.pointer` is not a {format} pointer"))
                );
            }
            _ => return Err(self.invalid(at, "`extract.format` is neither \"json\" nor \"ini\"")),
        }
        Ok(Extract {
            format,
            pointer,
            from: None,
        })
    }

    fn declaration(&self, item: &Item, at: &str) -> Result<Declaration> {
        let table = self.table(item, at)?;
        let mut declaration = Declaration::default();
        let mut from = None;
        for (key, item) in table.iter() {
            if key == "from" {
                from = Some(self.string(item, at, key)?);
            } else if !self.custody_field(&mut declaration, key, item, at)? {
                self.declaration_field(&mut declaration, key, item, at)?;
            }
        }
        if let Some(source) = from {
            let source = names::entry_of(&source).ok_or_else(|| {
                self.invalid(
                    at,
                    format!("`from` names `{source}`, which is not a declaration key"),
                )
            })?;
            match &mut declaration.extract {
                Some(extract) => extract.from = Some(source),
                None => declaration.convert_from = Some(source),
            }
        }
        if let Some(text) = &declaration.composed {
            super::composed::parse(text)
                .map_err(|rule| self.invalid(at, format!("`composed` {rule}")))?;
        }
        Ok(declaration)
    }

    /// Read one of the fields that decide custody and placement, returning
    /// whether `key` was one.
    fn custody_field(
        &self,
        declaration: &mut Declaration,
        key: &str,
        item: &Item,
        at: &str,
    ) -> Result<bool> {
        match key {
            "held_by" => declaration.held_by = Some(self.string(item, at, key)?),
            "shared_with" => declaration.shared_with = Some(self.strings(item, at, key)?),
            "carried_by" => declaration.carried_by = Some(self.strings(item, at, key)?),
            "recoverable_by" => declaration.recoverable_by = Some(self.strings(item, at, key)?),
            "shared" => declaration.shared = Some(self.flag(item, at, key)?),
            "sops_key" => declaration.sops_key = Some(self.string(item, at, key)?),
            "rotation" => declaration.rotation = Some(self.string(item, at, key)?),
            "automatic_retirement" => {
                let fields = self.table(item, at)?;
                if fields.get("machine_stores_only").and_then(Item::as_bool) != Some(true) {
                    return Err(self.invalid(at, "machine_stores_only = true promises no personal installation and no manual get or run depends on this credential. Otherwise use safix rotate --retire."));
                }
                let readers_reopen_file = fields
                    .get("readers_reopen_file")
                    .map(|v| self.flag(v, at, "readers_reopen_file"))
                    .transpose()?
                    .unwrap_or(false);
                let after_seconds = fields.get("after").and_then(Item::as_str)
                    .filter(|_| fields.iter().all(|(key, _)| matches!(key, "after" | "machine_stores_only" | "readers_reopen_file")))
                    .and_then(super::resolve::interval_seconds)
                    .and_then(|s| u64::try_from(s).ok())
                    .ok_or_else(|| self.invalid(at, "automatic_retirement takes after (a positive interval such as 24h), machine_stores_only and optionally readers_reopen_file"))?;
                declaration.retirement = Some(crate::model::AutomaticRetirement {
                    after_seconds,
                    machine_stores_only: true,
                    readers_reopen_file,
                });
            }
            "expires" => {
                let date = self.string(item, at, key)?;
                if crate::stamps::expiration(&date).is_none() {
                    return Err(self.invalid(at, "`expires` needs a calendar date: YYYY-MM-DD"));
                }
                declaration.expires = Some(date);
            }
            "mode" => declaration.mode = Some(self.string(item, at, key)?),
            "path" => declaration.path = Some(self.string(item, at, key)?),
            "owner" => declaration.owner = Some(self.string(item, at, key)?),
            "group" => declaration.group = Some(self.string(item, at, key)?),
            "needed_for" => {
                let phase = self.string(item, at, key)?;
                if !PHASES.contains(&phase.as_str()) {
                    return Err(self.invalid(
                        at,
                        "`needed_for` is not services, users, activation, initrd or bootloader",
                    ));
                }
                declaration.needed_for = Some(phase);
            }
            "accept_unencrypted_boot" => {
                declaration.accept_unencrypted_boot = Some(self.flag(item, at, key)?);
            }
            "delivery" => {
                let delivery = self.string(item, at, key)?;
                if !DELIVERIES.contains(&delivery.as_str()) {
                    return Err(self.invalid(at, "`delivery` is not link or copy"));
                }
                declaration.delivery = Some(delivery);
            }
            "intermediary" => declaration.intermediary = Some(self.flag(item, at, key)?),
            "fallback" => declaration.fallback = Some(self.strings(item, at, key)?),
            "restart_units" => declaration.restart_units = Some(self.strings(item, at, key)?),
            "reload_units" => declaration.reload_units = Some(self.strings(item, at, key)?),
            _ => return Ok(false),
        }
        Ok(true)
    }

    /// Read one of the remaining declaration fields, refusing what is not one.
    fn declaration_field(
        &self,
        declaration: &mut Declaration,
        key: &str,
        item: &Item,
        at: &str,
    ) -> Result<()> {
        {
            match key {
                "variable" => {
                    let variable = self.string(item, at, key)?;
                    if !names::is_variable(&variable) {
                        return Err(self.invalid(at, "`variable` is not [A-Za-z_][A-Za-z0-9_]*"));
                    }
                    declaration.variable = Some(variable);
                }
                "description" => declaration.description = Some(self.string(item, at, key)?),
                "required" => declaration.required = Some(self.required(item, at)?),
                "default" => declaration.default = Some(self.string(item, at, key)?),
                "type" => {
                    let kind = self.string(item, at, key)?;
                    if kind == "pkcs12" {
                        return Err(self.refused(at, key, NO_PKCS12));
                    }
                    if KeyType::from_name(&kind).is_none() && TypedKind::from_name(&kind).is_none()
                    {
                        return Err(self.invalid(at, "`type` is not a secret type safix knows"));
                    }
                    declaration.kind = Some(kind);
                }
                "generate" => declaration.generate = self.generate(item, at)?,
                "as_path" => declaration.as_path = Some(self.flag(item, at, key)?),
                "redact" => declaration.redact = Some(self.flag(item, at, key)?),
                "prompt" => declaration.prompt = Some(self.prompt(item, at)?),
                "stored" => declaration.stored = Some(self.flag(item, at, key)?),
                "composed" => declaration.composed = Some(self.string(item, at, key)?),
                "encoding" => {
                    let encoding = self.string(item, at, key)?;
                    if !ENCODINGS.contains(&encoding.as_str()) {
                        return Err(self.invalid(at, "`encoding` is not base64, base64url or hex"));
                    }
                    declaration.encoding = Some(encoding);
                }
                "extract" => declaration.extract = Some(self.extract(item, at)?),
                "format" => {
                    let format = self.string(item, at, key)?;
                    if !FORMATS.contains(&format.as_str())
                        && KeyEncoding::from_name(&format).is_none()
                    {
                        return Err(self.invalid(
                            at,
                            "`format` is not yaml, json, dotenv, ini, binary or age, nor pem or der beside a conversion `type`",
                        ));
                    }
                    declaration.format = Some(format);
                }
                "providers" | "ref" | "refs" => return Err(self.refused(at, key, PROVIDERS)),
                "credentials" => return Err(self.refused(at, key, NO_CREDENTIALS)),
                "generator" => return Err(self.refused(at, key, NO_SCRIPT)),
                "needed_for_users" => return Err(self.refused(at, key, NEEDED_FOR_USERS)),
                other => return Err(self.unknown(at, other)),
            }
        }
        Ok(())
    }

    /// `prompt`: whether the value is asked for, or how.
    fn prompt(&self, item: &Item, at: &str) -> Result<Prompt> {
        match item.as_bool() {
            Some(false) => return Ok(Prompt::Off),
            Some(true) => return Ok(Prompt::On),
            None => {}
        }
        let table = item
            .as_table_like()
            .ok_or_else(|| self.invalid(at, "`prompt` is neither true, false nor a table"))?;
        let mut kind = None;
        let mut description = None;
        for (key, item) in table.iter() {
            match key {
                "type" => {
                    let word = self.string(item, at, "prompt.type")?;
                    if !PromptKind::TABLE
                        .iter()
                        .any(|(_, spelled)| *spelled == word)
                    {
                        return Err(self.invalid(
                            at,
                            "`prompt.type` is not hidden, line, multiline or multiline-hidden",
                        ));
                    }
                    kind = Some(word);
                }
                "description" => {
                    description = Some(self.string(item, at, "prompt.description")?);
                }
                other => return Err(self.unknown(at, &format!("prompt.{other}"))),
            }
        }
        Ok(Prompt::Table { kind, description })
    }

    fn service(&self, item: &Item, at: &str) -> Result<crate::model::Service> {
        if item
            .as_table_like()
            .is_some_and(|table| table.contains_key("runtimeInputs"))
        {
            return Err(self.invalid(at, "use generate.service.runtime_inputs"));
        }
        let mut service: crate::model::Service = self.decode(item, at, "generate.service")?;
        if service.client.is_none() && service.verify.is_none() {
            return Err(self.invalid(at, "generate.service.verify is required for scripts"));
        }
        if service.client.is_some() != service.database.is_some()
            || (service.client.is_some() && service.verify.is_some())
            || (service.client.is_some()
                && (service.create.is_some()
                    || service.change.is_some()
                    || service.retire.is_some()
                    || item.get("network").is_some()
                    || item.get("runtime_inputs").is_some()))
        {
            return Err(self.invalid(at, "invalid fields or types in generate.service"));
        }
        for key in &mut service.uses {
            *key = names::entry_of(key).ok_or_else(|| {
                self.invalid(at, "generate.service.uses expects declaration keys")
            })?;
        }
        Ok(service)
    }

    /// `generate`: `false` for none, `true` for the type's defaults, or a table
    /// of the type's options beside the keys safix reads itself.
    fn generate(&self, item: &Item, at: &str) -> Result<Option<Generate>> {
        match item.as_bool() {
            Some(false) => return Ok(None),
            Some(true) => return Ok(Some(Generate::default())),
            None => {}
        }
        let table = item
            .as_table_like()
            .ok_or_else(|| self.invalid(at, "`generate` is neither true, false nor a table"))?;
        let mut generate = Generate {
            table: true,
            ..Generate::default()
        };
        for (key, item) in table.iter() {
            match key {
                "files" => generate.files = self.generate_files(item, at)?,
                "service" => generate.service = Some(self.service(item, at)?),
                "runtime_inputs" => {
                    let inputs: Vec<RuntimeInput> =
                        self.decode(item, at, "generate.runtime_inputs")?;
                    generate.runtime_inputs = Some(
                        inputs
                            .into_iter()
                            .map(|input| match input {
                                RuntimeInput::Name(name) => name,
                                RuntimeInput::Pair { command, package } => {
                                    if package.is_empty() {
                                        String::new()
                                    } else {
                                        command
                                    }
                                }
                            })
                            .collect(),
                    );
                    if generate
                        .runtime_inputs
                        .iter()
                        .flatten()
                        .any(String::is_empty)
                    {
                        return Err(
                            self.invalid(at, "generate.runtime_inputs requires nonempty names")
                        );
                    }
                }
                "network" => generate.network = Some(self.flag(item, at, "generate.network")?),
                "tags" => generate.tags = Some(self.strings(item, at, "generate.tags")?),
                "script" => generate.script = self.string(item, at, key)?,
                "validation" => generate.validation = Some(self.string(item, at, key)?),
                "dependencies" => {
                    generate.dependencies = self
                        .strings(item, at, key)?
                        .iter()
                        .map(|name| {
                            names::entry_of(name).ok_or_else(|| {
                                self.invalid(at, "generate.dependencies expects declaration keys")
                            })
                        })
                        .collect::<Result<_>>()?;
                }
                "prompts" => {
                    generate.prompts = self.decode(item, at, key)?;
                    for (name, prompt) in &mut generate.prompts {
                        self.name(name, at, "the prompt name")?;
                        if !PromptKind::TABLE
                            .iter()
                            .any(|(_, kind)| *kind == prompt.kind)
                        {
                            return Err(self.invalid(at, "invalid generate.prompts type"));
                        }
                        prompt.description.get_or_insert_with(|| name.clone());
                    }
                }
                option => {
                    let value = option_value(item).ok_or_else(|| {
                        self.invalid(
                            at,
                            format!(
                                "`generate.{option}` is not a string, a whole number, true or false, or an array of strings"
                            ),
                        )
                    })?;
                    generate.options.insert(option.to_owned(), value);
                }
            }
        }
        Ok(Some(generate))
    }

    /// `generate.files`: declaration keys to the output each receives.
    fn generate_files(&self, item: &Item, at: &str) -> Result<BTreeMap<String, GenerateFile>> {
        let table = item
            .as_table_like()
            .ok_or_else(|| self.invalid(at, "`generate.files` is not a table"))?;
        let mut files: BTreeMap<String, GenerateFile> = BTreeMap::new();
        for (key, item) in table.iter() {
            let entry = names::entry_of(key).ok_or_else(|| {
                self.invalid(
                    at,
                    format!("`generate.files` names `{key}`, which is not a declaration key"),
                )
            })?;
            let here = format!("generate.files.{key}");
            let fields = item
                .as_table_like()
                .ok_or_else(|| self.invalid(at, format!("`{here}` is not a table")))?;
            let mut file = GenerateFile {
                key: key.to_owned(),
                output: None,
                secret: None,
            };
            for (field, item) in fields.iter() {
                match field {
                    "output" => {
                        file.output = Some(self.string(item, at, &format!("{here}.output"))?);
                    }
                    "secret" => {
                        file.secret = Some(self.flag(item, at, &format!("{here}.secret"))?);
                    }
                    other => return Err(self.unknown(at, &format!("{here}.{other}"))),
                }
            }
            if let Some(first) = files.insert(entry, file) {
                return Err(self.invalid(
                    at,
                    format!(
                        "`generate.files` names `{}` and `{key}`, which reach one entry",
                        first.key
                    ),
                ));
            }
        }
        Ok(files)
    }
}

/// One option value, or `None` for a kind no option takes.
fn option_value(item: &Item) -> Option<OptionValue> {
    if let Some(flag) = item.as_bool() {
        return Some(OptionValue::Bool(flag));
    }
    if let Some(number) = item.as_integer() {
        return Some(OptionValue::Int(number));
    }
    if let Some(text) = item.as_str() {
        return Some(OptionValue::Str(text.to_owned()));
    }
    let array = item.as_array()?;
    array
        .iter()
        .map(|value| value.as_str().map(str::to_owned))
        .collect::<Option<Vec<String>>>()
        .map(OptionValue::List)
}

/// Whether `pointer` is a JSON pointer: empty, or `/`-separated tokens whose
/// every `~` is followed by `0` or `1`.
pub(crate) fn json_pointer(pointer: &str) -> bool {
    (pointer.is_empty() || pointer.starts_with('/'))
        && pointer
            .split('~')
            .skip(1)
            .all(|after| after.starts_with('0') || after.starts_with('1'))
}

/// Whether `pointer` names an INI key: `/key` or `/section/key`.
pub(crate) fn ini_pointer(pointer: &str) -> bool {
    pointer.strip_prefix('/').is_some_and(|rest| {
        let parts: Vec<&str> = rest.split('/').collect();
        (1..=2).contains(&parts.len()) && parts.iter().all(|part| !part.is_empty())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn refusal(text: &str) -> Error {
        parse_named(text, "safix.toml").unwrap_err()
    }

    const HEAD: &str = "[project]\nname = \"demo\"\nrevision = \"1.0\"\n";

    #[test]
    fn a_minimal_file_reads() {
        let file = parse_named(
            &format!("{HEAD}[profiles.default]\nAPI_TOKEN = {{}}\n"),
            "safix.toml",
        )
        .unwrap();
        assert!(
            file.profiles
                .get("default")
                .unwrap()
                .declarations
                .contains_key("api_token")
        );
    }

    #[test]
    fn a_provider_field_is_refused_by_name() {
        let error = refusal(&format!(
            "{HEAD}[profiles.default]\nAPI_TOKEN = {{ providers = [\"env\"] }}\n"
        ));
        assert_eq!(error.code().as_str(), "safix::declaration_field_refused");
        assert!(error.to_string().contains("`providers`"));
    }

    #[test]
    fn a_mistyped_default_is_refused_without_being_quoted() {
        let error = refusal(&format!(
            "{HEAD}[profiles.default]\nAPI_TOKEN = {{ default = 987654321 }}\n"
        ));
        assert_eq!(error.code().as_str(), "safix::declaration_invalid");
        assert!(!error.to_string().contains("987654321"));
    }

    #[test]
    fn a_syntax_error_names_its_position_and_not_its_line() {
        let error = refusal(&format!(
            "{HEAD}[profiles.default]\nAPI_TOKEN = {{ default = \"s3cret\" \n"
        ));
        assert_eq!(error.code().as_str(), "safix::declaration_file_unparsable");
        assert!(!error.to_string().contains("s3cret"), "{error}");
    }

    #[test]
    fn two_forms_of_one_name_collide() {
        let error = refusal(&format!(
            "{HEAD}[profiles.default]\nDB_URL = {{}}\ndb_url = {{}}\n"
        ));
        assert_eq!(error.code().as_str(), "safix::declaration_name_collision");
    }

    #[test]
    fn pointers_are_judged_by_their_format() {
        assert!(json_pointer(""));
        assert!(json_pointer("/a/b~1c"));
        assert!(!json_pointer("a"));
        assert!(!json_pointer("/a~2"));
        assert!(ini_pointer("/key"));
        assert!(ini_pointer("/section/key"));
        assert!(!ini_pointer("/a/b/c"));
        assert!(!ini_pointer(""));
    }

    type Row = (String, &'static str, &'static str);

    /// Every row of the refusal table: the text, the field it names, and the
    /// reason it gives.
    fn refused_rows() -> impl Iterator<Item = Row> {
        provider_rows()
            .into_iter()
            .chain(nix_rows())
            .chain(entry_rows())
    }

    /// Fields naming a provider, which safix, being the store, refuses.
    fn provider_rows() -> [Row; 6] {
        [
            (
                "[providers]\nenv = \"env://\"\n".into(),
                "providers",
                PROVIDERS,
            ),
            (
                "[defaults]\nprovider = \"env\"\n".into(),
                "defaults",
                PROVIDERS,
            ),
            (
                "[profiles.default.defaults]\nproviders = [\"env\"]\n".into(),
                "providers",
                PROVIDERS,
            ),
            (
                "[profiles.default]\nA = { providers = [\"env\"] }\n".into(),
                "providers",
                PROVIDERS,
            ),
            (
                "[profiles.default]\nA = { ref = \"x\" }\n".into(),
                "ref",
                PROVIDERS,
            ),
            (
                "[profiles.default]\nA = { refs = [\"x\"] }\n".into(),
                "refs",
                PROVIDERS,
            ),
        ]
    }

    /// Fields a `safix.toml` leaves to the nix declaration.
    fn nix_rows() -> [Row; 3] {
        let user = "[users.alice]\nrecipient = \"age1x\"\n";
        [
            ("[bridge]\n".into(), "bridge", NIX_BRIDGE),
            (format!("{user}carries = [\"a\"]\n"), "carries", NIX_CUSTODY),
            (
                format!("{user}shared_with = {{}}\n"),
                "shared_with",
                NIX_CUSTODY,
            ),
        ]
    }

    /// Entry fields a `safix.toml` refuses.
    fn entry_rows() -> [Row; 4] {
        [
            (
                "[profiles.default]\nA = { needed_for_users = true }\n".into(),
                "needed_for_users",
                NEEDED_FOR_USERS,
            ),
            (
                "[profiles.default]\nA = { credentials = {} }\n".into(),
                "credentials",
                NO_CREDENTIALS,
            ),
            (
                "[profiles.default]\nA = { generator = \"x\" }\n".into(),
                "generator",
                NO_SCRIPT,
            ),
            (
                "[profiles.default]\nA = { type = \"pkcs12\" }\n".into(),
                "type",
                NO_PKCS12,
            ),
        ]
    }

    #[test]
    fn every_refused_field_is_refused_by_name_with_its_reason() {
        for (body, field, reason) in refused_rows() {
            // A top-level key has to precede every table header to be one.
            let text = if body.starts_with('[') {
                format!("{HEAD}{body}")
            } else {
                format!("{body}{HEAD}")
            };
            let error = refusal(&text);
            assert_eq!(
                error.code().as_str(),
                "safix::declaration_field_refused",
                "{body}: {error}"
            );
            let rendered = error.to_string();
            assert!(
                rendered.contains(&format!("`{field}`")),
                "{body}: {rendered}"
            );
            assert!(rendered.contains(reason), "{body}: {rendered}");
        }
    }

    #[test]
    fn an_unknown_field_and_a_later_revision_are_invalid() {
        for body in [
            "[profiles.default]\nA = { colour = \"red\" }\n",
            "[profiles.default]\nA = {}\n[project.extra]\n",
        ] {
            let error = refusal(&format!("{HEAD}{body}"));
            assert_eq!(
                error.code().as_str(),
                "safix::declaration_invalid",
                "{body}: {error}"
            );
        }
        let error = refusal("[project]\nname = \"demo\"\nrevision = \"2.0\"\n");
        assert_eq!(
            error.code().as_str(),
            "safix::declaration_invalid",
            "{error}"
        );
    }

    #[test]
    fn variable_overrides_the_derived_one() {
        let file = parse_named(
            &format!("{HEAD}[profiles.default]\ndb-url = {{ variable = \"PGURL\" }}\n"),
            "safix.toml",
        )
        .unwrap();
        let declaration = file
            .profiles
            .get("default")
            .and_then(|profile| profile.declarations.get("db-url"))
            .unwrap();
        assert_eq!(declaration.variable.as_deref(), Some("PGURL"));
    }

    #[test]
    fn two_keys_of_one_variable_collide() {
        let file = parse_named(
            &format!(
                "{HEAD}[users.alice]\nrecipient = \"age1x\"\n[profiles.default]\napi-token = {{}}\nAPI_TOKEN = {{}}\n"
            ),
            "safix.toml",
        )
        .unwrap();
        let error = super::super::merge::Declarations::from_file(file).unwrap_err();
        assert_eq!(error.code().as_str(), "safix::declaration_name_collision");
    }

    #[test]
    fn a_profile_name_outside_the_alphabet_is_refused() {
        let error = refusal(&format!("{HEAD}[profiles.Prod]\nA = {{}}\n"));
        assert_eq!(error.code().as_str(), "safix::declaration_invalid");
    }

    proptest::proptest! {
        #[test]
        fn accepted_keys_name_distinct_entries_and_variables(
            first in "([A-Z][A-Z0-9_]{0,5})|([a-z0-9][a-z0-9_-]{0,5})",
            second in "([A-Z][A-Z0-9_]{0,5})|([a-z0-9][a-z0-9_-]{0,5})",
        ) {
            proptest::prop_assume!(first != second);
            proptest::prop_assume!(super::super::names::of_key(&first).is_some());
            proptest::prop_assume!(super::super::names::of_key(&second).is_some());
            let text = format!(
                "{HEAD}[users.alice]\nrecipient = \"age1x\"\n[profiles.default]\n{first:?} = {{}}\n{second:?} = {{}}\n"
            );
            if let Ok(file) = parse_named(&text, "safix.toml")
                && super::super::merge::Declarations::from_file(file.clone()).is_ok()
            {
                let profile = file.profiles.get("default").unwrap();
                let entries: Vec<&String> = profile.declarations.keys().collect();
                proptest::prop_assert_eq!(entries.len(), 2);
                for entry in entries {
                    proptest::prop_assert!(super::super::names::is_name(entry), "{}", entry);
                }
                let variables: std::collections::BTreeSet<&str> =
                    profile
                    .declarations
                    .values()
                    .map(|declaration| declaration.variable.as_deref().unwrap_or(&declaration.derived_variable))
                    .collect();
                proptest::prop_assert_eq!(variables.len(), 2);
            }
        }
    }
}
