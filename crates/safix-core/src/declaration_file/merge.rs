//! From files as written to the declarations in force: `extends`, profile
//! inheritance, and every rule that needs the whole of one profile to judge.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use super::composed;
use super::parse::{
    self, Declaration, DeclarationFile, Defaults, Extract, Generate, Profile, Project, Prompt,
    RecoveryKey, Required, User,
};
use super::source::{Check, Source};
use super::{DEFAULT_PROFILE, FILE_NAME};
use crate::key_format::{KeyEncoding, KeyType};
use crate::model::{OptionValue, PromptKind, TypedKind};
use crate::{Error, Result};

/// The three storage roots, with the defaults filled in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Storage {
    pub(crate) encrypted: String,
    pub(crate) plaintext_outputs: String,
    pub(crate) generator_records: String,
}

/// Who holds a stored declaration's value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Custody {
    /// One holder, granting copies to the people named.
    Held {
        holder: String,
        shared_with: Vec<String>,
    },
    /// Several carriers, each holding their own value or one value between them.
    Carried { carriers: Vec<String>, shared: bool },
}

impl Custody {
    /// Everyone a placement of this value reaches, in name order.
    pub(crate) fn holders(&self) -> Vec<String> {
        let mut holders: Vec<String> = match self {
            Self::Held {
                holder,
                shared_with,
            } => std::iter::once(holder)
                .chain(shared_with)
                .cloned()
                .collect(),
            Self::Carried { carriers, .. } => carriers.clone(),
        };
        holders.sort();
        holders.dedup();
        holders
    }
}

/// Where a stored declaration's value is placed and how it lands.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Storing {
    pub(crate) custody: Custody,
    /// Sorted, and empty where no recovery key opens the value.
    pub(crate) recoverable_by: Vec<String>,
    pub(crate) format: String,
    pub(crate) sops_key: Option<String>,
    pub(crate) rotation: Option<String>,
    pub(crate) expires: Option<String>,
    pub(crate) retirement: Option<crate::model::AutomaticRetirement>,
    pub(crate) mode: Option<String>,
    pub(crate) path: Option<String>,
    pub(crate) owner: Option<String>,
    pub(crate) group: Option<String>,
    pub(crate) needed_for: String,
    pub(crate) accept_unencrypted_boot: bool,
    pub(crate) delivery: String,
    pub(crate) intermediary: bool,
    /// The store targets read, in order, when safix holds no value.
    pub(crate) fallback: Vec<String>,
    pub(crate) restart_units: Vec<String>,
    pub(crate) reload_units: Vec<String>,
}

/// What generates a stored declaration's value: its type and its `generate`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Generating {
    pub(crate) kind: Option<TypedKind>,
    pub(crate) written: Generate,
}

/// How a value is asked for, when its declaration has safix ask.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Asking {
    /// The word of the prompt kind.
    pub(crate) kind: String,
    pub(crate) description: Option<String>,
    /// Whether `prompt` was a table, which has `generate` ask as well.
    pub(crate) table: bool,
}

/// The certificate or key a derived declaration delivers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Conversion {
    pub(crate) kind: KeyType,
    pub(crate) format: KeyEncoding,
    /// The entry name whose value is converted.
    pub(crate) from: String,
}

/// One declaration as it stands in one profile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Effective {
    pub(crate) key: String,
    pub(crate) variable: String,
    pub(crate) description: Option<String>,
    pub(crate) required: bool,
    pub(crate) at_least_one: Vec<String>,
    pub(crate) exactly_one: Vec<String>,
    pub(crate) default: Option<String>,
    pub(crate) kind: Option<String>,
    pub(crate) as_path: bool,
    pub(crate) redact: Option<bool>,
    /// `None` for a value safix asks for only when a flag says to.
    pub(crate) asking: Option<Asking>,
    /// Whether a value is asked for each run and kept nowhere.
    pub(crate) unstored: bool,
    pub(crate) composed: Option<String>,
    pub(crate) encoding: Option<String>,
    pub(crate) extract: Option<Extract>,
    pub(crate) conversion: Option<Conversion>,
    /// `None` for a value derived, or asked for each run, rather than stored.
    pub(crate) storing: Option<Storing>,
    /// `None` for a value nothing generates.
    pub(crate) generating: Option<Generating>,
}

/// The declarations in force: every file of the `extends` graph merged, and
/// every profile expanded to the declarations it holds.
///
/// Produced by [`load`](super::load) or [`Declarations::from_file`]; every rule
/// of the vocabulary has been judged, and what remains for
/// [`resolve`](super::resolve) is what the reference resolver judges.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Declarations {
    pub(crate) file: String,
    pub(crate) project: Project,
    pub(crate) signing: parse::Signing,
    pub(crate) users: BTreeMap<String, User>,
    pub(crate) fleet: super::fleet::Fleet,
    pub(crate) storage: Storage,
    pub(crate) rotation: BTreeMap<String, crate::model::Interval>,
    pub(crate) age_plugins: BTreeMap<String, crate::recipient::Plugin>,
    pub(crate) recovery_keys: BTreeMap<String, RecoveryKey>,
    pub(crate) profiles: BTreeMap<String, BTreeMap<String, Effective>>,
    pub(crate) scopes: BTreeMap<String, Vec<String>>,
    pub(crate) stores: BTreeMap<String, serde_json::Value>,
    /// The scopes declared `redact = true`.
    pub(crate) redacted_scopes: BTreeSet<String>,
}

impl Declarations {
    /// The declarations of one file that extends nothing.
    ///
    /// # Errors
    ///
    /// Refuses a file whose `extends` is not empty, and every rule that needs
    /// a whole profile to judge.
    pub fn from_file(file: DeclarationFile) -> Result<Self> {
        if let Some(target) = file.project.extends.first() {
            return Err(Error::DeclarationExtendsUnresolvable {
                file: file.file.clone(),
                target: target.clone(),
                reason: "cannot be followed from text alone; load the file from disk",
            });
        }
        merge(vec![file])
    }

    /// The resolver `[project] resolver` of the root file selects.
    #[must_use]
    pub fn resolver(&self) -> parse::Resolver {
        self.project.resolver
    }

    /// The project's name.
    #[must_use]
    pub fn project_name(&self) -> &str {
        &self.project.name
    }

    /// Every declared profile, in name order.
    #[must_use]
    pub fn profiles(&self) -> Vec<&str> {
        self.profiles.keys().map(String::as_str).collect()
    }

    /// The entry names one profile holds, in name order, or `None` for a
    /// profile that is not declared.
    #[must_use]
    pub fn entries(&self, profile: &str) -> Option<Vec<&str>> {
        self.profiles
            .get(profile)
            .map(|entries| entries.keys().map(String::as_str).collect())
    }

    /// The placement name every value asked for each run would have, were it
    /// stored.
    pub(crate) fn unstored(&self) -> BTreeSet<String> {
        self.profiles
            .iter()
            .flat_map(|(profile, entries)| {
                entries
                    .iter()
                    .filter(|(_, one)| one.unstored)
                    .map(|(entry, _)| super::names::placement_name(entry, profile))
            })
            .collect()
    }

    /// Every declared scope, in name order.
    #[must_use]
    pub fn scopes(&self) -> Vec<&str> {
        self.scopes.keys().map(String::as_str).collect()
    }

    /// Every declared user, in name order.
    #[must_use]
    pub fn users(&self) -> Vec<&str> {
        self.users.keys().map(String::as_str).collect()
    }
}

/// Read a declaration file and every file it extends.
pub(crate) fn load(path: &Path, repository_root: &Path) -> Result<Declarations> {
    load_checked(path, repository_root, |_, _| Ok(()))
}

pub(crate) fn load_checked(
    path: &Path,
    repository_root: &Path,
    check: Check,
) -> Result<Declarations> {
    merge(read_checked(path, repository_root, check, &|_| Ok(()))?)
}

pub(super) fn files(path: &Path, repository_root: &Path) -> Result<Vec<DeclarationFile>> {
    read_files(path, repository_root, &|_| Ok(()))
}

pub(crate) fn read_files(
    path: &Path,
    repository_root: &Path,
    check: &impl Fn(&str) -> Result<()>,
) -> Result<Vec<DeclarationFile>> {
    read_checked(path, repository_root, |_, _| Ok(()), check)
}

fn read_checked(
    path: &Path,
    repository_root: &Path,
    check: Check,
    check_name: &impl Fn(&str) -> Result<()>,
) -> Result<Vec<DeclarationFile>> {
    let root = fs::canonicalize(repository_root).map_err(|_| Error::NotInsideRepository)?;
    let mut order = Vec::new();
    let mut stack = Vec::new();
    let relative = path
        .strip_prefix(repository_root)
        .or_else(|_| path.strip_prefix(&root))
        .unwrap_or(path);
    let start = if let Ok(external) = relative.strip_prefix("/") {
        Source::open(Path::new("/"), external, FILE_NAME, FILE_NAME, check)?
    } else {
        Source::open(&root, relative, FILE_NAME, FILE_NAME, check)?
    };
    visit(start, &root, &mut stack, &mut order, check, check_name)?;
    Ok(order)
}

fn label(path: &Path, root: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .display()
        .to_string()
}

fn visit(
    mut source: Source,
    root: &Path,
    stack: &mut Vec<PathBuf>,
    order: &mut Vec<DeclarationFile>,
    check: Check,
    check_name: &impl Fn(&str) -> Result<()>,
) -> Result<()> {
    let path = &source.path;
    let name = label(path, root);
    if order.iter().any(|file| file.file == name) {
        return Ok(());
    }
    check_name(&name)?;
    let text = source.read(&name)?;
    let path = &source.path;
    let file = parse::parse_named(&text, &name)?;
    stack.push(path.clone());
    let directory = path.parent().and_then(|p| p.strip_prefix(root).ok());
    for target in &file.project.extends {
        let refuse = |reason| Error::DeclarationExtendsUnresolvable {
            file: name.clone(),
            target: target.clone(),
            reason,
        };
        let parent = directory.ok_or_else(|| refuse("resolves outside the repository"))?;
        let resolved = Source::open(root, &parent.join(target), &name, target, check)?;
        if stack.contains(&resolved.path) {
            return Err(refuse("extends this file again, which is a cycle"));
        }
        visit(resolved, root, stack, order, check, check_name)?;
    }
    stack.pop();
    order.push(file);
    Ok(())
}

/// Merge files given ancestors first; the last is the file the run named.
pub(super) fn merge(files: Vec<DeclarationFile>) -> Result<Declarations> {
    let mut users = BTreeMap::new();
    let mut signing = parse::Signing::default();
    let mut fleet = super::fleet::Fleet::default();
    let mut storage = parse::Storage::default();
    let mut rotation = BTreeMap::new();
    let mut age_plugins = BTreeMap::new();
    let mut recovery_keys = BTreeMap::new();
    let mut profiles: BTreeMap<String, Profile> = BTreeMap::new();
    let mut scopes = BTreeMap::new();
    let mut stores = BTreeMap::new();
    let mut redacted_scopes: BTreeSet<String> = BTreeSet::new();
    let mut last = None;
    for file in files {
        users.extend(file.users);
        signing.required |= file.signing.required;
        signing.signers.extend(file.signing.signers);
        fleet.overlay(file.fleet);
        storage.encrypted = file.storage.encrypted.or(storage.encrypted);
        storage.plaintext_outputs = file.storage.plaintext_outputs.or(storage.plaintext_outputs);
        storage.generator_records = file.storage.generator_records.or(storage.generator_records);
        rotation.extend(file.rotation);
        age_plugins.extend(file.age_plugins);
        recovery_keys.extend(file.recovery_keys);
        for (name, profile) in file.profiles {
            let merged = profiles.entry(name).or_default();
            merged.defaults = overlay_defaults(profile.defaults, &merged.defaults);
            merged.declarations.extend(profile.declarations);
        }
        // A child's scope replaces the parent's of the same name, its
        // `redact` included.
        redacted_scopes.retain(|scope| !file.scopes.contains_key(scope));
        redacted_scopes.extend(file.redacted_scopes);
        scopes.extend(file.scopes);
        super::stores::overlay(&mut stores, file.stores);
        last = Some((file.file, file.project));
    }
    let Some((file, project)) = last else {
        return Err(Error::DeclarationInvalid {
            file: FILE_NAME.to_owned(),
            table: "the top level".to_owned(),
            rule: "no declaration file was read".to_owned(),
        });
    };
    let storage = Storage {
        encrypted: storage
            .encrypted
            .unwrap_or_else(|| "secrets/safix".to_owned()),
        plaintext_outputs: storage
            .plaintext_outputs
            .unwrap_or_else(|| "public/safix".to_owned()),
        generator_records: storage
            .generator_records
            .unwrap_or_else(|| "state/safix/definitions".to_owned()),
    };
    let judge = Judge {
        file: &file,
        users: &users,
        recovery_keys: &recovery_keys,
    };
    signing_keys(&file, &mut signing, &users)?;
    judge.override_policies(&rotation)?;
    let mut effective = BTreeMap::new();
    for (name, profile) in &profiles {
        let base = (name != DEFAULT_PROFILE && profile.defaults.inherit != Some(false))
            .then(|| profiles.get(DEFAULT_PROFILE))
            .flatten();
        effective.insert(name.clone(), judge.profile(name, profile, base)?);
    }
    for (scope, entries) in &scopes {
        for entry in entries {
            if !effective
                .values()
                .any(|declared| declared.contains_key(entry))
            {
                return Err(judge.invalid(
                    &format!("[scopes.{scope}]"),
                    format!("`secrets` names '{entry}', which no profile declares"),
                ));
            }
        }
    }
    Ok(Declarations {
        file,
        project,
        signing,
        users,
        fleet,
        storage,
        rotation,
        age_plugins,
        recovery_keys,
        profiles: effective,
        scopes,
        stores,
        redacted_scopes,
    })
}

fn signing_keys(
    file: &str,
    signing: &mut parse::Signing,
    users: &BTreeMap<String, User>,
) -> Result<()> {
    for (name, user) in users {
        if let Some(key) = &user.signing_key {
            let signer = crate::signing::Signer {
                key: key.clone(),
                directories: user.signing_directories.clone(),
            };
            if signing.signers.insert(name.clone(), signer).is_some() {
                return Err(Error::DeclarationInvalid {
                    file: file.to_owned(),
                    table: format!("[users.{name}]"),
                    rule: "signer declared twice".into(),
                });
            }
        } else if user.signing_directories.is_some() {
            return Err(Error::DeclarationInvalid {
                file: file.to_owned(),
                table: format!("[users.{name}]"),
                rule: "signing_directories requires signing_key".into(),
            });
        }
    }
    Ok(())
}

fn overlay_defaults(own: Defaults, base: &Defaults) -> Defaults {
    Defaults {
        inherit: own.inherit.or(base.inherit),
        required: own.required.or(base.required),
        default: own.default.or_else(|| base.default.clone()),
    }
}

/// A declaration's own fields over the ones it inherits. The custody fields
/// move as one group: a profile that says who holds its value says all of it.
/// `recoverable_by` is not of that group, so a profile adds or clears recovery
/// keys without restating who holds the value.
fn overlay(own: &Declaration, base: &Declaration) -> Declaration {
    let custody_written = own.held_by.is_some()
        || own.shared_with.is_some()
        || own.carried_by.is_some()
        || own.shared.is_some();
    let custody = if custody_written { own } else { base };
    Declaration {
        key: own.key.clone(),
        derived_variable: own.derived_variable.clone(),
        variable: own.variable.clone().or_else(|| base.variable.clone()),
        description: own.description.clone().or_else(|| base.description.clone()),
        required: own.required.clone().or_else(|| base.required.clone()),
        default: own.default.clone().or_else(|| base.default.clone()),
        kind: own.kind.clone().or_else(|| base.kind.clone()),
        generate: own.generate.clone().or_else(|| base.generate.clone()),
        as_path: own.as_path.or(base.as_path),
        redact: own.redact.or(base.redact),
        prompt: own.prompt.clone().or_else(|| base.prompt.clone()),
        stored: own.stored.or(base.stored),
        composed: own.composed.clone().or_else(|| base.composed.clone()),
        encoding: own.encoding.clone().or_else(|| base.encoding.clone()),
        extract: own.extract.clone().or_else(|| base.extract.clone()),
        convert_from: own
            .convert_from
            .clone()
            .or_else(|| base.convert_from.clone()),
        held_by: custody.held_by.clone(),
        shared_with: custody.shared_with.clone(),
        carried_by: custody.carried_by.clone(),
        shared: custody.shared,
        recoverable_by: own
            .recoverable_by
            .clone()
            .or_else(|| base.recoverable_by.clone()),
        format: own.format.clone().or_else(|| base.format.clone()),
        sops_key: own.sops_key.clone().or_else(|| base.sops_key.clone()),
        rotation: own.rotation.clone().or_else(|| base.rotation.clone()),
        expires: own.expires.clone().or_else(|| base.expires.clone()),
        retirement: own.retirement.or(base.retirement),
        mode: own.mode.clone().or_else(|| base.mode.clone()),
        path: own.path.clone().or_else(|| base.path.clone()),
        owner: own.owner.clone().or_else(|| base.owner.clone()),
        group: own.group.clone().or_else(|| base.group.clone()),
        needed_for: own.needed_for.clone().or_else(|| base.needed_for.clone()),
        accept_unencrypted_boot: own.accept_unencrypted_boot.or(base.accept_unencrypted_boot),
        delivery: own.delivery.clone().or_else(|| base.delivery.clone()),
        intermediary: own.intermediary.or(base.intermediary),
        fallback: own.fallback.clone().or_else(|| base.fallback.clone()),
        restart_units: own
            .restart_units
            .clone()
            .or_else(|| base.restart_units.clone()),
        reload_units: own
            .reload_units
            .clone()
            .or_else(|| base.reload_units.clone()),
    }
}

struct Judge<'a> {
    file: &'a str,
    users: &'a BTreeMap<String, User>,
    recovery_keys: &'a BTreeMap<String, RecoveryKey>,
}

impl Judge<'_> {
    fn override_policies(&self, rotation: &BTreeMap<String, crate::model::Interval>) -> Result<()> {
        for (name, user) in self.users {
            for scope in user.per_host.values().chain(user.per_tag.values()) {
                for update in scope.add.values().chain(scope.force.values()) {
                    if let Some(policy) = &update.rotation
                        && !rotation.contains_key(policy)
                    {
                        return Err(self.invalid(
                            &format!("[users.{name}]"),
                            format!("override names undeclared rotation policy '{policy}'"),
                        ));
                    }
                }
            }
        }
        Ok(())
    }

    fn invalid(&self, table: &str, rule: impl Into<String>) -> Error {
        Error::DeclarationInvalid {
            file: self.file.to_owned(),
            table: table.to_owned(),
            rule: rule.into(),
        }
    }

    fn refused(&self, table: &str, field: &str, reason: &str) -> Error {
        Error::DeclarationFieldRefused {
            file: self.file.to_owned(),
            table: table.to_owned(),
            field: field.to_owned(),
            reason: reason.to_owned(),
        }
    }

    fn profile(
        &self,
        name: &str,
        profile: &Profile,
        base: Option<&Profile>,
    ) -> Result<BTreeMap<String, Effective>> {
        let at = format!("[profiles.{name}]");
        if profile.defaults.inherit == Some(false) && profile.declarations.is_empty() {
            return Err(self.invalid(
                &at,
                "sets inherit = false and declares no secret of its own",
            ));
        }
        let mut written: BTreeMap<&String, Declaration> = BTreeMap::new();
        if let Some(base) = base {
            for (entry, declaration) in &base.declarations {
                written.insert(entry, declaration.clone());
            }
        }
        for (entry, declaration) in &profile.declarations {
            let merged = match written.get(entry) {
                Some(inherited) => overlay(declaration, inherited),
                None => declaration.clone(),
            };
            written.insert(entry, merged);
        }
        let mut effective = BTreeMap::new();
        let mut variables: BTreeMap<String, String> = BTreeMap::new();
        for (entry, declaration) in written {
            let here = format!("[profiles.{name}.{}]", declaration.key);
            let one = self.declaration(&here, declaration, &profile.defaults)?;
            if let Some(first) = variables.insert(one.variable.clone(), one.key.clone()) {
                return Err(Error::DeclarationNameCollision {
                    at: format!("{}: {at}", self.file),
                    first,
                    second: one.key,
                    what: "variable",
                    name: one.variable,
                });
            }
            effective.insert(entry.clone(), one);
        }
        self.graph(&at, &effective, &variables)?;
        self.presence(&at, &effective)?;
        self.generated_files(name, &effective)?;
        Ok(effective)
    }

    /// The conversion a declaration's `type` asks for, taking `format` and
    /// `from` with it, so that what is left is judged as any derived
    /// declaration is.
    fn conversion(&self, at: &str, written: &mut Declaration) -> Result<Option<Conversion>> {
        let Some(kind) = written.kind.as_deref().and_then(KeyType::from_name) else {
            if written.convert_from.is_some() {
                return Err(self.refused(at, "from", parse::NO_CONVERSION));
            }
            if written
                .format
                .as_deref()
                .is_some_and(|format| KeyEncoding::from_name(format).is_some())
            {
                return Err(self.refused(at, "format", NO_KEY_ENCODING));
            }
            return Ok(None);
        };
        if written.composed.is_some() || written.extract.is_some() || written.encoding.is_some() {
            return Err(self.invalid(
                at,
                "converts another declaration's value, so it sets no composed, extract or encoding; those belong on the declaration `from` names",
            ));
        }
        let from = written.convert_from.take().ok_or_else(|| {
            self.invalid(
                at,
                format!(
                    "sets the conversion type {} without `from`, which names the declaration converted",
                    kind.as_str()
                ),
            )
        })?;
        let format = match written.format.take() {
            None => KeyEncoding::default(),
            Some(format) => KeyEncoding::from_name(&format).ok_or_else(|| {
                self.invalid(
                    at,
                    "beside a conversion `type`, `format` is pem or der; the ciphertext format belongs on the declaration `from` names",
                )
            })?,
        };
        if format == KeyEncoding::Der && !kind.has_der() {
            return Err(self.invalid(
                at,
                format!(
                    "asks for {} as der; a chain is several certificates, which only pem carries",
                    kind.as_str()
                ),
            ));
        }
        if format == KeyEncoding::Der && written.as_path != Some(true) {
            return Err(self.invalid(
                at,
                "asks for der, whose bytes no environment variable carries; set as_path = true to deliver a file",
            ));
        }
        Ok(Some(Conversion { kind, format, from }))
    }

    fn declaration(
        &self,
        at: &str,
        mut written: Declaration,
        defaults: &Defaults,
    ) -> Result<Effective> {
        let conversion = self.conversion(at, &mut written)?;
        let derived = conversion.is_some()
            || written.composed.is_some()
            || written
                .extract
                .as_ref()
                .is_some_and(|extract| extract.from.is_some());
        if written.composed.is_some()
            && (written.default.is_some()
                || written.kind.is_some()
                || written.encoding.is_some()
                || written.extract.is_some())
        {
            return Err(self.invalid(
                at,
                "a `composed` declaration is derived, so it sets no default, type, encoding or extract",
            ));
        }
        if derived && written.default.is_some() {
            return Err(self.invalid(at, "a declaration derived with `from` sets no default"));
        }
        let unstored = written.stored == Some(false);
        let asking = self.asking(at, &written, derived)?;
        let explicit = written.required.clone();
        if matches!(explicit, Some(Required::Flag(true))) && written.default.is_some() {
            return Err(self.invalid(at, "sets both `default` and `required = true`"));
        }
        let default = if derived || unstored || asking.is_some() || explicit.is_some() {
            written.default.clone()
        } else {
            written.default.clone().or_else(|| defaults.default.clone())
        };
        let (required, at_least_one, exactly_one) = match explicit {
            Some(Required::Flag(flag)) => (flag, Vec::new(), Vec::new()),
            Some(Required::Groups {
                at_least_one,
                exactly_one,
            }) => (false, at_least_one, exactly_one),
            None if default.is_some() => (false, Vec::new(), Vec::new()),
            None => (defaults.required.unwrap_or(true), Vec::new(), Vec::new()),
        };
        if asking.is_some() && !unstored && !required {
            return Err(self.invalid(
                at,
                "sets `prompt` on a value that is not required; safix asks for a stored value only when its absence would refuse the run, so set `required = true` or drop `prompt`",
            ));
        }
        let storing = if unstored || derived {
            if derived && placement_written(&written) {
                return Err(self.invalid(
                    at,
                    "is derived rather than stored, so it has no placement; drop its custody and storage fields",
                ));
            }
            None
        } else {
            Some(self.storing(at, &written)?)
        };
        let generating = self.generating(at, &written, derived)?;
        Ok(Effective {
            variable: written
                .variable
                .clone()
                .unwrap_or_else(|| written.derived_variable.clone()),
            key: written.key,
            description: written.description,
            required,
            at_least_one,
            exactly_one,
            default,
            kind: written.kind,
            as_path: written.as_path.unwrap_or(false),
            redact: written.redact,
            asking,
            unstored,
            composed: written.composed,
            encoding: written.encoding,
            extract: written.extract,
            conversion,
            storing,
            generating,
        })
    }

    /// What `generate` mints, which needs a stored value and a `type`.
    fn generating(
        &self,
        at: &str,
        written: &Declaration,
        derived: bool,
    ) -> Result<Option<Generating>> {
        let Some(generate) = &written.generate else {
            return Ok(None);
        };
        if derived {
            return Err(self.invalid(
                at,
                "is derived rather than stored, so nothing is generated into it; drop `generate`",
            ));
        }
        let kind = written.kind.as_deref().and_then(TypedKind::from_name);
        if kind.is_none()
            && (!generate.options.is_empty()
                || generate.script.is_empty() && generate.prompts.is_empty())
        {
            return Err(self.invalid(at,"a generator without a type needs a script or persisted prompts and takes no typed options"));
        }
        if kind.is_some()
            && (!generate.script.is_empty()
                || !generate.prompts.is_empty()
                || !generate.dependencies.is_empty())
        {
            return Err(self.invalid(
                at,
                "a typed generator takes no script, prompts or dependencies",
            ));
        }
        Ok(Some(Generating {
            kind,
            written: generate.clone(),
        }))
    }

    /// How a value is asked for, refusing what contradicts asking for it or
    /// keeping it nowhere.
    fn asking(&self, at: &str, written: &Declaration, derived: bool) -> Result<Option<Asking>> {
        let unstored = written.stored == Some(false);
        let asking = match &written.prompt {
            None | Some(Prompt::Off) => None,
            Some(Prompt::On) => Some(Asking {
                kind: PromptKind::Hidden.as_str().to_owned(),
                description: written.description.clone(),
                table: false,
            }),
            Some(Prompt::Table { kind, description }) => Some(Asking {
                kind: kind
                    .clone()
                    .unwrap_or_else(|| PromptKind::Hidden.as_str().to_owned()),
                description: description.clone().or_else(|| written.description.clone()),
                table: true,
            }),
        };
        if derived && (asking.is_some() || written.stored.is_some()) {
            return Err(self.invalid(
                at,
                "is derived from other declarations, so safix neither asks for it nor stores it; drop `prompt` and `stored`",
            ));
        }
        if unstored {
            if written.prompt == Some(Prompt::Off) {
                return Err(self.invalid(
                    at,
                    "sets both `stored = false` and `prompt = false`; a value that is not stored is asked for each run",
                ));
            }
            if written.default.is_some() || written.generate.is_some() {
                return Err(self.invalid(
                    at,
                    "sets `stored = false` beside `default` or `generate`; the value is asked for each run, and nothing stands in for it",
                ));
            }
            if placement_written(written) {
                return Err(self.invalid(
                    at,
                    "sets `stored = false`, so it has no placement; drop its custody and storage fields, or declare it in a profile that does not inherit them",
                ));
            }
        } else if asking.is_some() && (written.default.is_some() || written.generate.is_some()) {
            return Err(self.invalid(
                at,
                "sets `prompt` beside `default` or `generate`; one value has one source",
            ));
        }
        Ok(asking)
    }

    fn user(&self, at: &str, field: &str, user: &str) -> Result<()> {
        if self.users.contains_key(user) {
            Ok(())
        } else if self.recovery_keys.contains_key(user) {
            Err(self.invalid(
                at,
                format!("`{field}` names '{user}', a recovery key, which holds nothing; name it in `recoverable_by`"),
            ))
        } else {
            Err(self.invalid(
                at,
                format!("`{field}` names '{user}', which is not a declared user of [users]"),
            ))
        }
    }

    fn distinct(&self, at: &str, field: &str, names: &[String]) -> Result<()> {
        let unique: BTreeSet<&String> = names.iter().collect();
        if unique.len() == names.len() {
            Ok(())
        } else {
            Err(self.invalid(at, format!("`{field}` names one user twice")))
        }
    }

    fn custody(&self, at: &str, written: &Declaration) -> Result<Custody> {
        if written.held_by.is_some() && written.carried_by.is_some() {
            return Err(self.invalid(
                at,
                "sets both `held_by` and `carried_by`; one value has one kind of custody",
            ));
        }
        if let Some(carriers) = &written.carried_by {
            if written.shared_with.is_some() {
                return Err(self.invalid(
                    at,
                    "sets `shared_with` beside `carried_by`; the carriers are the whole of a carried value's audience",
                ));
            }
            if carriers.is_empty() {
                return Err(self.invalid(at, "`carried_by` names nobody"));
            }
            self.distinct(at, "carried_by", carriers)?;
            for carrier in carriers {
                self.user(at, "carried_by", carrier)?;
            }
            let mut carriers = carriers.clone();
            carriers.sort();
            return Ok(Custody::Carried {
                carriers,
                shared: written.shared.unwrap_or(false),
            });
        }
        if written.shared.is_some() {
            return Err(self.invalid(
                at,
                "sets `shared` without `carried_by`; `shared` says whether carriers hold one value",
            ));
        }
        let holder = if let Some(holder) = &written.held_by {
            holder.clone()
        } else {
            let mut users = self.users.keys();
            let (Some(sole), None) = (users.next(), users.next()) else {
                return Err(self.invalid(
                    at,
                    format!(
                        "names no holder, and with {} users declared none is implied; set `held_by` or `carried_by`",
                        self.users.len()
                    ),
                ));
            };
            sole.clone()
        };
        self.user(at, "held_by", &holder)?;
        let mut shared_with = written.shared_with.clone().unwrap_or_default();
        self.distinct(at, "shared_with", &shared_with)?;
        for grantee in &shared_with {
            if self.recovery_keys.contains_key(grantee) {
                self.user(at, "shared_with", grantee)?;
            }
            if *grantee == holder {
                return Err(self.invalid(
                    at,
                    format!("`shared_with` names '{holder}', who already holds it, so the grant widens nothing"),
                ));
            }
        }
        shared_with.sort();
        Ok(Custody::Held {
            holder,
            shared_with,
        })
    }

    fn recoverable_by(&self, at: &str, written: &Declaration) -> Result<Vec<String>> {
        let mut names = written.recoverable_by.clone().unwrap_or_default();
        names.sort();
        if names.windows(2).any(|pair| pair.first() == pair.last()) {
            return Err(self.invalid(at, "`recoverable_by` names one recovery key twice"));
        }
        match names
            .iter()
            .find(|name| !self.recovery_keys.contains_key(*name))
        {
            Some(name) => Err(self.invalid(
                at,
                format!("`recoverable_by` names '{name}', which [recovery_keys] does not declare"),
            )),
            None => Ok(names),
        }
    }

    fn storing(&self, at: &str, written: &Declaration) -> Result<Storing> {
        let accepted = written.accept_unencrypted_boot.unwrap_or(false);
        let bootloader = written.needed_for.as_deref() == Some("bootloader");
        if bootloader && !accepted {
            return Err(self.invalid(
                at,
                format!(
                    "`{}` has needed_for = \"bootloader\", so the boot loader writes its value to the boot partition, which on most machines is not encrypted; set accept_unencrypted_boot = true to accept that",
                    written.key
                ),
            ));
        }
        if accepted && !bootloader {
            return Err(self.invalid(
                at,
                format!(
                    "`{}` sets accept_unencrypted_boot, which only needed_for = \"bootloader\" takes",
                    written.key
                ),
            ));
        }
        Ok(Storing {
            custody: self.custody(at, written)?,
            recoverable_by: self.recoverable_by(at, written)?,
            format: written.format.clone().unwrap_or_else(|| "yaml".to_owned()),
            sops_key: written.sops_key.clone(),
            rotation: written.rotation.clone(),
            expires: written.expires.clone(),
            retirement: written.retirement,
            mode: written.mode.clone(),
            path: written.path.clone(),
            owner: written.owner.clone(),
            group: written.group.clone(),
            needed_for: written
                .needed_for
                .clone()
                .unwrap_or_else(|| "services".to_owned()),
            accept_unencrypted_boot: accepted,
            delivery: written
                .delivery
                .clone()
                .unwrap_or_else(|| "link".to_owned()),
            intermediary: written.intermediary.unwrap_or(false),
            fallback: written.fallback.clone().unwrap_or_default(),
            restart_units: written.restart_units.clone().unwrap_or_default(),
            reload_units: written.reload_units.clone().unwrap_or_default(),
        })
    }

    /// `composed` references and `from` sources name declarations of this
    /// profile, and together form no cycle.
    fn graph(
        &self,
        at: &str,
        effective: &BTreeMap<String, Effective>,
        variables: &BTreeMap<String, String>,
    ) -> Result<()> {
        let entry_of_variable: BTreeMap<&str, &str> = effective
            .iter()
            .map(|(entry, one)| (one.variable.as_str(), entry.as_str()))
            .collect();
        let mut edges: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
        for (entry, one) in effective {
            let mut targets = Vec::new();
            if let Some(template) = &one.composed {
                let segments = composed::parse(template)
                    .map_err(|rule| self.invalid(at, format!("`{}` composed {rule}", one.key)))?;
                for reference in composed::references(&segments) {
                    let target = entry_of_variable.get(reference).ok_or_else(|| {
                        self.invalid(
                            at,
                            format!("`{}` composes ${{{reference}}}, which no declaration of this profile is", one.key),
                        )
                    })?;
                    targets.push(*target);
                }
            }
            if let Some(source) = one
                .extract
                .as_ref()
                .and_then(|extract| extract.from.as_ref())
                .or(one.conversion.as_ref().map(|conversion| &conversion.from))
            {
                let (target, read) = effective.get_key_value(source).ok_or_else(|| {
                    self.invalid(
                        at,
                        format!(
                            "`{}` reads from '{source}', which this profile does not declare",
                            one.key
                        ),
                    )
                })?;
                self.source(at, one, read)?;
                targets.push(target.as_str());
            }
            edges.insert(entry, targets);
        }
        let _ = variables;
        let mut done: BTreeSet<&str> = BTreeSet::new();
        for start in edges.keys() {
            let mut path = Vec::new();
            if let Some(cycle) = find_cycle(start, &edges, &mut path, &mut done) {
                return Err(self.invalid(
                    at,
                    format!("`composed` and `from` form a cycle through {cycle}"),
                ));
            }
        }
        Ok(())
    }

    /// What `from` may name: not a converted declaration, whose own source is
    /// the one to read, and for a conversion not a PKCS#12 archive.
    fn source(&self, at: &str, one: &Effective, read: &Effective) -> Result<()> {
        if read.conversion.is_some() {
            return Err(self.invalid(
                at,
                format!(
                    "`{}` reads from `{}`, which is converted itself; name the declaration that one reads from",
                    one.key, read.key
                ),
            ));
        }
        let remedy = match read.kind.as_deref() {
            Some("x509_identity") => {
                "an x509_identity, which is a PKCS#12 archive and is not decoded; convert the certificate or private_key output of its generator"
            }
            Some("pkcs12_keystore") => {
                "a pkcs12_keystore, which is a PKCS#12 archive and is not decoded; convert the declaration its key or certificate comes from"
            }
            _ => return Ok(()),
        };
        if one.conversion.is_some() {
            return Err(self.invalid(
                at,
                format!("`{}` converts `{}`, {remedy}", one.key, read.key),
            ));
        }
        Ok(())
    }

    /// Every `generate.files` entry, and every entry an option names as a
    /// source, is a declaration of the same profile.
    fn generated_files(
        &self,
        profile: &str,
        effective: &BTreeMap<String, Effective>,
    ) -> Result<()> {
        for one in effective.values() {
            let Some(generating) = &one.generating else {
                continue;
            };
            for (entry, file) in &generating.written.files {
                if effective
                    .get(entry)
                    .is_some_and(|target| target.unstored || target.asking.is_some())
                {
                    return Err(self.invalid(
                        &format!("[profiles.{profile}.{}]", one.key),
                        format!(
                            "`generate.files` names `{}`, which is asked for rather than generated",
                            file.key
                        ),
                    ));
                }
                if !effective.contains_key(entry) {
                    return Err(self.invalid(
                        &format!("[profiles.{profile}.{}]", one.key),
                        format!(
                            "`generate.files` names `{}`, which profile '{profile}' does not declare",
                            file.key
                        ),
                    ));
                }
            }
            let Some(kind) = generating.kind else {
                continue;
            };
            for option in crate::typed::options::sources(kind) {
                let Some(OptionValue::Str(key)) = generating.written.options.get(*option) else {
                    continue;
                };
                let rule = match super::names::entry_of(key) {
                    None => {
                        format!("`generate.{option}` names `{key}`, which is not a declaration key")
                    }
                    Some(entry) => match effective.get(&entry) {
                        None => format!(
                            "`generate.{option}` names `{key}`, which profile '{profile}' does not declare"
                        ),
                        Some(source) if source.unstored => format!(
                            "`generate.{option}` names `{key}`, which is asked for each run rather than stored, so a generator cannot read it"
                        ),
                        Some(source) if source.storing.is_none() => format!(
                            "`generate.{option}` names `{key}`, which is derived rather than stored, so a generator cannot read it"
                        ),
                        Some(_) => continue,
                    },
                };
                return Err(self.invalid(&format!("[profiles.{profile}.{}]", one.key), rule));
            }
        }
        Ok(())
    }

    /// Every presence group has one mode and at least two members.
    fn presence(&self, at: &str, effective: &BTreeMap<String, Effective>) -> Result<()> {
        let mut groups: BTreeMap<&str, (bool, Vec<&str>)> = BTreeMap::new();
        for one in effective.values() {
            for (exact, group) in one
                .at_least_one
                .iter()
                .map(|group| (false, group))
                .chain(one.exactly_one.iter().map(|group| (true, group)))
            {
                let (mode, members) = groups.entry(group).or_insert((exact, Vec::new()));
                if *mode != exact {
                    return Err(self.invalid(
                        at,
                        format!("presence group '{group}' is used both as at_least_one and as exactly_one"),
                    ));
                }
                members.push(&one.key);
            }
        }
        for (group, (_, members)) in groups {
            if members.len() < 2 {
                return Err(self.invalid(
                    at,
                    format!("presence group '{group}' has one member; a group is a choice between at least two"),
                ));
            }
        }
        Ok(())
    }
}

/// Why `pem` and `der` are refused where nothing is converted.
const NO_KEY_ENCODING: &str = "pem and der are the encodings of a conversion `type`; on a stored \
    declaration `format` is the ciphertext format";

fn placement_written(written: &Declaration) -> bool {
    written.held_by.is_some()
        || written.shared_with.is_some()
        || written.carried_by.is_some()
        || written.shared.is_some()
        || written.recoverable_by.is_some()
        || written.format.is_some()
        || written.sops_key.is_some()
        || written.rotation.is_some()
        || written.expires.is_some()
        || written.retirement.is_some()
        || written.mode.is_some()
        || written.path.is_some()
        || written.owner.is_some()
        || written.group.is_some()
        || written.needed_for.is_some()
        || written.accept_unencrypted_boot.is_some()
        || written.delivery.is_some()
        || written.intermediary.is_some()
        || written.fallback.is_some()
        || written.restart_units.is_some()
        || written.reload_units.is_some()
}

/// A cycle reachable from `node`, named as `'a' -> 'b' -> 'a'`.
fn find_cycle<'a>(
    node: &'a str,
    edges: &BTreeMap<&'a str, Vec<&'a str>>,
    path: &mut Vec<&'a str>,
    done: &mut BTreeSet<&'a str>,
) -> Option<String> {
    if done.contains(node) {
        return None;
    }
    if let Some(at) = path.iter().position(|seen| *seen == node) {
        let cycle: Vec<String> = path
            .get(at..)
            .unwrap_or_default()
            .iter()
            .chain(std::iter::once(&node))
            .map(|name| format!("'{name}'"))
            .collect();
        return Some(cycle.join(" -> "));
    }
    path.push(node);
    for next in edges.get(node).into_iter().flatten() {
        if let Some(cycle) = find_cycle(next, edges, path, done) {
            return Some(cycle);
        }
    }
    path.pop();
    done.insert(node);
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    const HEAD: &str =
        "[project]\nname = \"demo\"\nrevision = \"1.0\"\n[users.alice]\nrecipient = \"age1x\"\n";

    fn one<'d>(declared: &'d Declarations, profile: &str, entry: &str) -> &'d Effective {
        declared
            .profiles
            .get(profile)
            .and_then(|entries| entries.get(entry))
            .unwrap()
    }

    fn declarations(body: &str) -> Result<Declarations> {
        Declarations::from_file(parse::parse_named(&format!("{HEAD}{body}"), "safix.toml")?)
    }

    #[test]
    fn a_conversion_is_derived_and_takes_its_encoding_from_format() {
        let declared = declarations(
            "[profiles.default]\nTLS = { format = \"binary\" }\n\
             CERT = { type = \"x509_certificate\", from = \"TLS\" }\n\
             [profiles.production]\nCERT = { format = \"der\", as_path = true }\n",
        )
        .unwrap();
        let cert = one(&declared, "default", "cert");
        assert_eq!(
            cert.conversion,
            Some(Conversion {
                kind: KeyType::Certificate,
                format: KeyEncoding::Pem,
                from: "tls".to_owned(),
            })
        );
        assert_eq!(cert.storing, None);
        let production = one(&declared, "production", "cert");
        assert_eq!(
            production.conversion.as_ref().map(|one| one.format),
            Some(KeyEncoding::Der)
        );
        assert_eq!(
            one(&declared, "default", "tls")
                .storing
                .as_ref()
                .map(|storing| storing.format.as_str()),
            Some("binary")
        );
    }

    #[test]
    fn key_encodings_and_sources_without_a_conversion_are_refused_by_name() {
        for (body, field) in [
            ("A = { format = \"pem\" }", "`format`"),
            ("A = { type = \"password\", format = \"der\" }", "`format`"),
            ("A = {}\nB = { from = \"A\" }", "`from`"),
            (
                "A = {}\nB = { type = \"x509_identity\", from = \"A\" }",
                "`from`",
            ),
        ] {
            let error = declarations(&format!("[profiles.default]\n{body}\n")).unwrap_err();
            assert_eq!(
                error.code().as_str(),
                "safix::declaration_field_refused",
                "{body}: {error}"
            );
            assert!(error.to_string().contains(field), "{body}: {error}");
        }
    }

    #[test]
    fn a_conversion_is_refused_each_misuse() {
        for (fields, says) in [
            ("type = \"x509_certificate\"", "without `from`"),
            (
                "type = \"x509_certificate\", from = \"TLS\", format = \"binary\"",
                "is pem or der",
            ),
            (
                "type = \"x509_certificate\", from = \"TLS\", format = \"der\"",
                "as_path = true",
            ),
            (
                "type = \"x509_certificate_chain\", from = \"TLS\", format = \"der\", as_path = true",
                "only pem carries",
            ),
            (
                "type = \"x509_certificate\", from = \"TLS\", encoding = \"base64\"",
                "sets no composed, extract or encoding",
            ),
            (
                "type = \"x509_certificate\", from = \"TLS\", mode = \"0444\"",
                "has no placement",
            ),
            (
                "type = \"x509_certificate\", from = \"TLS\", default = \"d\"",
                "sets no default",
            ),
            (
                "type = \"x509_certificate\", from = \"TLS\", generate = true",
                "nothing is generated into it",
            ),
            (
                "type = \"x509_certificate\", from = \"NONE\"",
                "does not declare",
            ),
            (
                "type = \"x509_certificate\", from = \"OTHER\"",
                "is converted itself",
            ),
            (
                "from = \"OTHER\", extract = { format = \"json\", pointer = \"/a\" }",
                "is converted itself",
            ),
            (
                "type = \"pkcs8_private_key\", from = \"P12\"",
                "PKCS#12 archive",
            ),
        ] {
            let error = declarations(&format!(
                "[profiles.default]\nTLS = {{}}\nP12 = {{ type = \"x509_identity\" }}\n\
                 OTHER = {{ type = \"x509_issuer_chain\", from = \"TLS\" }}\nX = {{ {fields} }}\n"
            ))
            .unwrap_err();
            assert_eq!(
                error.code().as_str(),
                "safix::declaration_invalid",
                "{fields}: {error}"
            );
            assert!(error.to_string().contains(says), "{fields}: {error}");
        }
    }

    #[test]
    fn a_profile_inherits_field_by_field_and_places_its_own_value() {
        let declared = declarations(
            "[profiles.default]\nAPI_TOKEN = { description = \"token\", format = \"json\" }\n\
             [profiles.production]\nAPI_TOKEN = { rotation = \"q\" }\n",
        )
        .unwrap();
        let production = one(&declared, "production", "api_token");
        assert_eq!(production.description.as_deref(), Some("token"));
        let storing = production.storing.as_ref().unwrap();
        assert_eq!(storing.format, "json");
        assert_eq!(storing.rotation.as_deref(), Some("q"));
    }

    #[test]
    fn a_default_makes_a_declaration_optional() {
        let declared =
            declarations("[profiles.default]\nPORT = { default = \"8080\" }\nAPI = {}\n").unwrap();
        assert!(!one(&declared, "default", "port").required);
        assert!(one(&declared, "default", "api").required);
    }

    #[test]
    fn a_default_beside_required_true_is_refused() {
        let error =
            declarations("[profiles.default]\nPORT = { default = \"1\", required = true }\n")
                .unwrap_err();
        assert_eq!(error.code().as_str(), "safix::declaration_invalid");
    }

    #[test]
    fn a_composition_cycle_is_refused() {
        let error = declarations(
            "[profiles.default]\nA = { composed = \"${B}\" }\nB = { composed = \"${A}\" }\n",
        )
        .unwrap_err();
        assert!(error.to_string().contains("cycle"), "{error}");
    }

    #[test]
    fn a_presence_group_of_one_is_refused() {
        let error =
            declarations("[profiles.default]\nA = { required = { at_least_one = \"creds\" } }\n")
                .unwrap_err();
        assert!(error.to_string().contains("one member"), "{error}");
    }

    #[test]
    fn two_users_and_no_holder_is_refused() {
        let error =
            declarations("[users.bob]\nrecipient = \"age1y\"\n[profiles.default]\nA = {}\n")
                .unwrap_err();
        assert!(error.to_string().contains("held_by"), "{error}");
    }

    #[test]
    fn an_explicit_variable_colliding_with_another_key_is_refused() {
        let error =
            declarations("[profiles.default]\nA = {}\nb = { variable = \"A\" }\n").unwrap_err();
        assert_eq!(error.code().as_str(), "safix::declaration_name_collision");
    }

    /// A fresh directory standing in for a repository, removed by the caller.
    fn repository(name: &str) -> std::path::PathBuf {
        let root = std::env::temp_dir().join(format!("safix-merge-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        root.canonicalize().unwrap()
    }

    fn write(root: &std::path::Path, relative: &str, body: &str) -> std::path::PathBuf {
        let path = root.join(relative).join("safix.toml");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, body).unwrap();
        path
    }

    fn head(extends: &[&str]) -> String {
        let quoted: Vec<String> = extends.iter().map(|target| format!("{target:?}")).collect();
        format!(
            "[project]\nname = \"demo\"\nrevision = \"1.0\"\nextends = [{}]\n[users.alice]\nrecipient = \"age1x\"\n",
            quoted.join(", ")
        )
    }

    #[test]
    fn personal_installations_refuse_ownership_and_early_phases() {
        let root = repository("personal");
        for field in [
            "owner = \"root\"",
            "group = \"wheel\"",
            "needed_for = \"users\"",
        ] {
            write(
                &root,
                "",
                &format!("{}[profiles.default]\nTOKEN = {{ {field} }}\n", head(&[])),
            );
            let error = crate::declaration_file::resolve_machine(&root, "alice", Some("alice"))
                .unwrap_err();
            assert!(error.to_string().contains("home installation"), "{error}");
        }
        let _ = std::fs::remove_dir_all(root);
    }

    #[test]
    fn an_explicit_file_outside_the_repository_does_not_grant_access_to_its_neighbours() {
        let root = repository("explicit");
        let outside = repository("external");
        let entry = write(&outside, "entry", &head(&[]));
        assert_eq!(load(&entry, &root).unwrap().users(), ["alice"]);
        write(&outside, "entry/other", &head(&[]));
        write(&root, "other", &head(&[]));
        write(&outside, "entry", &head(&["other"]));
        let error = load(&entry, &root).unwrap_err();
        assert!(error.to_string().contains("outside the repository"));
        let _ = std::fs::remove_dir_all(root);
        let _ = std::fs::remove_dir_all(outside);
    }

    #[test]
    fn a_diamond_applies_its_shared_ancestor_once() {
        let root = repository("diamond");
        write(
            &root,
            "base",
            &format!(
                "{}[profiles.default]\nA = {{ description = \"base\" }}\n",
                head(&[])
            ),
        );
        write(
            &root,
            "left",
            &format!(
                "{}[profiles.default]\nA = {{ description = \"left\" }}\n",
                head(&["../base"])
            ),
        );
        write(
            &root,
            "right",
            &format!("{}[profiles.default]\nB = {{}}\n", head(&["../base"])),
        );
        let child = write(&root, "child", &head(&["../left", "../right"]));
        let declared = load(&child, &root).unwrap();
        let _ = std::fs::remove_dir_all(&root);
        assert_eq!(
            one(&declared, "default", "a").description.as_deref(),
            Some("left")
        );
        assert!(declared.profiles.get("default").unwrap().contains_key("b"));
    }

    #[test]
    fn a_child_replaces_declarations_and_scopes_and_merges_storage() {
        let root = repository("child");
        write(
            &root,
            "parent",
            &format!(
                "{}[storage]\nencrypted = \"vault\"\n[profiles.default]\nA = {{ description = \"parent\", format = \"json\" }}\nB = {{}}\n[scopes.web]\nsecrets = [\"A\", \"B\"]\n",
                head(&[])
            ),
        );
        let child = write(
            &root,
            "child",
            &format!(
                "{}[storage]\nplaintext_outputs = \"out\"\n[profiles.default]\nA = {{ description = \"child\" }}\n[scopes.web]\nsecrets = [\"A\"]\n",
                head(&["../parent"])
            ),
        );
        let declared = load(&child, &root).unwrap();
        let _ = std::fs::remove_dir_all(&root);
        let a = one(&declared, "default", "a");
        assert_eq!(a.description.as_deref(), Some("child"));
        assert_eq!(
            a.storing.as_ref().unwrap().format,
            "yaml",
            "a replaced declaration keeps none of the parent's fields"
        );
        assert_eq!(
            declared.scopes.get("web").unwrap(),
            &vec![String::from("a")]
        );
        assert_eq!(declared.storage.encrypted, "vault");
        assert_eq!(declared.storage.plaintext_outputs, "out");
        assert_eq!(declared.project.name, "demo");
    }

    #[test]
    fn an_extends_cycle_is_refused() {
        let root = repository("cycle");
        write(&root, "left", &head(&["../right"]));
        let right = write(&root, "right", &head(&["../left"]));
        let error = load(&right, &root).unwrap_err();
        let _ = std::fs::remove_dir_all(&root);
        assert_eq!(
            error.code().as_str(),
            "safix::declaration_extends_unresolvable"
        );
        assert!(error.to_string().contains("cycle"), "{error}");
    }

    #[test]
    fn a_missing_target_is_refused() {
        let root = repository("missing");
        let child = write(&root, "child", &head(&["../nowhere"]));
        let error = load(&child, &root).unwrap_err();
        let _ = std::fs::remove_dir_all(&root);
        assert_eq!(
            error.code().as_str(),
            "safix::declaration_extends_unresolvable"
        );
    }

    #[test]
    fn a_symlink_leading_outside_the_repository_is_refused() {
        let outside = repository("symlink-outside");
        write(&outside, "elsewhere", &head(&[]));
        let root = repository("symlink");
        std::os::unix::fs::symlink(outside.join("elsewhere"), root.join("inside")).unwrap();
        let child = write(&root, "child", &head(&["../inside"]));
        let error = load(&child, &root).unwrap_err();
        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::remove_dir_all(&outside);
        assert_eq!(
            error.code().as_str(),
            "safix::declaration_extends_unresolvable"
        );
        assert!(error.to_string().contains("inside"), "{error}");
        assert!(
            error.to_string().contains("real path in extends"),
            "{error}"
        );
    }

    #[test]
    fn a_sole_user_holds_what_names_no_holder() {
        let declared = declarations("[profiles.default]\nA = {}\n").unwrap();
        let custody = &one(&declared, "default", "a")
            .storing
            .as_ref()
            .unwrap()
            .custody;
        assert_eq!(
            custody,
            &Custody::Held {
                holder: String::from("alice"),
                shared_with: Vec::new(),
            }
        );
    }

    #[test]
    fn a_holder_grants_copies_and_carriers_share_or_hold_their_own() {
        let declared = declarations(
            "[users.bob]\nrecipient = \"age1y\"\n[profiles.default]\nA = { held_by = \"alice\", shared_with = [\"bob\"] }\nB = { carried_by = [\"alice\", \"bob\"], shared = true }\nC = { carried_by = [\"alice\", \"bob\"] }\n",
        )
        .unwrap();
        let custody = |entry| {
            one(&declared, "default", entry)
                .storing
                .as_ref()
                .unwrap()
                .custody
                .clone()
        };
        assert_eq!(custody("a").holders(), ["alice", "bob"]);
        assert!(matches!(
            custody("b"),
            Custody::Carried { shared: true, .. }
        ));
        assert!(matches!(
            custody("c"),
            Custody::Carried { shared: false, .. }
        ));
    }

    #[test]
    fn a_holder_naming_an_undeclared_user_is_refused() {
        let error = declarations("[profiles.default]\nA = { held_by = \"carol\" }\n").unwrap_err();
        assert_eq!(error.code().as_str(), "safix::declaration_invalid");
        assert!(error.to_string().contains("carol"), "{error}");
    }
}
