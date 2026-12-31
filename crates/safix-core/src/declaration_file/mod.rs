//! The declaration file, `safix.toml`, and the resolver that reads it without
//! nix.
//!
//! A project with no nix declares its users and secrets in `safix.toml`, in
//! secretspec's declaration vocabulary plus the custody fields safix needs.
//! [`load`] reads it and every file it extends into [`Declarations`];
//! [`resolve`] turns those into the [`Projection`] the runtime reads, which is
//! the same set of JSON values `nix eval` returns for `safix.lib.*` when a
//! flake reads the same file through `flake.safix.declarationFile`. The nix
//! resolver stays the reference, and a flake check holds the two to one
//! answer over a set of fixtures.
//!
//! No value ever enters a refusal from here: a refusal names the file, the
//! table and the key, and a `default` that a parse or a rule objected to is
//! described and not quoted.

pub mod composed;
mod contract;
pub mod edit;
mod expand;
mod fallback;
mod fleet;
mod machine;
mod merge;
pub(crate) mod names;
mod parse;
mod policy;
mod resolve;
mod source;
mod stores;
mod vault;

use std::path::{Path, PathBuf};

use serde_json::Value;

pub(crate) use machine::select_machine;
pub use machine::{MachineInstall, resolve_machine};
pub use merge::Declarations;
pub(crate) use merge::{load_checked, read_files};
pub use parse::{DeclarationFile, Resolver};

use crate::nix::Attribute;
use crate::{Error, Result};

/// The name a declaration file is found under.
pub const FILE_NAME: &str = "safix.toml";

/// The profile every other profile inherits from, and whose placements carry
/// the bare entry name.
pub const DEFAULT_PROFILE: &str = "default";

/// Read one declaration file's text, judging every rule the file alone decides.
///
/// No I/O: `extends` is recorded and not followed. Refusals name the file
/// `safix.toml`.
///
/// # Errors
///
/// Refuses text that is not TOML, a refused or unknown field, and a key or
/// value that breaks a rule of the vocabulary.
pub fn parse(text: &str) -> Result<DeclarationFile> {
    parse::parse_named(text, FILE_NAME)
}

/// Read a declaration file from disk, follow its `extends`, and merge.
///
/// Every declaration must be a regular file reached without following
/// symbolic links below `repository_root`.
///
/// # Errors
///
/// Every refusal of [`parse`], an `extends` target that is missing, outside the
/// repository or part of a cycle, and every rule that needs a whole profile.
pub fn load(path: &Path, repository_root: &Path) -> Result<Declarations> {
    merge::load(path, repository_root)
}

/// The writable checkout for this project's ciphertext, or the project itself.
///
/// # Errors
/// Refuses a malformed declaration, a linked path or an unfetched vault.
pub fn vault_root(root: &Path) -> Result<PathBuf> {
    vault_root_for(root, &load(&root.join(FILE_NAME), root)?)
}

/// Resolve storage from declarations whose sources the caller has already checked.
///
/// # Errors
/// Refuses an absent root, a linked path or an unfetched vault.
pub fn vault_root_for(root: &Path, declarations: &Declarations) -> Result<PathBuf> {
    let Some(relative) = vault_relative(declarations)? else {
        return Ok(root.to_path_buf());
    };
    crate::workspace::portable_vault::checkout(&crate::git::Git::from_environment(), root, relative)
}

pub(crate) fn vault_relative(declarations: &Declarations) -> Result<Option<&str>> {
    let Some(vault) = &declarations.fleet.vault else {
        return Ok(None);
    };
    let relative = vault
        .root
        .as_deref()
        .ok_or_else(|| Error::DeclarationInvalid {
            file: declarations.file.clone(),
            table: "[vault]".to_owned(),
            rule: "root must name a checkout below the declaration repository".to_owned(),
        })?;
    Ok(Some(relative))
}

pub(crate) fn root_resolver(root: &Path) -> Result<Resolver> {
    let mut source =
        source::Source::open(root, Path::new(FILE_NAME), FILE_NAME, FILE_NAME, |_, _| {
            Ok(())
        })?;
    Ok(parse(&source.read(FILE_NAME)?)?.resolver())
}

/// The `safix.toml` governing `start`: the nearest one in `start` or a parent,
/// up to and including `repository_root`.
///
/// # Errors
///
/// Refuses one found below the repository root: a declaration file sits where
/// the policy and every declared path are resolved. Refuses one at the root
/// that is a symbolic link, with [`Error::DeclarationExtendsUnresolvable`].
pub fn find(start: &Path, repository_root: &Path) -> Result<Option<PathBuf>> {
    let canonical =
        |path: &Path| std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let start = canonical(start);
    let repository_root = canonical(repository_root);
    let repository_root = repository_root.as_path();
    if !start.starts_with(repository_root) {
        return Ok(None);
    }
    for directory in start.ancestors() {
        let candidate = directory.join(FILE_NAME);
        if candidate.is_symlink() {
            return Err(source::linked(FILE_NAME));
        }
        if candidate.is_file() {
            if directory == repository_root {
                return Ok(Some(candidate));
            }
            return Err(Error::DeclarationNotAtRoot {
                found: candidate.display().to_string(),
                root: repository_root.display().to_string(),
            });
        }
        if directory == repository_root {
            break;
        }
    }
    Ok(None)
}

/// What the Rust resolver computed from one set of declarations: every
/// attribute the runtime reads, in the shapes the nix resolver gives them.
#[derive(Debug, Clone)]
pub struct Projection {
    values: Vec<(Attribute, Value)>,
    policy_text: String,
    pub(crate) vault_naming_digest: Option<String>,
}

impl Projection {
    pub(crate) fn value(&self, attribute: Attribute) -> &Value {
        self.values
            .iter()
            .find(|(held, _)| *held == attribute)
            .map_or(&Value::Null, |(_, value)| value)
    }

    /// One attribute, as `nix eval --json` would print it.
    #[must_use]
    pub fn json(&self, attribute: Attribute) -> Value {
        if attribute == Attribute::PolicyText {
            return Value::String(self.policy_text.clone());
        }
        self.value(attribute).clone()
    }

    /// The recipient policy the declarations imply.
    #[must_use]
    pub fn policy_text(&self) -> &str {
        &self.policy_text
    }
}

/// The name of an attribute under `safix.lib`, or under `safix` for the two
/// hooks.
fn short_name(attribute: Attribute) -> &'static str {
    let path = attribute.as_str();
    path.rsplit('.').next().unwrap_or(path)
}

/// Resolve the declarations into the projection.
///
/// # Errors
///
/// Refuses what the reference resolver refuses of the same declarations: an
/// anchor given two keys, a holder or grantee with no recipient, a recipient
/// the policy cannot carry, an undeclared rotation policy, a raw age entry
/// shared with a PGP recipient, two documents claiming one file, and storage
/// roots that are malformed or overlap.
pub fn resolve(declarations: &Declarations) -> Result<Projection> {
    let registry = expand::registry(declarations);
    let resolved = resolve::resolve(&declarations.file, &registry)?;
    let mut placements = resolved.placements();
    if declarations.signing.required
        && let Some(users) = placements.as_object_mut()
    {
        for named in users.values_mut().filter_map(Value::as_object_mut) {
            for entry in named.values_mut() {
                if let Some(path) = entry["file"].as_str() {
                    entry["statement"] = Value::String(crate::signing::statement_path(path));
                }
            }
        }
    }
    let mut stores = stores::project(declarations, &placements)?;
    fallback::annotate(declarations, &mut placements, &stores)?;
    let mut values = Vec::new();
    for attribute in Attribute::ALL {
        let value = match attribute {
            Attribute::Placements => placements.clone(),
            Attribute::Signing if declarations.signing.required => {
                serde_json::json!({"signers":declarations.signing.signers})
            }
            Attribute::Audiences => resolved.audiences(),
            Attribute::GovernedFiles => resolved.governed_files(),
            Attribute::Recipients => resolved.recipients(),
            Attribute::Delegation => resolved.delegation(),
            Attribute::GeneratorPlan => resolved.generator_plan(),
            Attribute::Rotation => resolved.rotation(),
            Attribute::Contract => contract::of(declarations),
            Attribute::RequireReason => {
                Value::String(declarations.project.require_reason.as_str().to_owned())
            }
            Attribute::AgePlugins => registry.age_plugins.to_json(),
            Attribute::Subjects => registry.fleet.subjects(),
            Attribute::VaultDeclared => serde_json::json!(registry.fleet.vault.is_some()),
            Attribute::VaultCreationRulesText => policy::vault_rules(&resolved),
            Attribute::OnboardingHook => serde_json::json!(registry.fleet.onboarding_hook),
            Attribute::EnrollHook => serde_json::json!(registry.fleet.enroll_hook),
            Attribute::Signing | Attribute::PolicyText => continue,
            Attribute::Keepassxc
            | Attribute::Pass
            | Attribute::Bitwarden
            | Attribute::OnePassword
            | Attribute::Stores => stores.remove(short_name(attribute)).unwrap_or(Value::Null),
            other => resolve::fixed(short_name(other)).unwrap_or(Value::Null),
        };
        values.push((attribute, value));
    }
    Ok(Projection {
        values,
        policy_text: policy::render(&resolved),
        vault_naming_digest: declarations
            .fleet
            .vault
            .as_ref()
            .filter(|_| declarations.signing.required)
            .map(|v| crate::digest::sha256_hex(v.naming_key.as_bytes())),
    })
}

/// The contract a run with no declaration file reads.
#[must_use]
pub fn empty_contract() -> Value {
    contract::empty()
}
