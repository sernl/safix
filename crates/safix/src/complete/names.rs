//! Where the names completion offers come from.
//!
//! The same attributes the verbs read, through the same resolver a run would
//! use: a `safix.toml` served by the resolver in the library, read in place;
//! otherwise the entry file or the flake, evaluated with standard input and
//! standard error closed and the result kept in [`Cache`].

use std::collections::BTreeMap;
use std::path::Path;

use safix_core::declaration_file::{self, Projection, Resolver};
use safix_core::git::Git;
use safix_core::nix::{Attribute, Nix};
use safix_core::target_report::StoreTarget;
use serde_json::Value;

use super::cache::Cache;
use super::{Need, inert};

/// The names one attribute carries, grouped: entries by user, subjects by
/// kind, and the one group `""` for a flat list.
pub(super) type Names = BTreeMap<String, Vec<String>>;

/// Who answers for the declarations.
enum Source {
    /// The resolver in the library, over a `safix.toml`.
    Rust(Projection),
    /// An evaluation of the entry file or the flake.
    Nix(Nix),
}

/// Where one target's mappings are declared: the attribute, and the group its
/// names are kept under, which is the target's word on the one attribute every
/// registered store target shares.
fn mappings_of(target: &'static str) -> Option<(Attribute, &'static str)> {
    match target {
        "clan" => Some((Attribute::Bridge, "")),
        "keepassxc" => Some((Attribute::Keepassxc, "")),
        "pass" => Some((Attribute::Pass, "")),
        "bitwarden" => Some((Attribute::Bitwarden, "")),
        "1password" => Some((Attribute::OnePassword, "")),
        word => StoreTarget::of(word).map(|target| (Attribute::Stores, target.word())),
    }
}

/// The attributes one need reads.
fn attributes(need: &Need) -> Vec<Attribute> {
    match need {
        Need::Users | Need::Entries(_) => vec![Attribute::Placements],
        Need::Mappings(target) => mappings_of(target)
            .map(|(attribute, _)| attribute)
            .into_iter()
            .collect(),
        Need::Policies => vec![Attribute::Rotation],
        Need::Machines | Need::Groups => vec![Attribute::Subjects],
        Need::Subjects => vec![Attribute::Placements, Attribute::Subjects],
        Need::Profiles | Need::Scopes => vec![Attribute::Contract],
    }
}

/// The keys of a JSON object, or nothing.
fn keys(value: Option<&Value>) -> Vec<String> {
    value
        .and_then(Value::as_object)
        .map(|object| object.keys().filter(|key| inert(key)).cloned().collect())
        .unwrap_or_default()
}

/// The identifiers of the mappings one target's declaration holds.
fn identifiers(declared: &Value) -> Vec<String> {
    declared
        .get("mappings")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|mapping| mapping.get("id").and_then(Value::as_str))
        .filter(|id| inert(id))
        .map(str::to_owned)
        .collect()
}

/// The names an attribute's value carries, already held to the alphabet.
fn extract(attribute: Attribute, value: &Value) -> Names {
    let mut names = Names::new();
    match attribute {
        Attribute::Placements => {
            for (user, held) in value.as_object().into_iter().flatten() {
                if inert(user) {
                    names.insert(user.clone(), keys(Some(held)));
                }
            }
        }
        Attribute::Subjects => {
            for kind in ["machines", "services", "groups"] {
                names.insert(kind.to_owned(), keys(value.get(kind)));
            }
        }
        Attribute::Rotation => {
            names.insert(String::new(), keys(Some(value)));
        }
        Attribute::Contract => {
            names.insert(String::new(), keys(value.get("profiles")));
            names.insert("scopes".to_owned(), keys(value.get("scopes")));
        }
        Attribute::Stores => {
            for (word, declared) in value.as_object().into_iter().flatten() {
                names.insert(word.clone(), identifiers(declared));
            }
        }
        _ => {
            names.insert(String::new(), identifiers(value));
        }
    }
    names
}

/// The resolver a run would use, as `toml-declarations` orders them: a named
/// entry first, then a `safix.toml` up to the repository root, then the flake.
fn source(root: &Path, nix: Nix) -> Option<Source> {
    let rust = |path: &Path| {
        let declarations = declaration_file::load(path, root).ok()?;
        if declarations.resolver() == Resolver::Rust {
            declaration_file::resolve(&declarations)
                .ok()
                .map(Source::Rust)
        } else {
            None
        }
    };
    if let Some(entry) = nix.entry() {
        if entry
            .extension()
            .is_some_and(|extension| extension == "toml")
        {
            return rust(&std::path::absolute(entry).ok()?);
        }
        return Some(Source::Nix(nix));
    }
    let here = std::env::current_dir().ok()?;
    match declaration_file::find(&here, root).ok()? {
        Some(path) => rust(&path).or(Some(Source::Nix(nix))),
        None => Some(Source::Nix(nix)),
    }
}

/// One attribute's names, from the source itself.
fn evaluate(source: &Source, root: &Path, attribute: Attribute) -> Option<Names> {
    let value = match source {
        Source::Rust(projection) => projection.json(attribute),
        Source::Nix(nix) => nix.eval_json::<Value>(root, attribute).ok()?,
    };
    Some(extract(attribute, &value))
}

/// The names one need asks for, out of what was read.
fn select(need: &Need, read: &[(Attribute, Names)]) -> Vec<String> {
    let names_of = |attribute: Attribute| {
        read.iter()
            .find(|(held, _)| *held == attribute)
            .map(|(_, names)| names)
    };
    let flat = |attribute: Attribute, group: &str| {
        names_of(attribute)
            .and_then(|names| names.get(group))
            .cloned()
            .unwrap_or_default()
    };
    let placements = names_of(Attribute::Placements);
    match need {
        Need::Users => placements
            .map(|names| names.keys().cloned().collect())
            .unwrap_or_default(),
        Need::Entries(user) => {
            let Some(placements) = placements else {
                return Vec::new();
            };
            let user = if let Some(user) = user {
                user.clone()
            } else {
                let login = safix_core::login_name();
                let Ok(user) = safix_core::default_user_among(
                    &login,
                    placements
                        .iter()
                        .map(|(user, held)| (user.as_str(), !held.is_empty())),
                ) else {
                    return Vec::new();
                };
                user
            };
            placements.get(&user).cloned().unwrap_or_default()
        }
        Need::Mappings(target) => mappings_of(target)
            .map(|(attribute, group)| flat(attribute, group))
            .unwrap_or_default(),
        Need::Policies => flat(Attribute::Rotation, ""),
        Need::Profiles => flat(Attribute::Contract, ""),
        Need::Scopes => flat(Attribute::Contract, "scopes"),
        Need::Machines => flat(Attribute::Subjects, "machines"),
        Need::Groups => flat(Attribute::Subjects, "groups"),
        Need::Subjects => {
            let mut all: Vec<String> = placements
                .map(|names| names.keys().cloned().collect())
                .unwrap_or_default();
            for kind in ["machines", "services", "groups"] {
                all.extend(flat(Attribute::Subjects, kind));
            }
            all
        }
    }
}

/// How long a completion may spend evaluating, when `SAFIX_COMPLETION_DEADLINE`
/// names a whole number of seconds above zero.
///
/// The nushell script sets it, because nushell reads the keyboard itself while
/// a completer runs and so never turns Ctrl-C into an interrupt there: without
/// a bound, a slow flake would hold the line until nix gave up on its own.
fn deadline() -> Option<std::time::Instant> {
    let seconds: u64 = std::env::var("SAFIX_COMPLETION_DEADLINE")
        .ok()?
        .trim()
        .parse()
        .ok()
        .filter(|seconds| *seconds > 0)?;
    std::time::Instant::now().checked_add(std::time::Duration::from_secs(seconds))
}

/// Every name the needs ask for, each once, or nothing when the declarations
/// cannot be read.
pub(super) fn resolve(needs: &[Need], entry: Option<&Path>, nixpkgs: Option<&str>) -> Vec<String> {
    let git = Git::from_environment();
    let Ok(root) = git.repository_root() else {
        return Vec::new();
    };
    let mut nix = Nix::from_environment().quiet();
    if let Some(entry) = entry {
        nix = nix.with_entry(entry.to_path_buf());
    }
    if let Some(reference) = nixpkgs {
        nix = nix.with_nixpkgs(reference.to_owned());
    }
    if let Some(deadline) = deadline() {
        nix = nix.with_deadline(deadline);
    }
    let Some(source) = source(&root, nix) else {
        return Vec::new();
    };
    let mut cache = match &source {
        Source::Nix(nix) => Cache::open(&root, nix, &git),
        Source::Rust(_) => None,
    };

    let mut read: Vec<(Attribute, Names)> = Vec::new();
    for attribute in needs.iter().flat_map(attributes) {
        if read.iter().any(|(held, _)| *held == attribute) {
            continue;
        }
        let held = cache
            .as_ref()
            .and_then(|cache| cache.get(attribute))
            .cloned();
        let names = if let Some(names) = held {
            names
        } else {
            let Some(names) = evaluate(&source, &root, attribute) else {
                continue;
            };
            if let Some(cache) = cache.as_mut() {
                cache.put(attribute, names.clone());
            }
            names
        };
        read.push((attribute, names));
    }
    if let Some(cache) = cache {
        cache.store();
    }

    let mut offered: Vec<String> = Vec::new();
    for name in needs.iter().flat_map(|need| select(need, &read)) {
        if inert(&name) && !offered.contains(&name) {
            offered.push(name);
        }
    }
    offered
}
