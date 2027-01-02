//! The declarations in force, expanded into the shape the reference resolver
//! reads: people with what they carry, hold privately and grant, and a
//! catalogue of the entries several people carry.
//!
//! One placement name per stored declaration and profile, so every expansion
//! below writes each name once: no rule of the reference resolver about one
//! name declared twice can be reached from a declaration file.

use std::collections::{BTreeMap, BTreeSet};

use super::merge::{Asking, Custody, Declarations, Generating, Storage, Storing};
use super::names;
use super::parse::{Recovery, RecoveryKey};
use crate::model::{OptionValue, TypedKind};

/// One further output of a generator, under its placement name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct GeneratorFile {
    pub(crate) secret: bool,
    pub(crate) output: Option<String>,
}

/// A generator input, optionally stored as an output of the same name.
#[derive(Debug, Clone, PartialEq, Eq, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Prompt {
    #[serde(rename = "type", default = "hidden")]
    pub(crate) kind: String,
    pub(crate) description: Option<String>,
    #[serde(default)]
    pub(crate) persist: bool,
}
fn hidden() -> String {
    "hidden".to_owned()
}

/// A generator, with every name expanded to its placement name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Generator {
    /// The type a typed generator mints, or `None` for one that asks.
    pub(crate) kind: Option<TypedKind>,
    pub(crate) prompts: BTreeMap<String, Prompt>,
    pub(crate) script: String,
    pub(crate) dependencies: Vec<String>,
    pub(crate) validation: Option<String>,
    /// The options as written; the resolver judges them and fills defaults.
    pub(crate) options: BTreeMap<String, OptionValue>,
    pub(crate) files: BTreeMap<String, GeneratorFile>,
    pub(crate) runtime_inputs: Vec<String>,
    pub(crate) service: Option<crate::model::Service>,
    pub(crate) network: bool,
    pub(crate) tags: Vec<String>,
}

impl Generator {
    /// The entries its options name as sources; none where it asks.
    pub(crate) fn dependencies(&self) -> Vec<String> {
        self.kind.map_or_else(
            || self.dependencies.clone(),
            |kind| crate::typed::options::dependencies(kind, &self.options),
        )
    }
}

/// What a placement carries about the entry it places.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Entry {
    pub(crate) format: String,
    pub(crate) sops_key: Option<String>,
    pub(crate) mode: Option<String>,
    pub(crate) owner: Option<String>,
    pub(crate) group: Option<String>,
    pub(crate) path: Option<String>,
    pub(crate) rotation: Option<String>,
    pub(crate) expires: Option<String>,
    pub(crate) retirement: Option<crate::model::AutomaticRetirement>,
    pub(crate) shared: bool,
    pub(crate) recoverable_by: Vec<String>,
    pub(crate) needed_for: String,
    pub(crate) accept_unencrypted_boot: bool,
    pub(crate) delivery: String,
    pub(crate) intermediary: bool,
    pub(crate) restart_units: Vec<String>,
    pub(crate) reload_units: Vec<String>,
    pub(crate) generator: Option<Generator>,
}

/// One person, as the reference resolver reads them.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct Person {
    pub(crate) recipient: Option<String>,
    pub(crate) recipient_note: Option<String>,
    pub(crate) recovery: BTreeMap<String, Recovery>,
    pub(crate) escrowed_to: Vec<String>,
    pub(crate) managed_by: Option<String>,
    pub(crate) carries: BTreeSet<String>,
    pub(crate) private: BTreeMap<String, Entry>,
    /// Grantee to the names granted to them.
    pub(crate) shared_with: BTreeMap<String, BTreeSet<String>>,
    pub(crate) personal_scopes: BTreeMap<String, super::fleet::Scope>,
}

/// The registry the resolver reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Registry {
    pub(crate) users: BTreeMap<String, Person>,
    pub(crate) fleet: super::fleet::Fleet,
    pub(crate) catalogue: BTreeMap<String, Entry>,
    pub(crate) storage: Storage,
    pub(crate) rotation: BTreeMap<String, crate::model::Interval>,
    /// `[age_plugins]` and the card plugin.
    pub(crate) age_plugins: crate::recipient::Plugins,
    pub(crate) recovery_keys: BTreeMap<String, RecoveryKey>,
}

fn entry_of(storing: &Storing, shared: bool, generator: Option<Generator>) -> Entry {
    Entry {
        format: storing.format.clone(),
        sops_key: storing.sops_key.clone(),
        rotation: storing.rotation.clone(),
        expires: storing.expires.clone(),
        retirement: storing.retirement,
        mode: storing.mode.clone(),
        owner: storing.owner.clone(),
        group: storing.group.clone(),
        path: storing.path.clone(),
        shared,
        recoverable_by: storing.recoverable_by.clone(),
        needed_for: storing.needed_for.clone(),
        accept_unencrypted_boot: storing.accept_unencrypted_boot,
        delivery: storing.delivery.clone(),
        intermediary: storing.intermediary,
        restart_units: storing.restart_units.clone(),
        reload_units: storing.reload_units.clone(),
        generator,
    }
}

/// A generator under one profile: its `files`, and the entries its options name
/// as sources, named as the entries they place.
fn generator_of(generating: &Generating, profile: &str) -> Generator {
    let written = &generating.written;
    let mut options = written.options.clone();
    for option in generating
        .kind
        .map_or(&[][..], crate::typed::options::sources)
    {
        if let Some(OptionValue::Str(key)) = options.get_mut(*option)
            && let Some(entry) = names::entry_of(key)
        {
            *key = names::placement_name(&entry, profile);
        }
    }
    Generator {
        kind: generating.kind,
        prompts: written.prompts.clone(),
        dependencies: written
            .dependencies
            .iter()
            .map(|entry| names::placement_name(entry, profile))
            .collect(),
        validation: written.validation.clone(),
        script: written.script.clone(),
        options,
        files: written
            .files
            .iter()
            .map(|(entry, file)| {
                (
                    names::placement_name(entry, profile),
                    GeneratorFile {
                        secret: file.secret.unwrap_or(true),
                        output: file.output.clone(),
                    },
                )
            })
            .collect(),
        runtime_inputs: written
            .runtime_inputs
            .clone()
            .unwrap_or_else(|| vec!["coreutils".to_owned()]),
        service: written.service.clone().map(|mut service| {
            for name in &mut service.uses {
                *name = names::placement_name(name, profile);
            }
            service
        }),
        network: written.network.unwrap_or(false),
        tags: written.tags.clone().unwrap_or_default(),
    }
}

/// The generator `prompt = { … }` declares on the entry placed as `name`: no
/// script, and one prompt of the entry's own name, persisted as its value.
fn asking_generator(asking: &Asking, name: &str) -> Generator {
    Generator {
        kind: None,
        prompts: BTreeMap::from([(
            name.to_owned(),
            Prompt {
                kind: asking.kind.clone(),
                description: Some(
                    asking
                        .description
                        .clone()
                        .unwrap_or_else(|| name.to_owned()),
                ),
                persist: true,
            },
        )]),
        script: String::new(),
        dependencies: Vec::new(),
        validation: None,
        options: BTreeMap::new(),
        files: BTreeMap::new(),
        runtime_inputs: vec!["coreutils".to_owned()],
        service: None,
        network: false,
        tags: Vec::new(),
    }
}

/// Expand the declarations into the registry.
pub(crate) fn registry(declarations: &Declarations) -> Registry {
    let mut users: BTreeMap<String, Person> = declarations
        .users
        .iter()
        .map(|(name, user)| {
            (
                name.clone(),
                Person {
                    recipient: user.recipient.clone(),
                    recipient_note: user.recipient_note.clone(),
                    recovery: user.recovery.clone(),
                    escrowed_to: user.escrowed_to.clone(),
                    managed_by: user.managed_by.clone(),
                    personal_scopes: user
                        .per_host
                        .iter()
                        .map(|(host, scope)| (format!("per_host.{host}"), scope.clone()))
                        .chain(
                            user.per_tag
                                .iter()
                                .map(|(tag, scope)| (format!("per_tag.{tag}"), scope.clone())),
                        )
                        .collect(),
                    ..Person::default()
                },
            )
        })
        .collect();
    let mut catalogue = BTreeMap::new();
    for (profile, entries) in &declarations.profiles {
        for (entry, effective) in entries {
            let Some(storing) = &effective.storing else {
                continue;
            };
            let name = names::placement_name(entry, profile);
            let generator = effective
                .generating
                .as_ref()
                .map(|generating| generator_of(generating, profile))
                .or_else(|| {
                    effective
                        .asking
                        .as_ref()
                        .filter(|asking| asking.table)
                        .map(|asking| asking_generator(asking, &name))
                });
            match &storing.custody {
                Custody::Held {
                    holder,
                    shared_with,
                } => {
                    if let Some(person) = users.get_mut(holder) {
                        person
                            .private
                            .insert(name.clone(), entry_of(storing, false, generator));
                        for grantee in shared_with {
                            person
                                .shared_with
                                .entry(grantee.clone())
                                .or_default()
                                .insert(name.clone());
                        }
                    }
                }
                Custody::Carried { carriers, shared } => {
                    catalogue.insert(name.clone(), entry_of(storing, *shared, generator));
                    for carrier in carriers {
                        if let Some(person) = users.get_mut(carrier) {
                            person.carries.insert(name.clone());
                        }
                    }
                }
            }
        }
    }
    Registry {
        users,
        fleet: declarations.fleet.clone(),
        catalogue,
        storage: declarations.storage.clone(),
        rotation: declarations.rotation.clone(),
        age_plugins: crate::recipient::Plugins::with_declared(&declarations.age_plugins),
        recovery_keys: declarations.recovery_keys.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::declaration_file::merge::Declarations;
    use crate::declaration_file::parse::parse_named;

    fn registry_of(body: &str) -> Registry {
        let text = format!(
            "[project]\nname = \"demo\"\nrevision = \"1.0\"\n\
             [users.alice]\nrecipient = \"age1a\"\n[users.bob]\nrecipient = \"age1b\"\n{body}"
        );
        registry(&Declarations::from_file(parse_named(&text, "safix.toml").unwrap()).unwrap())
    }

    fn person<'r>(registry: &'r Registry, user: &str) -> &'r Person {
        registry.users.get(user).unwrap()
    }

    /// The `profiles` shape: one placement name per profile, the default
    /// profile's bare, and nothing for a derived declaration.
    #[test]
    fn every_profile_places_its_own_copy_and_a_derived_one_none() {
        let registry = registry_of(
            "[profiles.default]\nTOKEN = { held_by = \"alice\" }\nURL = { composed = \"x${TOKEN}\" }\n\
             [profiles.production]\n",
        );
        let names: Vec<&str> = person(&registry, "alice")
            .private
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(names, ["token", "token--production"]);
        assert!(registry.catalogue.is_empty());
        assert_eq!(
            person(&registry, "bob"),
            &Person {
                recipient: Some(String::from("age1b")),
                ..Person::default()
            }
        );
    }

    /// The `custody` shape: a holder's grant, carriers sharing one value, and
    /// carriers holding their own.
    #[test]
    fn custody_becomes_private_entries_grants_and_the_catalogue() {
        let registry = registry_of(
            "[profiles.default]\n\
             HELD = { held_by = \"alice\", shared_with = [\"bob\"] }\n\
             ONE = { carried_by = [\"alice\", \"bob\"], shared = true }\n\
             EACH = { carried_by = [\"alice\", \"bob\"] }\n",
        );
        let alice = person(&registry, "alice");
        assert_eq!(alice.private.keys().collect::<Vec<_>>(), ["held"]);
        assert_eq!(
            alice
                .shared_with
                .get("bob")
                .map(|names| names.iter().map(String::as_str).collect::<Vec<_>>()),
            Some(vec!["held"])
        );
        for user in ["alice", "bob"] {
            assert_eq!(
                person(&registry, user).carries.iter().collect::<Vec<_>>(),
                ["each", "one"],
                "{user}"
            );
        }
        assert!(person(&registry, "bob").private.is_empty());
        assert!(registry.catalogue.get("one").unwrap().shared);
        assert!(!registry.catalogue.get("each").unwrap().shared);
        assert!(!registry.catalogue.contains_key("held"));
    }
}
