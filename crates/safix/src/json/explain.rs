//! What every held entry resolved to, read off the findings.
//!
//! The account `check --explain` prints and `check --json` carries as
//! `entries`. It is computed from the placements and from the findings the
//! report already holds, never from a second walk of the tree, so it cannot
//! say anything about an entry that the findings above it contradict. Nothing
//! here decrypts: a value is `present` when the file's structure holds a key
//! for it, which is all `check` ever claims.

use std::collections::BTreeMap;

use serde::Serialize;

use safix_core::check::Finding;
use safix_core::model::{Placement, Placements};

use super::context::Contract;

/// An entry's deadline, when it has passed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Overdue {
    /// The rotation policy that set the deadline.
    pub policy: String,
    /// How long ago it passed, in seconds.
    pub overdue_seconds: u64,
}

/// What one held entry resolved to.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Entry {
    /// Who holds it.
    pub user: String,
    /// Its name.
    pub name: String,
    /// The file its value is placed in.
    pub file: String,
    /// The key it is read under.
    pub key: String,
    /// `present` or `valueless`.
    pub value: &'static str,
    /// The entry the generator that mints it is declared on, when one does.
    pub generator: Option<String>,
    /// Whether the generator that minted it has changed since.
    pub definition_drift: bool,
    /// The dependencies written after the generator that minted it last ran.
    pub stale_since: Vec<String>,
    /// Files no placement names that hold an earlier value of it.
    pub stranded_in: Vec<String>,
    /// Its deadline, when that has passed.
    pub due: Option<Overdue>,
    /// The recovery keys that open it besides those who hold it.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub recoverable_by: Vec<String>,
    /// What the selected profile's contract declares for it.
    #[serde(flatten)]
    pub contract: Contract,
}

/// The account of every entry `only` narrows to, in `list` order.
#[must_use]
pub fn explain(
    placements: &Placements,
    findings: &[Finding],
    only: Option<&str>,
    contract: impl Fn(&str) -> Contract,
) -> Vec<Entry> {
    let marks = Marks::of(placements, findings);
    let mut entries = Vec::new();
    for user in placements.users() {
        if only.is_some_and(|wanted| wanted != user) {
            continue;
        }
        for (name, placement) in placements.held_by(user).into_iter().flatten() {
            let producer = placements
                .producer_of(user, name)
                .map(|(entry, _)| entry.to_owned());
            let producer_stamp = producer.as_deref().and_then(|entry| {
                placements
                    .held_by(user)
                    .and_then(|held| held.get(entry))
                    .map(|placement| placement.stamp_record.as_str())
            });
            entries.push(Entry {
                user: user.to_owned(),
                name: name.clone(),
                file: placement
                    .public
                    .clone()
                    .unwrap_or_else(|| placement.file.clone()),
                key: placement.key.clone(),
                value: if marks.valueless.contains(&(user, name.as_str())) {
                    "valueless"
                } else {
                    "present"
                },
                generator: producer,
                definition_drift: drifted(&marks, placement),
                stale_since: producer_stamp
                    .and_then(|stamp| marks.stale.get(stamp))
                    .cloned()
                    .unwrap_or_default(),
                stranded_in: marks
                    .stranded
                    .get(placement.stamp_record.as_str())
                    .cloned()
                    .unwrap_or_default(),
                due: marks.due.get(placement.stamp_record.as_str()).cloned(),
                recoverable_by: placement.recoverable_by.clone(),
                contract: contract(name),
            });
        }
    }
    entries
}

fn drifted(marks: &Marks<'_>, placement: &Placement) -> bool {
    marks
        .drifted
        .contains(&placement.definition_record.as_str())
        || placement
            .logical_record
            .as_deref()
            .is_some_and(|record| marks.drifted.contains(&record))
}

/// What the findings say, keyed the way the library reports it: by holder and
/// name for a value, and by record for everything reported once per record —
/// a stranded file's mint names one carrier of a shared value, and the stamp
/// record is what every carrier of that value shares.
struct Marks<'a> {
    valueless: Vec<(&'a str, &'a str)>,
    drifted: Vec<&'a str>,
    stale: BTreeMap<&'a str, Vec<String>>,
    stranded: BTreeMap<&'a str, Vec<String>>,
    due: BTreeMap<&'a str, Overdue>,
}

impl<'a> Marks<'a> {
    fn of(placements: &'a Placements, findings: &'a [Finding]) -> Self {
        let stamp_of = |user: &str, name: &str| {
            placements
                .held_by(user)
                .and_then(|held| held.get(name))
                .map(|placement| placement.stamp_record.as_str())
        };
        let mut marks = Self {
            valueless: Vec::new(),
            drifted: Vec::new(),
            stale: BTreeMap::new(),
            stranded: BTreeMap::new(),
            due: BTreeMap::new(),
        };
        for finding in findings {
            match finding {
                Finding::ValuelessName { user, name, .. }
                | Finding::RestsOnFallback { user, name, .. }
                | Finding::ValuelessPublic { user, name, .. } => {
                    marks.valueless.push((user.as_str(), name.as_str()));
                }
                Finding::DefinitionDrift { record, .. } => marks.drifted.push(record.as_str()),
                Finding::DerivedValueStale {
                    user,
                    generator,
                    dependency,
                    ..
                } => {
                    if let Some(stamp) = stamp_of(user, generator) {
                        marks
                            .stale
                            .entry(stamp)
                            .or_default()
                            .push(dependency.clone());
                    }
                }
                Finding::StrandedValue { file, mints, .. } => {
                    for mint in mints {
                        if let Some(stamp) = stamp_of(&mint.carrier, &mint.name) {
                            marks.stranded.entry(stamp).or_default().push(file.clone());
                        }
                    }
                }
                Finding::RotationDue {
                    user,
                    name,
                    policy,
                    overdue_seconds,
                    ..
                } => {
                    if let Some(stamp) = stamp_of(user, name) {
                        marks.due.insert(
                            stamp,
                            Overdue {
                                policy: policy.clone(),
                                overdue_seconds: *overdue_seconds,
                            },
                        );
                    }
                }
                _ => {}
            }
        }
        marks
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::context::variable_of;

    fn contract(name: &str) -> Contract {
        Contract {
            required: true,
            description: None,
            variable: variable_of(name),
            scopes: Vec::new(),
            prompt: None,
        }
    }

    fn placed(
        user: &str,
        name: &str,
        stamp: &str,
        generator: Option<&serde_json::Value>,
    ) -> serde_json::Value {
        serde_json::json!({
            "file": format!("secrets/safix/users/{user}/secrets.yaml"), "key": name,
            "origin": "private", "owner": user, "shared": false,
            "generator": generator, "public": null,
            "definitionRecord": format!("state/safix/definitions/{user}/{name}"),
            "logicalFile": null, "logicalKey": null, "logicalPublic": null,
            "logicalRecord": null,
            "stampRecord": stamp,
            "logicalStamp": null, "rotation": null,
        })
    }

    fn hashing() -> serde_json::Value {
        serde_json::json!({
            "script": "true", "network": false, "runtimeInputs": [],
            "prompts": {}, "dependencies": ["db-password"],
            "files": { "db-salt": { "secret": true } },
            "share": false, "validation": null, "description": null,
        })
    }

    /// alice and bob both carry `shared-token`, one value under one stamp;
    /// alice also holds a generator `db-hash` writing `db-salt`.
    fn placements() -> Placements {
        let shared = "state/safix/shared/shared-token.stamps";
        serde_json::from_value(serde_json::json!({
            "alice": {
                "shared-token": placed("alice", "shared-token", shared, None),
                "db-password": placed("alice", "db-password", "s/alice/db-password.stamps", None),
                "db-hash": placed("alice", "db-hash", "s/alice/db-hash.stamps", Some(&hashing())),
                "db-salt": placed("alice", "db-salt", "s/alice/db-salt.stamps", None),
            },
            "bob": {
                "shared-token": placed("bob", "shared-token", shared, None),
            },
        }))
        .expect("the fixture is the shape the resolver emits")
    }

    #[test]
    fn a_shared_due_entry_is_due_on_every_carrier() {
        let findings = [Finding::RotationDue {
            user: String::from("alice"),
            name: String::from("shared-token"),
            policy: String::from("monthly"),
            overdue_seconds: 60,
            generator: false,
        }];
        let entries = explain(&placements(), &findings, None, contract);
        let due: Vec<(&str, &str)> = entries
            .iter()
            .filter(|entry| entry.due.is_some())
            .map(|entry| (entry.user.as_str(), entry.name.as_str()))
            .collect();
        assert_eq!(
            due,
            vec![("alice", "shared-token"), ("bob", "shared-token")]
        );
    }

    #[test]
    fn a_valueless_generated_entry_has_its_generator() {
        let findings = [Finding::ValuelessName {
            user: String::from("alice"),
            name: String::from("db-salt"),
            file: String::from("secrets/safix/users/alice/secrets.yaml"),
            generated: true,
        }];
        let entries = explain(&placements(), &findings, Some("alice"), contract);
        let salt = entries
            .iter()
            .find(|entry| entry.name == "db-salt")
            .expect("db-salt is held");
        assert_eq!(salt.value, "valueless");
        assert_eq!(salt.generator.as_deref(), Some("db-hash"));
        assert!(entries.iter().all(|entry| entry.user == "alice"));
        assert!(
            entries
                .iter()
                .filter(|entry| entry.name != "db-salt")
                .all(|entry| entry.value == "present")
        );
    }

    #[test]
    fn stale_dependencies_mark_every_output_of_the_generator() {
        let findings = [Finding::DerivedValueStale {
            user: String::from("alice"),
            generator: String::from("db-hash"),
            dependency: String::from("db-password"),
            record: String::from("s/alice/db-password.stamps"),
        }];
        let entries = explain(&placements(), &findings, None, contract);
        let stale: Vec<&str> = entries
            .iter()
            .filter(|entry| !entry.stale_since.is_empty())
            .map(|entry| entry.name.as_str())
            .collect();
        assert_eq!(stale, vec!["db-hash", "db-salt"]);
    }

    #[test]
    fn a_drifted_definition_is_marked_by_its_record() {
        let findings = [Finding::DefinitionDrift {
            user: String::from("alice"),
            name: String::from("db-hash"),
            generator: String::from("db-hash"),
            record: String::from("state/safix/definitions/alice/db-hash"),
        }];
        let entries = explain(&placements(), &findings, None, contract);
        let drifted: Vec<&str> = entries
            .iter()
            .filter(|entry| entry.definition_drift)
            .map(|entry| entry.name.as_str())
            .collect();
        assert_eq!(drifted, vec!["db-hash"]);
    }

    /// An earlier value stranded in a file nothing names marks every carrier
    /// of the value, though the finding's mint names one of them.
    #[test]
    fn a_stranded_value_marks_every_carrier() {
        let findings = [Finding::StrandedValue {
            file: String::from("secrets/safix/shared/alice,bob/secrets.yaml"),
            in_vault: false,
            entries: vec![String::from("shared-token")],
            beyond: safix_core::model::Holders {
                named: vec![String::from("bob")],
                orphaned: Vec::new(),
            },
            mints: vec![safix_core::check::Mint {
                carrier: String::from("alice"),
                name: String::from("shared-token"),
                generated: false,
            }],
        }];
        let entries = explain(&placements(), &findings, None, contract);
        let stranded: Vec<(&str, &str, &[String])> = entries
            .iter()
            .filter(|entry| !entry.stranded_in.is_empty())
            .map(|entry| {
                (
                    entry.user.as_str(),
                    entry.name.as_str(),
                    entry.stranded_in.as_slice(),
                )
            })
            .collect();
        let file = [String::from("secrets/safix/shared/alice,bob/secrets.yaml")];
        assert_eq!(
            stranded,
            vec![
                ("alice", "shared-token", &file[..]),
                ("bob", "shared-token", &file[..])
            ]
        );
    }
}
