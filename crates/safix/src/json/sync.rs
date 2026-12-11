//! `sync --json`: what happened to every mapping on every target the run
//! converged.

use std::collections::BTreeMap;

use serde::Serialize;

use safix_core::Error;
use safix_core::bridge::{self, bridge_sync};
use safix_core::{bitwarden, onepassword, pass, sync};

use super::Envelope;
use super::audit::{Mapping, cause, word};

/// The schema a `sync` document names.
pub const SCHEMA: &str = "sync/1";

/// One target's section of a sync report.
#[derive(Debug, Default, Serialize)]
pub struct Target {
    /// The database, store, server or account the target names, where it
    /// names one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub location: Option<String>,
    /// The clan target's one-way transfers.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub transfer: Option<Vec<Mapping>>,
    /// The clan target's two-way convergences.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub converge: Option<Vec<Mapping>>,
    /// Every mapping on a target other than clan.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mappings: Option<Vec<Mapping>>,
    /// Entries under the target no declared mapping names. Information, and
    /// never a failure.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lingering: Option<Vec<String>>,
}

/// A whole `sync` report, assembled target by target as the command runs.
#[derive(Debug, Default, Serialize)]
pub struct Document {
    /// One section per target the run converged, keyed by the target's word.
    pub targets: BTreeMap<&'static str, Target>,
}

/// The finished document: the envelope over every target's section.
#[derive(Debug, Serialize)]
pub struct Finished {
    /// The envelope.
    #[serde(flatten)]
    pub envelope: Envelope,
    /// The sections.
    #[serde(flatten)]
    pub document: Document,
}

impl Document {
    /// The clan target's two passes.
    pub fn clan(&mut self, run: &bridge::Run, converged: &bridge_sync::Report) {
        self.targets.insert(
            "clan",
            Target {
                transfer: Some(
                    run.transferred
                        .iter()
                        .map(|entry| {
                            let (fails, refusal) = match &entry.outcome {
                                bridge::Outcome::Refused(error) => (true, Some(error)),
                                bridge::Outcome::Unchanged
                                | bridge::Outcome::Updated
                                | bridge::Outcome::AbsentAtSource => (false, None),
                            };
                            line(
                                &entry.mapping,
                                None,
                                Some(entry.direction.as_str()),
                                &entry.safix,
                                &entry.clan,
                                (entry.outcome.as_str(), fails, None, refusal),
                            )
                        })
                        .collect(),
                ),
                converge: Some(
                    converged
                        .converged
                        .iter()
                        .map(|entry| {
                            let refusal = match &entry.outcome {
                                bridge_sync::Outcome::Refused(error) => Some(error),
                                _ => None,
                            };
                            line(
                                &entry.mapping,
                                None,
                                None,
                                &entry.safix,
                                &entry.clan,
                                (
                                    entry.outcome.as_str(),
                                    entry.outcome.is_failure(),
                                    None,
                                    refusal,
                                ),
                            )
                        })
                        .collect(),
                ),
                ..Target::default()
            },
        );
    }

    /// The keepassxc target.
    pub fn keepassxc(&mut self, report: &sync::Report) {
        self.targets.insert(
            "keepassxc",
            Target {
                location: Some(report.database.clone()),
                mappings: Some(
                    report
                        .converged
                        .iter()
                        .map(|entry| {
                            line(
                                &entry.mapping,
                                Some(entry.mode.as_str()),
                                None,
                                &entry.safix,
                                &entry.kdbx,
                                converged(&entry.outcome),
                            )
                        })
                        .collect(),
                ),
                lingering: Some(report.lingering.clone()),
                ..Target::default()
            },
        );
    }

    /// The pass target.
    pub fn pass(&mut self, report: &pass::Report) {
        self.targets.insert(
            "pass",
            Target {
                location: Some(report.store.clone()),
                mappings: Some(
                    report
                        .converged
                        .iter()
                        .map(|entry| {
                            line(
                                &entry.mapping,
                                Some(entry.mode.as_str()),
                                None,
                                &entry.safix,
                                &entry.entry,
                                pass_outcome(&entry.outcome),
                            )
                        })
                        .collect(),
                ),
                lingering: Some(report.lingering.clone()),
                ..Target::default()
            },
        );
    }

    /// The bitwarden target.
    pub fn bitwarden(&mut self, report: &bitwarden::Report) {
        self.targets.insert(
            "bitwarden",
            Target {
                location: Some(report.server.clone()),
                mappings: Some(
                    report
                        .converged
                        .iter()
                        .map(|entry| {
                            line(
                                &entry.mapping,
                                Some(entry.mode.as_str()),
                                None,
                                &entry.safix,
                                &entry.address,
                                converged(&entry.outcome),
                            )
                        })
                        .collect(),
                ),
                lingering: Some(report.lingering.clone()),
                ..Target::default()
            },
        );
    }

    /// The 1password target.
    pub fn onepassword(&mut self, report: &onepassword::Report) {
        self.targets.insert(
            "1password",
            Target {
                location: report.account.clone(),
                mappings: Some(
                    report
                        .converged
                        .iter()
                        .map(|entry| {
                            line(
                                &entry.mapping,
                                Some(entry.mode.as_str()),
                                None,
                                &entry.safix,
                                &entry.item,
                                onepassword_outcome(&entry.outcome),
                            )
                        })
                        .collect(),
                ),
                lingering: Some(report.lingering.clone()),
                ..Target::default()
            },
        );
    }

    /// The document, finished with the run's verdict.
    #[must_use]
    pub fn finish(self, ok: bool) -> Finished {
        Finished {
            envelope: Envelope::new(SCHEMA, ok),
            document: self,
        }
    }
}

type Settled<'a> = (
    &'static str,
    bool,
    Option<&'a [&'static str]>,
    Option<&'a Error>,
);

fn line(
    mapping: &str,
    mode: Option<&'static str>,
    direction: Option<&'static str>,
    safix: &str,
    endpoint: &str,
    (prose, fails, fields, refusal): Settled<'_>,
) -> Mapping {
    Mapping {
        name: mapping.to_owned(),
        mode,
        direction,
        safix: safix.to_owned(),
        endpoint: endpoint.to_owned(),
        outcome: word(prose),
        fails,
        side: None,
        fields: fields.map(<[&'static str]>::to_vec),
        refusal: refusal.map(cause),
    }
}

fn converged(outcome: &sync::Outcome) -> Settled<'_> {
    let (fields, refusal) = match outcome {
        sync::Outcome::FieldsUpdated(fields) | sync::Outcome::FieldsDiverged(fields) => {
            (Some(fields.as_slice()), None)
        }
        sync::Outcome::Refused(error) | sync::Outcome::NotJudged(error) => (None, Some(error)),
        sync::Outcome::Unchanged
        | sync::Outcome::Updated
        | sync::Outcome::Pulled
        | sync::Outcome::Conflict => (None, None),
    };
    (outcome.as_str(), outcome.is_failure(), fields, refusal)
}

fn pass_outcome(outcome: &pass::Outcome) -> Settled<'_> {
    let (fields, refusal) = match outcome {
        pass::Outcome::FieldsUpdated(fields) | pass::Outcome::FieldsDiverged(fields) => {
            (Some(fields.as_slice()), None)
        }
        pass::Outcome::Refused(error) | pass::Outcome::NotJudged(error) => (None, Some(error)),
        pass::Outcome::Unchanged
        | pass::Outcome::Updated
        | pass::Outcome::Pulled
        | pass::Outcome::Conflict => (None, None),
    };
    (outcome.as_str(), outcome.is_failure(), fields, refusal)
}

fn onepassword_outcome(outcome: &onepassword::Outcome) -> Settled<'_> {
    let (fields, refusal) = match outcome {
        onepassword::Outcome::FieldsUpdated(fields)
        | onepassword::Outcome::FieldsDiverged(fields) => (Some(fields.as_slice()), None),
        onepassword::Outcome::Refused(error) | onepassword::Outcome::NotJudged(error) => {
            (None, Some(error))
        }
        onepassword::Outcome::Unchanged
        | onepassword::Outcome::Updated
        | onepassword::Outcome::Pulled
        | onepassword::Outcome::Conflict => (None, None),
    };
    (outcome.as_str(), outcome.is_failure(), fields, refusal)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_conflict_fails_and_an_update_does_not() {
        let report = sync::Report {
            database: String::from("vault.kdbx"),
            converged: vec![
                sync::Converged {
                    mapping: String::from("api"),
                    mode: safix_core::model::Mode::TwoWay,
                    safix: String::from("alice.api-token"),
                    kdbx: String::from("safix/api"),
                    outcome: sync::Outcome::Updated,
                },
                sync::Converged {
                    mapping: String::from("db"),
                    mode: safix_core::model::Mode::TwoWay,
                    safix: String::from("alice.db-password"),
                    kdbx: String::from("safix/db"),
                    outcome: sync::Outcome::Conflict,
                },
            ],
            lingering: Vec::new(),
        };
        let mut document = Document::default();
        document.keepassxc(&report);
        let finished = document.finish(report.is_clean());
        assert!(!finished.envelope.ok);
        let mappings = finished
            .document
            .targets
            .get("keepassxc")
            .and_then(|target| target.mappings.as_ref())
            .expect("converged");
        let verdicts: Vec<(&str, bool)> = mappings
            .iter()
            .map(|mapping| (mapping.outcome.as_str(), mapping.fails))
            .collect();
        assert_eq!(verdicts, vec![("updated", false), ("conflict", true)]);
        super::super::corpus(SCHEMA, "conflict", &finished);
    }
}
