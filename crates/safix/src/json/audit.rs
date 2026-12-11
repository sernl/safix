//! `audit --json`: every compared mapping on every target the run scoped to,
//! and the entries beside them no mapping declares.

use std::collections::BTreeMap;

use serde::Serialize;

use safix_core::Error;
use safix_core::audit::{
    self, BitwardenOutcome, Disagreement, KeepassxcOutcome, OnePasswordOutcome, PassOutcome, Side,
};

use super::{Cause, Envelope};

/// The schema an `audit` document names.
pub const SCHEMA: &str = "audit/1";

/// An outcome's word as a document spells it: the prose word, `_` for space.
#[must_use]
pub fn word(prose: &str) -> String {
    prose.replace(' ', "_")
}

/// A refusal carried inside an outcome, by code and message.
#[must_use]
pub fn cause(error: &Error) -> Cause {
    Cause {
        code: Some(error.code().as_str()),
        message: error.to_string(),
    }
}

/// One mapping's line in a report.
#[derive(Debug, Serialize)]
pub struct Mapping {
    /// The mapping's declared name.
    #[serde(rename = "mapping")]
    pub name: String,
    /// How it converges, on the targets whose mappings declare a mode.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mode: Option<&'static str>,
    /// Which way it moves, on the clan target.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub direction: Option<&'static str>,
    /// The safix endpoint, as `<user>.<name>`.
    pub safix: String,
    /// The far endpoint, as the target names it.
    pub endpoint: String,
    /// What was found or done, as a word.
    pub outcome: String,
    /// Whether this outcome fails the run.
    pub fails: bool,
    /// The side holding a value the other does not, for a one-sided clan
    /// disagreement.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub side: Option<&'static str>,
    /// The names of the declared fields written or diverged; never their
    /// contents.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fields: Option<Vec<&'static str>>,
    /// Why the mapping was refused or could not be judged.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub refusal: Option<Cause>,
}

/// One target's section of a report.
#[derive(Debug, Serialize)]
pub struct Target {
    /// The database, store, server or account the target names, where it
    /// names one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub location: Option<String>,
    /// How many mappings were compared, on the clan target.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub examined: Option<usize>,
    /// The compared mappings: on the clan target only those that disagree,
    /// elsewhere every one.
    pub mappings: Vec<Mapping>,
    /// Entries under the target no declared mapping names. Information, and
    /// never a failure.
    pub lingering: Vec<String>,
}

/// A whole `audit` report.
#[derive(Debug, Serialize)]
pub struct Document {
    /// The envelope.
    #[serde(flatten)]
    pub envelope: Envelope,
    /// One section per target the run compared, keyed by the target's word.
    pub targets: BTreeMap<&'static str, Target>,
}

impl Document {
    /// The document for one run's report.
    #[must_use]
    pub fn new(report: &audit::Report) -> Self {
        let mut targets = BTreeMap::new();
        if let Some(clan) = &report.clan {
            targets.insert("clan", clan_target(clan));
        }
        if let Some(target) = &report.keepassxc {
            targets.insert(
                "keepassxc",
                Target {
                    location: Some(target.database.clone()),
                    examined: None,
                    mappings: target
                        .compared
                        .iter()
                        .map(|finding| {
                            compared(
                                &finding.mapping,
                                finding.mode.as_str(),
                                &finding.safix,
                                &finding.kdbx,
                                keepassxc(&finding.outcome),
                            )
                        })
                        .collect(),
                    lingering: target.lingering.clone(),
                },
            );
        }
        if let Some(target) = &report.pass {
            targets.insert(
                "pass",
                Target {
                    location: Some(target.store.clone()),
                    examined: None,
                    mappings: target
                        .compared
                        .iter()
                        .map(|finding| {
                            compared(
                                &finding.mapping,
                                finding.mode.as_str(),
                                &finding.safix,
                                &finding.entry,
                                pass(&finding.outcome),
                            )
                        })
                        .collect(),
                    lingering: target.lingering.clone(),
                },
            );
        }
        if let Some(target) = &report.bitwarden {
            targets.insert(
                "bitwarden",
                Target {
                    location: Some(target.server.clone()),
                    examined: None,
                    mappings: target
                        .compared
                        .iter()
                        .map(|finding| {
                            compared(
                                &finding.mapping,
                                finding.mode.as_str(),
                                &finding.safix,
                                &finding.address,
                                bitwarden(&finding.outcome),
                            )
                        })
                        .collect(),
                    lingering: target.lingering.clone(),
                },
            );
        }
        if let Some(target) = &report.onepassword {
            targets.insert(
                "1password",
                Target {
                    location: target.account.clone(),
                    examined: None,
                    mappings: target
                        .compared
                        .iter()
                        .map(|finding| {
                            compared(
                                &finding.mapping,
                                finding.mode.as_str(),
                                &finding.safix,
                                &finding.item,
                                onepassword(&finding.outcome),
                            )
                        })
                        .collect(),
                    lingering: target.lingering.clone(),
                },
            );
        }
        Self {
            envelope: Envelope::new(SCHEMA, report.is_clean()),
            targets,
        }
    }
}

/// What a compared outcome says: its word, whether it fails, the fields it
/// names, and the refusal it carries.
type Judged<'a> = (
    &'static str,
    bool,
    Option<&'a [&'static str]>,
    Option<&'a Error>,
);

fn compared(
    mapping: &str,
    mode: &'static str,
    safix: &str,
    endpoint: &str,
    (prose, fails, fields, refusal): Judged<'_>,
) -> Mapping {
    Mapping {
        name: mapping.to_owned(),
        mode: Some(mode),
        direction: None,
        safix: safix.to_owned(),
        endpoint: endpoint.to_owned(),
        outcome: word(prose),
        fails,
        side: None,
        fields: fields.map(<[&'static str]>::to_vec),
        refusal: refusal.map(cause),
    }
}

fn keepassxc(outcome: &KeepassxcOutcome) -> Judged<'_> {
    let prose = outcome.as_str();
    match outcome {
        KeepassxcOutcome::Agreeing => (prose, false, None, None),
        KeepassxcOutcome::Diverged => (prose, true, None, None),
        KeepassxcOutcome::FieldsDiverged(fields) => (prose, true, Some(fields), None),
        KeepassxcOutcome::Unjudgeable(error) => (prose, true, None, Some(error)),
    }
}

fn pass(outcome: &PassOutcome) -> Judged<'_> {
    let prose = outcome.as_str();
    match outcome {
        PassOutcome::Agreeing => (prose, false, None, None),
        PassOutcome::Diverged => (prose, true, None, None),
        PassOutcome::FieldsDiverged(fields) => (prose, true, Some(fields), None),
        PassOutcome::Unjudgeable(error) => (prose, true, None, Some(error)),
    }
}

fn bitwarden(outcome: &BitwardenOutcome) -> Judged<'_> {
    let prose = outcome.as_str();
    match outcome {
        BitwardenOutcome::Agreeing => (prose, false, None, None),
        BitwardenOutcome::Diverged => (prose, true, None, None),
        BitwardenOutcome::FieldsDiverged(fields) => (prose, true, Some(fields), None),
        BitwardenOutcome::Unjudgeable(error) => (prose, true, None, Some(error)),
    }
}

fn onepassword(outcome: &OnePasswordOutcome) -> Judged<'_> {
    let prose = outcome.as_str();
    match outcome {
        OnePasswordOutcome::Agreeing => (prose, false, None, None),
        OnePasswordOutcome::Diverged => (prose, true, None, None),
        OnePasswordOutcome::FieldsDiverged(fields) => (prose, true, Some(fields), None),
        OnePasswordOutcome::Unjudgeable(error) => (prose, true, None, Some(error)),
    }
}

fn clan_target(report: &audit::ClanReport) -> Target {
    Target {
        location: None,
        examined: Some(report.examined),
        mappings: report
            .findings
            .iter()
            .map(|finding| {
                let (outcome, side, refusal) = match &finding.disagreement {
                    Disagreement::Values => ("values", None, None),
                    Disagreement::OneSided(Side::Clan) => ("one_sided", Some("clan"), None),
                    Disagreement::OneSided(Side::Safix) => ("one_sided", Some("safix"), None),
                    Disagreement::SafixSideUnreadable => ("safix_side_unreadable", None, None),
                    Disagreement::Unjudgeable(error) => ("unjudgeable", None, Some(cause(error))),
                };
                Mapping {
                    name: finding.mapping.clone(),
                    mode: None,
                    direction: Some(finding.direction.as_str()),
                    safix: finding.safix.clone(),
                    endpoint: finding.clan.clone(),
                    outcome: outcome.to_owned(),
                    fails: true,
                    side,
                    fields: None,
                    refusal,
                }
            })
            .collect(),
        lingering: report.lingering.clone(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_outcome_word_has_underscores_for_spaces() {
        assert_eq!(word("fields diverged"), "fields_diverged");
        assert_eq!(word("agreeing"), "agreeing");
    }

    #[test]
    fn lingering_alone_is_ok_and_fails_nothing() {
        let report = audit::Report {
            clan: Some(audit::ClanReport {
                examined: 2,
                findings: Vec::new(),
                lingering: vec![String::from("machine generator/file")],
            }),
            keepassxc: None,
            pass: None,
            bitwarden: None,
            onepassword: None,
        };
        let document = Document::new(&report);
        assert!(document.envelope.ok);
        super::super::corpus(SCHEMA, "lingering-alone", &document);
    }

    #[test]
    fn diverged_fields_are_named() {
        let report = audit::Report {
            clan: None,
            keepassxc: Some(audit::KeepassxcReport {
                database: String::from("vault.kdbx"),
                compared: vec![audit::KeepassxcFinding {
                    mapping: String::from("api"),
                    mode: safix_core::model::Mode::TwoWay,
                    safix: String::from("alice.api-token"),
                    kdbx: String::from("safix/api"),
                    outcome: KeepassxcOutcome::FieldsDiverged(vec!["username", "url"]),
                }],
                lingering: Vec::new(),
            }),
            pass: None,
            bitwarden: None,
            onepassword: None,
        };
        let document = Document::new(&report);
        assert!(!document.envelope.ok);
        let target = document.targets.get("keepassxc").expect("compared");
        let mapping = target.mappings.first().expect("one mapping");
        assert_eq!(mapping.outcome, "fields_diverged");
        assert_eq!(mapping.fields.as_deref(), Some(&["username", "url"][..]));
        super::super::corpus(SCHEMA, "fields-diverged", &document);
    }
}
