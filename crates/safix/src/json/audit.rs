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
    /// The other mappings of the same safix entry that moved too, for a sync
    /// outcome of `conflict` the hub raised across stores.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub contested_with: Option<Vec<String>>,
    /// Where a value a sync wrote waits to be deployed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub staged: Option<Staged>,
}

/// A value written to a version nobody has deployed.
#[derive(Debug, Serialize)]
pub struct Staged {
    /// The version's id.
    pub version: String,
    /// Its number.
    pub number: u64,
    /// The command that deploys it with everything else the run staged there.
    pub deploy: String,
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
    /// False when the client cannot list names without also returning passwords.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lingering_checked: Option<bool>,
}

/// A whole `audit` report.
#[derive(Debug, Serialize)]
pub struct Document {
    /// The envelope.
    #[serde(flatten)]
    pub envelope: Envelope,
    /// One section per target the run compared, keyed by the target's word.
    pub targets: BTreeMap<&'static str, Target>,
    /// Every safix entry more than one compared store mapping names.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub linked: Vec<Linked>,
    /// What each recovery key an entry names can open.
    #[serde(rename = "recoveryKeys", skip_serializing_if = "Vec::is_empty")]
    pub recovery_keys: Vec<super::recovery::RecoveryKey>,
}

/// One safix entry mapped to more than one store.
#[derive(Debug, Serialize)]
pub struct Linked {
    /// The safix entry, as `<user>.<name>`.
    pub safix: String,
    /// What each store holds for it, against safix.
    pub stores: Vec<Held>,
}

/// One store mapping's cell.
#[derive(Debug, Serialize)]
pub struct Held {
    /// The store target's word.
    pub target: &'static str,
    /// The mapping's declared name.
    pub mapping: String,
    /// The store side, as the target names it.
    pub endpoint: String,
    /// What the store holds against safix, as a word.
    pub holds: String,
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
                section(
                    Some(target.database.clone()),
                    target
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
                    Some(&target.lingering),
                ),
            );
        }
        if let Some(target) = &report.pass {
            targets.insert(
                "pass",
                section(
                    Some(target.store.clone()),
                    target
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
                    Some(&target.lingering),
                ),
            );
        }
        if let Some(target) = &report.bitwarden {
            targets.insert(
                "bitwarden",
                section(
                    Some(target.server.clone()),
                    target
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
                    None,
                ),
            );
        }
        if let Some(target) = &report.onepassword {
            targets.insert("1password", onepassword_target(target));
        }
        targets.extend(
            report
                .stores
                .iter()
                .map(|target| (target.target, registered(target))),
        );
        Self {
            envelope: Envelope::new(SCHEMA, report.is_clean()),
            targets,
            linked: linked(&report.linked),
            recovery_keys: Vec::new(),
        }
    }

    /// The document naming what each recovery key can open.
    #[must_use]
    pub fn with_recovery_keys(mut self, opened: &[safix_core::recovery::Opened]) -> Self {
        self.recovery_keys = super::recovery::keys(opened);
        self
    }
}

/// One store target's section.
fn section(
    location: Option<String>,
    mappings: Vec<Mapping>,
    lingering: Option<&[String]>,
) -> Target {
    Target {
        location,
        examined: None,
        mappings,
        lingering: lingering.unwrap_or_default().to_vec(),
        lingering_checked: lingering.is_none().then_some(false),
    }
}

/// The 1password section.
fn onepassword_target(target: &audit::OnePasswordReport) -> Target {
    section(
        target.account.clone(),
        target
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
        Some(&target.lingering),
    )
}

/// The section of one target registered through the core's `target_report`.
fn registered(target: &safix_core::target_report::Audit) -> Target {
    Target {
        location: target.location.clone(),
        examined: None,
        lingering_checked: None,
        mappings: target
            .compared
            .iter()
            .map(|finding| {
                compared(
                    &finding.mapping,
                    finding.mode,
                    &finding.safix,
                    &finding.address,
                    found(&finding.found),
                )
            })
            .collect(),
        lingering: target
            .lingering
            .iter()
            .map(|entry| entry.address.clone())
            .collect(),
    }
}

/// The cross-store rows, as the document carries them.
fn linked(rows: &[audit::Linked]) -> Vec<Linked> {
    rows.iter()
        .map(|row| Linked {
            safix: row.safix.clone(),
            stores: row
                .cells
                .iter()
                .map(|cell| Held {
                    target: cell.target,
                    mapping: cell.mapping.clone(),
                    endpoint: cell.address.clone(),
                    holds: word(cell.holds.as_str()),
                })
                .collect(),
        })
        .collect()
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
        contested_with: None,
        staged: None,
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

fn found(outcome: &safix_core::target_report::Found) -> Judged<'_> {
    use safix_core::target_report::Found;
    let prose = outcome.as_str();
    match outcome {
        Found::Agreeing => (prose, false, None, None),
        Found::Diverged => (prose, true, None, None),
        Found::FieldsDiverged(fields) => (prose, true, Some(fields), None),
        Found::Unjudgeable(error) => (prose, true, None, Some(error)),
    }
}

fn clan_target(report: &audit::ClanReport) -> Target {
    Target {
        location: None,
        examined: Some(report.examined),
        lingering_checked: None,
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
                    contested_with: None,
                    staged: None,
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
            stores: Vec::new(),
            linked: Vec::new(),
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
            stores: Vec::new(),
            linked: Vec::new(),
        };
        let document = Document::new(&report);
        assert!(!document.envelope.ok);
        let target = document.targets.get("keepassxc").expect("compared");
        let mapping = target.mappings.first().expect("one mapping");
        assert_eq!(mapping.outcome, "fields_diverged");
        assert_eq!(mapping.fields.as_deref(), Some(&["username", "url"][..]));
        super::super::corpus(SCHEMA, "fields-diverged", &document);
    }

    #[test]
    fn an_entry_in_two_stores_is_one_row_naming_both() {
        let report = audit::Report {
            clan: None,
            keepassxc: None,
            pass: None,
            bitwarden: None,
            onepassword: None,
            stores: Vec::new(),
            linked: vec![audit::Linked {
                safix: String::from("alice.api-token"),
                cells: vec![
                    audit::Cell {
                        target: "keepassxc",
                        mapping: String::from("api"),
                        address: String::from("safix/api"),
                        holds: audit::Holds::Agrees,
                    },
                    audit::Cell {
                        target: "bitwarden",
                        mapping: String::from("api-bw"),
                        address: String::from("work/api"),
                        holds: audit::Holds::Nothing,
                    },
                ],
            }],
        };
        let document = Document::new(&report);
        let row = document.linked.first().expect("one row");
        let cells: Vec<(&str, &str)> = row
            .stores
            .iter()
            .map(|held| (held.target, held.holds.as_str()))
            .collect();
        assert_eq!(
            cells,
            vec![("keepassxc", "agrees"), ("bitwarden", "holds_nothing")]
        );
        super::super::corpus(SCHEMA, "linked", &document);
    }
}
