//! `rotate --due --dry-run --json`: what a rotation would mint, in the order it
//! would mint it.

use serde::Serialize;

use safix_core::rotate::Plan;

use super::Envelope;

/// The schema a dry-run listing names.
pub const SCHEMA: &str = "rotate-due/1";

/// One entry past its deadline.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Due {
    /// Who holds it.
    pub user: String,
    /// Its name.
    pub name: String,
    /// The policy that set the deadline.
    pub policy: String,
    /// How long ago the deadline passed, in seconds.
    pub overdue_seconds: u64,
    /// The entry the generator minting it is declared on, when one does.
    pub producer: Option<String>,
}

/// The generators one holder's rotation runs.
#[derive(Debug, Serialize)]
pub struct Run {
    /// The holder.
    pub user: String,
    /// The entries the generators are declared on, in the order they run.
    pub order: Vec<String>,
}

/// A due entry no generator mints, and the command it needs.
#[derive(Debug, Serialize)]
pub struct Typed {
    /// Who holds it.
    pub user: String,
    /// Its name.
    pub name: String,
    /// The policy that set the deadline.
    pub policy: String,
    /// The command that types a new value.
    pub remedy: String,
}

/// A whole dry-run listing.
#[derive(Debug, Serialize)]
pub struct Document {
    /// The envelope; a listing is always `ok`, as `rotate --due` exits zero
    /// for anything due.
    #[serde(flatten)]
    pub envelope: Envelope,
    /// Every entry past its deadline.
    pub due: Vec<Due>,
    /// The generators a rotation runs, per holder.
    pub runs: Vec<Run>,
    /// The due entries nothing here can mint.
    pub typed: Vec<Typed>,
}

impl Document {
    /// The listing of one plan.
    #[must_use]
    pub fn new(plan: &Plan) -> Self {
        Self {
            envelope: Envelope::new(SCHEMA, true),
            due: plan
                .due
                .iter()
                .map(|entry| Due {
                    user: entry.user.clone(),
                    name: entry.name.clone(),
                    policy: entry.policy.clone(),
                    overdue_seconds: entry.overdue_seconds,
                    producer: entry.producer.clone(),
                })
                .collect(),
            runs: plan
                .runs
                .iter()
                .map(|run| Run {
                    user: run.user.clone(),
                    order: run.order.clone(),
                })
                .collect(),
            typed: plan
                .due
                .iter()
                .filter(|entry| entry.producer.is_none())
                .map(|entry| Typed {
                    user: entry.user.clone(),
                    name: entry.name.clone(),
                    policy: entry.policy.clone(),
                    remedy: format!("safix set {} {}", entry.user, entry.name),
                })
                .collect(),
        }
    }
}

/// The listing as prose: the runs in order, then the typed entries.
#[must_use]
pub fn prose(plan: &Plan) -> String {
    if plan.due.is_empty() {
        return String::from("safix: nothing is past its rotation deadline.\n");
    }
    let mut out = String::from("safix: a rotation would run, in this order:\n");
    if plan.runs.is_empty() {
        out.push_str("\n  nothing: no due entry has a generator\n");
    }
    for run in &plan.runs {
        out.push_str("\n  ");
        out.push_str(&run.user);
        out.push_str(":\n");
        for generator in &run.order {
            out.push_str("    safix generate --regenerate ");
            out.push_str(&run.user);
            out.push(' ');
            out.push_str(generator);
            out.push('\n');
        }
    }
    let document = Document::new(plan);
    if !document.typed.is_empty() {
        out.push_str(
            "\nand these due value(s) have no generator, so nothing here can mint them:\n\n",
        );
        for typed in &document.typed {
            out.push_str("    ");
            out.push_str(&typed.remedy);
            out.push_str("    (");
            out.push_str(&typed.policy);
            out.push_str(", overdue)\n");
        }
    }
    out.push_str("\nNothing was minted, staged or committed.\n");
    out
}
