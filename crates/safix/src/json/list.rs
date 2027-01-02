//! `list --json`: every name a person holds and what serves it, the same cells
//! the table prints.

use std::collections::BTreeMap;

use serde::Serialize;

use safix_core::model::Placement;
use safix_core::stamps::{Deadline, Stamps};

use super::Envelope;
use super::context::{Asked, Contract, Declaration};

/// The schema a `list` document names.
pub const SCHEMA: &str = "list/1";

/// The generator that mints an entry.
#[derive(Debug, Serialize)]
pub struct Generator {
    /// Its own description, where it has one.
    pub description: Option<String>,
}

/// How long an entry has before its rotation deadline.
#[derive(Debug, Serialize)]
pub struct Rotation {
    /// The policy that sets the deadline, or none.
    pub policy: Option<String>,
    /// `none`, `remaining` or `due`.
    pub state: &'static str,
    /// Seconds left when `remaining`, seconds past when `due`, and none when
    /// `none`.
    pub seconds: Option<u64>,
    /// Calendar expiry, independent of the minting interval.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expires: Option<String>,
    /// True when the policy's warning window is open.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub warning: Option<bool>,
}

/// One held name.
#[derive(Debug, Serialize)]
pub struct Entry {
    /// Its name.
    pub name: String,
    /// Where it came from.
    pub origin: &'static str,
    /// Whether one value serves every carrier.
    pub shared: bool,
    /// The generator that mints it, when one is declared on it.
    pub generator: Option<Generator>,
    /// The key it is read under.
    pub key: String,
    /// The file serving it.
    pub file: String,
    /// The unix second its first write landed in, when recorded.
    pub created: Option<u64>,
    /// The unix second its latest write landed in, when recorded.
    pub updated: Option<u64>,
    /// Its rotation deadline.
    pub rotation: Rotation,
    /// Present only while a removed reader might know the current value.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub exposed: bool,
    /// The recovery keys that open it besides those who hold it.
    #[serde(rename = "recoverableBy", skip_serializing_if = "Vec::is_empty")]
    pub recoverable_by: Vec<String>,
    /// What the selected profile's contract declares for it.
    #[serde(flatten)]
    pub contract: Contract,
}

/// A whole `list` report.
#[derive(Debug, Serialize)]
pub struct Document {
    /// The envelope; a listing is always `ok`.
    #[serde(flatten)]
    pub envelope: Envelope,
    /// The person listed.
    pub user: String,
    /// Where the declarations came from.
    pub declaration: Declaration,
    /// The selected profile.
    pub profile: String,
    /// Every name they hold, in name order.
    pub entries: Vec<Entry>,
    /// The entries a run asks for each time, which nobody holds.
    #[serde(rename = "askedEachRun", skip_serializing_if = "Vec::is_empty")]
    pub asked: Vec<Asked>,
}

impl Document {
    /// The listing of `held`, with each entry's recorded stamps and contract,
    /// judged against the clock at `now`.
    #[must_use]
    pub fn new(
        user: String,
        declaration: Declaration,
        profile: String,
        held: &BTreeMap<String, Placement>,
        stamps: impl Fn(&str) -> Option<Stamps>,
        contract: impl Fn(&str) -> Contract,
        now: u64,
    ) -> Self {
        let entries = held
            .iter()
            .map(|(name, placement)| {
                let recorded = stamps(name);
                Entry {
                    name: name.clone(),
                    origin: placement.origin.as_str(),
                    shared: placement.shared,
                    generator: placement.generator.as_ref().map(|generator| Generator {
                        description: generator.description.clone(),
                    }),
                    key: placement.key.clone(),
                    file: placement.file.clone(),
                    created: recorded.map(|stamps| stamps.created),
                    updated: recorded.map(|stamps| stamps.updated),
                    rotation: rotation(placement, recorded, now),
                    exposed: false,
                    recoverable_by: placement.recoverable_by.clone(),
                    contract: contract(name),
                }
            })
            .collect();
        Self {
            envelope: Envelope::new(SCHEMA, true),
            user,
            declaration,
            profile,
            entries,
            asked: Vec::new(),
        }
    }

    #[must_use]
    pub fn exposing(mut self, names: &std::collections::BTreeSet<&str>) -> Self {
        for entry in &mut self.entries {
            entry.exposed = names.contains(entry.name.as_str());
        }
        self
    }

    /// The listing with the entries a run asks for each time.
    #[must_use]
    pub fn asking(mut self, asked: Vec<Asked>) -> Self {
        self.asked = asked;
        self
    }
}

fn rotation(placement: &Placement, recorded: Option<Stamps>, now: u64) -> Rotation {
    let policy = placement
        .rotation
        .as_ref()
        .map(|rotation| rotation.policy.clone());
    let deadline = Deadline::at(recorded, placement, now);
    let (state, seconds) = match deadline {
        Deadline::None => ("none", None),
        Deadline::Remaining(left) => ("remaining", Some(left)),
        Deadline::Due(past) => ("due", Some(past)),
    };
    Rotation {
        policy,
        state,
        seconds,
        expires: placement.expires.clone(),
        warning: deadline.warning(placement).map(|_| true),
    }
}
