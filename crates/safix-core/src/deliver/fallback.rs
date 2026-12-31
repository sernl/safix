//! The values a delivery reads from a mapped store because safix holds none.
//!
//! An entry's declaration names the stores, evaluation found the mapping each
//! is read through, and [`Stores::ask`] walks them in order. One answer moves
//! it on, that the store holds no such item; every other answer that is not a
//! value ends the run with that store's refusal, because a store that is
//! locked or signed out says nothing about whether the item is there.
//!
//! What a store answers lives in memory for the length of the delivery. No
//! path here writes safix, a store, or a two-way mapping's memory of the last
//! agreement.

use std::collections::BTreeMap;
use std::collections::btree_map::Entry;

use crate::bridge::Target;
use crate::endpoint::ResolvedFields;
use crate::enroll::custody::DatabasePassword;
use crate::error::{Error, Result};
use crate::model::Fallback;
use crate::progress::{Progress, log};
use crate::scratch;
use crate::secret::Secret;
use crate::sync::{Opened, Selection};
use crate::target_report::StoreTarget;
use crate::workspace::Workspace;

/// What the stores an entry names said of it.
pub enum Answer {
    /// One of them holds it.
    Held {
        /// The value, as the store holds it.
        value: Secret,
        /// The word of the store that answered.
        store: String,
    },
    /// Every one of them says it holds no such item: each store, and the
    /// address it was asked for.
    Absent(Vec<String>),
}

impl std::fmt::Debug for Answer {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Held { store, .. } => formatter
                .debug_struct("Held")
                .field("store", store)
                .finish_non_exhaustive(),
            Self::Absent(stores) => formatter.debug_tuple("Absent").field(stores).finish(),
        }
    }
}

/// One entry to ask for: its name, as the run's commentary gives it, and the
/// stores its placement names.
pub struct Wanted<'e> {
    /// The entry.
    pub name: &'e str,
    /// The stores, in the order they are asked.
    pub fallback: &'e [Fallback],
}

/// The target a projected fallback names.
fn target_of(word: &str) -> Result<Target> {
    Ok(match word {
        "keepassxc" => Target::Keepassxc,
        "pass" => Target::Pass,
        "bitwarden" => Target::Bitwarden,
        "1password" => Target::OnePassword,
        other => Target::Store(
            StoreTarget::of(other).ok_or_else(|| Error::NixSchemaMismatch {
                attribute: "flake.safix.lib.placements",
                cause: format!("a fallback names '{other}', which is not a store target"),
            })?,
        ),
    })
}

/// The stores one run has opened, each closed when this is dropped.
struct Sessions<'a>(BTreeMap<&'a str, (Selection<'a>, Opened<'a>)>);

impl Drop for Sessions<'_> {
    fn drop(&mut self) {
        for (_, opened) in self.0.values_mut() {
            opened.close();
        }
    }
}

/// Ask for every entry in `wanted`, in order.
///
/// A store is opened when the first entry reaches it and once for the whole
/// call, so its preflight runs only for a store about to be asked. Each
/// store's answer is written to `progress`, naming the entry and the store.
/// Before any is opened, every store named has to be one the operator chose.
///
/// # Errors
///
/// [`Error::FallbackServerUnconfirmed`] and
/// [`Error::FallbackConfigInRepository`] before a client is started, a store's
/// own refusal to open or to read, [`Error::FallbackEmpty`] for an
/// item that is there without a value, and nothing after the first refusal is
/// asked.
pub fn ask(
    workspace: &Workspace,
    progress: &dyn Progress,
    password: &mut dyn DatabasePassword,
    wanted: &[Wanted<'_>],
) -> Result<Vec<Answer>> {
    super::destination::settle(workspace, wanted)?;
    scratch::set_floor(workspace.vault_root());
    let _guard = scratch::Guard;
    let mut sessions = Sessions(BTreeMap::new());
    let mut answers = Vec::with_capacity(wanted.len());
    for entry in wanted {
        let mut absent = Vec::new();
        let mut held = None;
        for store in entry.fallback {
            let session = match sessions.0.entry(store.target.as_str()) {
                Entry::Occupied(open) => open.into_mut(),
                Entry::Vacant(slot) => {
                    let mapped: Vec<String> = wanted
                        .iter()
                        .flat_map(|entry| entry.fallback)
                        .filter(|other| other.target == store.target)
                        .map(|other| other.mapping.clone())
                        .collect();
                    let selection =
                        Selection::of(workspace, Some(target_of(&store.target)?), &mapped)?;
                    let opened = Opened::open(&selection, progress, password)
                        .inspect_err(|_| unanswered(progress, entry.name, &store.target))?;
                    slot.insert((selection, opened))
                }
            };
            match read(workspace, session, entry.name, &store.mapping)
                .inspect_err(|_| unanswered(progress, entry.name, &store.target))?
            {
                (address, Some(value)) => {
                    log(
                        progress,
                        &format!(
                            "safix: {} holds no value in safix; read from {} at {address}.",
                            entry.name, store.target
                        ),
                    );
                    held = Some(Answer::Held {
                        value,
                        store: store.target.clone(),
                    });
                    break;
                }
                (address, None) => {
                    log(
                        progress,
                        &format!(
                            "safix: {} holds no value in safix, and {} holds no item at {address}.",
                            entry.name, store.target
                        ),
                    );
                    absent.push(format!("{} at {address}", store.target));
                }
            }
        }
        answers.push(held.unwrap_or(Answer::Absent(absent)));
    }
    Ok(answers)
}

/// The line before a store's refusal, which names the store and not the entry
/// the run wanted from it.
fn unanswered(progress: &dyn Progress, name: &str, store: &str) {
    log(
        progress,
        &format!(
            "safix: {name} holds no value in safix, and {store} did not say whether it holds one."
        ),
    );
}

/// The address one mapping names and what the store holds there.
fn read(
    workspace: &Workspace,
    session: &mut (Selection<'_>, Opened<'_>),
    name: &str,
    mapping: &str,
) -> Result<(String, Option<Secret>)> {
    let (selection, opened) = session;
    let (endpoints, links) = opened.links(selection);
    let (link, endpoint) = links
        .iter()
        .find(|link| link.id == mapping)
        .and_then(|link| Some((link, endpoints.get(link.endpoint)?)))
        .ok_or_else(|| Error::NixSchemaMismatch {
            attribute: "flake.safix.lib.placements",
            cause: format!("a fallback names the mapping '{mapping}', which is not declared"),
        })?;
    if workspace.signed.is_some()
        && let Some(path) = endpoint.unauthenticated(&link.address)
        && workspace.shares(path)
    {
        return Err(Error::SigningRefused {
            reason: format!(
                "{name} would fall back on {}, a file in a repository others can push to, and nothing says who wrote it. Review the value and store it with safix set.",
                path.display()
            ),
        });
    }
    // No declared field is asked for: a delivery carries the value alone.
    let reading = endpoint.read(&link.address, &ResolvedFields::default())?;
    endpoint.vouch(&link.address, reading.is_some())?;
    let Some(reading) = reading else {
        return Ok((link.address.clone(), None));
    };
    match reading.record.value {
        Some(value) if !value.is_empty() => Ok((link.address.clone(), Some(value))),
        _ => Err(endpoint
            .withheld(&link.address)
            .unwrap_or_else(|| Error::FallbackEmpty {
                entry: name.to_owned(),
                store: endpoint.target(),
                address: link.address.clone(),
            })),
    }
}
