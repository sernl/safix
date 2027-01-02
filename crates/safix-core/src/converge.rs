//! One converge engine for every store target, and the hub it makes of safix.
//!
//! A store target is an [`Endpoint`]: it answers what it holds at an address,
//! where it remembers a two-way agreement, and how it writes. Everything else —
//! which mapping does what under its mode, what a group of mappings of one
//! entry does together, the order of writes, and the outcome each mapping is
//! reported with — is decided here, once.
//!
//! # Three phases
//!
//! A run reads every selected mapping before it writes anything, then decides,
//! then writes: every pull into safix first, then every push, grouped by store.
//! So a run over mappings that agree writes nothing anywhere, a push never
//! carries a value safix's own write path refused, and every write to one store
//! is issued consecutively — which a `KeePassXC` database, rewritten whole by
//! each save, depends on.
//!
//! # The hub
//!
//! Mappings of one safix entry are judged together. Each mapping first reaches
//! the decision its mode reaches alone. Then, for a group of more than one:
//!
//! - a mover is a mapping whose decision is a pull, or a two-way mapping in
//!   conflict, whose store moved while safix also moved;
//! - any two-way conflict, or pulls carrying different values, contest the
//!   entry, and nothing is written for it;
//! - one pulled value is taken into safix once and every other mapping of the
//!   entry converges to it in the same run;
//! - a mapping whose store could not be read withholds the pull, because that
//!   store may also have moved.
//!
//! There is no ranking of stores. A group of one mapping is decided exactly as
//! its mode decided it before the hub existed.
//!
//! # No value appears anywhere
//!
//! An outcome names mappings and field names, never a value; the memory is a
//! salted, slow hash of the agreed value, described in [`crate::agreement`], and
//! lands only in the store it is about.

use std::collections::BTreeMap;

use zeroize::Zeroizing;

use crate::agreement::{self, Agreement};
use crate::bridge;
use crate::endpoint::{self, Endpoint, Existing, Record, ResolvedFields, Verdict, Write};
use crate::error::{Error, Result};
use crate::model::{Fields, SafixSide};
use crate::progress::{Progress, log};
use crate::secret::Secret;
use crate::set::{self, ValueSource};
use crate::sync::Outcome;
use crate::workspace::Workspace;

/// Which way one mapping converges, whatever its store calls the mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Flow {
    /// `safix-to-<target>`: the store follows safix.
    ToStore,
    /// `<target>-to-safix`: safix follows the store.
    ToSafix,
    /// `two-way`: whichever side moved since the last agreement.
    TwoWay,
    /// `backup`: safix's value is written where the store holds none.
    Backup,
}

impl Flow {
    /// Read a declared mode, written with the target's own word.
    #[must_use]
    pub fn of(mode: &str, target: &str) -> Option<Self> {
        match mode {
            "two-way" => Some(Self::TwoWay),
            "backup" => Some(Self::Backup),
            _ => match (
                mode.strip_prefix("safix-to-"),
                mode.strip_suffix("-to-safix"),
            ) {
                (Some(word), _) if word == target => Some(Self::ToStore),
                (_, Some(word)) if word == target => Some(Self::ToSafix),
                _ => None,
            },
        }
    }
}

/// One selected mapping, as the engine sees it.
pub struct Link<'a> {
    /// Which of the endpoints handed to [`converge`] holds this mapping's
    /// store side.
    pub endpoint: usize,
    /// The mapping's declared name.
    pub id: &'a str,
    /// How it converges.
    pub flow: Flow,
    /// The mode as it was declared, for refusals that name it.
    pub mode: &'static str,
    /// The safix side.
    pub safix: &'a SafixSide,
    /// The store side, as the store's own adapter addresses it.
    pub address: String,
    /// What the store side carries beside the value.
    pub fields: &'a Fields,
}

/// What one mapping's comparison found, for `audit`.
pub enum Compared {
    /// The two sides hold the same bytes and the declared fields match, or
    /// neither side holds a value yet.
    Agreeing,
    /// The values differ; `ours` and `theirs` say which side holds one.
    Diverged {
        /// Whether safix holds a value.
        ours: bool,
        /// Whether the store holds a value.
        theirs: bool,
    },
    /// The values agree and these declared fields do not.
    FieldsDiverged(Vec<&'static str>),
    /// The comparison could not be made, and this is why.
    Unjudgeable(Error),
}

/// What one mapping's two sides came back as, and what is to be done.
///
/// No `Debug`: a push carries a value.
enum Decision {
    /// Nothing to do, and this is what happened.
    Settled(Outcome),
    /// Write the store's side with this value and the declared fields.
    Push {
        value: Secret,
        remember: bool,
        /// The declared fields the store did not match, when the value agreed;
        /// empty when the value is what moved.
        drifted: Vec<&'static str>,
    },
    /// Write the store's value into safix.
    Pull { remember: bool },
    /// safix takes this mapping's value through another mapping of the same
    /// entry; record the agreement only.
    Recorded,
}

/// One mapping between the phases.
struct Leg {
    /// The declared fields, resolved, or none where resolving refused.
    resolved: Option<ResolvedFields>,
    existing: Existing,
    /// The store's value.
    theirs: Option<Secret>,
    held: ResolvedFields,
    /// The declared fields the store's side did not match.
    drifted: Vec<&'static str>,
    /// Whether both sides were read, which a group needs before it may decide
    /// that no other store moved.
    seen: bool,
    decision: Decision,
}

impl Leg {
    fn settled(outcome: Outcome) -> Self {
        Self {
            resolved: None,
            existing: Existing::Absent,
            theirs: None,
            held: ResolvedFields::default(),
            drifted: Vec::new(),
            seen: false,
            decision: Decision::Settled(outcome),
        }
    }
}

/// A value already in hand, for the write path that expects to read one.
struct Held(Option<Secret>);

impl ValueSource for Held {
    fn read(&mut self, _user: &str, _name: &str) -> Result<Secret> {
        self.0.take().ok_or(Error::NoValueRead)
    }
}

/// Report each write a store cannot confirm as refused, for its reason.
fn take_back(
    doubted: Vec<(String, Error)>,
    index: usize,
    links: &[Link<'_>],
    outcomes: &mut [Option<Outcome>],
) {
    for (address, reason) in doubted {
        let written = links.iter().zip(&mut *outcomes).find(|(link, outcome)| {
            link.endpoint == index
                && link.address == address
                && matches!(outcome, Some(Outcome::Updated))
        });
        if let Some((_, outcome)) = written {
            *outcome = Some(Outcome::Refused(reason));
        }
    }
}

fn preview(endpoint: &dyn Endpoint, link: &Link<'_>, leg: Leg) -> Outcome {
    match leg.decision {
        Decision::Settled(outcome) => outcome,
        Decision::Push { value, drifted, .. } => {
            let record = Record {
                value: Some(value),
                fields: leg.resolved.unwrap_or_default(),
            };
            pushed(endpoint.check_write(&link.address, &record), drifted)
        }
        Decision::Pull { .. } | Decision::Recorded => Outcome::Pulled,
    }
}

fn decisions(
    workspace: &Workspace,
    endpoints: &[&mut dyn Endpoint],
    links: &[Link<'_>],
) -> Vec<Leg> {
    let mut legs: Vec<Leg> = links
        .iter()
        .map(|link| match endpoints.get(link.endpoint) {
            Some(endpoint) => read_leg(workspace, &**endpoint, link),
            None => Leg::settled(Outcome::NotJudged(Error::NoValueRead)),
        })
        .collect();

    for group in groups(links).values() {
        if group.len() > 1 {
            reconcile(&mut legs, links, group);
        }
    }
    legs
}

pub(crate) fn outbound(
    workspace: &Workspace,
    progress: &dyn Progress,
    endpoints: &mut [&mut dyn Endpoint],
    links: &[Link<'_>],
    verify_only: bool,
) -> Result<()> {
    let mut legs = decisions(workspace, endpoints, links);
    for (link, leg) in links.iter().zip(&mut legs) {
        match &leg.decision {
            Decision::Settled(Outcome::Unchanged) if leg.theirs.is_some() => (),
            Decision::Push { .. } if !verify_only => (),
            _ => {
                let decision = std::mem::replace(&mut leg.decision, Decision::Recorded);
                return Err(match decision {
                    Decision::Settled(Outcome::Refused(error) | Outcome::NotJudged(error)) => error,
                    _ => Error::SyncCopyUnconfirmed {
                        mapping: link.id.to_owned(),
                    },
                });
            }
        }
    }
    if verify_only {
        return Ok(());
    }
    let mut outcomes: Vec<Option<Outcome>> = (0..links.len()).map(|_| None).collect();
    write_stores(
        progress,
        endpoints,
        links,
        &mut legs,
        &BTreeMap::new(),
        &mut outcomes,
    );
    for (link, outcome) in links.iter().zip(outcomes) {
        match outcome {
            Some(Outcome::Updated | Outcome::Unchanged | Outcome::FieldsUpdated(_)) => (),
            Some(Outcome::Refused(error) | Outcome::NotJudged(error)) => return Err(error),
            _ => {
                return Err(Error::SyncCopyUnconfirmed {
                    mapping: link.id.to_owned(),
                });
            }
        }
    }
    Ok(())
}

/// Converge every link, and return what happened to each, in link order.
///
/// `endpoints` are the opened stores; each link names one by index.
#[must_use]
pub fn converge(
    workspace: &Workspace,
    progress: &dyn Progress,
    endpoints: &mut [&mut dyn Endpoint],
    links: &[Link<'_>],
    dry_run: bool,
) -> Vec<Outcome> {
    let mut legs = decisions(workspace, endpoints, links);
    if dry_run {
        return links
            .iter()
            .zip(legs)
            .map(|(link, leg)| match endpoints.get(link.endpoint) {
                Some(endpoint) => preview(&**endpoint, link, leg),
                None => Outcome::NotJudged(Error::NoValueRead),
            })
            .collect();
    }

    let mut outcomes: Vec<Option<Outcome>> = (0..links.len()).map(|_| None).collect();
    let mut pull_refused: BTreeMap<(String, String), String> = BTreeMap::new();

    // Every pull first, in declaration order.
    for (at, link) in links.iter().enumerate() {
        let Some(leg) = legs.get_mut(at) else {
            continue;
        };
        let Some(endpoint) = endpoints.get_mut(link.endpoint) else {
            continue;
        };
        let outcome = match std::mem::replace(&mut leg.decision, Decision::Recorded) {
            Decision::Pull { remember } => {
                let outcome = pull(workspace, progress, &mut **endpoint, link, leg, remember);
                if matches!(outcome, Outcome::Refused(_)) {
                    pull_refused.insert(entry_of(link), link.id.to_owned());
                }
                Some(outcome)
            }
            other => {
                leg.decision = other;
                None
            }
        };
        if let (Some(outcome), Some(slot)) = (outcome, outcomes.get_mut(at)) {
            *slot = Some(outcome);
        }
    }

    write_stores(
        progress,
        endpoints,
        links,
        &mut legs,
        &pull_refused,
        &mut outcomes,
    );

    outcomes
        .into_iter()
        .map(|outcome| outcome.unwrap_or(Outcome::NotJudged(Error::NoValueRead)))
        .collect()
}

/// The second pass: every mapping recording an agreement another mapping's pull
/// made, and every push, grouped by store.
fn write_stores(
    progress: &dyn Progress,
    endpoints: &mut [&mut dyn Endpoint],
    links: &[Link<'_>],
    legs: &mut [Leg],
    pull_refused: &BTreeMap<(String, String), String>,
    outcomes: &mut [Option<Outcome>],
) {
    for index in 0..endpoints.len() {
        let mut together: BTreeMap<&str, Vec<(usize, Prepared)>> = BTreeMap::new();
        for (at, link) in links.iter().enumerate() {
            if link.endpoint != index {
                continue;
            }
            let (Some(leg), Some(endpoint), Some(slot)) = (
                legs.get_mut(at),
                endpoints.get_mut(index),
                outcomes.get_mut(at),
            ) else {
                continue;
            };
            if slot.is_some() {
                continue;
            }
            let decision = std::mem::replace(&mut leg.decision, Decision::Recorded);
            let withheld = pull_refused.get(&entry_of(link));
            *slot = Some(match (decision, withheld) {
                (Decision::Settled(outcome), _) => outcome,
                (Decision::Push { .. } | Decision::Recorded, Some(source)) => {
                    Outcome::Refused(Error::SyncGroupPullRefused {
                        mapping: link.id.to_owned(),
                        pulled_by: source.clone(),
                    })
                }
                (
                    Decision::Push {
                        value,
                        remember,
                        drifted,
                    },
                    None,
                ) => match prepare(progress, link, leg, value, remember, drifted) {
                    Err(reason) => Outcome::Refused(reason),
                    Ok(prepared) => {
                        if let Err(reason) = endpoint.recheck(
                            &link.address,
                            prepared.existing,
                            leg.theirs.as_ref(),
                            &leg.held,
                        ) {
                            *slot = Some(Outcome::Refused(reason));
                            continue;
                        }
                        if let Some(shared) = endpoint.together(&link.address) {
                            together.entry(shared).or_default().push((at, prepared));
                            continue;
                        }
                        let written = endpoint.write(
                            &link.address,
                            &prepared.record,
                            prepared.existing,
                            prepared.memory.as_ref(),
                        );
                        pushed(written, prepared.drifted)
                    }
                },
                (Decision::Recorded, None) => record_only(&mut **endpoint, link, leg),
                (Decision::Pull { .. }, _) => {
                    unreachable!("every pull was acted on in the first pass")
                }
            });
        }
        if let Some(endpoint) = endpoints.get_mut(index) {
            for pushes in together.into_values() {
                push_together(&mut **endpoint, links, pushes, outcomes);
            }
        }
        let doubted = endpoints
            .get_mut(index)
            .map(|endpoint| endpoint.unconfirmed())
            .unwrap_or_default();
        take_back(doubted, index, links, outcomes);
    }
}

/// Compare every link and write nothing, for `audit`.
#[must_use]
pub fn compare(
    workspace: &Workspace,
    endpoints: &[&dyn Endpoint],
    links: &[Link<'_>],
) -> Vec<Compared> {
    links
        .iter()
        .map(|link| {
            let Some(endpoint) = endpoints.get(link.endpoint) else {
                return Compared::Unjudgeable(Error::NoValueRead);
            };
            compare_one(workspace, *endpoint, link)
        })
        .collect()
}

fn compare_one(workspace: &Workspace, endpoint: &dyn Endpoint, link: &Link<'_>) -> Compared {
    let declared = match endpoint::resolve_fields(
        workspace,
        endpoint.target(),
        &link.safix.user,
        link.fields,
        &endpoint.capabilities(),
    ) {
        Ok(declared) => declared,
        Err(reason) => return Compared::Unjudgeable(reason),
    };
    let mut reading = match endpoint.read(&link.address, &declared) {
        Ok(reading) => reading,
        Err(reason) => return Compared::Unjudgeable(reason),
    };
    if let Some(present) = &reading
        && present.record.value.is_none()
        && let Some(reason) = endpoint.withheld(&link.address)
    {
        return Compared::Unjudgeable(reason);
    }
    let ours = match bridge::held_by_safix(workspace, link.id, &link.safix.user, &link.safix.name) {
        Ok(ours) => ours,
        Err(reason) => return Compared::Unjudgeable(reason),
    };
    if let Some(present) = reading.as_mut()
        && let Err(reason) = endpoint.check_remember(&link.address)
    {
        let compared = judged(
            ours.as_ref(),
            present.record.value.as_ref(),
            &declared,
            &present.record.fields,
        );
        let decision = decide(
            workspace,
            endpoint,
            link,
            ours,
            present.record.value.as_ref(),
            Existing::Present,
            present.memory.take(),
            &declared.diff(&present.record.fields),
        );
        return match decision {
            Decision::Push { .. } | Decision::Pull { remember: true } => {
                Compared::Unjudgeable(reason)
            }
            _ => compared,
        };
    }
    let (theirs, held) = match reading {
        Some(reading) => (reading.record.value, reading.record.fields),
        None => (None, ResolvedFields::default()),
    };
    judged(ours.as_ref(), theirs.as_ref(), &declared, &held)
}

/// One mapping's comparison, over its two values and the two sides of its
/// fields.
///
/// A value divergence takes precedence and is decided first: a mapping whose
/// value and whose declared fields both differ is diverged, because the lesser
/// finding displacing the greater one would bury it in both the report and the
/// exit status.
fn judged(
    ours: Option<&Secret>,
    theirs: Option<&Secret>,
    declared: &ResolvedFields,
    held: &ResolvedFields,
) -> Compared {
    match (ours, theirs) {
        (None, None) => Compared::Agreeing,
        (Some(ours), Some(theirs)) if ours.equals(theirs) => {
            let drifted = declared.diff(held);
            if drifted.is_empty() {
                Compared::Agreeing
            } else {
                Compared::FieldsDiverged(drifted)
            }
        }
        (ours, theirs) => Compared::Diverged {
            ours: ours.is_some(),
            theirs: theirs.is_some(),
        },
    }
}

/// Addresses the store holds under the declared namespace that no declared
/// mapping accounts for, in the store's own listing order.
///
/// A store that will not enumerate yields nothing: the list is information
/// beside the report, and a run whose mappings converged is not made a failure
/// by an item nobody declared.
#[must_use]
pub fn lingering(endpoint: &dyn Endpoint, declared: &[String]) -> Vec<String> {
    let claimed: Vec<String> = declared
        .iter()
        .flat_map(|address| endpoint.claims(address))
        .collect();
    endpoint
        .list()
        .unwrap_or_default()
        .into_iter()
        .filter(|address| !claimed.contains(address))
        .collect()
}

/// The commit subject a pulled value lands under.
///
/// Names the mapping and the person, never the value, and never "set by hand":
/// a commit saying so would be the one sentence in the history that is wrong
/// about where the value came from.
#[must_use]
pub fn commit_subject(mapping: &str, user: &str) -> String {
    format!("chore(safix): sync {mapping} for {user}")
}

/// The safix entry a link names, which is what a group is keyed on.
fn entry_of(link: &Link<'_>) -> (String, String) {
    (link.safix.user.clone(), link.safix.name.clone())
}

/// Link indices per safix entry, each group in declaration order.
fn groups(links: &[Link<'_>]) -> BTreeMap<(String, String), Vec<usize>> {
    let mut groups: BTreeMap<(String, String), Vec<usize>> = BTreeMap::new();
    for (at, link) in links.iter().enumerate() {
        groups.entry(entry_of(link)).or_default().push(at);
    }
    groups
}

/// Read both sides of one mapping and decide what its mode says to do alone.
///
/// The value verdict is decided first and a field divergence never displaces
/// it: a mapping whose value and declared fields both differ is `updated` or
/// `conflict`, never `fields diverged`, because the same write that repairs the
/// value carries the fields.
fn read_leg(workspace: &Workspace, endpoint: &dyn Endpoint, link: &Link<'_>) -> Leg {
    // Before either side is read: a declaration this store cannot honour is
    // refused rather than partly written, and the refusal costs no read.
    let resolved = match endpoint::resolve_fields(
        workspace,
        endpoint.target(),
        &link.safix.user,
        link.fields,
        &endpoint.capabilities(),
    ) {
        Ok(resolved) => resolved,
        Err(reason) => return Leg::settled(Outcome::Refused(reason)),
    };

    let reading = match endpoint.read(&link.address, &resolved) {
        Ok(reading) => reading,
        Err(reason) if endpoint.refuses(&reason) => {
            return Leg::settled(Outcome::Refused(reason));
        }
        Err(reason) => return Leg::settled(Outcome::NotJudged(reason)),
    };
    let existing = if reading.is_some() {
        Existing::Present
    } else {
        Existing::Absent
    };
    let (theirs, held, memory) = match reading {
        Some(reading) => (reading.record.value, reading.record.fields, reading.memory),
        None => (None, ResolvedFields::default(), None),
    };
    let ours = match bridge::held_by_safix(workspace, link.id, &link.safix.user, &link.safix.name) {
        Ok(ours) => ours,
        Err(reason) => return Leg::settled(Outcome::NotJudged(reason)),
    };

    let drifted = resolved.diff(&held);
    let decision = decide(
        workspace,
        endpoint,
        link,
        ours,
        theirs.as_ref(),
        existing,
        memory,
        &drifted,
    );
    if matches!(decision, Decision::Pull { remember: true })
        && let Err(reason) = endpoint.check_remember(&link.address)
    {
        return Leg::settled(Outcome::Refused(reason));
    }
    Leg {
        resolved: Some(resolved),
        existing,
        theirs,
        held,
        drifted,
        seen: true,
        decision,
    }
}

/// One mapping's decision under its own mode, alone.
#[expect(
    clippy::too_many_arguments,
    reason = "each is one distinct thing a mode's decision reads: the two sides, \
              whether the store side exists, its memory and its field drift"
)]
fn decide(
    workspace: &Workspace,
    endpoint: &dyn Endpoint,
    link: &Link<'_>,
    ours: Option<Secret>,
    theirs: Option<&Secret>,
    existing: Existing,
    memory: Option<Secret>,
    drifted: &[&'static str],
) -> Decision {
    let agree = |ours: &Secret| theirs.is_some_and(|theirs| ours.equals(theirs));
    match link.flow {
        Flow::ToStore => match ours {
            None => Decision::Settled(Outcome::Refused(empty_source(workspace, link))),
            Some(ours) if agree(&ours) => repairing(ours, drifted),
            Some(ours) => Decision::Push {
                value: ours,
                remember: false,
                drifted: Vec::new(),
            },
        },

        Flow::ToSafix => match (ours, theirs) {
            (_, None) => Decision::Settled(Outcome::Refused(endpoint.absent(
                link.id,
                &link.address,
                link.mode,
                existing,
            ))),
            // The declaration is the author of a field, and this mode writes
            // safix rather than the store, so a field difference is reported
            // and nothing is written.
            (Some(ours), Some(_)) if agree(&ours) => diverging(drifted),
            (_, Some(_)) => Decision::Pull { remember: false },
        },

        Flow::Backup => match ours {
            None => Decision::Settled(Outcome::Refused(empty_source(workspace, link))),
            // Absence is the one case `backup` writes, so the declared fields
            // ride along with the value that creates the entry.
            Some(ours) if theirs.is_none() => Decision::Push {
                value: ours,
                remember: false,
                drifted: Vec::new(),
            },
            // `backup` never overwrites an existing value, and writing its
            // fields while refusing its value would make it half a mode.
            Some(ours) if agree(&ours) => diverging(drifted),
            Some(_) => Decision::Settled(Outcome::Conflict),
        },

        Flow::TwoWay => {
            // An agreement also survives a deletion or a stopped write. Check
            // its format before a bootstrap can replace it.
            let remembered = memory.or_else(|| endpoint.recall(&link.address));
            let remembered = match remembered.as_ref().map(Agreement::parse).transpose() {
                Ok(remembered) => remembered,
                Err(reason) => {
                    return Decision::Settled(Outcome::NotJudged(Error::SyncMemoryUnreadable {
                        mapping: link.id.to_owned(),
                        address: link.address.clone(),
                        reason,
                    }));
                }
            };
            let matches = |remembered: &Agreement, value: &Secret| remembered.matches(value);
            match endpoint::judge(ours.as_ref(), theirs, remembered.as_ref(), &matches) {
                // A field has one author, so a two-way mapping's fields converge
                // toward the declaration — and no agreement is recorded for one,
                // because there is nothing for a memory to arbitrate.
                Verdict::Unchanged => match ours {
                    Some(ours) => repairing(ours, drifted),
                    None => Decision::Settled(Outcome::Unchanged),
                },
                Verdict::Conflict => Decision::Settled(Outcome::Conflict),
                Verdict::PushValue { remember } => match ours {
                    Some(value) => Decision::Push {
                        value,
                        remember,
                        drifted: Vec::new(),
                    },
                    None => Decision::Settled(Outcome::Conflict),
                },
                Verdict::PullValue { remember } => Decision::Pull { remember },
            }
        }
    }
}

/// The values agree: nothing to do, or the declared fields moved and this mode
/// writes them.
fn repairing(ours: Secret, drifted: &[&'static str]) -> Decision {
    if drifted.is_empty() {
        return Decision::Settled(Outcome::Unchanged);
    }
    Decision::Push {
        value: ours,
        remember: false,
        drifted: drifted.to_vec(),
    }
}

/// The values agree and this mode does not write the store, so a field
/// difference is the finding.
fn diverging(drifted: &[&'static str]) -> Decision {
    if drifted.is_empty() {
        return Decision::Settled(Outcome::Unchanged);
    }
    Decision::Settled(Outcome::FieldsDiverged(drifted.to_vec()))
}

/// Judge one entry's mappings together.
///
/// See the module documentation for the rule; this is it, applied.
fn reconcile(legs: &mut [Leg], links: &[Link<'_>], group: &[usize]) {
    let is_conflict_mover = |at: usize| {
        links.get(at).is_some_and(|link| link.flow == Flow::TwoWay)
            && legs
                .get(at)
                .is_some_and(|leg| matches!(leg.decision, Decision::Settled(Outcome::Conflict)))
    };
    let is_pull = |at: usize| {
        legs.get(at)
            .is_some_and(|leg| matches!(leg.decision, Decision::Pull { .. }))
    };
    let movers: Vec<usize> = group
        .iter()
        .copied()
        .filter(|at| is_pull(*at) || is_conflict_mover(*at))
        .collect();
    if movers.is_empty() {
        return;
    }
    let names = |indices: &[usize]| -> Vec<String> {
        indices
            .iter()
            .filter_map(|at| links.get(*at).map(|link| link.id.to_owned()))
            .collect()
    };

    let pulls: Vec<usize> = movers.iter().copied().filter(|at| is_pull(*at)).collect();
    let conflicted = movers.iter().any(|at| is_conflict_mover(*at));
    let disagree = pulls.windows(2).any(|pair| {
        let value = |at: usize| legs.get(at).and_then(|leg| leg.theirs.as_ref());
        match (pair.first(), pair.get(1)) {
            (Some(one), Some(two)) => match (value(*one), value(*two)) {
                (Some(one), Some(two)) => !one.equals(two),
                _ => true,
            },
            _ => false,
        }
    });
    if conflicted || disagree {
        contest(legs, group, &names(&movers));
        return;
    }

    let Some(&source) = pulls.first() else {
        return;
    };
    let unseen: Vec<usize> = group
        .iter()
        .copied()
        .filter(|at| legs.get(*at).is_some_and(|leg| !leg.seen))
        .collect();
    if !unseen.is_empty() {
        withhold(legs, links, group, &names(&unseen));
        return;
    }

    let (targets, stranded) = toward(legs, links, group, source);
    if !stranded.is_empty() {
        let mut contesting = movers;
        contesting.extend(stranded);
        contest(legs, group, &names(&contesting));
        return;
    }

    fill(legs, source, targets);
}

/// Every push and pull of an entry left unwritten, because a mapping of it
/// could not be read and its store may have moved too.
fn withhold(legs: &mut [Leg], links: &[Link<'_>], group: &[usize], unjudged: &[String]) {
    for &at in group {
        let (Some(leg), Some(link)) = (legs.get_mut(at), links.get(at)) else {
            continue;
        };
        if matches!(leg.decision, Decision::Push { .. } | Decision::Pull { .. }) {
            leg.decision = Decision::Settled(Outcome::NotJudged(Error::SyncGroupIncomplete {
                mapping: link.id.to_owned(),
                unjudged: unjudged.to_vec(),
            }));
        }
    }
}

/// What every mapping of an entry other than `source` does once `source`'s
/// value is the one the entry converges to, and the pulling mappings that
/// value would leave behind.
///
/// A push here carries an empty placeholder; [`fill`] copies the moved value
/// in once the entry is known to converge.
fn toward(
    legs: &[Leg],
    links: &[Link<'_>],
    group: &[usize],
    source: usize,
) -> (Vec<(usize, Decision)>, Vec<usize>) {
    let mut stranded: Vec<usize> = Vec::new();
    let mut targets: Vec<(usize, Decision)> = Vec::new();
    // One value, `V`, moves into safix through `source`; every other mapping of
    // the entry ends at it.
    for &at in group {
        if at == source {
            continue;
        }
        let (Some(leg), Some(link)) = (legs.get(at), links.get(at)) else {
            continue;
        };
        if matches!(leg.decision, Decision::Pull { .. }) {
            targets.push((at, Decision::Recorded));
            continue;
        }
        let holds_v = match (
            leg.theirs.as_ref(),
            legs.get(source).and_then(|leg| leg.theirs.as_ref()),
        ) {
            (Some(theirs), Some(moved)) => theirs.equals(moved),
            _ => false,
        };
        let decision = match (link.flow, holds_v) {
            (Flow::ToStore | Flow::TwoWay, true) if !leg.drifted.is_empty() => Decision::Push {
                value: Secret::empty(),
                remember: false,
                drifted: leg.drifted.clone(),
            },
            (Flow::ToSafix | Flow::Backup, true) if !leg.drifted.is_empty() => {
                Decision::Settled(Outcome::FieldsDiverged(leg.drifted.clone()))
            }
            (_, true) => Decision::Settled(Outcome::Unchanged),
            (Flow::ToSafix, false) => {
                if leg.theirs.is_none() {
                    // Absent at the store: its own refusal stands, and it moves
                    // nothing either way.
                    continue;
                }
                stranded.push(at);
                continue;
            }
            (Flow::Backup, false) if leg.theirs.is_some() => Decision::Settled(Outcome::Conflict),
            (Flow::TwoWay, false) => Decision::Push {
                value: Secret::empty(),
                remember: true,
                drifted: Vec::new(),
            },
            (Flow::ToStore | Flow::Backup, false) => Decision::Push {
                value: Secret::empty(),
                remember: false,
                drifted: Vec::new(),
            },
        };
        targets.push((at, decision));
    }

    (targets, stranded)
}

/// The decisions [`toward`] made, with the moved value copied into each push.
fn fill(legs: &mut [Leg], source: usize, targets: Vec<(usize, Decision)>) {
    for (at, decision) in targets {
        let decision = match decision {
            Decision::Push {
                remember, drifted, ..
            } => {
                let copied = legs
                    .get(source)
                    .and_then(|leg| leg.theirs.as_ref())
                    .map(duplicate);
                match copied {
                    Some(Ok(value)) => Decision::Push {
                        value,
                        remember,
                        drifted,
                    },
                    Some(Err(reason)) => Decision::Settled(Outcome::Refused(reason)),
                    None => Decision::Settled(Outcome::NotJudged(Error::NoValueRead)),
                }
            }
            other => other,
        };
        if let Some(leg) = legs.get_mut(at) {
            leg.decision = decision;
        }
    }
}

/// Every mapping of a contested entry reports the contest, except one already
/// refused or unjudged, whose own reason is the more specific finding.
fn contest(legs: &mut [Leg], group: &[usize], movers: &[String]) {
    for &at in group {
        let Some(leg) = legs.get_mut(at) else {
            continue;
        };
        if matches!(
            leg.decision,
            Decision::Settled(Outcome::Refused(_) | Outcome::NotJudged(_))
        ) {
            continue;
        }
        leg.decision = Decision::Settled(Outcome::Contested(movers.to_vec()));
    }
}

/// A second copy of a value, for a moved value pushed to more than one store.
///
/// Through a zeroizing buffer, which is the one place the bytes exist outside
/// the type, and which goes away when this returns.
fn duplicate(value: &Secret) -> Result<Secret> {
    let mut bytes = Zeroizing::new(Vec::with_capacity(value.len()));
    value
        .write_to(&mut *bytes)
        .map_err(|cause| Error::SecretRead { cause })?;
    Secret::read_from(&mut bytes.as_slice())
}

/// safix holds nothing for this mapping, and its mode makes safix the source.
fn empty_source(workspace: &Workspace, link: &Link<'_>) -> Error {
    let file = workspace
        .resolve(&link.safix.user, &link.safix.name)
        .map_or_else(
            |_| String::new(),
            |placement| placement.stored_file().to_owned(),
        );
    let minted_by = workspace.placements().ok().and_then(|placements| {
        placements
            .minted_by(&link.safix.user, &link.safix.name)
            .map(Box::from)
    });
    Error::SyncSourceEmpty {
        mapping: link.id.to_owned(),
        user: link.safix.user.clone(),
        name: link.safix.name.clone(),
        file,
        minted_by,
    }
}

/// One push, with everything its store's side is written with.
struct Prepared {
    record: Record,
    existing: Existing,
    memory: Option<Secret>,
    drifted: Vec<&'static str>,
}

/// What the store's side is written with: the value, the declared fields and,
/// when the mode records one, the agreement.
fn prepare(
    progress: &dyn Progress,
    link: &Link<'_>,
    leg: &mut Leg,
    value: Secret,
    remember: bool,
    drifted: Vec<&'static str>,
) -> Result<Prepared> {
    log(
        progress,
        &format!(
            "safix: flake.safix.users.{}.{} -> {}",
            link.safix.user, link.safix.name, link.address,
        ),
    );
    let memory = remember.then(|| agreement::record(&value)).transpose()?;
    Ok(Prepared {
        record: Record {
            value: Some(value),
            fields: leg.resolved.take().unwrap_or_default(),
        },
        existing: leg.existing,
        memory,
        drifted,
    })
}

/// Hand a store the pushes it takes in one write, each with the index of its
/// link, and fill in what became of each.
fn push_together(
    endpoint: &mut dyn Endpoint,
    links: &[Link<'_>],
    pushes: Vec<(usize, Prepared)>,
    outcomes: &mut [Option<Outcome>],
) {
    let writes: Vec<Write<'_>> = pushes
        .iter()
        .filter_map(|(at, prepared)| {
            Some(Write {
                address: &links.get(*at)?.address,
                record: &prepared.record,
                existing: prepared.existing,
                memory: prepared.memory.as_ref(),
            })
        })
        .collect();
    let written = endpoint.write_together(&writes);
    drop(writes);
    for ((at, prepared), written) in pushes.into_iter().zip(written) {
        if let Some(slot) = outcomes.get_mut(at) {
            *slot = Some(pushed(written, prepared.drifted));
        }
    }
}

/// What a push is reported as.
fn pushed(written: Result<()>, drifted: Vec<&'static str>) -> Outcome {
    match written {
        Err(reason) => Outcome::Refused(reason),
        Ok(()) if drifted.is_empty() => Outcome::Updated,
        Ok(()) => Outcome::FieldsUpdated(drifted),
    }
}

/// Write safix's side through the ordinary write path, then the agreement.
///
/// The memory follows the value because the other order loses data: a memory
/// written first and not followed by its value would say the sides agreed on a
/// value only one of them holds, and the next run would converge the other way.
fn pull(
    workspace: &Workspace,
    progress: &dyn Progress,
    endpoint: &mut dyn Endpoint,
    link: &Link<'_>,
    leg: &mut Leg,
    remember: bool,
) -> Outcome {
    log(
        progress,
        &format!(
            "safix: {} -> flake.safix.users.{}.{}",
            link.address, link.safix.user, link.safix.name,
        ),
    );
    let Some(value) = leg.theirs.take() else {
        return Outcome::Refused(Error::NoValueRead);
    };
    if let Err(reason) = workspace.admit_foreign(
        endpoint.unauthenticated(&link.address),
        &format!("{}/{}", link.safix.user, link.safix.name),
    ) {
        return Outcome::Refused(reason);
    }
    // Derived before the write path consumes the value.
    let memory = match remember.then(|| agreement::record(&value)).transpose() {
        Ok(memory) => memory,
        Err(reason) => return Outcome::Refused(reason),
    };
    match set::run_committing(
        workspace,
        progress,
        &mut Held(Some(value)),
        &link.safix.user,
        &link.safix.name,
        &commit_subject(link.id, &link.safix.user),
    ) {
        Err(reason) => return Outcome::Refused(reason),
        // sops refused and has said why on its own standard error, which is
        // inherited; this mapping is refused and the run goes on.
        Ok(status) if status != 0 => {
            return Outcome::Refused(endpoint.failed(
                &link.address,
                format!("sops exited {status}; its own message is above"),
            ));
        }
        Ok(_) => {}
    }
    if let Some(memory) = memory
        && let Err(reason) = endpoint.remember(
            &link.address,
            &memory,
            leg.resolved.take().unwrap_or_default(),
        )
    {
        return Outcome::Refused(reason);
    }
    Outcome::Pulled
}

/// Record the agreement for a mapping whose value safix took through another
/// mapping of the same entry, and report it as pulled.
fn record_only(endpoint: &mut dyn Endpoint, link: &Link<'_>, leg: &mut Leg) -> Outcome {
    if link.flow == Flow::TwoWay
        && let Some(theirs) = leg.theirs.as_ref()
    {
        let memory = match agreement::record(theirs) {
            Ok(memory) => memory,
            Err(reason) => return Outcome::Refused(reason),
        };
        if let Err(reason) = endpoint.remember(
            &link.address,
            &memory,
            leg.resolved.take().unwrap_or_default(),
        ) {
            return Outcome::Refused(reason);
        }
    }
    Outcome::Pulled
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_mode_is_read_with_its_own_target_word() {
        assert_eq!(Flow::of("safix-to-pass", "pass"), Some(Flow::ToStore));
        assert_eq!(Flow::of("pass-to-safix", "pass"), Some(Flow::ToSafix));
        assert_eq!(Flow::of("two-way", "pass"), Some(Flow::TwoWay));
        assert_eq!(Flow::of("backup", "pass"), Some(Flow::Backup));
        // Another target's word is not this target's mode.
        assert_eq!(Flow::of("safix-to-keepassxc", "pass"), None);
        assert_eq!(
            Flow::of("1password-to-safix", "1password"),
            Some(Flow::ToSafix)
        );
    }

    #[test]
    fn a_duplicate_holds_the_same_bytes() {
        let value = Secret::read_from(&mut "multi\nline".as_bytes()).unwrap();
        assert!(duplicate(&value).unwrap().equals(&value));
    }

    /// A value divergence is reported as one, whatever the fields say.
    ///
    /// Held over the comparison itself rather than over a run, because the
    /// precedence is the comparison's: returning a field divergence before the
    /// values are compared would turn this red while every other claim stayed
    /// green.
    #[test]
    fn a_value_divergence_is_reported_as_one_even_when_the_fields_also_differ() {
        let value = |bytes: &[u8]| Secret::read_from(&mut &*bytes).expect("a fixture value");
        let declared = ResolvedFields {
            username: Some(endpoint::Field::Literal("alice@example".to_owned())),
            ..ResolvedFields::default()
        };
        let held = ResolvedFields {
            username: Some(endpoint::Field::Literal("someone-else@example".to_owned())),
            ..ResolvedFields::default()
        };

        let ours = value(b"safix-side");
        let theirs = value(b"database-side");
        assert!(matches!(
            judged(Some(&ours), Some(&theirs), &declared, &held),
            Compared::Diverged {
                ours: true,
                theirs: true
            }
        ));

        // The same fields over two agreeing values are the finding, which is
        // what makes the assertion above about the precedence rather than about
        // the fields never being compared at all.
        let agreeing = value(b"safix-side");
        assert!(matches!(
            judged(Some(&ours), Some(&agreeing), &declared, &held),
            Compared::FieldsDiverged(drifted) if drifted == vec!["username"]
        ));
    }
}
