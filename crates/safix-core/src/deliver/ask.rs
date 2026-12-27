//! The entries a run asks for: which, in what order, and what an answer does.
//!
//! An answer is held in this process alone. It joins the decrypted values where
//! they are read, so encoding, extraction, composition, masking and staging
//! apply to it unchanged, and nothing here writes it, digests it or logs it.

use std::collections::{BTreeMap, BTreeSet};

use crate::error::{Error, Result};
use crate::model::PromptKind;
use crate::secret::Secret;

use super::{Deliverable, Missing, Plan, Present, reach, read_by};

/// One entry to ask for.
#[derive(Debug, Clone, Copy)]
pub struct Question<'p> {
    /// The entry.
    pub entry: &'p str,
    /// What is asked for, shown at the prompt.
    pub description: &'p str,
    /// How the answer is read.
    pub kind: PromptKind,
}

/// The first entry kept nowhere that `name` is or is read from.
fn unstored_under<'s>(specs: &'s BTreeMap<String, Deliverable>, name: &str) -> Option<&'s str> {
    let mut reached = BTreeSet::new();
    reach(specs, vec![name.to_owned()], &mut reached);
    specs
        .iter()
        .find(|(entry, spec)| spec.unstored && reached.contains(*entry))
        .map(|(entry, _)| entry.as_str())
}

/// Take out of `chosen` every entry only a run can supply, and return them.
pub(super) fn pass_over(
    specs: &BTreeMap<String, Deliverable>,
    chosen: &mut Vec<String>,
) -> Vec<String> {
    let (passed, kept) = std::mem::take(chosen)
        .into_iter()
        .partition(|name| unstored_under(specs, name).is_some());
    *chosen = kept;
    passed
}

/// Refuse a selection naming an entry only a run can supply.
pub(super) fn refuse_unstored(
    specs: &BTreeMap<String, Deliverable>,
    chosen: &[String],
) -> Result<()> {
    for name in chosen {
        if let Some(unstored) = unstored_under(specs, name) {
            return Err(Error::EntryNotStored {
                name: unstored.to_owned(),
                read_by: (unstored != name).then(|| name.clone()),
            });
        }
    }
    Ok(())
}

/// The presence groups of a selection: each rule and group, and its members.
type Groups<'p> = BTreeMap<(&'static str, &'p str), Vec<&'p str>>;

const EXACTLY_ONE: &str = "exactly one";

impl Plan<'_> {
    /// The entries `--all` left out because each is asked for by a run, or is
    /// read from one that is.
    #[must_use]
    pub fn passed_over(&self) -> &[String] {
        &self.passed_over
    }

    /// The entries to ask for and store before this selection can be
    /// delivered, in the order they are asked for.
    #[must_use]
    pub fn to_store(&self) -> &[String] {
        &self.to_store
    }

    /// Whether storing `entry` is running the generator that asks for it,
    /// under the placement name returned, rather than setting it.
    #[must_use]
    pub fn minted_by_asking(&self, entry: &str) -> Option<&str> {
        self.specs
            .get(entry)
            .filter(|spec| spec.asks_to_mint)
            .and_then(|spec| spec.placement.as_deref())
    }

    /// The refusal for the entries of [`Plan::to_store`] nobody answered.
    #[must_use]
    pub fn still_missing(&self) -> Error {
        self.value_missing(self.to_store.iter().cloned())
    }

    /// The entries still to be asked for and kept nowhere, in the order they
    /// are asked for. Asking stops short of the end when an answer settles an
    /// exactly-one group its later members belong to, and a member of one a
    /// store may still settle is not named before the stores are asked.
    ///
    /// # Errors
    ///
    /// Whatever reading a ciphertext file's structure refuses.
    pub fn asks(&self) -> Result<Vec<&str>> {
        let mut asks: Vec<&str> = Vec::new();
        if self.transient.is_empty() {
            return Ok(asks);
        }
        let states = self.states()?;
        let groups = self.groups();
        for name in &self.order {
            let settled = groups.iter().any(|((rule, _), members)| {
                *rule == EXACTLY_ONE
                    && members.contains(&name.as_str())
                    && members
                        .iter()
                        .any(|member| member != name && states.get(member) >= Some(&Present::Undecided))
            });
            if settled {
                continue;
            }
            for leaf in self.leaves(name) {
                if self.transient.contains(leaf)
                    && !self.answers.contains_key(leaf)
                    && !asks.contains(&leaf)
                {
                    asks.push(leaf);
                }
            }
        }
        Ok(asks)
    }

    /// Ask for every entry [`Plan::asks`] names, once each, and return the
    /// ones asked for.
    ///
    /// An empty answer leaves an optional entry without a value.
    ///
    /// # Errors
    ///
    /// Whatever `ask` fails with, [`Error::AnswerEmpty`] for a required entry
    /// answered with nothing, and [`Error::PresenceViolated`] for a presence
    /// group the answers leave unsatisfied.
    pub fn answer(
        &mut self,
        ask: &mut dyn FnMut(Question<'_>) -> Result<Secret>,
    ) -> Result<Vec<String>> {
        let mut asked = Vec::new();
        while let Some(name) = self.asks()?.first().map(|name| (*name).to_owned()) {
            let answer = {
                let Some(spec) = self.specs.get(&name) else {
                    break;
                };
                let (kind, description) = &spec.prompt;
                ask(Question {
                    entry: &name,
                    description: description.as_deref().unwrap_or(&spec.variable),
                    kind: *kind,
                })?
            };
            if answer.is_empty() && self.must_hold(&name) {
                return Err(Error::AnswerEmpty { entry: name });
            }
            asked.push(name.clone());
            self.answers
                .insert(name, (!answer.is_empty()).then_some(answer));
        }
        for name in &self.transient {
            self.answers.entry(name.clone()).or_insert(None);
        }
        self.settle()?;
        Ok(asked)
    }

    /// Refuse a decryption with a question outstanding, or a store nobody
    /// asked, whose entry would otherwise be left out as if it held nothing.
    pub(super) fn refuse_unanswered(&self) -> Result<()> {
        let pending = self.pending()?;
        if !pending.is_empty() {
            return Err(self.value_missing(pending));
        }
        let asks = self.asks()?;
        if asks.is_empty() {
            return Ok(());
        }
        Err(Error::PromptNeedsTerminal {
            entries: asks.into_iter().map(str::to_owned).collect(),
        })
    }

    /// Whether the run is refused when `name` holds nothing: it is required,
    /// or a required selected entry is read from it.
    fn must_hold(&self, name: &str) -> bool {
        self.order.iter().any(|selected| {
            self.specs.get(selected).is_some_and(|spec| spec.required)
                && self.leaves(selected).contains(&name)
        })
    }

    /// The entries whose own values `name` is made of, in the order its
    /// templates name them: itself, for one neither composed nor extracted
    /// from another.
    fn leaves<'p>(&'p self, name: &'p str) -> Vec<&'p str> {
        fn walk<'p>(
            specs: &'p BTreeMap<String, Deliverable>,
            name: &'p str,
            seen: &mut BTreeSet<&'p str>,
            leaves: &mut Vec<&'p str>,
        ) {
            if !seen.insert(name) {
                return;
            }
            let Some(spec) = specs.get(name) else {
                return;
            };
            let read = read_by(specs, spec);
            if read.is_empty() && spec.composed.is_none() {
                leaves.push(name);
            }
            for input in read {
                walk(specs, input, seen, leaves);
            }
        }
        let mut leaves = Vec::new();
        walk(&self.specs, name, &mut BTreeSet::new(), &mut leaves);
        leaves
    }

    fn states(&self) -> Result<BTreeMap<&str, Present>> {
        self.selected
            .iter()
            .map(|name| Ok((name.as_str(), self.present(name, &mut Vec::new())?)))
            .collect()
    }

    fn groups(&self) -> Groups<'_> {
        let mut groups = Groups::new();
        for name in &self.selected {
            let Some(spec) = self.specs.get(name) else {
                continue;
            };
            for group in &spec.presence.at_least_one {
                groups
                    .entry(("at least one", group))
                    .or_default()
                    .push(name);
            }
            for group in &spec.presence.exactly_one {
                groups.entry((EXACTLY_ONE, group)).or_default().push(name);
            }
        }
        groups
    }

    /// What becomes of `leaf`, which holds no value: asked for and kept
    /// nowhere, asked for and stored, or neither. `named` says the selection
    /// names it rather than an entry read from it.
    fn supply(&self, leaf: &str, named: bool, missing: Option<Missing>) -> Option<Missing> {
        let spec = self.specs.get(leaf)?;
        let missing = missing?;
        if spec.placement.is_none() || (spec.generated && !spec.asks_to_mint) {
            return None;
        }
        match missing {
            Missing::Ask => Some(Missing::Ask),
            _ if spec.prompted => Some(Missing::Set),
            Missing::Set if named && !spec.generated => Some(Missing::Set),
            Missing::Set | Missing::Declared => None,
        }
    }

    /// Refuse missing required values and unsatisfied presence groups, from
    /// structure and from what the stores answered, and find what is to be
    /// asked for.
    ///
    /// An entry whose stores nobody has asked is neither missing nor to be
    /// asked for, and counts in a presence group as one that can hold a value.
    ///
    /// # Errors
    ///
    /// [`Error::ValueMissing`], [`Error::PresenceViolated`], or whatever
    /// reading the ciphertext files refuses.
    pub fn judge(&mut self) -> Result<()> {
        let missing = self.missing;
        let mut absent: BTreeSet<&str> = BTreeSet::new();
        let mut store: Vec<String> = Vec::new();
        let mut ask: Vec<String> = Vec::new();
        let mut stuck = false;
        for name in &self.order {
            if !self.specs.get(name).is_some_and(|spec| spec.required)
                || self.present(name, &mut Vec::new())? != Present::No
            {
                continue;
            }
            absent.insert(name);
            let mut supplied = false;
            for leaf in self.leaves(name) {
                if self.present(leaf, &mut Vec::new())? != Present::No {
                    continue;
                }
                let into = match self.supply(leaf, leaf == name, missing) {
                    Some(Missing::Ask) => &mut ask,
                    Some(_) => &mut store,
                    None => {
                        stuck = true;
                        continue;
                    }
                };
                supplied = true;
                if !into.iter().any(|held| held == leaf) {
                    into.push(leaf.to_owned());
                }
            }
            stuck |= !supplied;
        }
        if stuck {
            return Err(self.value_missing(absent.into_iter().map(str::to_owned)));
        }
        if missing == Some(Missing::Set) {
            store.sort();
        }
        self.to_store = store;
        self.transient.extend(ask);
        self.settle()
    }

    /// Judge the presence groups and record which selected entries hold a
    /// value, counting one a store or the operator
    /// is still to be asked for as one that can.
    fn settle(&mut self) -> Result<()> {
        let states = self.states()?;
        for ((rule, _), members) in self.groups() {
            let count = |wanted: Present| {
                members
                    .iter()
                    .filter(|name| states.get(**name) == Some(&wanted))
                    .count()
            };
            let held = count(Present::Yes);
            let open = count(Present::Asked).saturating_add(count(Present::Undecided));
            let satisfied = if rule == EXACTLY_ONE {
                held == 1 || (held == 0 && open > 0)
            } else {
                held > 0 || open > 0
            };
            if !satisfied {
                return Err(Error::PresenceViolated {
                    rule,
                    entries: members.into_iter().map(str::to_owned).collect(),
                });
            }
        }
        self.held = states
            .into_iter()
            .filter(|(_, state)| *state != Present::No)
            .map(|(name, _)| name.to_owned())
            .collect();
        Ok(())
    }
}
