//! Delivery of decrypted entries to one process, or to one output in a named
//! format.
//!
//! `safix run` and `safix env` are thin over this module: selection, the
//! variable each entry is delivered under, the contract's delivery fields, the
//! child's environment and the four output formats all live here, so a
//! refusal or a variable cannot differ between the two verbs.
//!
//! A delivery is two steps with a gap between them. [`plan`] reads the
//! declarations, resolves the selection and its variables, and judges every
//! required value and presence group from what the ciphertext files hold,
//! decrypting nothing; [`Plan::decrypt`] then decrypts. The gap is where the
//! command records the access, so that a record precedes the decryption it
//! describes.

mod child;
mod compose;
pub mod credential;
mod encoding;
mod extract;
pub mod format;
pub mod redact;
pub mod variable;

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use crate::ciphertext::Format;
use crate::declaration_file::composed::{self, Segment};
use crate::error::{Error, Result};
use crate::key_format;
use crate::model::{ContractConversion, ContractExtract, Presence};
use crate::secret::Secret;
use crate::staging::{self, Staging};
use crate::workspace::Workspace;

pub use child::{Child, IDENTITY_VARIABLES, exit_status};
pub use variable::{RESERVED_PREFIXES, RESERVED_VARIABLES, refused_variable};

/// Which entries a delivery carries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Selection {
    /// The entries a declared scope lists.
    Scope(String),
    /// These entries, by name.
    Only(Vec<String>),
    /// Every entry the person holds under the profile.
    All,
}

/// What one deliverable entry promises, from the contract or, for a placement
/// no declaration file reaches, from the defaults.
#[derive(Debug, Clone)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "four independent facts about one entry, each read on its own by a \
              different caller; no one of them is a state of another"
)]
pub struct Deliverable {
    /// The variable it is delivered as.
    pub variable: String,
    /// The placement name its value is stored under, or `None` for a derived
    /// value.
    pub placement: Option<String>,
    /// Whether a delivery selecting it is refused when it holds no value.
    pub required: bool,
    /// Whether a generator mints it, rather than a person storing it.
    pub generated: bool,
    default: Option<String>,
    as_path: bool,
    redact: Option<bool>,
    composed: Option<String>,
    encoding: Option<String>,
    extract: Option<ContractExtract>,
    conversion: Option<ContractConversion>,
    presence: Presence,
    /// Whether its placement is an intermediary: readable by a `composed`
    /// value, never selected itself.
    intermediary: bool,
}

impl Deliverable {
    /// The entry whose value this one is read out of, when `from` names one.
    fn source(&self) -> Option<&str> {
        self.extract
            .as_ref()
            .and_then(|extract| extract.from.as_deref())
            .or(self
                .conversion
                .as_ref()
                .map(|conversion| conversion.from.as_str()))
    }

    /// Whether it is an intermediary, which a `composed` value of the same
    /// profile reads and which no selection or provider serves itself.
    #[must_use]
    pub fn intermediary(&self) -> bool {
        self.intermediary
    }
}

/// Every entry `user` can be delivered under the workspace's profile, by entry
/// name: the profile's contract entries whose placement the user holds, and
/// derived entries, then every held placement no declaration file reaches,
/// under the derived variable.
///
/// # Errors
///
/// [`Error::UnknownUser`], [`Error::UnknownProfile`], or whatever reading the
/// declarations refuses.
pub fn deliverable(workspace: &Workspace, user: &str) -> Result<BTreeMap<String, Deliverable>> {
    workspace.require_profile()?;
    deliverable_in(workspace, user, workspace.profile())
}

/// [`deliverable`] under `profile` rather than the workspace's, for a caller
/// that names the profile per request and has already refused an undeclared
/// one.
///
/// # Errors
///
/// [`Error::UnknownUser`], or whatever reading the declarations refuses.
pub fn deliverable_in(
    workspace: &Workspace,
    user: &str,
    profile: &str,
) -> Result<BTreeMap<String, Deliverable>> {
    let placements = workspace.placements()?;
    let held_placements = placements.held_by(user).ok_or_else(|| Error::UnknownUser {
        user: user.to_owned(),
        declared: placements.users().map(str::to_owned).collect(),
        declarations: workspace.declared(),
    })?;
    let contract = workspace.contract()?;

    let covered: BTreeSet<&str> = contract
        .profiles
        .values()
        .flat_map(|entries| entries.values())
        .filter_map(|entry| entry.placement.as_deref())
        .collect();

    let mut specs: BTreeMap<String, Deliverable> = BTreeMap::new();
    if let Some(entries) = contract.profiles.get(profile) {
        for (name, entry) in entries {
            let reaches = match &entry.placement {
                Some(placement) => {
                    entry.holders.iter().any(|holder| holder == user)
                        && held_placements.contains_key(placement)
                }
                None => true,
            };
            if !reaches {
                continue;
            }
            let generated = entry.generate.is_some()
                || entry
                    .placement
                    .as_ref()
                    .and_then(|placement| held_placements.get(placement))
                    .is_some_and(|placement| placement.generator.is_some());
            let intermediary = entry
                .placement
                .as_ref()
                .and_then(|placement| held_placements.get(placement))
                .is_some_and(|placement| placement.intermediary);
            specs.insert(
                name.clone(),
                Deliverable {
                    variable: entry.variable.clone(),
                    placement: entry.placement.clone(),
                    required: entry.required,
                    generated,
                    default: entry.default.clone(),
                    as_path: entry.as_path,
                    redact: entry.redact,
                    composed: entry.composed.clone(),
                    encoding: entry.encoding.clone(),
                    extract: entry.extract.clone(),
                    conversion: entry.conversion.clone(),
                    presence: entry.presence.clone(),
                    intermediary,
                },
            );
        }
    }
    for (name, placement) in held_placements {
        if covered.contains(name.as_str()) || specs.contains_key(name) {
            continue;
        }
        specs.insert(
            name.clone(),
            Deliverable {
                variable: variable::derived(name),
                placement: Some(name.clone()),
                required: true,
                generated: placement.generator.is_some(),
                default: None,
                as_path: matches!(placement.format, Format::Binary | Format::Age),
                redact: None,
                composed: None,
                encoding: None,
                extract: None,
                conversion: None,
                presence: Presence::default(),
                intermediary: placement.intermediary,
            },
        );
    }
    Ok(specs)
}

/// A selection resolved against the declarations, before anything is
/// decrypted.
#[derive(Debug)]
pub struct Plan<'w> {
    workspace: &'w Workspace,
    user: String,
    specs: BTreeMap<String, Deliverable>,
    selected: Vec<String>,
    held: BTreeSet<String>,
    /// Whether the selection is a scope declared `redact = true`.
    scope_redacts: bool,
    /// The entries whose values [`Plan::decrypt`] keeps for masking.
    masked: BTreeSet<String>,
}

/// What the operator asked of masking a run's output.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Masking {
    /// As the declarations say: entries declared `redact = true`, and every
    /// entry of a scope declared `redact = true`.
    Declared,
    /// Every delivered entry not declared `redact = false`.
    Every,
    /// Nothing.
    Off,
}

/// Where file-shaped values go.
#[derive(Debug)]
pub enum Files {
    /// Nowhere: a file-shaped value is refused, because nothing would remove
    /// the file once the verb returned.
    Refused,
    /// Into a staging root established on first use, read-only to its owner.
    Staged {
        /// Whether a disk-backed root is accepted.
        allow_disk_staging: bool,
        /// The root, once a file has needed one.
        staging: Option<Staging>,
        /// The path each entry was placed at, so an entry both selected and
        /// referenced is written once.
        placed: BTreeMap<String, PathBuf>,
    },
}

impl Files {
    /// Files placed in a staging root established on first use.
    #[must_use]
    pub fn staged(allow_disk_staging: bool) -> Self {
        Self::Staged {
            allow_disk_staging,
            staging: None,
            placed: BTreeMap::new(),
        }
    }

    /// The staging root, when a value needed one.
    #[must_use]
    pub fn root(&self) -> Option<&Path> {
        match self {
            Self::Staged {
                staging: Some(staging),
                ..
            } => Some(staging.root()),
            _ => None,
        }
    }

    fn place(&mut self, entry: &str, value: &Secret) -> Result<PathBuf> {
        let Self::Staged {
            allow_disk_staging,
            staging,
            placed,
        } = self
        else {
            return Err(Error::PathNotDeliverable {
                entry: entry.to_owned(),
            });
        };
        if !staging::is_one_component(entry) {
            return Err(Error::PathNotDeliverable {
                entry: entry.to_owned(),
            });
        }
        if let Some(path) = placed.get(entry) {
            return Ok(path.clone());
        }
        let root = match staging {
            Some(root) => root,
            None => staging.insert(Staging::establish(*allow_disk_staging)?),
        };
        let path = root.write_read_only(Path::new(entry), value)?;
        placed.insert(entry.to_owned(), path.clone());
        Ok(path)
    }
}

/// What one delivery has computed so far.
#[derive(Default)]
struct Values {
    /// Each entry's logical value, or nothing where it holds none.
    logical: BTreeMap<String, Option<Secret>>,
    /// Further spellings of the converted values a run masks, by entry.
    spellings: Vec<(String, Secret)>,
}

/// One delivered value.
pub enum Value {
    /// The value itself.
    Inline(Secret),
    /// The absolute path of a staged file holding it.
    File(PathBuf),
}

/// One entry, under its variable.
pub struct Delivered {
    /// The entry.
    pub entry: String,
    /// The variable it is delivered as.
    pub variable: String,
    /// What the variable carries.
    pub value: Value,
}

/// Every selected value, and the variables the recipient must not inherit.
pub struct Delivery {
    /// The selected entries that hold a value, in name order.
    pub delivered: Vec<Delivered>,
    /// Variables of selected optional entries that hold none, of held entries
    /// the selection excludes, removed from a child's inherited environment.
    pub withheld: Vec<String>,
    /// Where file-shaped values were placed; dropping it removes them.
    pub files: Files,
    /// Every value decrypted to build a delivered one and not delivered
    /// itself: the component of a `composed` value, the document an `extract`
    /// reads from. An output that masks what it carries masks these too,
    /// because a later reader can print a component alone.
    pub components: Vec<Secret>,
    /// The value of every entry [`Plan::mask`] chose, by entry: what a run
    /// masks in its command's output. A file-delivered entry's is the file's
    /// contents, and a converted entry appears once more for each other
    /// encoding of what it delivers.
    pub masked: Vec<(String, Secret)>,
}

impl std::fmt::Debug for Delivery {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Delivery")
            .field(
                "delivered",
                &self
                    .delivered
                    .iter()
                    .map(|one| &one.variable)
                    .collect::<Vec<_>>(),
            )
            .field("withheld", &self.withheld)
            .finish_non_exhaustive()
    }
}

/// The entries a selection names, in name order, refusing an unknown scope or
/// an entry the person cannot be delivered.
fn resolve(
    workspace: &Workspace,
    user: &str,
    selection: &Selection,
    specs: &BTreeMap<String, Deliverable>,
    contract: &crate::model::Contract,
) -> Result<Vec<String>> {
    let held_names = || specs.keys().cloned().collect::<Vec<_>>();
    let unknown = |name: &str| Error::UnknownName {
        user: user.to_owned(),
        name: name.to_owned(),
        held: held_names(),
        declarations: workspace.declared(),
    };
    let named: &[String] = match selection {
        // An intermediary stays among the specs, so a `composed` value can read
        // it, and is never selected: `--all` passes over it, and naming it is
        // refused rather than delivered.
        Selection::All => {
            return Ok(specs
                .iter()
                .filter(|(_, spec)| !spec.intermediary)
                .map(|(name, _)| name.clone())
                .collect());
        }
        Selection::Only(names) => names,
        Selection::Scope(scope) => {
            contract
                .scopes
                .get(scope)
                .ok_or_else(|| Error::UnknownScope {
                    scope: scope.clone(),
                    declared: contract.scopes.keys().cloned().collect(),
                })?
        }
    };
    let mut chosen: Vec<String> = Vec::new();
    for name in named {
        match specs.get(name) {
            None => return Err(unknown(name)),
            Some(spec) if spec.intermediary => {
                return Err(Error::IntermediaryNotDelivered {
                    user: user.to_owned(),
                    name: name.clone(),
                });
            }
            Some(_) => {}
        }
        if !chosen.contains(name) {
            chosen.push(name.clone());
        }
    }
    chosen.sort();
    Ok(chosen)
}

/// The entries a selection names and the variable each is delivered under,
/// judging nothing about their values and decrypting nothing: what a
/// credential command reads to find the one entry its tool asked for.
///
/// # Errors
///
/// [`Error::UnknownUser`], [`Error::UnknownScope`], [`Error::UnknownName`], or
/// whatever reading the declarations refuses.
pub fn selected_variables(
    workspace: &Workspace,
    user: &str,
    selection: &Selection,
) -> Result<Vec<(String, String)>> {
    let specs = deliverable(workspace, user)?;
    let contract = workspace.contract()?;
    Ok(resolve(workspace, user, selection, &specs, contract)?
        .into_iter()
        .filter_map(|name| {
            let variable = specs.get(&name)?.variable.clone();
            Some((name, variable))
        })
        .collect())
}

/// Resolve a selection for `user` under the workspace's profile, decrypting
/// nothing.
///
/// # Errors
///
/// [`Error::UnknownUser`], [`Error::UnknownScope`], [`Error::UnknownName`],
/// [`Error::VariableRefused`], [`Error::VariableCollision`],
/// [`Error::ValueMissing`], [`Error::PresenceViolated`], or whatever reading
/// the declarations or the ciphertext files refuses.
pub fn plan<'w>(workspace: &'w Workspace, user: &str, selection: &Selection) -> Result<Plan<'w>> {
    let specs = deliverable(workspace, user)?;
    let contract = workspace.contract()?;
    let selected = resolve(workspace, user, selection, &specs, contract)?;

    variable::check(selected.iter().filter_map(|name| {
        specs
            .get(name)
            .map(|spec| (name.as_str(), spec.variable.as_str()))
    }))?;

    let scope_redacts =
        matches!(selection, Selection::Scope(scope) if contract.redacted_scopes.contains(scope));
    let mut plan = Plan {
        workspace,
        user: user.to_owned(),
        specs,
        selected,
        held: BTreeSet::new(),
        scope_redacts,
        masked: BTreeSet::new(),
    };
    plan.judge()?;
    Ok(plan)
}

impl Plan<'_> {
    /// The selected entries, in name order.
    #[must_use]
    pub fn selected(&self) -> Vec<&str> {
        self.selected.iter().map(String::as_str).collect()
    }

    /// The selected entries and the variables they are delivered as.
    pub fn variables(&self) -> impl Iterator<Item = (&str, &str)> {
        self.selected.iter().filter_map(|name| {
            self.specs
                .get(name)
                .map(|spec| (name.as_str(), spec.variable.as_str()))
        })
    }

    /// The selected entries delivered as files.
    #[must_use]
    pub fn file_shaped(&self) -> Vec<&str> {
        self.selected
            .iter()
            .filter(|name| self.specs.get(*name).is_some_and(|spec| spec.as_path))
            .map(String::as_str)
            .collect()
    }

    /// Choose the entries whose values [`Plan::decrypt`] keeps in
    /// [`Delivery::masked`].
    ///
    /// A delivered entry is masked when it is declared `redact = true`, or is
    /// not declared `redact = false` and the run asks for [`Masking::Every`]
    /// or selects a scope declared `redact = true`; so is every value it is
    /// composed or extracted from, since a later reader can print one alone.
    /// Any value the run decrypts whose own entry is declared `redact = true`
    /// is masked too, and no entry declared `redact = false` is. Under
    /// [`Masking::Off`] nothing is.
    pub fn mask(&mut self, asked: Masking) {
        self.masked.clear();
        if asked == Masking::Off {
            return;
        }
        let declared = |name: &str| self.specs.get(name).and_then(|spec| spec.redact);
        let on: Vec<String> = self
            .selected
            .iter()
            .filter(|name| match declared(name) {
                Some(redact) => redact,
                None => asked == Masking::Every || self.scope_redacts,
            })
            .cloned()
            .collect();
        let mut masked = BTreeSet::new();
        self.reach(on, &mut masked);
        let mut decrypted = BTreeSet::new();
        self.reach(self.selected.clone(), &mut decrypted);
        masked.extend(
            decrypted
                .into_iter()
                .filter(|name| declared(name) == Some(true)),
        );
        masked.retain(|name| declared(name) != Some(false));
        self.masked = masked;
    }

    /// Every entry in `from` and every entry its values are composed or
    /// extracted from, into `into`.
    fn reach(&self, mut from: Vec<String>, into: &mut BTreeSet<String>) {
        while let Some(name) = from.pop() {
            if !into.insert(name.clone()) {
                continue;
            }
            let Some(spec) = self.specs.get(&name) else {
                continue;
            };
            if let Some(template) = &spec.composed
                && let Ok(segments) = composed::parse(template)
            {
                from.extend(
                    composed::references(&segments)
                        .into_iter()
                        .filter_map(|reference| self.by_variable(reference))
                        .map(str::to_owned),
                );
            }
            if let Some(source) = spec.source() {
                from.push(source.to_owned());
            }
        }
    }

    /// Whether a stored entry holds a value, judged from the ciphertext file's
    /// structure without decrypting it.
    fn stored(&self, placement_name: &str) -> Result<bool> {
        let placement = self.workspace.resolve(&self.user, placement_name)?;
        if let Some(public) = &placement.public {
            return Ok(crate::public::holds_a_value(
                &self.workspace.vault_absolute(public)?,
            ));
        }
        if placement.key.is_empty() || !matches!(placement.format, Format::Yaml | Format::Json) {
            return Ok(crate::public::holds_a_value(
                &self.workspace.vault_absolute(&placement.file)?,
            ));
        }
        let Some(text) = self.workspace.read_vault_relative(&placement.file)? else {
            return Ok(false);
        };
        Ok(crate::sops::document::keys_of(&text)?
            .get(&placement.key)
            .is_some_and(|state| !state.empty))
    }

    /// The entry whose variable is `variable`, among the deliverable ones.
    fn by_variable(&self, variable: &str) -> Option<&str> {
        self.specs
            .iter()
            .find(|(_, spec)| spec.variable == variable)
            .map(|(name, _)| name.as_str())
    }

    /// Whether an entry will hold a value once decrypted, and every entry the
    /// answer depends on.
    fn present(&self, name: &str, visiting: &mut Vec<String>) -> Result<bool> {
        let Some(spec) = self.specs.get(name) else {
            return Ok(false);
        };
        if visiting.iter().any(|seen| seen == name) {
            return Err(Error::CompositionUnresolved {
                entry: name.to_owned(),
                problem: "its references form a cycle".to_owned(),
            });
        }
        visiting.push(name.to_owned());
        let answer = if let Some(template) = &spec.composed {
            let segments =
                composed::parse(template).map_err(|malformed| Error::CompositionUnresolved {
                    entry: name.to_owned(),
                    problem: format!("its template does not parse: {malformed}"),
                })?;
            let mut all = true;
            for reference in composed::references(&segments) {
                let Some(input) = self.by_variable(reference) else {
                    return Err(Error::CompositionUnresolved {
                        entry: name.to_owned(),
                        problem: format!(
                            "no entry of this profile is delivered as ${{{reference}}}"
                        ),
                    });
                };
                all &= self.present(input, visiting)?;
            }
            all
        } else if let Some(from) = spec.source() {
            self.present(from, visiting)?
        } else {
            match &spec.placement {
                Some(placement) => self.stored(placement)? || spec.default.is_some(),
                None => spec.default.is_some(),
            }
        };
        visiting.pop();
        Ok(answer)
    }

    /// Refuse missing required values and unsatisfied presence groups, from
    /// structure alone.
    fn judge(&mut self) -> Result<()> {
        let mut to_set: Vec<String> = Vec::new();
        let mut to_generate: Vec<String> = Vec::new();
        let mut held = BTreeSet::new();
        for name in &self.selected {
            if self.present(name, &mut Vec::new())? {
                held.insert(name.clone());
                continue;
            }
            let Some(spec) = self.specs.get(name) else {
                continue;
            };
            if spec.required {
                if spec.generated {
                    to_generate.push(name.clone());
                } else {
                    to_set.push(name.clone());
                }
            }
        }
        if !to_set.is_empty() || !to_generate.is_empty() {
            return Err(Error::ValueMissing {
                to_set,
                to_generate,
            });
        }

        let mut groups: BTreeMap<(&'static str, &str), Vec<&str>> = BTreeMap::new();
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
                groups.entry(("exactly one", group)).or_default().push(name);
            }
        }
        for ((rule, _), members) in groups {
            let count = members.iter().filter(|name| held.contains(**name)).count();
            let satisfied = if rule == "exactly one" {
                count == 1
            } else {
                count >= 1
            };
            if !satisfied {
                return Err(Error::PresenceViolated {
                    rule,
                    entries: members.into_iter().map(str::to_owned).collect(),
                });
            }
        }
        self.held = held;
        Ok(())
    }

    /// Decrypt every selected value and every input one needs, and place
    /// file-shaped values through `files`.
    ///
    /// # Errors
    ///
    /// A decryption, encoding, extraction or composition refusal naming the
    /// entry, [`Error::ValueNotEnvironmentSafe`] for a NUL bound for the
    /// environment, and [`Error::PathNotDeliverable`] or a staging refusal for
    /// a file-shaped value.
    pub fn decrypt(self, mut files: Files) -> Result<Delivery> {
        let mut values = Values::default();
        let mut delivered = Vec::new();
        let mut withheld: Vec<String> = Vec::new();
        for name in &self.selected {
            let Some(spec) = self.specs.get(name) else {
                continue;
            };
            if !self.held.contains(name) {
                withheld.push(spec.variable.clone());
                continue;
            }
            let Some(value) = self.value(name, &mut values, &mut files, &mut Vec::new())? else {
                withheld.push(spec.variable.clone());
                continue;
            };
            let value = if spec.as_path {
                Value::File(files.place(name, &value)?)
            } else {
                if value.contains_nul() {
                    return Err(Error::ValueNotEnvironmentSafe {
                        entry: name.clone(),
                    });
                }
                Value::Inline(value)
            };
            delivered.push(Delivered {
                entry: name.clone(),
                variable: spec.variable.clone(),
                value,
            });
        }
        for (name, spec) in &self.specs {
            if !self.selected.contains(name) && !withheld.contains(&spec.variable) {
                withheld.push(spec.variable.clone());
            }
        }
        withheld.retain(|variable| !delivered.iter().any(|one| one.variable == *variable));
        withheld.sort();
        withheld.dedup();
        let mut masked: Vec<(String, Secret)> = self
            .masked
            .iter()
            .filter_map(|name| match values.logical.get(name) {
                Some(Some(value)) => Some((name.clone(), value.duplicate())),
                _ => None,
            })
            .collect();
        masked.append(&mut values.spellings);
        let components = values
            .logical
            .into_iter()
            .filter(|(name, _)| !delivered.iter().any(|one| one.entry == *name))
            .filter_map(|(_, value)| value)
            .collect();
        Ok(Delivery {
            delivered,
            withheld,
            files,
            components,
            masked,
        })
    }

    /// One entry's logical value, computed once per delivery.
    fn value(
        &self,
        name: &str,
        memo: &mut Values,
        files: &mut Files,
        visiting: &mut Vec<String>,
    ) -> Result<Option<Secret>> {
        if let Some(known) = memo.logical.get(name) {
            return Ok(known.as_ref().map(Secret::duplicate));
        }
        let Some(spec) = self.specs.get(name) else {
            return Ok(None);
        };
        if visiting.iter().any(|seen| seen == name) {
            return Err(Error::CompositionUnresolved {
                entry: name.to_owned(),
                problem: "its references form a cycle".to_owned(),
            });
        }
        visiting.push(name.to_owned());
        let computed = if let Some(template) = &spec.composed {
            self.compose(name, template, memo, files, visiting)?
        } else if let Some(conversion) = &spec.conversion {
            match self.value(&conversion.from, memo, files, visiting)? {
                Some(source) => {
                    let converted =
                        key_format::convert(name, conversion.kind, conversion.format, &source)?;
                    if self.masked.contains(name) {
                        memo.spellings.extend(
                            converted
                                .spellings()?
                                .into_iter()
                                .map(|spelling| (name.to_owned(), spelling)),
                        );
                    }
                    Some(converted.value()?)
                }
                None => None,
            }
        } else if let Some(extract) = &spec.extract
            && let Some(from) = &extract.from
        {
            match self.value(from, memo, files, visiting)? {
                Some(source) => Some(extract::extract(
                    name,
                    &extract.format,
                    &extract.pointer,
                    &source,
                )?),
                None => None,
            }
        } else {
            match self.stored_value(name, spec)? {
                Some(stored) => {
                    let decoded = match &spec.encoding {
                        Some(encoding) => encoding::decode(name, encoding, &stored)?,
                        None => stored,
                    };
                    Some(match &spec.extract {
                        Some(extract) => {
                            extract::extract(name, &extract.format, &extract.pointer, &decoded)?
                        }
                        None => decoded,
                    })
                }
                None => match &spec.default {
                    Some(default) => Some(Secret::read_from(&mut default.as_bytes())?),
                    None => None,
                },
            }
        };
        visiting.pop();
        let returned = computed.as_ref().map(Secret::duplicate);
        memo.logical.insert(name.to_owned(), computed);
        Ok(returned)
    }

    /// A composed value, each reference replaced by its entry's delivered
    /// text: the value, or the staged path of a file-shaped entry.
    fn compose(
        &self,
        name: &str,
        template: &str,
        memo: &mut Values,
        files: &mut Files,
        visiting: &mut Vec<String>,
    ) -> Result<Option<Secret>> {
        let unresolved = |problem: String| Error::CompositionUnresolved {
            entry: name.to_owned(),
            problem,
        };
        let segments = composed::parse(template)
            .map_err(|malformed| unresolved(format!("its template does not parse: {malformed}")))?;
        let mut parts: Vec<compose::Part> = Vec::with_capacity(segments.len());
        for segment in &segments {
            match segment {
                Segment::Literal(text) => parts.push(compose::Part::Literal(text)),
                Segment::Reference(reference) => {
                    let input = self
                        .by_variable(reference)
                        .ok_or_else(|| {
                            unresolved(format!(
                                "no entry of this profile is delivered as ${{{reference}}}"
                            ))
                        })?
                        .to_owned();
                    let Some(value) = self.value(&input, memo, files, visiting)? else {
                        return Err(unresolved(format!("${{{reference}}} holds no value")));
                    };
                    let as_path = self.specs.get(&input).is_some_and(|spec| spec.as_path);
                    if as_path {
                        let path = files.place(&input, &value)?;
                        let text = path.to_string_lossy().into_owned();
                        parts.push(compose::Part::Value(Secret::read_from(
                            &mut text.as_bytes(),
                        )?));
                    } else {
                        parts.push(compose::Part::Value(value));
                    }
                }
            }
        }
        compose::render(&parts).map(Some)
    }

    /// The decrypted stored value of an entry, or `None` when it holds none.
    fn stored_value(&self, name: &str, spec: &Deliverable) -> Result<Option<Secret>> {
        let Some(placement_name) = &spec.placement else {
            return Ok(None);
        };
        if !self.stored(placement_name)? {
            return Ok(None);
        }
        let placement = self.workspace.resolve(&self.user, placement_name)?;
        if let Some(public) = &placement.public {
            let path = self.workspace.vault_absolute(public)?;
            let mut file = std::fs::File::open(&path).map_err(|cause| Error::FileUnreadable {
                path: path.display().to_string(),
                cause,
            })?;
            return Secret::read_from(&mut file).map(Some);
        }
        let path = self.workspace.vault_absolute(&placement.file)?;
        let decrypted = self.workspace.sops().decrypt_key(&path, &placement.key)?;
        if decrypted.status != 0 {
            return Err(Error::DocumentOperation {
                operation: "decrypt",
                path: placement.file.clone(),
                cause: format!("sops exited {} reading {name}", decrypted.status),
            });
        }
        Ok(Some(decrypted.value))
    }
}
