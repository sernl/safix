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
//!
//! A value safix does not hold can come from two more places, and [`prepare`]
//! says which a verb may use. An entry may name mapped stores, which
//! [`Plan::ask_stores`] reads: [`Plan::pending`] names the entries they decide,
//! and an entry a store holds is asked of nobody. A run may also ask its
//! operator: [`Plan::to_store`] names what is asked for and stored,
//! [`Plan::asks`] what is asked for and kept nowhere, and [`Plan::answer`] takes
//! the answers of the second kind. What a store or a person answered is held in
//! this process's memory, is delivered as a decrypted value is, and goes when
//! the delivery is dropped.
//!
//! [`Plan::judge`] is called before the stores are asked, where it refuses what
//! nothing could supply, and after each source that can change its answer.

mod ask;
mod child;
mod compose;
pub mod credential;
mod destination;
mod encoding;
mod extract;
pub mod fallback;
pub mod format;
pub mod redact;
pub mod variable;

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use crate::ciphertext::Format;
use crate::declaration_file::composed::{self, Segment};
use crate::enroll::custody::DatabasePassword;
use crate::error::{Error, Result};
use crate::key_format;
use crate::model::{
    ContractConversion, ContractEntry, ContractExtract, ContractPrompt, Fallback, Generator,
    Placement, Presence, PromptKind,
};
use crate::progress::Progress;
use crate::secret::Secret;
use crate::staging::{self, Staging};
use crate::workspace::Workspace;

pub use ask::Question;
pub use child::{Child, IDENTITY_VARIABLES, exit_status};
pub use fallback::Answer;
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

/// What a run does about a required entry that holds no value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Missing {
    /// Ask for the ones declared `prompt`, store the answers, and refuse the
    /// rest.
    Declared,
    /// Ask for every one no generator mints, and store the answers.
    Set,
    /// Ask for every one no generator mints, and keep the answers nowhere.
    Ask,
}

/// What one deliverable entry promises, from the contract or, for a placement
/// no declaration file reaches, from the defaults.
#[derive(Debug, Clone)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "independent facts about one entry, each read on its own by a \
              different caller; no one of them is a state of another"
)]
pub struct Deliverable {
    /// The variable it is delivered as.
    pub variable: String,
    /// The placement name its value is stored under, or `None` for a derived
    /// value and one asked for each run.
    pub placement: Option<String>,
    /// Whether a delivery selecting it is refused when it holds no value.
    pub required: bool,
    /// Whether a generator mints it, rather than a person storing it.
    pub generated: bool,
    /// Whether it is asked for each run and kept nowhere.
    pub unstored: bool,
    /// Whether its declaration has a run ask for it when it holds no value.
    prompted: bool,
    /// Whether its generator does nothing but ask for it, and is this person's
    /// to run.
    asks_to_mint: bool,
    /// How it is asked for, and as what.
    prompt: (PromptKind, Option<String>),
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
    /// The stores its value is read from when safix holds none.
    fallback: Vec<Fallback>,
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
            let placed = entry
                .placement
                .as_ref()
                .and_then(|placement| held_placements.get(placement));
            specs.insert(name.clone(), declared(user, entry, placed));
        }
    }
    for (name, placement) in held_placements {
        if covered.contains(name.as_str()) || specs.contains_key(name) {
            continue;
        }
        let asked = placement
            .generator
            .as_ref()
            .filter(|_| placement.owner == user)
            .and_then(|generator| persisted_prompt(generator, name));
        specs.insert(
            name.clone(),
            Deliverable {
                variable: variable::derived(name),
                placement: Some(name.clone()),
                required: true,
                generated: placement.generator.is_some(),
                unstored: false,
                prompted: false,
                asks_to_mint: asked.is_some(),
                prompt: asked.map_or((PromptKind::Hidden, None), |asked| {
                    (asked.kind, Some(asked.description.clone()))
                }),
                default: None,
                as_path: matches!(placement.format, Format::Binary | Format::Age),
                redact: None,
                composed: None,
                encoding: None,
                extract: None,
                conversion: None,
                presence: Presence::default(),
                intermediary: placement.intermediary,
                fallback: placement.fallback.clone(),
            },
        );
    }
    Ok(specs)
}

/// How `user` is delivered an entry the contract declares, `placed` being the
/// placement they hold of it.
fn declared(user: &str, entry: &ContractEntry, placed: Option<&Placement>) -> Deliverable {
    let asked = entry
        .placement
        .as_deref()
        .zip(placed.filter(|placement| placement.owner == user))
        .and_then(|(name, placement)| persisted_prompt(placement.generator.as_ref()?, name));
    let prompt = match (&entry.prompt, asked) {
        (Some(ContractPrompt::Table(table)), _) => (table.kind, table.description.clone()),
        (_, Some(asked)) => (asked.kind, Some(asked.description.clone())),
        _ => (PromptKind::Hidden, entry.description.clone()),
    };
    Deliverable {
        variable: entry.variable.clone(),
        placement: entry.placement.clone(),
        required: entry.required,
        generated: entry.generate.is_some()
            || placed.is_some_and(|placement| placement.generator.is_some()),
        unstored: !entry.stored,
        prompted: !matches!(entry.prompt, None | Some(ContractPrompt::Flag(false))),
        asks_to_mint: asked.is_some(),
        prompt,
        default: entry.default.clone(),
        as_path: entry.as_path,
        redact: entry.redact,
        composed: entry.composed.clone(),
        encoding: entry.encoding.clone(),
        extract: entry.extract.clone(),
        conversion: entry.conversion.clone(),
        presence: entry.presence.clone(),
        intermediary: placed.is_some_and(|placement| placement.intermediary),
        fallback: placed.map_or_else(Vec::new, |placement| placement.fallback.clone()),
    }
}

/// The prompt whose answer is the whole of what `generator` stores as
/// `output`, when it runs nothing over it.
fn persisted_prompt<'g>(
    generator: &'g Generator,
    output: &str,
) -> Option<&'g crate::model::Prompt> {
    if generator.kind.is_some() || generator.runs_a_fragment() {
        return None;
    }
    generator
        .prompts
        .get(output)
        .filter(|prompt| prompt.persist)
}

/// A selection resolved against the declarations, before anything is
/// decrypted.
pub struct Plan<'w> {
    workspace: &'w Workspace,
    user: String,
    specs: BTreeMap<String, Deliverable>,
    selected: Vec<String>,
    /// The selected entries in the order they are asked for: a scope's as it
    /// lists them, `--only`'s as given, and every entry by name.
    order: Vec<String>,
    held: BTreeSet<String>,
    /// The entries `--all` leaves out because only `run` can ask for them.
    passed_over: Vec<String>,
    /// The entries whose answers are kept nowhere.
    transient: BTreeSet<String>,
    /// What a required entry holding no value comes to, or `None` where the
    /// verb asks nobody.
    missing: Option<Missing>,
    /// What the stores of each entry [`Plan::ask_stores`] asked for said.
    stores: BTreeMap<String, Answer>,
    /// The answers to those asked so far, `None` for one left empty.
    answers: BTreeMap<String, Option<Secret>>,
    /// The entries to ask for and store before this selection can be
    /// delivered.
    to_store: Vec<String>,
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

/// The entries a selection names, in the order it names them, refusing an
/// unknown scope or an entry the person cannot be delivered.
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
    let mut chosen = resolve(workspace, user, selection, &specs, contract)?;
    chosen.sort();
    Ok(chosen
        .into_iter()
        .filter_map(|name| {
            let variable = specs.get(&name)?.variable.clone();
            Some((name, variable))
        })
        .collect())
}

/// Whether a placement's value is stored, judged from the ciphertext file's
/// structure without decrypting it.
///
/// # Errors
///
/// Whatever reading the file or its structure refuses.
pub fn holds_value(workspace: &Workspace, placement: &Placement) -> Result<bool> {
    if let Some(public) = &placement.public {
        return Ok(crate::public::holds_a_value(
            &workspace.vault_absolute(public)?,
        ));
    }
    if placement.key.is_empty() || !matches!(placement.format, Format::Yaml | Format::Json) {
        return Ok(crate::public::holds_a_value(
            &workspace.vault_absolute(&placement.file)?,
        ));
    }
    let Some(text) = workspace.read_vault_relative(&placement.file)? else {
        return Ok(false);
    };
    Ok(crate::sops::document::keys_of(&text)?
        .get(&placement.key)
        .is_some_and(|state| !state.empty))
}

/// Resolve a selection for `user` under the workspace's profile and judge it,
/// decrypting nothing and asking neither a store nor a person.
///
/// # Errors
///
/// [`Error::UnknownUser`], [`Error::UnknownScope`], [`Error::UnknownName`],
/// [`Error::VariableRefused`], [`Error::VariableCollision`],
/// [`Error::ValueMissing`], [`Error::PresenceViolated`], or whatever reading
/// the declarations or the ciphertext files refuses.
/// [`Error::EntryNotStored`] when the selection names an entry asked for each
/// run, or one read from it: `--all` leaves those out, as [`Plan::passed_over`]
/// says.
pub fn plan<'w>(workspace: &'w Workspace, user: &str, selection: &Selection) -> Result<Plan<'w>> {
    let mut plan = prepare(workspace, user, selection, None, false)?;
    plan.judge()?;
    Ok(plan)
}

/// [`plan`] judging no value yet: [`Plan::judge`] has to accept it before
/// anything is asked, and again before [`Plan::decrypt`].
///
/// With `missing`, for a run, which can ask at a terminal: an entry kept
/// nowhere is one [`Plan::asks`] names, and `missing` says what becomes of a
/// required one that holds no value. With `fallback`, an entry safix holds no
/// value for and that names stores is undecided until [`Plan::ask_stores`];
/// without, those stores are not read.
///
/// # Errors
///
/// As [`plan`], less what judging the values refuses, and less
/// [`Error::EntryNotStored`] for a run.
pub fn prepare<'w>(
    workspace: &'w Workspace,
    user: &str,
    selection: &Selection,
    missing: Option<Missing>,
    fallback: bool,
) -> Result<Plan<'w>> {
    let mut specs = deliverable(workspace, user)?;
    if !fallback {
        for spec in specs.values_mut() {
            spec.fallback.clear();
        }
    }
    let contract = workspace.contract()?;
    let mut order = resolve(workspace, user, selection, &specs, contract)?;
    let mut passed_over = Vec::new();
    let mut transient = BTreeSet::new();
    if missing.is_some() {
        transient.extend(
            specs
                .iter()
                .filter(|(_, spec)| spec.unstored)
                .map(|(name, _)| name.clone()),
        );
    } else if *selection == Selection::All {
        passed_over = ask::pass_over(&specs, &mut order);
    } else {
        ask::refuse_unstored(&specs, &order)?;
    }
    let mut selected = order.clone();
    selected.sort();

    variable::check(selected.iter().filter_map(|name| {
        specs
            .get(name)
            .map(|spec| (name.as_str(), spec.variable.as_str()))
    }))?;

    let scope_redacts =
        matches!(selection, Selection::Scope(scope) if contract.redacted_scopes.contains(scope));
    Ok(Plan {
        workspace,
        user: user.to_owned(),
        specs,
        selected,
        order,
        held: BTreeSet::new(),
        passed_over,
        transient,
        missing,
        stores: BTreeMap::new(),
        answers: BTreeMap::new(),
        to_store: Vec::new(),
        scope_redacts,
        masked: BTreeSet::new(),
    })
}

/// Whether an entry holds a value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Present {
    /// It does not.
    No,
    /// It will if it, or what it is read from, is answered.
    Asked,
    /// It will if one of the stores it names holds one; nobody has asked them.
    Undecided,
    /// It does.
    Yes,
}

impl Present {
    fn held(held: bool) -> Self {
        if held { Self::Yes } else { Self::No }
    }
}

/// The entry of `specs` delivered as `variable`.
fn by_variable<'s>(specs: &'s BTreeMap<String, Deliverable>, variable: &str) -> Option<&'s str> {
    specs
        .iter()
        .find(|(_, spec)| spec.variable == variable)
        .map(|(name, _)| name.as_str())
}

/// The entries `spec` is composed or extracted from, in the order its
/// template names them.
fn read_by<'s>(specs: &'s BTreeMap<String, Deliverable>, spec: &'s Deliverable) -> Vec<&'s str> {
    let mut read = Vec::new();
    if let Some(template) = &spec.composed
        && let Ok(segments) = composed::parse(template)
    {
        read.extend(
            composed::references(&segments)
                .into_iter()
                .filter_map(|reference| by_variable(specs, reference)),
        );
    }
    read.extend(spec.source());
    read
}

/// Every entry in `from` and every entry its values are composed, extracted or
/// converted from, into `into`.
fn reach(
    specs: &BTreeMap<String, Deliverable>,
    mut from: Vec<String>,
    into: &mut BTreeSet<String>,
) {
    while let Some(name) = from.pop() {
        if let Some(spec) = specs.get(&name).filter(|_| !into.contains(&name)) {
            from.extend(read_by(specs, spec).into_iter().map(str::to_owned));
        }
        into.insert(name);
    }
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
    fn reach(&self, from: Vec<String>, into: &mut BTreeSet<String>) {
        reach(&self.specs, from, into);
    }

    /// Whether a stored entry holds a value, judged from the ciphertext file's
    /// structure without decrypting it.
    fn stored(&self, placement_name: &str) -> Result<bool> {
        holds_value(
            self.workspace,
            self.workspace.resolve(&self.user, placement_name)?,
        )
    }

    /// Whether an entry safix holds no value for has stores nobody has asked.
    fn undecided(&self, name: &str, spec: &Deliverable) -> bool {
        !spec.fallback.is_empty() && !self.stores.contains_key(name)
    }

    /// The entries [`Plan::ask_stores`] would ask a store for, in name order: every
    /// selected one, and every one a selected value is composed or extracted
    /// from, that safix holds no value for and that names stores.
    ///
    /// # Errors
    ///
    /// Whatever reading the ciphertext files refuses.
    pub fn pending(&self) -> Result<Vec<String>> {
        if self.specs.values().all(|spec| spec.fallback.is_empty()) {
            return Ok(Vec::new());
        }
        let mut reached = BTreeSet::new();
        self.reach(self.selected.clone(), &mut reached);
        let mut pending = Vec::new();
        for name in reached {
            let Some(spec) = self.specs.get(&name) else {
                continue;
            };
            if let Some(placement) = &spec.placement
                && self.undecided(&name, spec)
                && !self.stored(placement)?
            {
                pending.push(name);
            }
        }
        Ok(pending)
    }

    /// Ask the stores of every entry [`Plan::pending`] names. The plan has to
    /// be judged again after.
    ///
    /// # Errors
    ///
    /// As [`fallback::ask`].
    pub fn ask_stores(
        &mut self,
        progress: &dyn Progress,
        password: &mut dyn DatabasePassword,
    ) -> Result<()> {
        let pending = self.pending()?;
        let wanted: Vec<fallback::Wanted<'_>> = pending
            .iter()
            .filter_map(|name| {
                Some(fallback::Wanted {
                    name,
                    fallback: &self.specs.get(name)?.fallback,
                })
            })
            .collect();
        let answers = fallback::ask(self.workspace, progress, password, &wanted)?;
        self.stores.extend(pending.into_iter().zip(answers));
        Ok(())
    }

    /// The store each delivered value came from that safix does not hold, by
    /// entry.
    #[must_use]
    pub fn answered(&self) -> BTreeMap<String, String> {
        self.stores
            .iter()
            .filter_map(|(name, answer)| match answer {
                Answer::Held { store, .. } => Some((name.clone(), store.clone())),
                Answer::Absent(_) => None,
            })
            .collect()
    }

    /// The refusal for `names`, which hold no value: what each takes, and what
    /// the stores of each, and of what it is read from, were asked.
    fn value_missing(&self, names: impl IntoIterator<Item = String>) -> Error {
        let names: BTreeSet<String> = names.into_iter().collect();
        let mut reached = BTreeSet::new();
        self.reach(names.iter().cloned().collect(), &mut reached);
        let asked = reached
            .iter()
            .filter_map(|name| match self.stores.get(name) {
                Some(Answer::Absent(stores)) => Some(format!("{name}: {}", stores.join(", "))),
                _ => None,
            })
            .collect();
        let (to_generate, to_set) = names
            .into_iter()
            .partition(|name| self.specs.get(name).is_some_and(|spec| spec.generated));
        Error::ValueMissing {
            to_set,
            to_generate,
            asked,
        }
    }

    /// The entry whose variable is `variable`, among the deliverable ones.
    fn by_variable(&self, variable: &str) -> Option<&str> {
        by_variable(&self.specs, variable)
    }

    /// Whether an entry will hold a value once decrypted, and every entry the
    /// answer depends on.
    fn present(&self, name: &str, visiting: &mut Vec<String>) -> Result<Present> {
        let Some(spec) = self.specs.get(name) else {
            return Ok(Present::No);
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
            let mut all = Present::Yes;
            for reference in composed::references(&segments) {
                let Some(input) = self.by_variable(reference) else {
                    return Err(Error::CompositionUnresolved {
                        entry: name.to_owned(),
                        problem: format!(
                            "no entry of this profile is delivered as ${{{reference}}}"
                        ),
                    });
                };
                all = all.min(self.present(input, visiting)?);
            }
            all
        } else if let Some(from) = spec.source() {
            self.present(from, visiting)?
        } else {
            match self.answers.get(name) {
                Some(answer) => Present::held(answer.is_some()),
                None if self.transient.contains(name) => Present::Asked,
                None if matches!(self.stores.get(name), Some(Answer::Held { .. })) => Present::Yes,
                None => {
                    let stored = match &spec.placement {
                        Some(placement) => self.stored(placement)?,
                        None => false,
                    };
                    if !stored && self.undecided(name, spec) {
                        Present::Undecided
                    } else {
                        Present::held(stored || spec.default.is_some())
                    }
                }
            }
        };
        visiting.pop();
        Ok(answer)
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
    ///
    /// [`Error::PromptNeedsTerminal`] when an entry is still to be asked for,
    /// and [`Error::ValueMissing`] when the stores of one were never asked.
    pub fn decrypt(self, mut files: Files) -> Result<Delivery> {
        self.refuse_unanswered()?;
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
            let held = match (self.answers.get(name), self.stores.get(name)) {
                (Some(answer), _) => answer.as_ref().map(Secret::duplicate),
                (None, Some(Answer::Held { value, .. })) => Some(value.duplicate()),
                (None, _) => self.stored_value(name, spec)?,
            };
            match held {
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
