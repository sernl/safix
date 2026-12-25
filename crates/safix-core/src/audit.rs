//! The bridge report: what a mapping declares, against what its two sides hold.
//!
//! One question per declared mapping, asked of both sides and answered by
//! comparing them. Nothing here writes — not into safix, not into clan, not
//! into the password database, and not into this repository. [`crate::bridge`]
//! and [`crate::sync`] are what act on the same declarations, and the reads
//! below are theirs rather than a second pair that could answer differently
//! from a run whose divergence they are reporting.
//!
//! # Two targets, one report
//!
//! [`run`] takes an optional [`Target`]: bare, it compares every declared
//! mapping on both `clan` and `keepassxc`; naming one narrows to that target's
//! own mappings. The two targets' comparisons are different enough — the clan
//! target's is `Values`-or-`OneSided` over a direction, the keepassxc target's
//! is `agreeing`-or-`diverged` over a mode — that [`Report`] carries one section
//! per target rather than folding both into one list, and each section's own
//! `lingering` and exit-status contribution is its own: the clan section's
//! `lingering` names clan vars no currently declared mapping's clan side
//! accounts for, over the machines its own selected mappings name or resolve;
//! naming `keepassxc` instead surfaces `keepassxc-sync`'s own lingering report;
//! and neither ever moves either section's exit status.
//!
//! # Why this is a verb of its own and not part of `check`
//!
//! [`crate::check`] answers every question from the structure of the ciphertext:
//! it decrypts nothing, which is what lets one machine judge files belonging to
//! people whose keys it does not have, and it needs no clan and no password
//! database. Comparing a mapping's two sides needs the powers it refuses — a
//! decryption of the safix side, and either clan's own command or the
//! database's password. Carrying them here is what keeps both of `check`'s
//! properties unconditionally true.
//!
//! # A mapping that cannot be judged is reported, not skipped
//!
//! A mapping whose safix side this operator cannot decrypt, or whose clan side
//! clan refuses, is a finding of its own. Dropping it would make the report a
//! function of who ran it, and would leave a clean report meaning "the mappings
//! I could look at agree" while reading as "the mappings agree".
//!
//! # No value appears anywhere
//!
//! A finding names the mapping, its two endpoints, and which side holds what.
//! It carries no value and no digest of one: the comparison is
//! [`Secret::equals`](crate::Secret::equals) over two values that are zeroed
//! when it returns, and what leaves it is whether they agreed.

use std::collections::{BTreeSet, HashSet};

use crate::bridge::{self, Addressing, Target};
use crate::clan::{Clan, Reading};
use crate::converge::{self, Compared};
use crate::enroll::custody::DatabasePassword;
use crate::error::{Error, Result};
use crate::model::{
    BitwardenMode, ClanPlacement, Direction, Mapping, Mode, OnePasswordMode, PassMode,
};
use crate::progress::Silent;
use crate::sync::{self, Opened, Selection};
use crate::target_report::Found;
use crate::workspace::Workspace;

/// The side of a mapping that holds a value the other side does not.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    /// clan holds it.
    Clan,
    /// safix holds it.
    Safix,
}

/// Why one mapping's two sides do not agree.
///
/// No `Debug` on the enum for the reason [`bridge::Outcome`] has none: nothing
/// here holds a value, and keeping it that way is easier than proving each
/// future variant does not.
pub enum Disagreement {
    /// Both sides hold a value and the two values differ.
    Values,

    /// One side holds a value and the other holds none.
    OneSided(Side),

    /// safix's side of the mapping did not decrypt for whoever is running.
    ///
    /// Carried as data rather than as the refusal that produced it.
    /// `bridge::held_for` raises [`Error::SourceUnreadable`], whose
    /// sentence is the export path's: it says the mapping exports the entry and
    /// that the mapping was refused rather than transferred. Neither is true
    /// here — the safix side of a `clan-to-safix` mapping is the destination,
    /// and a report transfers nothing — so what the report says about this is
    /// the report's own, naming `safix get`, whose refusal says why.
    SafixSideUnreadable,

    /// The two sides could not be compared for a reason of clan's, and these
    /// are clan's words for it.
    Unjudgeable(Error),
}

/// One clan mapping whose two sides do not agree.
pub struct Finding {
    /// The mapping's declared name.
    pub mapping: String,
    /// Which way it moves, which is what makes one endpoint the source.
    pub direction: Direction,
    /// The clan endpoint, as `<machine> <generator>/<file>`.
    pub clan: String,
    /// The safix endpoint, as `<user>.<name>`.
    pub safix: String,
    /// What was found.
    pub disagreement: Disagreement,
}

/// What one run compared on the clan target, and what it found.
pub struct ClanReport {
    /// How many mappings were compared.
    ///
    /// Carried because a clean report over no declared mapping and a clean
    /// report over twelve are different statements, and a report that rendered
    /// them alike would say "nothing disagrees" about a bridge it never had.
    pub examined: usize,
    /// One entry per mapping whose two sides do not agree, in declaration
    /// order.
    pub findings: Vec<Finding>,
    /// Clan vars no currently declared mapping's clan side accounts for, as
    /// `"<machine> <generator>/<file>"`, scoped to the machines the selected
    /// mappings name or resolve and sorted by machine then by id.
    ///
    /// Information rather than a finding: reported alongside the compared
    /// mappings and excluded from [`ClanReport::is_clean`], the same way
    /// [`KeepassxcReport::lingering`] is excluded from its own.
    pub lingering: Vec<String>,
}

impl ClanReport {
    /// Whether every mapping compared agreed.
    #[must_use]
    pub fn is_clean(&self) -> bool {
        self.findings.is_empty()
    }
}

/// Why one keepassxc mapping's compared outcome is what it is.
///
/// No `Debug`, for the reason [`Disagreement`] has none.
pub enum KeepassxcOutcome {
    /// Both sides hold the same value, or neither holds one — the state
    /// `sync`'s own mode would leave nothing to converge.
    Agreeing,
    /// The two sides hold different content: different values, or exactly one
    /// side holding a value the other does not.
    Diverged,
    /// The two sides hold the same value and the named declared fields differ.
    ///
    /// The names, and never the contents: the names are `&'static str`, so no
    /// run-time string — and therefore no field content, on either side — can
    /// reach this report at all.
    FieldsDiverged(Vec<&'static str>),
    /// The two sides could not be compared, and this is why.
    Unjudgeable(Error),
}

impl KeepassxcOutcome {
    /// The word a report prints for this outcome.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Agreeing => "agreeing",
            Self::Diverged => "diverged",
            Self::FieldsDiverged(_) => "fields diverged",
            Self::Unjudgeable(_) => "unjudgeable",
        }
    }
}

/// One keepassxc mapping's compared outcome.
pub struct KeepassxcFinding {
    /// The mapping's declared name.
    pub mapping: String,
    /// How it converges, when it is converged.
    pub mode: Mode,
    /// The safix endpoint, as `<user>.<name>`.
    pub safix: String,
    /// The database endpoint, as the entry path under the declared group.
    pub kdbx: String,
    /// What was found.
    pub outcome: KeepassxcOutcome,
}

/// What one run compared on the keepassxc target, and what it found.
pub struct KeepassxcReport {
    /// The database the run compared against.
    pub database: String,
    /// One entry per compared mapping, in declaration order, whatever its
    /// outcome.
    pub compared: Vec<KeepassxcFinding>,
    /// Entries under the declared group that no declared mapping accounts for,
    /// in the same shape [`sync::Report::lingering`] already gives it.
    ///
    /// Information rather than a finding: reported alongside the compared
    /// mappings and excluded from [`KeepassxcReport::is_clean`], the same way
    /// `sync`'s own report excludes it from the exit-status tally.
    pub lingering: Vec<String>,
}

impl KeepassxcReport {
    /// Whether every compared mapping agreed.
    ///
    /// `lingering` never enters this: a lingering entry is information about
    /// the database, not a claim about any declared mapping's two sides.
    #[must_use]
    pub fn is_clean(&self) -> bool {
        self.compared
            .iter()
            .all(|entry| matches!(entry.outcome, KeepassxcOutcome::Agreeing))
    }
}

/// Why one pass mapping's compared outcome is what it is.
///
/// No `Debug`, for the reason [`Disagreement`] has none.
pub enum PassOutcome {
    /// Both sides hold the same value, or neither holds one.
    Agreeing,
    /// The two sides hold different content: different values, or exactly one
    /// side holding a value the other does not.
    Diverged,
    /// The two sides hold the same value and the named declared fields differ.
    ///
    /// The names, and never the contents: the names are `&'static str`, so no
    /// run-time string — and therefore no field content, on either side — can
    /// reach this report at all.
    FieldsDiverged(Vec<&'static str>),
    /// The two sides could not be compared, and this is why.
    Unjudgeable(Error),
}

impl PassOutcome {
    /// The word a report prints for this outcome.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Agreeing => "agreeing",
            Self::Diverged => "diverged",
            Self::FieldsDiverged(_) => "fields diverged",
            Self::Unjudgeable(_) => "unjudgeable",
        }
    }
}

/// One pass mapping's compared outcome.
pub struct PassFinding {
    /// The mapping's declared name.
    pub mapping: String,
    /// How it converges, when it is converged.
    pub mode: PassMode,
    /// The safix endpoint, as `<user>.<name>`.
    pub safix: String,
    /// The store endpoint, as the entry path inside the declared store.
    pub entry: String,
    /// What was found.
    pub outcome: PassOutcome,
}

/// What one run compared on the pass target, and what it found.
pub struct PassReport {
    /// The store root the run compared against, expanded.
    pub store: String,
    /// One entry per compared mapping, in declaration order, whatever its
    /// outcome.
    pub compared: Vec<PassFinding>,
    /// Entries in the store that no declared mapping accounts for, in the same
    /// shape [`crate::pass::Report::lingering`] gives it.
    ///
    /// Information rather than a finding: excluded from
    /// [`PassReport::is_clean`] the way every other target's is, so an entry
    /// nobody declared never moves the exit status.
    pub lingering: Vec<String>,
}

impl PassReport {
    /// Whether every compared mapping agreed.
    #[must_use]
    pub fn is_clean(&self) -> bool {
        self.compared
            .iter()
            .all(|entry| matches!(entry.outcome, PassOutcome::Agreeing))
    }
}

/// Why one bitwarden mapping's compared outcome is what it is.
///
/// No `Debug`, for the reason [`Disagreement`] has none.
pub enum BitwardenOutcome {
    /// Both sides hold the same value, or neither holds one.
    Agreeing,
    /// The two sides hold different content: different values, or exactly one
    /// side holding a value the other does not.
    Diverged,
    /// The two sides hold the same value and the named declared fields differ.
    ///
    /// The names, and never the contents: the names are `&'static str`, so no
    /// run-time string — and therefore no field content, on either side — can
    /// reach this report at all.
    FieldsDiverged(Vec<&'static str>),
    /// The two sides could not be compared, and this is why.
    Unjudgeable(Error),
}

impl BitwardenOutcome {
    /// The word a report prints for this outcome.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Agreeing => "agreeing",
            Self::Diverged => "diverged",
            Self::FieldsDiverged(_) => "fields diverged",
            Self::Unjudgeable(_) => "unjudgeable",
        }
    }
}

/// One bitwarden mapping's compared outcome.
pub struct BitwardenFinding {
    /// The mapping's declared name.
    pub mapping: String,
    /// How it converges, when it is converged.
    pub mode: BitwardenMode,
    /// The safix endpoint, as `<user>.<name>`.
    pub safix: String,
    /// The vault endpoint, as the folder and item name the declaration gives.
    pub address: String,
    /// What was found.
    pub outcome: BitwardenOutcome,
}

/// What one run compared on the bitwarden target, and what it found.
pub struct BitwardenReport {
    /// The server the run compared against, or the empty string where the
    /// declaration names none.
    pub server: String,
    /// One entry per compared mapping, in declaration order, whatever its
    /// outcome.
    pub compared: Vec<BitwardenFinding>,
    /// Items under a declared folder that no declared mapping accounts for, in
    /// the same shape [`crate::bitwarden::Report::lingering`] gives it.
    ///
    /// Information rather than a finding: excluded from
    /// [`BitwardenReport::is_clean`] the way every other target's is, so an
    /// item nobody declared never moves the exit status.
    pub lingering: Vec<String>,
}

impl BitwardenReport {
    /// Whether every compared mapping agreed.
    #[must_use]
    pub fn is_clean(&self) -> bool {
        self.compared
            .iter()
            .all(|entry| matches!(entry.outcome, BitwardenOutcome::Agreeing))
    }
}

/// Why one 1password mapping's compared outcome is what it is.
///
/// No `Debug`, for the reason [`Disagreement`] has none.
pub enum OnePasswordOutcome {
    /// Both sides hold the same value, or neither holds one.
    Agreeing,
    /// The two sides hold different content: different values, or exactly one
    /// side holding a value the other does not.
    Diverged,
    /// The two sides hold the same value and the named declared fields differ.
    ///
    /// The names, and never the contents: the names are `&'static str`, so no
    /// run-time string — and therefore no field content, on either side — can
    /// reach this report at all.
    FieldsDiverged(Vec<&'static str>),
    /// The two sides could not be compared, and this is why.
    Unjudgeable(Error),
}

impl OnePasswordOutcome {
    /// The word a report prints for this outcome.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Agreeing => "agreeing",
            Self::Diverged => "diverged",
            Self::FieldsDiverged(_) => "fields diverged",
            Self::Unjudgeable(_) => "unjudgeable",
        }
    }
}

/// One 1password mapping's compared outcome.
pub struct OnePasswordFinding {
    /// The mapping's declared name.
    pub mapping: String,
    /// How it converges, when it is converged.
    pub mode: OnePasswordMode,
    /// The safix endpoint, as `<user>.<name>`.
    pub safix: String,
    /// The 1Password endpoint, as `<vault>/<item>`.
    pub item: String,
    /// What was found.
    pub outcome: OnePasswordOutcome,
}

/// What one run compared on the 1password target, and what it found.
pub struct OnePasswordReport {
    /// The account the run named, or none where the declaration names none.
    pub account: Option<String>,
    /// One entry per compared mapping, in declaration order, whatever its
    /// outcome.
    pub compared: Vec<OnePasswordFinding>,
    /// Items in a declared vault that no declared mapping accounts for, in the
    /// same shape [`onepassword::Report::lingering`] gives it.
    ///
    /// Information rather than a finding: excluded from
    /// [`OnePasswordReport::is_clean`] the way every other target's is, so an
    /// item nobody declared never moves the exit status.
    pub lingering: Vec<String>,
}

impl OnePasswordReport {
    /// Whether every compared mapping agreed.
    #[must_use]
    pub fn is_clean(&self) -> bool {
        self.compared
            .iter()
            .all(|entry| matches!(entry.outcome, OnePasswordOutcome::Agreeing))
    }
}

/// What one run compared, on whichever target it was scoped to.
pub struct Report {
    /// Present when the run compared the clan target: bare, or `clan` named.
    pub clan: Option<ClanReport>,
    /// Present when the run compared the keepassxc target: bare, or
    /// `keepassxc` named.
    pub keepassxc: Option<KeepassxcReport>,
    /// Present when the run compared the pass target: bare, or `pass` named.
    pub pass: Option<PassReport>,
    /// Present when the run compared the bitwarden target: bare, or
    /// `bitwarden` named.
    pub bitwarden: Option<BitwardenReport>,
    /// Present when the run compared the 1password target: bare, or
    /// `1password` named.
    pub onepassword: Option<OnePasswordReport>,
    /// One section per store target added since the first four that the run
    /// compared, in `StoreTarget::ALL` order.
    pub stores: Vec<crate::target_report::Audit>,
    /// Every safix entry more than one compared store mapping names, one row
    /// each, in entry order.
    ///
    /// A view of the findings above across stores rather than a finding of its
    /// own: it never moves the exit status, which the per-target findings
    /// already decide.
    pub linked: Vec<Linked>,
}

/// What one store holds for an entry, against safix.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Holds {
    /// The same value safix holds, with the declared fields matching; or
    /// neither side holding one.
    Agrees,
    /// The same value, and a declared field that differs.
    FieldsDiffer,
    /// A different value, or a value where safix holds none.
    Differs,
    /// Nothing, where safix holds a value.
    Nothing,
    /// The store or safix's side could not be read.
    Unreadable,
}

impl Holds {
    /// The word a report prints for this cell.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Agrees => "agrees",
            Self::FieldsDiffer => "fields differ",
            Self::Differs => "differs",
            Self::Nothing => "holds nothing",
            Self::Unreadable => "unreadable",
        }
    }
}

/// One store mapping's cell in a [`Linked`] row.
pub struct Cell {
    /// The store target's word.
    pub target: &'static str,
    /// The mapping's declared name.
    pub mapping: String,
    /// The store side, as the target addresses it.
    pub address: String,
    /// What the store holds, against safix.
    pub holds: Holds,
}

/// One safix entry mapped to more than one store, and what each holds.
pub struct Linked {
    /// The safix entry, as `<user>.<name>`.
    pub safix: String,
    /// One cell per mapping, in the order the targets were compared.
    pub cells: Vec<Cell>,
}

impl Report {
    /// Whether every mapping compared, on every target the run scoped to,
    /// agreed.
    ///
    /// Findings alone decide this. A `lingering` entry on either target's
    /// section never does, for the reason each section's own `is_clean` gives.
    #[must_use]
    pub fn is_clean(&self) -> bool {
        self.clan.as_ref().is_none_or(ClanReport::is_clean)
            && self
                .keepassxc
                .as_ref()
                .is_none_or(KeepassxcReport::is_clean)
            && self.pass.as_ref().is_none_or(PassReport::is_clean)
            && self
                .bitwarden
                .as_ref()
                .is_none_or(BitwardenReport::is_clean)
            && self
                .onepassword
                .as_ref()
                .is_none_or(OnePasswordReport::is_clean)
            && self
                .stores
                .iter()
                .all(crate::target_report::Audit::is_clean)
    }
}

/// Every declared mapping's two sides compared, on the named target or both.
///
/// `direction` narrows the clan target's comparison the way it narrows
/// `sync`'s write; it is ignored when `target` is `Keepassxc` and refused
/// earlier, at dispatch, when it is given for that target.
///
/// # Errors
///
/// [`Error::NoClanFlake`] when the clan target is compared and no clan is
/// declared, [`Error::ClanUnavailable`] when clan's command cannot be run,
/// [`Error::NoStoreDatabase`] when the keepassxc target is compared and
/// mappings are declared with no database, [`Error::StoreLocked`] and
/// [`Error::DatabaseUnreadable`] for the keepassxc target's own database
/// opening, [`Error::UnknownMapping`] and [`Error::UnknownSyncMapping`] when a
/// named mapping is not declared on the target it was named under, and
/// whatever evaluating the declarations failed with. Each of those stops the
/// whole run and is raised before the first mapping of its target is compared,
/// for the reason [`bridge`] raises its own there: a run that discovered them
/// partway through would already have said "agrees" about mappings it never
/// looked at. A mapping that cannot be judged is a finding rather than a
/// refusal.
pub fn run(
    workspace: &Workspace,
    password: &mut dyn DatabasePassword,
    target: Option<Target>,
    direction: Option<Direction>,
    only: &[String],
) -> Result<Report> {
    let clan = if matches!(target, None | Some(Target::Clan)) {
        Some(run_clan(workspace, direction, only)?)
    } else {
        None
    };
    let stores = run_stores(workspace, password, target, only)?;
    Ok(Report {
        clan,
        keepassxc: stores.keepassxc,
        pass: stores.pass,
        bitwarden: stores.bitwarden,
        onepassword: stores.onepassword,
        stores: stores.registered,
        linked: stores.linked,
    })
}

/// The clan target's own comparison.
fn run_clan(
    workspace: &Workspace,
    direction: Option<Direction>,
    only: &[String],
) -> Result<ClanReport> {
    let mappings = bridge::selected(workspace, direction, only)?;
    if mappings.is_empty() {
        return Ok(ClanReport {
            examined: 0,
            findings: Vec::new(),
            lingering: Vec::new(),
        });
    }

    let flake = workspace
        .bridge()?
        .clan_flake
        .clone()
        .ok_or(Error::NoClanFlake)?;
    let clan = Clan::new(flake);
    clan.probe()?;
    let addressing = Addressing::new(&clan);

    // Enumerated before any mapping is compared: a listing failure raised
    // partway through the findings loop would already have said "agrees"
    // about mappings it never looked at, the same reasoning `run`'s own doc
    // comment gives for its own stopping conditions.
    let lingering = lingering(&clan, &addressing, &mappings)?;

    let mut findings = Vec::new();
    for mapping in &mappings {
        let Some(disagreement) = compare(workspace, &addressing, mapping) else {
            continue;
        };
        let (clan_side, safix_side) = bridge::endpoints(mapping);
        findings.push(Finding {
            mapping: mapping.id.clone(),
            direction: mapping.direction,
            clan: clan_side,
            safix: safix_side,
            disagreement,
        });
    }

    Ok(ClanReport {
        examined: mappings.len(),
        findings,
        lingering,
    })
}

/// Clan vars no currently declared mapping's clan side accounts for, over the
/// machines the selected mappings name or resolve.
///
/// Placement-sensitive rather than a single-field match: a per-machine
/// mapping's var is claimed on its declared machine alone, and a
/// shared mapping's is claimed by id, machine-insensitively, because the same
/// shared generator's var can legitimately appear in more than one machine's
/// own listing. `mapping.direction` never enters either comparison.
///
/// # Errors
///
/// Whatever [`Addressing::machine_for`] raises resolving a shared mapping's
/// machine, and [`Error::ClanMachineListFailed`] when a machine's vars cannot
/// be listed.
fn lingering(
    clan: &Clan,
    addressing: &Addressing<'_>,
    mappings: &[&Mapping],
) -> Result<Vec<String>> {
    let mut claimed_on_machine: HashSet<(String, String)> = HashSet::new();
    let mut claimed_anywhere: HashSet<String> = HashSet::new();
    let mut machines: BTreeSet<String> = BTreeSet::new();

    for mapping in mappings {
        let machine = addressing.machine_for(mapping)?;
        let id = Clan::var_id(&mapping.clan.generator, &mapping.clan.file);
        match mapping.clan.placement {
            ClanPlacement::PerMachine => {
                claimed_on_machine.insert((machine.clone(), id));
            }
            ClanPlacement::Shared => {
                claimed_anywhere.insert(id);
            }
        }
        machines.insert(machine);
    }

    let mut found = Vec::new();
    for machine in &machines {
        for id in clan.list(machine)? {
            let claimed = claimed_anywhere.contains(&id)
                || claimed_on_machine.contains(&(machine.clone(), id.clone()));
            if !claimed {
                found.push(format!("{machine} {id}"));
            }
        }
    }
    found.sort();
    Ok(found)
}

/// The store targets' comparisons and the cross-store table, from one
/// opening of every store the selection reaches.
struct Stores {
    keepassxc: Option<KeepassxcReport>,
    pass: Option<PassReport>,
    bitwarden: Option<BitwardenReport>,
    onepassword: Option<OnePasswordReport>,
    registered: Vec<crate::target_report::Audit>,
    linked: Vec<Linked>,
}

/// Compare every selected store mapping, writing nothing on either side.
///
/// The stores are selected and opened exactly as `sync` opens them — the
/// database's key asked for, the `pass` store checked, the 1Password session
/// checked, the Bitwarden client unlocked and refreshed — so a comparison never
/// reports agreement against a store `sync` would have refused, and a refusal
/// there stops the run before safix's side of any mapping is decrypted.
///
/// Judged on agreement alone rather than per mode: `sync`'s own mode decides
/// which side a divergence would resolve toward, and this reports that a
/// divergence exists without pre-empting that decision.
fn run_stores(
    workspace: &Workspace,
    password: &mut dyn DatabasePassword,
    target: Option<Target>,
    only: &[String],
) -> Result<Stores> {
    if target == Some(Target::Clan) {
        return Ok(Stores {
            keepassxc: None,
            pass: None,
            bitwarden: None,
            onepassword: None,
            registered: Vec::new(),
            linked: Vec::new(),
        });
    }
    let selection = Selection::of(workspace, target, only)?;
    // Silent: `audit` writes a report and no commentary, so a preflight's own
    // log line has nowhere to go.
    let quiet = Silent;
    let mut opened = Opened::open(&selection, &quiet, password)?;
    let (compared, cells) = {
        let (endpoints, links) = opened.links(&selection);
        let endpoints: Vec<&dyn crate::endpoint::Endpoint> =
            endpoints.into_iter().map(|endpoint| &*endpoint).collect();
        let compared = converge::compare(workspace, &endpoints, &links);
        let cells = cells(&endpoints, &links, &compared);
        (compared, cells)
    };
    let mut stores = findings(&selection, &opened, compared);
    opened.close();
    stores.linked = linked(cells);
    Ok(stores)
}

/// Each selected target's report, from the comparisons taken in the order the
/// links were built: keepassxc, pass, 1password, bitwarden.
fn findings(selection: &Selection<'_>, opened: &Opened<'_>, compared: Vec<Compared>) -> Stores {
    let mut compared = compared.into_iter();
    let mut next = || {
        compared
            .next()
            .unwrap_or(Compared::Unjudgeable(Error::NoValueRead))
    };
    let survey = opened.survey(selection);
    let keepassxc = selection
        .keepassxc
        .as_ref()
        .map(|(declared, chosen)| KeepassxcReport {
            compared: sync::lines(
                opened.database.is_some(),
                chosen,
                &mut next,
                |mapping, found| KeepassxcFinding {
                    mapping: mapping.id.clone(),
                    mode: mapping.mode,
                    safix: format!("{}.{}", mapping.safix.user, mapping.safix.name),
                    kdbx: declared.entry_of(mapping),
                    outcome: found.into(),
                },
            ),
            database: survey.keepassxc.0.clone(),
            lingering: survey.keepassxc.1.clone(),
        });
    let pass = selection
        .pass
        .as_ref()
        .map(|(declared, chosen)| PassReport {
            compared: sync::lines(
                opened.store.is_some(),
                chosen,
                &mut next,
                |mapping, found| PassFinding {
                    mapping: mapping.id.clone(),
                    mode: mapping.mode,
                    safix: format!("{}.{}", mapping.safix.user, mapping.safix.name),
                    entry: declared.entry_of(mapping),
                    outcome: found.into(),
                },
            ),
            store: survey.pass.0.clone(),
            lingering: survey.pass.1.clone(),
        });
    let onepassword = selection
        .onepassword
        .as_ref()
        .map(|(declared, chosen)| OnePasswordReport {
            compared: sync::lines(
                opened.service.is_some(),
                chosen,
                &mut next,
                |mapping, found| OnePasswordFinding {
                    mapping: mapping.id.clone(),
                    mode: mapping.mode,
                    safix: format!("{}.{}", mapping.safix.user, mapping.safix.name),
                    item: declared.item_of(mapping),
                    outcome: found.into(),
                },
            ),
            account: declared.account.clone(),
            lingering: survey.onepassword.1.clone(),
        });
    let bitwarden = selection
        .bitwarden
        .as_ref()
        .map(|(declared, chosen)| BitwardenReport {
            compared: sync::lines(
                opened.vault.is_some(),
                chosen,
                &mut next,
                |mapping, found| BitwardenFinding {
                    mapping: mapping.id.clone(),
                    mode: mapping.mode,
                    safix: format!("{}.{}", mapping.safix.user, mapping.safix.name),
                    address: declared.address_of(mapping),
                    outcome: found.into(),
                },
            ),
            server: survey.bitwarden.0.clone(),
            lingering: survey.bitwarden.1.clone(),
        });
    let registered = store_findings(selection, opened, &survey, &mut next);
    Stores {
        keepassxc,
        pass,
        bitwarden,
        onepassword,
        registered,
        linked: Vec::new(),
    }
}

/// The comparison of every [`Selection::stores`] entry, in the same order.
fn store_findings(
    selection: &Selection<'_>,
    opened: &Opened<'_>,
    survey: &sync::Survey,
    next: &mut impl FnMut() -> Compared,
) -> Vec<crate::target_report::Audit> {
    selection
        .stores
        .iter()
        .zip(&opened.stores)
        .zip(&survey.stores)
        .map(
            |(((store, _, chosen), slot), (location, lingering))| crate::target_report::Audit {
                target: store.word(),
                location: location.clone(),
                compared: sync::lines(slot.is_some(), chosen, next, |mapping, found| {
                    crate::target_report::Finding {
                        mapping: mapping.id.clone(),
                        mode: store.mode(&mapping.mode),
                        safix: mapping.safix_endpoint(),
                        address: slot
                            .as_deref()
                            .map_or_else(String::new, |opened| opened.address_of(mapping)),
                        found: found.into(),
                    }
                }),
                lingering: lingering.clone(),
            },
        )
        .collect()
}

/// The four store targets' outcome words are one judgement, and this is it.
macro_rules! judged_as {
    ($($outcome:ident),*) => {$(
        impl From<Compared> for $outcome {
            fn from(found: Compared) -> Self {
                match found {
                    Compared::Agreeing => Self::Agreeing,
                    Compared::Diverged { .. } => Self::Diverged,
                    Compared::FieldsDiverged(drifted) => Self::FieldsDiverged(drifted),
                    Compared::Unjudgeable(reason) => Self::Unjudgeable(reason),
                }
            }
        }
    )*};
}
judged_as!(
    KeepassxcOutcome,
    PassOutcome,
    BitwardenOutcome,
    OnePasswordOutcome,
    Found
);

/// One cell of the cross-store table per compared link, keyed by its entry.
fn cells(
    endpoints: &[&dyn crate::endpoint::Endpoint],
    links: &[converge::Link<'_>],
    compared: &[Compared],
) -> Vec<(String, Cell)> {
    links
        .iter()
        .zip(compared)
        .map(|(link, compared)| {
            let target = endpoints
                .get(link.endpoint)
                .map_or("", |endpoint| endpoint.target());
            (
                format!("{}.{}", link.safix.user, link.safix.name),
                Cell {
                    target,
                    mapping: link.id.to_owned(),
                    address: link.address.clone(),
                    holds: holds(compared),
                },
            )
        })
        .collect()
}

/// One comparison as a cell of the cross-store table.
const fn holds(compared: &Compared) -> Holds {
    match compared {
        Compared::Agreeing => Holds::Agrees,
        Compared::FieldsDiverged(_) => Holds::FieldsDiffer,
        Compared::Diverged {
            ours: true,
            theirs: false,
        } => Holds::Nothing,
        Compared::Diverged { .. } => Holds::Differs,
        Compared::Unjudgeable(_) => Holds::Unreadable,
    }
}

/// The rows of every entry more than one cell names, in entry order.
fn linked(cells: Vec<(String, Cell)>) -> Vec<Linked> {
    let mut rows: std::collections::BTreeMap<String, Vec<Cell>> = std::collections::BTreeMap::new();
    for (safix, cell) in cells {
        rows.entry(safix).or_default().push(cell);
    }
    rows.into_iter()
        .filter(|(_, cells)| cells.len() > 1)
        .map(|(safix, cells)| Linked { safix, cells })
        .collect()
}

/// One clan mapping's two sides, read and compared.
///
/// The clan side is read first because it is the read that can fail for a
/// reason the declaration is responsible for — a misspelled triple — and
/// answering that without decrypting anything is worth the ordering.
///
/// Two absences are agreement rather than a finding: a mapping neither side has
/// a value for is one nothing has minted yet, and reporting it would report
/// every mapping of a bridge that has not been bootstrapped, under a remedy
/// this report cannot name.
///
/// A two-way mapping's one-sided state is bootstrap rather than a finding as
/// well, matching `bridge_sync`'s own convergence semantics exactly: exactly
/// one side ever having held a value is the ordinary first run of a two-way
/// mapping, not a divergence a person has to resolve. A one-way mapping's
/// one-sided state stays a finding, because its verb moves in one direction
/// only and a destination nothing has written to is a state `sync` resolves,
/// not a bootstrap it enacts unasked.
fn compare(
    workspace: &Workspace,
    addressing: &Addressing<'_>,
    mapping: &Mapping,
) -> Option<Disagreement> {
    let theirs = match addressing.read(mapping) {
        Ok(Reading::Present(value)) => Some(value),
        Ok(Reading::AbsentAtSource) => None,
        Err(reason) => return Some(Disagreement::Unjudgeable(reason)),
    };

    let ours = match bridge::held_for(workspace, mapping) {
        Ok(held) => held,
        Err(Error::SourceUnreadable { .. }) => return Some(Disagreement::SafixSideUnreadable),
        Err(reason) if crate::offer::is_unopened(&reason) => {
            return Some(Disagreement::SafixSideUnreadable);
        }
        Err(reason) => return Some(Disagreement::Unjudgeable(reason)),
    };

    match (theirs, ours) {
        (Some(theirs), Some(ours)) if ours.equals(&theirs) => None,
        (Some(_), Some(_)) => Some(Disagreement::Values),
        (Some(_), None) | (None, Some(_)) if mapping.direction == Direction::TwoWay => None,
        (Some(_), None) => Some(Disagreement::OneSided(Side::Clan)),
        (None, Some(_)) => Some(Disagreement::OneSided(Side::Safix)),
        (None, None) => None,
    }
}

impl Side {
    /// Whether this side is the one the mapping's direction takes the value
    /// from.
    #[must_use]
    pub const fn is_source_of(self, direction: Direction) -> bool {
        matches!(
            (self, direction),
            (Self::Clan, Direction::ClanToSafix) | (Self::Safix, Direction::SafixToClan)
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_source_of_a_mapping_is_the_side_its_direction_names() {
        assert!(Side::Clan.is_source_of(Direction::ClanToSafix));
        assert!(!Side::Clan.is_source_of(Direction::SafixToClan));
        assert!(Side::Safix.is_source_of(Direction::SafixToClan));
        assert!(!Side::Safix.is_source_of(Direction::ClanToSafix));
    }

    #[test]
    fn a_report_is_clean_only_when_every_present_section_is() {
        let clean_clan = ClanReport {
            examined: 1,
            findings: Vec::new(),
            lingering: vec!["meridian ntfy/orphan".into()],
        };
        let dirty_clan = ClanReport {
            examined: 1,
            findings: vec![Finding {
                mapping: "ntfy-token".into(),
                direction: Direction::ClanToSafix,
                clan: "meridian ntfy/token".into(),
                safix: "alice.ntfy-token".into(),
                disagreement: Disagreement::Values,
            }],
            lingering: Vec::new(),
        };
        let clean_keepassxc = KeepassxcReport {
            database: "/nonexistent/master.kdbx".into(),
            compared: vec![KeepassxcFinding {
                mapping: "grafana".into(),
                mode: Mode::SafixToKeepassxc,
                safix: "alice.grafana-password".into(),
                kdbx: "safix/alice/grafana".into(),
                outcome: KeepassxcOutcome::Agreeing,
            }],
            lingering: vec!["safix/alice/orphan".into()],
        };
        let dirty_keepassxc = KeepassxcReport {
            database: "/nonexistent/master.kdbx".into(),
            compared: vec![KeepassxcFinding {
                mapping: "grafana".into(),
                mode: Mode::SafixToKeepassxc,
                safix: "alice.grafana-password".into(),
                kdbx: "safix/alice/grafana".into(),
                outcome: KeepassxcOutcome::Diverged,
            }],
            lingering: Vec::new(),
        };

        assert!(
            Report {
                clan: Some(clean_clan),
                keepassxc: Some(clean_keepassxc),
                pass: None,
                bitwarden: None,
                onepassword: None,
                stores: Vec::new(),
                linked: Vec::new(),
            }
            .is_clean(),
            "lingering on either section should not flip the exit status"
        );
        assert!(
            !Report {
                clan: Some(dirty_clan),
                keepassxc: None,
                pass: None,
                bitwarden: None,
                onepassword: None,
                stores: Vec::new(),
                linked: Vec::new(),
            }
            .is_clean()
        );
        assert!(
            !Report {
                clan: None,
                keepassxc: Some(dirty_keepassxc),
                pass: None,
                bitwarden: None,
                onepassword: None,
                stores: Vec::new(),
                linked: Vec::new(),
            }
            .is_clean()
        );
    }
}
