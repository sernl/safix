//! `safix sync` over the store targets: keepassxc, pass, bitwarden and
//! 1password, opened together and converged by [`crate::converge`] in one run.
//!
//! The mappings are declarations — see `modules/flake/safix/keepassxc.nix` for
//! why a standing relationship is written down rather than passed as arguments
//! — and this module is what selects them, opens each store they name, hands
//! them to the engine as one set, and words what happened as each target's own
//! report.
//!
//! # One run, every store opened first
//!
//! Every selected store is opened before any mapping is read: the database's
//! composite key asked for, the `pass` store checked, the 1Password session
//! checked, and the Bitwarden client unlocked and refreshed, in that order. A
//! refusal there stops the run before safix's side of any mapping has been
//! decrypted. The Bitwarden client goes last because it is the one store a run
//! unlocks, and so the one it must lock again on every path out.
//!
//! # Judged together
//!
//! Because every selected mapping reaches the engine at once, mappings of one
//! safix entry on different stores are judged as one group — the hub
//! [`crate::converge`] describes. A run narrowed to one target, or to named
//! mappings, judges what it selected as the whole group.
//!
//! # Two-way remembers inside the encrypted store, and that is a security
//! decision
//!
//! Three-way convergence needs the last agreed state, and a committed digest of
//! a secret value is an oracle: anyone holding the tree could confirm a guess
//! offline. So the memory is a salted, slow hash of the agreed value
//! ([`crate::agreement`]) held in the store the mapping names — a companion entry, or a hidden field on the item — and the
//! repository carries no value-derived state at all.
//!
//! The memory is written only as part of a converging write, never on its own.
//! Two consequences, both stated rather than discovered. A two-way mapping whose
//! sides already agree before safix ever ran has no memory, so its first
//! divergence is a conflict rather than a guess; and a run interrupted between a
//! converging write and its memory leaves a memory of the older agreement, whose
//! next divergence is also a conflict. Both are the safe direction.

use crate::bitwarden::{self, Bitwarden as Vault};
use crate::bridge::Target;
use crate::converge::{self, Flow, Link};
use crate::endpoint::Endpoint;
use crate::enroll::custody::DatabasePassword;
use crate::error::{Error, Result};
use crate::model::{
    Bitwarden as BitwardenDeclared, BitwardenMapping, Keepassxc, Mode, OnePassword as Mirror,
    OnePasswordMapping, Pass, PassMapping, SyncMapping,
};
use crate::onepassword::{self, OnePassword as Service};
use crate::pass::{self, Store as PassStore};
use crate::progress::Progress;
use crate::store::Database;
use crate::target_report::{
    self, Lingering, StoreDeclared, StoreEndpoint, StoreMapping, StoreTarget,
};
use crate::workspace::Workspace;
use crate::{enroll, scratch};

/// What happened to one mapping.
///
/// No `Debug` on the enum for the reason [`crate::bridge::Outcome`] has none:
/// nothing here holds a value, and keeping it that way is easier than proving
/// each future variant does not.
pub enum Outcome {
    /// Both sides already held the same bytes. Nothing written anywhere.
    Unchanged,
    /// The database now holds what safix holds.
    Updated,
    /// safix now holds what the database holds, through the ordinary write path.
    Pulled,
    /// The two sides' values already agreed and the declared fields were
    /// written, in one write carrying the value the database already held.
    ///
    /// The names of the fields written, never their contents: a note may itself
    /// be sensitive, so the report is a `&'static str` per field and no
    /// run-time string can reach it.
    FieldsUpdated(Vec<&'static str>),
    /// The declared fields differ from the entry's and this mode does not write
    /// them, so nothing was written.
    ///
    /// The names of the fields, for the reason [`Self::FieldsUpdated`] carries
    /// them.
    FieldsDiverged(Vec<&'static str>),
    /// The two sides disagree and the mode does not say who wins, so nothing was
    /// written.
    Conflict,
    /// Another mapping of the same safix entry moved too, to a different
    /// value, so nothing was written for the entry; these are the mappings
    /// whose stores moved.
    ///
    /// Reported with the word `conflict`: it is one, judged across the entry
    /// rather than across one mapping's two sides.
    Contested(Vec<String>),
    /// This mapping was refused, and this is why.
    Refused(Error),
    /// This mapping could not be judged, and this is why.
    ///
    /// Reported rather than skipped, for the reason [`crate::audit`] gives:
    /// dropping it would make the report a function of who ran it, and a clean
    /// report would read as "the mappings agree" while meaning "the ones I could
    /// look at agree".
    NotJudged(Error),
}

impl Outcome {
    /// The word a report prints for this outcome.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Unchanged => "unchanged",
            Self::Updated => "updated",
            Self::Pulled => "pulled",
            Self::FieldsUpdated(_) => "fields updated",
            Self::FieldsDiverged(_) => "fields diverged",
            Self::Conflict | Self::Contested(_) => "conflict",
            Self::Refused(_) => "refused",
            Self::NotJudged(_) => "not judged",
        }
    }

    /// Whether this outcome makes the run a failure.
    ///
    /// A conflict does, because it is a state the operator has to resolve; a
    /// mapping that could not be judged does, because a clean exit would say
    /// something the run does not know. A field divergence does, on the same
    /// footing: a declared field that is not there is a declaration that is not
    /// true, and answering whether the declarations are true is the whole
    /// purpose of reporting at all. A field that *was* written does not, for
    /// the reason an updated value does not: the run resolved it.
    #[must_use]
    pub const fn is_failure(&self) -> bool {
        matches!(
            self,
            Self::Conflict
                | Self::Contested(_)
                | Self::Refused(_)
                | Self::NotJudged(_)
                | Self::FieldsDiverged(_)
        )
    }
}

/// One mapping's line in a run's report.
pub struct Converged {
    /// The mapping's declared name.
    pub mapping: String,
    /// How it converges.
    pub mode: Mode,
    /// The safix endpoint, as `<user>.<name>`.
    pub safix: String,
    /// The database endpoint, as the entry path under the declared group.
    pub kdbx: String,
    /// What happened.
    pub outcome: Outcome,
}

/// Everything a run judged, and what it found beside it.
pub struct Report {
    /// The database the run converged against.
    pub database: String,
    /// One entry per declared mapping, in declaration order. Every declared
    /// mapping is here, whatever happened to it.
    pub converged: Vec<Converged>,
    /// Entries under the declared group that no declared mapping names,
    /// including the companions of mappings that are gone.
    ///
    /// Information rather than a finding: no mode deletes an entry, so a mapping
    /// that was removed leaves its last value behind on purpose, and only a
    /// person removes it.
    pub lingering: Vec<String>,
}

impl Report {
    /// Whether every mapping converged without a conflict, a refusal or an
    /// unjudgeable side.
    #[must_use]
    pub fn is_clean(&self) -> bool {
        !self
            .converged
            .iter()
            .any(|entry| entry.outcome.is_failure())
    }

    /// How many mappings ended in each outcome.
    #[must_use]
    pub fn tally(&self) -> Tally {
        let count = |wanted: &str| {
            self.converged
                .iter()
                .filter(|entry| entry.outcome.as_str() == wanted)
                .count()
        };
        Tally {
            unchanged: count("unchanged"),
            updated: count("updated"),
            pulled: count("pulled"),
            fields_updated: count("fields updated"),
            fields_diverged: count("fields diverged"),
            conflict: count("conflict"),
            refused: count("refused"),
            not_judged: count("not judged"),
        }
    }
}

/// The counts a run's closing line reports.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Tally {
    /// Mappings whose two sides already agreed.
    pub unchanged: usize,
    /// Mappings whose database side was written.
    pub updated: usize,
    /// Mappings whose safix side was written.
    pub pulled: usize,
    /// Mappings whose value already agreed and whose declared fields were
    /// written.
    pub fields_updated: usize,
    /// Mappings whose declared fields differ and whose mode does not write
    /// them.
    pub fields_diverged: usize,
    /// Mappings whose two sides disagree with nobody to decide.
    pub conflict: usize,
    /// Mappings refused.
    pub refused: usize,
    /// Mappings that could not be judged.
    pub not_judged: usize,
}

/// What one `sync` run did, per store target it selected.
///
/// A target the run did not select is `None`; a selected target declaring no
/// mapping is a report with none.
pub struct Runs {
    /// The keepassxc target's report.
    pub keepassxc: Option<Report>,
    /// The pass target's report.
    pub pass: Option<pass::Report>,
    /// The bitwarden target's report.
    pub bitwarden: Option<bitwarden::Report>,
    /// The 1password target's report.
    pub onepassword: Option<onepassword::Report>,
    /// One report per store target added since the first four that the run
    /// selected, in [`StoreTarget::ALL`] order.
    pub stores: Vec<target_report::Report>,
}

impl Runs {
    /// Whether every mapping of every selected target converged without a
    /// conflict, a refusal or an unjudgeable side.
    #[must_use]
    pub fn is_clean(&self) -> bool {
        self.keepassxc.as_ref().is_none_or(Report::is_clean)
            && self.pass.as_ref().is_none_or(pass::Report::is_clean)
            && self
                .bitwarden
                .as_ref()
                .is_none_or(bitwarden::Report::is_clean)
            && self
                .onepassword
                .as_ref()
                .is_none_or(onepassword::Report::is_clean)
            && self.stores.iter().all(target_report::Report::is_clean)
    }
}

/// Which mappings of every store target one run acts on.
///
/// `pub(crate)` because [`crate::audit`] selects exactly the same way, so that
/// scoping a comparison and scoping a write cannot answer "which mappings"
/// differently.
pub(crate) struct Selection<'a> {
    pub(crate) workspace: &'a Workspace,
    pub(crate) keepassxc: Option<(&'a Keepassxc, Vec<&'a SyncMapping>)>,
    pub(crate) pass: Option<(&'a Pass, Vec<&'a PassMapping>)>,
    pub(crate) bitwarden: Option<(&'a BitwardenDeclared, Vec<&'a BitwardenMapping>)>,
    pub(crate) onepassword: Option<(&'a Mirror, Vec<&'a OnePasswordMapping>)>,
    pub(crate) stores: Vec<(StoreTarget, &'a StoreDeclared, Vec<&'a StoreMapping>)>,
}

impl<'a> Selection<'a> {
    /// The declared mappings of each target `target` names, or of every store
    /// target when it names none, narrowed to `only` on the named target.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownSyncMapping`] when a named mapping is not declared, and
    /// whatever evaluating the declarations failed with. Both are raised before
    /// any store is opened.
    pub(crate) fn of(
        workspace: &'a Workspace,
        target: Option<Target>,
        only: &[String],
    ) -> Result<Self> {
        workspace.verify_rules(|| crate::signing::declarations::Selection::store(target, only))?;
        Self::collect(workspace, target, only)
    }

    fn collect(workspace: &'a Workspace, target: Option<Target>, only: &[String]) -> Result<Self> {
        let wants = |wanted: Target| target.is_none() || target == Some(wanted);
        let names = |wanted: Target| {
            if target == Some(wanted) { only } else { &[] }
        };
        Ok(Self {
            workspace,
            keepassxc: if wants(Target::Keepassxc) {
                let declared = workspace.keepassxc()?;
                Some((declared, selected(declared, names(Target::Keepassxc))?))
            } else {
                None
            },
            pass: if wants(Target::Pass) {
                let declared = workspace.pass()?;
                Some((declared, pass::selected(declared, names(Target::Pass))?))
            } else {
                None
            },
            bitwarden: if wants(Target::Bitwarden) {
                let declared = workspace.bitwarden()?;
                Some((
                    declared,
                    bitwarden::selected(declared, names(Target::Bitwarden))?,
                ))
            } else {
                None
            },
            onepassword: if wants(Target::OnePassword) {
                let declared = workspace.onepassword()?;
                Some((
                    declared,
                    onepassword::selected(declared, names(Target::OnePassword))?,
                ))
            } else {
                None
            },
            stores: StoreTarget::ALL
                .iter()
                .filter(|store| wants(Target::Store(**store)))
                .map(|store| {
                    let declared = workspace.stores()?.get(store.word()).unwrap_or(&UNDECLARED);
                    let chosen =
                        target_report::selected(*store, declared, names(Target::Store(*store)))?;
                    Ok((*store, declared, chosen))
                })
                .collect::<Result<_>>()?,
        })
    }

    // Opening a store can itself prompt for a password. Authorize every
    // possible pull before opening any store, including for two-way sync.
    fn authorize_pulls(&self, target: Option<Target>, only: &[String]) -> Result<()> {
        let mut writes = Vec::new();
        let mut approve = |flow, side: &crate::model::SafixSide| -> Result<()> {
            if matches!(flow, Flow::ToSafix | Flow::TwoWay) {
                let entry = self.workspace.resolve(&side.user, &side.name)?;
                crate::service_rotation::refuse_replacement(self.workspace, entry)?;
                writes.push(entry);
            }
            Ok(())
        };
        if let Some((_, chosen)) = &self.keepassxc {
            for m in chosen {
                approve(flow(m.mode.as_str(), "keepassxc"), &m.safix)?;
            }
        }
        if let Some((_, chosen)) = &self.pass {
            for m in chosen {
                approve(flow(m.mode.as_str(), "pass"), &m.safix)?;
            }
        }
        if let Some((_, chosen)) = &self.onepassword {
            for m in chosen {
                approve(flow(m.mode.as_str(), "1password"), &m.safix)?;
            }
        }
        if let Some((_, chosen)) = &self.bitwarden {
            for m in chosen {
                approve(flow(m.mode.as_str(), "bitwarden"), &m.safix)?;
            }
        }
        for (store, _, chosen) in &self.stores {
            for m in chosen {
                approve(flow(&m.mode, store.word()), &m.safix)?;
            }
        }
        if self.workspace.signed.is_none() {
            return Ok(());
        }
        self.workspace.review_writes(
            &crate::signing::declarations::Selection::store(target, only),
            &writes,
        )
    }
}

/// Every store a selection reaches, opened, in the order they are opened.
///
/// A target with no selected mapping is not reached at all, not even for its
/// preflight.
pub(crate) struct Opened<'p> {
    pub(crate) database: Option<Database>,
    pub(crate) store: Option<PassStore>,
    pub(crate) service: Option<Service<'p>>,
    pub(crate) vault: Option<Vault>,
    /// One slot per [`Selection::stores`] entry, in the same order; none where
    /// that target has no selected mapping.
    pub(crate) stores: Vec<Option<Box<dyn StoreEndpoint + 'p>>>,
}

impl<'p> Opened<'p> {
    /// Open every store the selection has a mapping for.
    ///
    /// # Errors
    ///
    /// [`Error::NoStoreDatabase`] and [`Error::StoreLocked`] for the database,
    /// whatever [`Database::open`], [`PassStore::new`],
    /// [`Service::preflight`] and [`Vault::preflight`] refuse with. The vault is
    /// unlocked last and locked again when its own preflight refuses.
    pub(crate) fn open(
        selection: &Selection<'_>,
        progress: &'p dyn Progress,
        password: &mut dyn DatabasePassword,
    ) -> Result<Self> {
        let database = match &selection.keepassxc {
            Some((declared, chosen)) if !chosen.is_empty() => {
                let Some(named) = declared.database.clone() else {
                    return Err(Error::NoStoreDatabase {
                        mappings: declared.mappings.len(),
                    });
                };
                // Before the password is asked for and before any side is
                // read: a run that prompted into the void would already have
                // decrypted safix's side of every mapping.
                if !enroll::terminal_present() {
                    return Err(Error::StoreLocked { database: named });
                }
                Some(Database::open(
                    std::path::PathBuf::from(&named),
                    declared,
                    password,
                )?)
            }
            _ => None,
        };
        let store = match &selection.pass {
            Some((declared, chosen)) if !chosen.is_empty() => {
                Some(PassStore::new(&declared.store, declared.mappings.len())?)
            }
            _ => None,
        };
        let service = match &selection.onepassword {
            Some((declared, chosen)) if !chosen.is_empty() => {
                let mut service = Service::new(declared, progress);
                service.preflight()?;
                Some(service)
            }
            _ => None,
        };
        // Before the vault, which is the one store a run unlocks: a store
        // here that refuses to open stops the run with nothing unlocked.
        let mut stores: Vec<Option<Box<dyn StoreEndpoint + 'p>>> = Vec::new();
        for (store, declared, chosen) in &selection.stores {
            if chosen.is_empty() {
                stores.push(None);
                continue;
            }
            match target_report::open(*store, selection.workspace, declared, progress) {
                Ok(opened) => stores.push(Some(opened)),
                Err(reason) => {
                    for opened in stores.iter_mut().flatten() {
                        opened.close();
                    }
                    return Err(reason);
                }
            }
        }
        let vault = match &selection.bitwarden {
            Some((declared, chosen)) if !chosen.is_empty() => {
                let mut vault = Vault::new(declared);
                if let Err(reason) = vault.preflight(password) {
                    vault.lock();
                    for opened in stores.iter_mut().flatten() {
                        opened.close();
                    }
                    return Err(reason);
                }
                Some(vault)
            }
            _ => None,
        };
        Ok(Self {
            database,
            store,
            service,
            vault,
            stores,
        })
    }

    /// The opened stores as endpoints, and the links of every selected
    /// mapping, each naming its store by index.
    pub(crate) fn links<'s, 'a>(
        &'s mut self,
        selection: &'a Selection<'a>,
    ) -> (Vec<&'s mut dyn Endpoint>, Vec<Link<'a>>) {
        let mut endpoints: Vec<&'s mut dyn Endpoint> = Vec::new();
        let mut links: Vec<Link<'a>> = Vec::new();

        if let (Some(database), Some((declared, chosen))) =
            (self.database.as_mut(), &selection.keepassxc)
        {
            let at = endpoints.len();
            endpoints.push(database);
            links.extend(chosen.iter().map(|mapping| Link {
                endpoint: at,
                id: &mapping.id,
                flow: flow(mapping.mode.as_str(), "keepassxc"),
                mode: mapping.mode.as_str(),
                safix: &mapping.safix,
                address: declared.entry_of(mapping),
                fields: &mapping.kdbx.fields,
            }));
        }
        if let (Some(store), Some((declared, chosen))) = (self.store.as_mut(), &selection.pass) {
            let at = endpoints.len();
            endpoints.push(store);
            links.extend(chosen.iter().map(|mapping| Link {
                endpoint: at,
                id: &mapping.id,
                flow: flow(mapping.mode.as_str(), "pass"),
                mode: mapping.mode.as_str(),
                safix: &mapping.safix,
                address: declared.entry_of(mapping),
                fields: &mapping.pass.fields,
            }));
        }
        if let (Some(service), Some((declared, chosen))) =
            (self.service.as_mut(), &selection.onepassword)
        {
            let at = endpoints.len();
            endpoints.push(service);
            links.extend(chosen.iter().map(|mapping| Link {
                endpoint: at,
                id: &mapping.id,
                flow: flow(mapping.mode.as_str(), "1password"),
                mode: mapping.mode.as_str(),
                safix: &mapping.safix,
                address: declared.item_of(mapping),
                fields: &mapping.onepassword.fields,
            }));
        }
        if let (Some(vault), Some((declared, chosen))) = (self.vault.as_mut(), &selection.bitwarden)
        {
            let at = endpoints.len();
            endpoints.push(vault);
            links.extend(chosen.iter().map(|mapping| Link {
                endpoint: at,
                id: &mapping.id,
                flow: flow(mapping.mode.as_str(), "bitwarden"),
                mode: mapping.mode.as_str(),
                safix: &mapping.safix,
                address: declared.address_of(mapping),
                fields: &mapping.bitwarden.fields,
            }));
        }
        for ((store, _, chosen), slot) in selection.stores.iter().zip(self.stores.iter_mut()) {
            let Some(opened) = slot.as_deref_mut() else {
                continue;
            };
            let at = endpoints.len();
            links.extend(chosen.iter().map(|mapping| Link {
                endpoint: at,
                id: &mapping.id,
                flow: flow(&mapping.mode, store.word()),
                mode: store.mode(&mapping.mode),
                safix: &mapping.safix,
                address: opened.address_of(mapping),
                fields: &mapping.fields,
            }));
            endpoints.push(opened);
        }
        (endpoints, links)
    }

    /// Lock the vault again when this run is what unlocked it.
    pub(crate) fn close(&mut self) {
        if let Some(vault) = self.vault.as_mut() {
            vault.lock();
        }
        for opened in self.stores.iter_mut().flatten() {
            opened.close();
        }
    }

    /// Each selected target's location and lingering entries.
    ///
    /// The location is what the opened store reports where it was opened, and
    /// the declaration's own words where it was not; the lingering entries are
    /// over every declared mapping of the target, so a narrowed run never
    /// reports a declared entry it did not select as lingering.
    pub(crate) fn survey(&self, selection: &Selection<'_>) -> Survey {
        let unclaimed = |endpoint: Option<&dyn Endpoint>, declared: Vec<String>| {
            endpoint.map_or_else(Vec::new, |endpoint| {
                converge::lingering(endpoint, &declared)
            })
        };
        let mut survey = Survey::default();
        if let Some((declared, _)) = selection.keepassxc {
            survey.keepassxc = (
                self.database.as_ref().map_or_else(
                    || declared.database.clone().unwrap_or_default(),
                    |database| database.path().display().to_string(),
                ),
                unclaimed(
                    self.database
                        .as_ref()
                        .map(|database| database as &dyn Endpoint),
                    declared
                        .mappings
                        .iter()
                        .map(|mapping| declared.entry_of(mapping))
                        .collect(),
                ),
            );
        }
        if let Some((declared, _)) = selection.pass {
            survey.pass = (
                self.store.as_ref().map_or_else(
                    || declared.store.clone(),
                    |store| store.root().display().to_string(),
                ),
                unclaimed(
                    self.store.as_ref().map(|store| store as &dyn Endpoint),
                    declared
                        .mappings
                        .iter()
                        .map(|mapping| declared.entry_of(mapping))
                        .collect(),
                ),
            );
        }
        if let Some((declared, _)) = selection.onepassword {
            survey.onepassword = (
                declared.account.clone().unwrap_or_default(),
                unclaimed(
                    self.service
                        .as_ref()
                        .map(|service| service as &dyn Endpoint),
                    declared
                        .mappings
                        .iter()
                        .map(|mapping| declared.item_of(mapping))
                        .collect(),
                ),
            );
        }
        if let Some((declared, _)) = selection.bitwarden {
            survey.bitwarden = (
                self.vault.as_ref().map_or_else(
                    || declared.server.clone().unwrap_or_default(),
                    Vault::server,
                ),
                unclaimed(
                    self.vault.as_ref().map(|vault| vault as &dyn Endpoint),
                    declared
                        .mappings
                        .iter()
                        .map(|mapping| declared.address_of(mapping))
                        .collect(),
                ),
            );
        }
        for ((_, declared, _), slot) in selection.stores.iter().zip(&self.stores) {
            survey.stores.push(slot.as_deref().map_or_else(
                || (None, Vec::new()),
                |opened| {
                    let addresses: Vec<String> = declared
                        .mappings
                        .iter()
                        .map(|mapping| opened.address_of(mapping))
                        .collect();
                    let lingering = converge::lingering(opened, &addresses)
                        .into_iter()
                        .map(|address| Lingering {
                            companion: opened.is_companion(&address),
                            address,
                        })
                        .collect();
                    (Some(opened.location()), lingering)
                },
            ));
        }
        survey
    }
}

/// Each store target's location and lingering entries, as [`Opened::survey`]
/// found them; empty for a target the selection does not reach.
#[derive(Default)]
pub(crate) struct Survey {
    pub(crate) keepassxc: (String, Vec<String>),
    pub(crate) pass: (String, Vec<String>),
    pub(crate) onepassword: (String, Vec<String>),
    pub(crate) bitwarden: (String, Vec<String>),
    /// Each [`Selection::stores`] entry's location, where it was opened, and
    /// lingering addresses, in the same order.
    pub(crate) stores: Vec<(Option<String>, Vec<Lingering>)>,
}

/// One report line per selected mapping, taking each mapping's result off the
/// run's results in order; none where the target's store was never opened,
/// which is a selection with nothing in it.
pub(crate) fn lines<M, O, T>(
    opened: bool,
    chosen: &[&M],
    next: &mut impl FnMut() -> O,
    line: impl Fn(&M, O) -> T,
) -> Vec<T> {
    if !opened {
        return Vec::new();
    }
    chosen.iter().map(|mapping| line(mapping, next())).collect()
}

/// A declared mode as the engine reads it.
///
/// Every mode the four declaration types can hold is one of the four flows, so
/// a mode this does not read is a defect in the model rather than a state of a
/// declaration.
fn flow(mode: &str, target: &str) -> Flow {
    Flow::of(mode, target)
        .unwrap_or_else(|| unreachable!("{mode} is not a mode of the {target} target"))
}

/// What a selection reads for a store target the consumer declares nothing
/// for.
static UNDECLARED: StoreDeclared = StoreDeclared {
    settings: serde_json::Value::Null,
    mappings: Vec::new(),
};

fn affected(
    entries: &[String],
    separator: char,
    side: &crate::model::SafixSide,
    fields: &crate::model::Fields,
) -> bool {
    let selected = |name: &str| {
        entries.iter().any(|entry| {
            entry
                .strip_prefix(&side.user)
                .and_then(|rest| rest.strip_prefix(separator))
                == Some(name)
        })
    };
    selected(&side.name)
        || fields.named().into_iter().any(|(_, field)| {
            matches!(field, crate::model::FieldValue::Entry { entry } if selected(entry))
        })
}

impl Selection<'_> {
    fn restrict_to(&mut self, entries: &[String]) {
        if let Some((_, chosen)) = &mut self.keepassxc {
            chosen.retain(|m| affected(entries, '/', &m.safix, &m.kdbx.fields));
        }
        if let Some((_, chosen)) = &mut self.pass {
            chosen.retain(|m| affected(entries, '/', &m.safix, &m.pass.fields));
        }
        if let Some((_, chosen)) = &mut self.bitwarden {
            chosen.retain(|m| affected(entries, '/', &m.safix, &m.bitwarden.fields));
        }
        if let Some((_, chosen)) = &mut self.onepassword {
            chosen.retain(|m| affected(entries, '/', &m.safix, &m.onepassword.fields));
        }
        for (_, _, chosen) in &mut self.stores {
            chosen.retain(|m| affected(entries, '/', &m.safix, &m.fields));
        }
    }
}

pub(crate) fn copy_names(ws: &Workspace, entries: &[String]) -> Result<Vec<String>> {
    let mut selection = Selection::of(ws, None, &[])?;
    selection.restrict_to(entries);
    let mut copies = Vec::new();
    let mut visit = |target: &str, mode: &str, id: &str| {
        if !matches!(flow(mode, target), Flow::ToSafix) {
            copies.push(format!("{target}:{id}"));
        }
    };
    if let Some((_, chosen)) = selection.keepassxc {
        for m in chosen {
            visit("keepassxc", m.mode.as_str(), &m.id);
        }
    }
    if let Some((_, chosen)) = selection.pass {
        for m in chosen {
            visit("pass", m.mode.as_str(), &m.id);
        }
    }
    if let Some((_, chosen)) = selection.bitwarden {
        for m in chosen {
            visit("bitwarden", m.mode.as_str(), &m.id);
        }
    }
    if let Some((_, chosen)) = selection.onepassword {
        for m in chosen {
            visit("1password", m.mode.as_str(), &m.id);
        }
    }
    for (store, _, chosen) in selection.stores {
        for m in chosen {
            visit(store.word(), &m.mode, &m.id);
        }
    }
    Ok(copies)
}

/// Publish rotated `user/name` entries and their field references, then reopen
/// the selected stores and verify agreement. `verify_only` skips publication.
/// No decision can import a value into safix.
///
/// # Errors
///
/// Returns the store's refusal or `SyncCopyUnconfirmed` for a conflict, an
/// inbound change, or a copy that still differs on the fresh read.
pub fn after_rotation(
    workspace: &Workspace,
    progress: &dyn Progress,
    password: &mut dyn DatabasePassword,
    entries: &[String],
    verify_only: bool,
) -> Result<()> {
    scratch::set_floor(workspace.vault_root());
    let _guard = scratch::Guard;
    let mut selection = Selection::of(workspace, None, &[])?;
    selection.restrict_to(entries);
    if let Some((_, chosen)) = &selection.onepassword {
        onepassword::admit_under_connect(chosen.iter().copied())?;
    }
    let mut visit = |check| {
        let mut opened = Opened::open(&selection, progress, password)?;
        let (mut endpoints, links) = opened.links(&selection);
        let result = converge::outbound(workspace, progress, &mut endpoints, &links, check);
        opened.close();
        result
    };
    if !verify_only {
        visit(false)?;
    }
    visit(true)
}

/// Converge every selected mapping of every store target, as one run.
///
/// # Errors
///
/// Everything [`Selection::of`] and [`Opened::open`] refuse with. Each stops
/// the whole run before the first mapping is read: a run that discovered them
/// partway through would already have said "unchanged" about mappings it never
/// looked at. Anything about one mapping is that mapping's outcome rather than
/// the run's.
pub fn run(
    workspace: &Workspace,
    progress: &dyn Progress,
    password: &mut dyn DatabasePassword,
    target: Option<Target>,
    only: &[String],
    preview: Option<&[String]>,
) -> Result<Runs> {
    scratch::set_floor(workspace.vault_root());
    let _guard = scratch::Guard;

    let selection = Selection::collect(workspace, target, only)?;
    // Here rather than where the stores are opened: `audit` opens them too, and
    // only reads.
    if let Some((_, chosen)) = &selection.onepassword {
        onepassword::admit_under_connect(chosen.iter().copied())?;
    }
    selection.authorize_pulls(target, only)?;
    let mut opened = Opened::open(&selection, progress, password)?;
    let outcomes = {
        let (mut endpoints, links) = opened.links(&selection);
        let mut outcomes = converge::converge(
            workspace,
            progress,
            &mut endpoints,
            &links,
            preview.is_some(),
        );
        if let Some(imports) = preview.filter(|imports| !imports.is_empty()) {
            for (link, outcome) in links.iter().zip(&mut outcomes) {
                if affected(imports, '.', link.safix, link.fields) {
                    *outcome = Outcome::NotJudged(Error::SyncPreviewDependsOnClan {
                        mapping: link.id.to_owned(),
                    });
                }
            }
        }
        outcomes
    };
    let runs = reports(&selection, &opened, outcomes);
    opened.close();
    Ok(runs)
}

/// Each selected target's report, from the outcomes taken in the order the links
/// were built.
fn reports(selection: &Selection<'_>, opened: &Opened<'_>, outcomes: Vec<Outcome>) -> Runs {
    let mut outcomes = outcomes.into_iter();
    let mut next = || {
        outcomes
            .next()
            .unwrap_or(Outcome::NotJudged(Error::NoValueRead))
    };

    // The links were built keepassxc, pass, 1password, bitwarden, and each
    // target's outcomes are taken off in that same order.
    let survey = opened.survey(selection);
    let keepassxc = selection
        .keepassxc
        .as_ref()
        .map(|(declared, chosen)| Report {
            converged: lines(
                opened.database.is_some(),
                chosen,
                &mut next,
                |mapping, outcome| Converged {
                    mapping: mapping.id.clone(),
                    mode: mapping.mode,
                    safix: format!("{}.{}", mapping.safix.user, mapping.safix.name),
                    kdbx: declared.entry_of(mapping),
                    outcome,
                },
            ),
            database: survey.keepassxc.0.clone(),
            lingering: survey.keepassxc.1.clone(),
        });
    let pass = selection
        .pass
        .as_ref()
        .map(|(declared, chosen)| pass::Report {
            converged: lines(
                opened.store.is_some(),
                chosen,
                &mut next,
                |mapping, outcome| pass::Converged {
                    mapping: mapping.id.clone(),
                    mode: mapping.mode,
                    safix: format!("{}.{}", mapping.safix.user, mapping.safix.name),
                    entry: declared.entry_of(mapping),
                    outcome,
                },
            ),
            store: survey.pass.0.clone(),
            lingering: survey.pass.1.clone(),
        });
    let onepassword =
        selection
            .onepassword
            .as_ref()
            .map(|(declared, chosen)| onepassword::Report {
                converged: lines(
                    opened.service.is_some(),
                    chosen,
                    &mut next,
                    |mapping, outcome| onepassword::Converged {
                        mapping: mapping.id.clone(),
                        mode: mapping.mode,
                        safix: format!("{}.{}", mapping.safix.user, mapping.safix.name),
                        item: declared.item_of(mapping),
                        outcome,
                    },
                ),
                account: declared.account.clone(),
                lingering: survey.onepassword.1.clone(),
            });
    let bitwarden = bitwarden_report(selection, opened, &survey, &mut next);
    let stores = registered(selection, opened, &survey, &mut next);

    Runs {
        keepassxc,
        pass,
        bitwarden,
        onepassword,
        stores,
    }
}

/// The bitwarden target's report, taking each mapping's outcome off `next`.
fn bitwarden_report(
    selection: &Selection<'_>,
    opened: &Opened<'_>,
    survey: &Survey,
    next: &mut impl FnMut() -> Outcome,
) -> Option<bitwarden::Report> {
    selection
        .bitwarden
        .as_ref()
        .map(|(declared, chosen)| bitwarden::Report {
            converged: lines(opened.vault.is_some(), chosen, next, |mapping, outcome| {
                bitwarden::Converged {
                    mapping: mapping.id.clone(),
                    mode: mapping.mode,
                    safix: format!("{}.{}", mapping.safix.user, mapping.safix.name),
                    address: declared.address_of(mapping),
                    outcome,
                }
            }),
            server: survey.bitwarden.0.clone(),
            lingering: survey.bitwarden.1.clone(),
        })
}

/// The report of every target registered through [`crate::target_report`],
/// taking each mapping's outcome off `next` in the same order.
fn registered(
    selection: &Selection<'_>,
    opened: &Opened<'_>,
    survey: &Survey,
    next: &mut impl FnMut() -> Outcome,
) -> Vec<target_report::Report> {
    selection
        .stores
        .iter()
        .zip(&opened.stores)
        .zip(&survey.stores)
        .map(|(((store, _, chosen), slot), (location, lingering))| {
            let address = |mapping: &StoreMapping| {
                slot.as_deref()
                    .map_or_else(String::new, |opened| opened.address_of(mapping))
            };
            target_report::Report {
                target: store.word(),
                location: location.clone(),
                converged: lines(slot.is_some(), chosen, next, |mapping, outcome| {
                    let address = address(mapping);
                    target_report::Converged {
                        mapping: mapping.id.clone(),
                        mode: store.mode(&mapping.mode),
                        safix: mapping.safix_endpoint(),
                        staged: slot.as_deref().and_then(|opened| opened.staged(&address)),
                        address,
                        outcome,
                    }
                }),
                lingering: lingering.clone(),
            }
        })
        .collect()
}

/// The mappings one run acts on, refusing before any of them is touched.
///
/// `pub(crate)` rather than private: [`crate::audit`]'s keepassxc target reuses
/// this exact selection so that scoping a comparison and scoping a write cannot
/// answer "which mappings" differently.
///
/// Deliberately not shared with [`crate::bridge::selected`], which answers the
/// same question for the clan target. Their refusals name different declared
/// lists and that one additionally refuses `MappingWrongDirection`, so one
/// generic selection would cost a per-target refusal closure and a per-target
/// mapping trait to save these lines. The duplication that [`crate::endpoint`]
/// exists to delete is the judge, not this.
pub(crate) fn selected<'a>(mirror: &'a Keepassxc, only: &[String]) -> Result<Vec<&'a SyncMapping>> {
    if only.is_empty() {
        return Ok(mirror.mappings.iter().collect());
    }
    let mut mappings = Vec::with_capacity(only.len());
    for id in only {
        let mapping = mirror.named(id).ok_or_else(|| Error::UnknownSyncMapping {
            mapping: id.clone(),
            option: "flake.safix.keepassxc.mappings",
            declared: mirror.declared(),
        })?;
        mappings.push(mapping);
    }
    Ok(mappings)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rotation_matches_field_sources_but_not_literals_or_another_owner() {
        let mapping = mirror("safix-to-keepassxc");
        let side = &mapping.mappings.first().expect("one mapping").safix;
        let fields = serde_json::from_str(
            r#"{"username":{"entry":"login"},"notes":"token","tags":[{"entry":"tag"}]}"#,
        )
        .expect("fixture fields");
        let matches = |name: &str| affected(&[name.to_owned()], '/', side, &fields);
        assert!(matches("alice/grafana-password"));
        assert!(matches("alice/login"));
        assert!(matches("alice/tag"));
        assert!(!matches("alice/token"));
        assert!(!matches("bob/login"));
    }

    fn mirror(mode: &str) -> Keepassxc {
        let document = format!(
            r#"{{
              "database": "/keys/master.kdbx",
              "group": "safix",
              "mappings": [
                {{
                  "id": "grafana",
                  "mode": "{mode}",
                  "safix": {{ "user": "alice", "name": "grafana-password" }},
                  "kdbx": {{ "path": "alice/grafana", "fields": {{}} }}
                }}
              ]
            }}"#
        );
        serde_json::from_str(&document).expect("a fixture mirror")
    }

    #[test]
    fn a_commit_subject_names_the_mapping_and_the_person_and_never_a_value() {
        assert_eq!(
            converge::commit_subject("grafana", "alice"),
            "chore(safix): sync grafana for alice"
        );
    }

    #[test]
    fn a_named_mapping_nothing_declares_is_refused_naming_what_is_declared() {
        let mirror = mirror("two-way");
        let refusal = selected(&mirror, &["grafana-typo".to_owned()]).expect_err("no such mapping");
        match refusal {
            Error::UnknownSyncMapping {
                mapping,
                option,
                declared,
            } => {
                assert_eq!(option, "flake.safix.keepassxc.mappings");
                assert_eq!(mapping, "grafana-typo");
                assert_eq!(declared, ["grafana"]);
            }
            other => unreachable!("a misspelled mapping became {other:?}"),
        }
    }

    #[test]
    fn every_declared_mode_is_a_flow_of_its_own_target() {
        for (mode, word) in [
            (Mode::SafixToKeepassxc.as_str(), "keepassxc"),
            (Mode::KeepassxcToSafix.as_str(), "keepassxc"),
            (Mode::TwoWay.as_str(), "keepassxc"),
            (Mode::Backup.as_str(), "keepassxc"),
        ] {
            assert!(Flow::of(mode, word).is_some(), "{mode}");
        }
    }

    #[test]
    fn every_outcome_has_a_word_and_only_the_ones_needing_an_operator_fail_the_run() {
        let outcomes = [
            (Outcome::Unchanged, "unchanged", false),
            (Outcome::Updated, "updated", false),
            (Outcome::Pulled, "pulled", false),
            (
                Outcome::FieldsUpdated(vec!["notes"]),
                "fields updated",
                false,
            ),
            (
                Outcome::FieldsDiverged(vec!["url"]),
                "fields diverged",
                true,
            ),
            (Outcome::Conflict, "conflict", true),
            (
                Outcome::Contested(vec!["one".to_owned(), "two".to_owned()]),
                "conflict",
                true,
            ),
            (Outcome::Refused(Error::StorePipeMissing), "refused", true),
            (
                Outcome::NotJudged(Error::StorePipeMissing),
                "not judged",
                true,
            ),
        ];
        for (outcome, word, failure) in outcomes {
            assert_eq!(outcome.as_str(), word);
            assert_eq!(outcome.is_failure(), failure, "{word} fails the run");
        }
    }
}
