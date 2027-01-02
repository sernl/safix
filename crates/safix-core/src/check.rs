//! The drift report: what the declarations say, against what the repository
//! holds.
//!
//! Five questions. The first four are the shell runtime's, in the order it asks
//! them, because the order is what the report reads as and a reader who has fixed
//! the policy expects the recipient findings under it. The fifth is newer and sits
//! last: whether a generated value was minted under the declaration that is there
//! now, and whether a value it read has been written since, answered from the
//! records `generate` and every writer leave — see [`crate::definition`] and
//! [`crate::stamps`].
//!
//! Nothing here writes, decrypts, or holds an identity: every question is
//! answered from the declarations, from the structure of the ciphertext, and from
//! plaintext records about declarations and writes, which is what lets one
//! machine judge files belonging to people whose keys it does not have.
//!
//! The structure of the ciphertext says different things per format. A SOPS
//! document's metadata names every recipient in full. A raw age file's header
//! names each SSH recipient by a four-byte tag of its key and every other
//! recipient by nothing — see [`crate::age_header`] — so a raw age file's SSH
//! recipients are compared by tag, a match is reported as a note that does not
//! establish the keys, and any other recipient leaves the roster unverifiable.
//!
//! A finding is data. The prose the command prints for each one is the shell
//! runtime's prose, and it lives in the command beside the other rendering, so
//! that a program embedding this crate gets the finding rather than the
//! paragraph.

mod codes;

pub use codes::{FindingCode, NAMESPACE as FINDING_NAMESPACE};

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;

use crate::age_audience;
use crate::age_header;
use crate::definition;
use crate::error::{Error, Result};
use crate::model::{Audiences, GovernedFiles, Holders, Placement, Placements, Recipients};
use crate::sops::document::{self, KeyState};
use crate::stamps::{self, Deadline};
use crate::workspace::{self, Workspace};

/// How the value a finding asks for is minted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Mint {
    /// The user whose custody the command names: the owner, for an entry their
    /// generator mints and another person was granted.
    pub carrier: String,
    /// The secret's name.
    pub name: String,
    /// Whether a generator mints it, which decides between `generate` and
    /// `set`.
    pub generated: bool,
}

/// The public output an encrypted value is a copy of.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicCopy {
    /// The output's name.
    pub name: String,
    /// The file its value is read from.
    pub plaintext: String,
}

/// One disagreement between the declarations and the repository.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Finding {
    /// Verification failed before any file could be used.
    SignatureInvalid {
        /// The affected path or signing policy and the remedy.
        reason: String,
    },
    /// No committed `.sops.yaml`, so no creation rule covers any file.
    PolicyMissing,

    /// The committed `.sops.yaml` is not the one the declarations imply.
    PolicyDiffers,

    /// A file named through `extraGovernedFiles` that no rule's directory
    /// covers, so nothing declares who should be able to open it.
    UngovernableExtra {
        /// The repository-relative path.
        file: String,
    },

    /// A raw age file whose roster the header cannot establish: it carries a
    /// stanza that names no recipient, or its audience declares a recipient
    /// whose stanza would name none — X25519, plugin, `scrypt`.
    RecipientRosterUnverifiable {
        /// The repository-relative path of the native age file.
        file: String,
    },

    /// A raw age file's SSH stanzas disagree, by tag, with the SSH recipients
    /// its audience declares.
    ///
    /// A disagreement in a 32-bit tag is a disagreement in the key: the tag is
    /// a function of the key, so a stanza whose tag no declared key has was
    /// written for some other key. The converse does not hold, which is why an
    /// agreement is [`Finding::RecipientRosterTagMatched`] rather than silence.
    RecipientTagDrift {
        /// The repository-relative path of the raw age file.
        file: String,
        /// Declared SSH recipients with fewer stanzas carrying their tag than
        /// the audience declares keys with it.
        missing: Vec<String>,
        /// Stanzas whose tag no declared SSH recipient of the audience has:
        /// the full declared key when exactly one declared key anywhere has
        /// that type and tag, and `<type> <tag>` otherwise.
        extra: Vec<String>,
        /// Stanzas beyond the number of distinct declared keys carrying their
        /// type and tag: the audience's own key when it declares exactly one
        /// with that type and tag, and `<type> <tag>` otherwise.
        duplicate: Vec<String>,
        /// Whose custody the extra keys recovered by tag are.
        narrowed: Holders,
        /// What mints a new value for each name the file holds.
        mints: Vec<Mint>,
    },

    /// A raw age file whose every stanza is an SSH stanza matching, by tag, the
    /// SSH recipients its audience declares, one for one.
    ///
    /// A note rather than a pass, and one of the three findings that do not
    /// fail the run (see [`Finding::fails`]). A tag is thirty-two bits, so anybody able
    /// to write the file can mint keys until one collides with a declared
    /// key's tag and substitute that stanza; the match says the file is
    /// consistent with the declaration and not that it is wrapped to it.
    RecipientRosterTagMatched {
        /// The repository-relative path of the raw age file.
        file: String,
        /// How many stanzas matched.
        matched: usize,
    },

    /// A raw age file whose audience record names its current bytes and an
    /// audience other than the one declared now.
    ///
    /// The one case in which a raw age file's non-SSH recipients are known to
    /// disagree with the declarations: `fix` recorded who it wrapped these
    /// exact bytes to, and that audience is no longer the declared one.
    AgeAudienceChanged {
        /// The repository-relative path of the raw age file.
        file: String,
        /// The path of the audience record.
        record: String,
    },

    /// A governed file's stanzas disagree with the audience declared for it.
    RecipientDrift {
        /// The repository-relative path.
        file: String,
        /// Can open it and is not in its audience.
        extra: Vec<String>,
        /// Is in its audience and cannot open it.
        missing: Vec<String>,
        /// Whose custody the extra keys are: declared subjects the audience no
        /// longer names, and keys answering to no declared subject at all.
        ///
        /// A key on a file that is no longer in its audience is what every
        /// narrowing looks like from here — a grant dropped, a member removed
        /// from a group, a machine changed hands, an escrow consent withdrawn, an
        /// organization's custody shrunk — and the declarations record only the
        /// audience that is, never the audience that was. So the narrowing is
        /// read off the ciphertext, and naming its holders is what lets the
        /// report say a re-wrap is not a revocation of them.
        ///
        /// Which half a narrowing lands in follows from whose key it is. A
        /// withdrawn consent leaves the organization's own custody key behind, so
        /// the organization is named; a shrunk custody leaves a key its
        /// declaration no longer holds, so it is orphaned and the organization is
        /// named by the file, whose directory the audience is named for.
        narrowed: Holders,
        /// What mints a new value for each name the file holds, which is the only
        /// thing that revokes.
        mints: Vec<Mint>,
    },

    /// A shared name has a copy outside the file its audience reads, and every
    /// reader of the copy is still in the audience.
    SharedStrayMigration {
        /// The catalogue entry's name.
        name: String,
        /// The file the audience reads.
        audience_file: String,
        /// The file holding the copy.
        stray_file: String,
        /// The key the copy sits under.
        key: String,
        /// What mints the value the audience is to share.
        mint: Mint,
    },

    /// A shared name has a copy someone outside the audience can open.
    SharedStrayRevocation {
        /// The catalogue entry's name.
        name: String,
        /// The file the audience reads.
        audience_file: String,
        /// The file holding the copy.
        stray_file: String,
        /// The key the copy sits under.
        key: String,
        /// Declared users who can open the copy and are no longer carriers.
        named: Vec<String>,
        /// Keys that can open it and answer to no declared user.
        orphaned: Vec<String>,
        /// What mints the value for the audience that remains.
        mint: Mint,
    },

    /// A declared name whose file holds no value for it.
    ValuelessName {
        /// The user who declares it.
        user: String,
        /// The secret's name.
        name: String,
        /// The file that would hold the value.
        file: String,
        /// Whether a generator mints it.
        generated: bool,
    },

    /// A public output whose plaintext file holds nothing.
    ///
    /// Apart from [`Finding::ValuelessName`] because the question is asked of a
    /// different file and has a different answer. A public output has no
    /// ciphertext, no key and no creation rule — that is what `secret = false`
    /// means — so the sops document its placement still names holds nothing for
    /// it and never will. Only the plaintext file named by
    /// [`crate::model::Placement::public`] can say whether it has been minted.
    ///
    /// It is never typed, so there is no `set` remedy to offer: a public output
    /// exists only as something a generator writes, and that generator is
    /// declared on another entry, which is the one the remedy has to name.
    ValuelessPublic {
        /// The user who declares it.
        user: String,
        /// The output's name.
        name: String,
        /// The repository-relative path of the plaintext value.
        file: String,
        /// The entry the generator writing it is declared on.
        generator: String,
    },

    /// A value in a governed file that no declaration claims.
    UnclaimedValue {
        /// The repository-relative path.
        file: String,
        /// The key the value sits under, empty when the file is the value.
        key: String,
        /// The public output it is an encrypted copy of, which nothing reads.
        output: Option<PublicCopy>,
    },

    /// An encrypted file under a storage root that no placement names.
    ///
    /// What a grant, custody or carrier change leaves behind when it moves an
    /// entry to the file of its new audience and nothing else is placed in the
    /// old one, and what a hand edit or a merge leaves too. The file is no
    /// longer governed, so `fix` does not re-wrap it, and it stays encrypted to
    /// whoever it was encrypted to when it was written: every one of them can
    /// still open the value it holds, out of the working tree and out of every
    /// commit that carries it.
    StrandedValue {
        /// The path, relative to the vault root when `in_vault` and to the
        /// declaration root otherwise.
        file: String,
        /// Whether the path is under the vault repository rather than the
        /// declaration repository.
        in_vault: bool,
        /// What the file holds a value under: the declared entry each of its
        /// keys answers to, or the key as it sits in the file where none does;
        /// for a whole-document file, its name. Sorted and distinct.
        entries: Vec<String>,
        /// Who can open the file and is outside the current audience of at
        /// least one thing it holds: declared subjects, and keys answering to no
        /// declared subject — a removed user's among them. A recipient the
        /// file's metadata does not name, such as a raw age stanza with no tag,
        /// is listed as an orphan, because nothing shows it is in an audience.
        beyond: Holders,
        /// What mints a fresh value for each declared entry the file holds an
        /// old value of, which is the only thing that takes it from the readers
        /// above.
        mints: Vec<Mint>,
    },

    /// A storage root `check` walks for stranded files that is, or sits
    /// under, a symbolic link or a `.git` directory, so it was not walked.
    ///
    /// Following a link would read wherever it points, outside the
    /// repository, and a root laid out that way is itself out of the
    /// ordinary, so it is named rather than walked or passed over.
    StorageRootUnwalkable {
        /// The configured root, or the directory a placement names a file
        /// in, relative to the vault root when `in_vault` and to the
        /// declaration root otherwise.
        root: String,
        /// The first component of it, as a path from the same base, that is a
        /// symbolic link or is named `.git`.
        at: String,
        /// Whether the root is under the vault repository.
        in_vault: bool,
    },

    /// A generated file no placement names: a public output, a definition
    /// record, a `.stamps` record or an `.audience` record under its root,
    /// left behind by a declaration that was removed or renamed.
    ///
    /// It holds no secret — public outputs are plaintext by declaration and
    /// records carry digests and dates — so it exposes nothing a reader did
    /// not have; it is reported because nothing governs it and `safix prune`
    /// is what removes it.
    GeneratedOrphan {
        /// The path, relative to the vault root when `in_vault` and to the
        /// declaration root otherwise.
        file: String,
        /// Whether the path is under the vault repository.
        in_vault: bool,
    },

    /// A generated value whose recorded definition is not the one the
    /// declarations carry now.
    ///
    /// Carries no value and no derivative of one: the record it is read from is a
    /// digest of the declaration, and the value itself is never opened to answer
    /// this question.
    DefinitionDrift {
        /// The user who holds the entry.
        user: String,
        /// The entry's name.
        name: String,
        /// The entry the generator that minted it is declared on.
        generator: String,
        /// The repository-relative path of the record.
        record: String,
    },

    /// A generated value one of whose dependencies was written after it.
    ///
    /// Answered from the stamp records alone, so it carries no value and no
    /// derivative of one. The remedy re-runs the dependent's generator, never
    /// the dependency's: a dependency set by hand has no generator, and one
    /// that has would discard the value the operator just wrote.
    DerivedValueStale {
        /// The user who holds the generator's entry.
        user: String,
        /// The entry the generator is declared on.
        generator: String,
        /// The dependency written after the generator last ran.
        dependency: String,
        /// The repository-relative path of the dependency's stamp record.
        record: String,
    },
    /// A removed reader may still know this entry.
    Exposed {
        /// The holder who can replace it.
        user: String,
        /// The exposed entry.
        name: String,
        /// The replacement or retirement command.
        remedy: String,
    },
    /// A warning, not a reason to rotate yet.
    RotationUpcoming {
        /// Person holding the value.
        user: String,
        /// Entry approaching a deadline.
        name: String,
        /// Time until that deadline.
        remaining_seconds: u64,
        /// Calendar date when the issuer set this deadline.
        expires: Option<String>,
    },
    /// A value the issuer no longer accepts.
    Expired {
        /// Person holding the value.
        user: String,
        /// Entry needing replacement.
        name: String,
        /// First day the entry cannot be used.
        expires: String,
    },

    /// A service change is pending and clients may be unable to authenticate.
    RotationPending {
        /// The person who can resume the change.
        user: String,
        /// The entry being changed.
        name: String,
    },

    /// An entry whose rotation deadline has passed.
    ///
    /// Carries no value and no derivative of one: the two numbers it is
    /// computed from are the declared interval and the plaintext stamp record,
    /// and the value itself is never opened to answer this question — which is
    /// what lets one machine report the overdue values of people whose files it
    /// cannot decrypt.
    RotationDue {
        /// The user who holds the entry.
        user: String,
        /// The entry's name.
        name: String,
        /// The `flake.safix.rotation` policy that set the deadline.
        policy: String,
        /// How long ago the deadline passed, in seconds.
        overdue_seconds: u64,
        /// Whether a generator can re-mint it, which decides the remedy.
        generator: bool,
    },

    /// A vault is declared, but its own `.gitignore` does not cover the
    /// scratch creation rules file — the second, independent
    /// guarantee beside the scratch registry's own sweep-on-every-exit-path
    /// guarantee, catching a scratch file that happens to still exist at the
    /// moment `git add`/`git commit` runs.
    VaultGitignoreMissing,

    /// The checked-out submodule differs from the declaration commit.
    VaultCommitDiffers {
        /// The vault's repository-relative path.
        file: String,
    },

    /// A vault is declared, and this readable-layout path — a ciphertext
    /// document, a public output, or a definition record — still sits at
    /// the declaration root rather than at its opaque vault destination.
    ///
    /// `fix` moves it: decrypting it under the operator's own identity and
    /// re-encrypting it into the vault, or copying it directly when it is
    /// already plaintext, then removing the readable-layout source.
    VaultRelocationPending {
        /// The declaration-root, repository-relative path still pending.
        file: String,
    },

    /// A declared name with no value that its declaration does not require.
    ///
    /// Reported rather than silent, because an optional value nobody set is
    /// still a statement about the profile; it does not fail the run.
    ValuelessOptional {
        /// The user whose copy has no value.
        user: String,
        /// The placement name.
        name: String,
        /// The file that would hold the value.
        file: String,
        /// The profile the declaration belongs to.
        profile: String,
        /// Whether a `default` covers the missing value. The default itself is
        /// never part of the finding.
        defaulted: bool,
    },

    /// An entry safix holds no value for that a delivery reads from a mapped
    /// store.
    ///
    /// Reported in place of the missing value, whether or not the entry is
    /// required, because `run`, `env` and `get` may still deliver it. No store
    /// is asked here, so it does not say that one holds it.
    RestsOnFallback {
        /// The user whose copy has no value.
        user: String,
        /// The placement name.
        name: String,
        /// The file that would hold the value.
        file: String,
        /// The stores asked, in order, each with the mapping it is read
        /// through.
        fallback: Vec<crate::model::Fallback>,
    },

    /// A presence group of a profile whose members are not present the way
    /// its mode asks.
    PresenceUnsatisfied {
        /// The profile.
        profile: String,
        /// The group's name.
        group: String,
        /// `at_least_one` or `exactly_one`.
        mode: &'static str,
        /// Every member, as declared.
        members: Vec<String>,
        /// The members that are present.
        present: Vec<String>,
    },

    /// A tool safix delegates to was found on `PATH` rather than pinned.
    ///
    /// Raised only under a declaration file, where no flake pins the tools;
    /// it does not fail the run.
    ToolResolvedFromPath {
        /// The tool.
        tool: &'static str,
        /// The variable that would pin it.
        variable: &'static str,
    },

    /// A declared recovery key no entry names, so it opens nothing.
    ///
    /// A note: declaring a key before naming it is an order somebody may
    /// choose, and one left behind exposes nothing.
    RecoveryKeyUnused {
        /// The key's name.
        key: String,
        /// Where it says the private half is kept.
        note: String,
    },

    /// A file whose audience names recovery keys its recipients do not hold
    /// yet, so `fix` widens it to them.
    ///
    /// A note beside the [`Finding::RecipientDrift`] that fails the run and
    /// names the recipients as strings.
    RecoveryKeyPending {
        /// The repository-relative path.
        file: String,
        /// The recovery keys that cannot open it yet.
        keys: Vec<String>,
        /// What the file holds that they will open.
        entries: Vec<String>,
    },

    /// An entry whose recovery keys changed, with a value still in the file of
    /// the audience it had before.
    ///
    /// Naming a key, or dropping one, moves the entry to another file, and
    /// nothing moves the value. A note, because an entry with no value in its
    /// new file and a value nothing claims in the old one each fail the run
    /// already; this one says what the two are together and how to finish.
    RecoveryAudienceChanged {
        /// The user whose declaration holds the entry.
        user: String,
        /// The entry's name.
        name: String,
        /// The file its audience reads now.
        file: String,
        /// The file still holding a value of it.
        old_file: String,
        /// The key the value sits under in the old file; empty for a
        /// whole-document file.
        old_key: String,
        /// The recovery keys that open the new file and not the old one.
        added: Vec<String>,
        /// The recovery keys that open the old file and not the new one.
        removed: Vec<String>,
        /// Whether the new file holds a value already, so only the old one is
        /// left to remove.
        written: bool,
        /// Whether other entries are placed in the old file, so the value is
        /// removed from it rather than the file with it.
        old_file_in_use: bool,
        /// What mints a new value.
        mint: Mint,
    },

    /// A machine is declared pending: granted, built for and not yet
    /// encrypted to, because its recipient is not declared.
    MachinePending {
        /// The machine.
        machine: String,
        /// Every file whose audience names it, in path order.
        files: Vec<String>,
    },

    /// A machine's dedicated early identity cannot open this entry.
    InitrdIdentityMissing {
        /// Machine installing the entry.
        machine: String,
        /// Installed entry name.
        name: String,
        /// Subject missing from its audience.
        identity: String,
    },

    /// An entry declared `stored = false`, which `run` asks for each time.
    ///
    /// Said so that nobody looks for its value; it does not fail the run.
    AskedEachRun {
        /// The profile the declaration belongs to.
        profile: String,
        /// The entry.
        name: String,
        /// The variable a run delivers it as.
        variable: String,
    },
}

impl Finding {
    /// Whether this finding fails the run.
    ///
    /// Every finding does except the notes: [`Finding::RecipientRosterTagMatched`],
    /// which qualifies a run that found no drift rather than reporting any,
    /// [`Finding::ValuelessOptional`], [`Finding::RestsOnFallback`],
    /// [`Finding::ToolResolvedFromPath`], [`Finding::AskedEachRun`] and the
    /// three about recovery keys.
    #[must_use]
    pub const fn fails(&self) -> bool {
        !matches!(
            self,
            Self::RecipientRosterTagMatched { .. }
                | Self::ValuelessOptional { .. }
                | Self::RestsOnFallback { .. }
                | Self::ToolResolvedFromPath { .. }
                | Self::RecoveryKeyUnused { .. }
                | Self::RecoveryKeyPending { .. }
                | Self::RecoveryAudienceChanged { .. }
                | Self::AskedEachRun { .. }
                | Self::RotationUpcoming { .. }
        )
    }
}

/// Every disagreement, in report order, for every user or for one.
///
/// The unclaimed-value half is never narrowed by user: a key no declaration
/// claims belongs to nobody by definition, so there is no custody to filter it
/// by.
///
/// # Errors
///
/// Any refusal from evaluating the nix half, or [`Error::RecipientsUnreadable`]
/// when a governed file's stanzas cannot be read.
pub fn run(workspace: &Workspace, only: Option<&str>) -> Result<Vec<Finding>> {
    run_with_history(workspace, only, None)
}

/// Like [`run`], with an optional account of unsigned exposure history.
///
/// # Errors
/// Reports the same errors as [`run`] and failures reading Git history.
pub fn run_with_history(
    workspace: &Workspace,
    only: Option<&str>,
    progress: Option<&dyn crate::Progress>,
) -> Result<Vec<Finding>> {
    crate::merge::check_pointer(workspace)?;
    if let Some(session) = &workspace.signed {
        session.check_rules(workspace)?;
        crate::signing::plans::check(workspace, session)?;
    }
    let mut findings = Vec::new();
    let mut documents = Documents::default();

    policy(workspace, &mut findings)?;
    pending(workspace, &mut findings)?;
    initrd_identities(workspace, &mut findings)?;
    let fences = fenced(
        workspace,
        workspace.governed_files()?,
        workspace.placements()?,
    )?;
    if !fences.is_empty() {
        findings.extend(fences);
        vault_gitignore(workspace, &mut findings)?;
        tools(workspace, &mut findings);
        return Ok(findings);
    }
    recipients(workspace, &mut documents, &mut findings)?;
    let strays = shared(workspace, &mut documents, &mut findings)?;
    values(workspace, &mut documents, &strays, only, &mut findings)?;
    stranded(workspace, &mut findings)?;
    recovery(workspace, &mut documents, only, &mut findings)?;
    orphaned(workspace, &mut findings)?;
    entry_records(workspace, only, &mut findings, progress)?;
    vault_gitignore(workspace, &mut findings)?;
    vault_relocation(workspace, &mut findings)?;
    presence(workspace, &mut documents, &mut findings)?;
    tools(workspace, &mut findings);
    asked_each_run(workspace, &mut findings)?;

    Ok(findings)
}

/// Every machine declared pending, and the files that wait for it.
///
/// A pending machine has an empty row among the recipients this run reads
/// anyway, so a fleet in which every subject holds a key costs no further
/// evaluation here.
fn pending(workspace: &Workspace, findings: &mut Vec<Finding>) -> Result<()> {
    if !workspace.recipients()?.0.values().any(Vec::is_empty) {
        return Ok(());
    }
    let audiences = workspace.audiences()?;
    for (machine, _) in workspace
        .subjects()?
        .machines
        .iter()
        .filter(|(_, subject)| subject.pending)
    {
        findings.push(Finding::MachinePending {
            machine: machine.clone(),
            files: audiences
                .0
                .iter()
                .filter(|(_, audience)| audience.pending.contains(machine))
                .map(|(file, _)| file.clone())
                .collect(),
        });
    }
    Ok(())
}

fn initrd_identities(workspace: &Workspace, findings: &mut Vec<Finding>) -> Result<()> {
    for (machine, host) in &workspace.subjects()?.machines {
        let Some(identity) = &host.initrd_identity else {
            continue;
        };
        let audiences = workspace.audiences()?;
        for entry in workspace.machine_install(machine, None)?.secrets {
            if entry.needed_for == crate::install::Phase::Initrd
                && !entry.sops_file.to_str().and_then(|file| audiences.0.get(file))
                    .is_some_and(|audience| audience.audience.contains(identity))
            {
                findings.push(Finding::InitrdIdentityMissing {
                    machine: machine.clone(),
                    name: entry.name,
                    identity: identity.clone(),
                });
            }
        }
    }
    Ok(())
}

/// The entries of every reported profile that nothing stores.
fn asked_each_run(workspace: &Workspace, findings: &mut Vec<Finding>) -> Result<()> {
    for (profile, entries) in &workspace.contract()?.profiles {
        if !in_scope(workspace, profile) {
            continue;
        }
        findings.extend(
            entries
                .iter()
                .filter(|(_, entry)| !entry.stored)
                .map(|(name, entry)| Finding::AskedEachRun {
                    profile: profile.clone(),
                    name: name.clone(),
                    variable: entry.variable.clone(),
                }),
        );
    }
    Ok(())
}

/// The tools a declaration-file run reads from `PATH` because nothing pinned
/// them. A flake's wrapper pins both, so this is silent everywhere else.
fn tools(workspace: &Workspace, findings: &mut Vec<Finding>) {
    if !workspace.resolved_without_nix() {
        return;
    }
    for (tool, variable) in [("sops", "SAFIX_SOPS"), ("age", "SAFIX_AGE")] {
        if std::env::var_os(variable).is_none() {
            findings.push(Finding::ToolResolvedFromPath { tool, variable });
        }
    }
}

/// What the contract says of one placement: its profile, whether it is
/// required, and whether a default covers it.
fn promised<'c>(
    contract: &'c crate::model::Contract,
    placement: &str,
) -> Option<(&'c str, &'c crate::model::ContractEntry)> {
    contract.profiles.iter().find_map(|(profile, entries)| {
        entries
            .values()
            .find(|entry| entry.placement.as_deref() == Some(placement))
            .map(|entry| (profile.as_str(), entry))
    })
}

/// Whether a profile is reported: every profile, or the selected one when the
/// selection was explicit.
fn in_scope(workspace: &Workspace, profile: &str) -> bool {
    !workspace.profile_selected() || workspace.profile() == profile
}

/// Every presence group, judged per profile.
///
/// A member is present when any of its holders' copies holds a value, or when
/// a default covers it. One a run asks for each time, and one a delivery reads
/// from a mapped store, can satisfy a group that nothing else does: the
/// delivery that asks is what can judge it.
fn presence(
    workspace: &Workspace,
    documents: &mut Documents,
    findings: &mut Vec<Finding>,
) -> Result<()> {
    let contract = workspace.contract()?;
    let placements = workspace.placements()?;
    for (profile, entries) in &contract.profiles {
        if !in_scope(workspace, profile) {
            continue;
        }
        let mut groups: BTreeMap<(&str, &'static str), Vec<&str>> = BTreeMap::new();
        for (entry, promise) in entries {
            for group in &promise.presence.at_least_one {
                groups
                    .entry((group, "at_least_one"))
                    .or_default()
                    .push(entry);
            }
            for group in &promise.presence.exactly_one {
                groups
                    .entry((group, "exactly_one"))
                    .or_default()
                    .push(entry);
            }
        }
        for ((group, mode), members) in groups {
            let mut present = Vec::new();
            let mut open = false;
            for member in &members {
                let Some(promise) = entries.get(*member) else {
                    continue;
                };
                open |= !promise.stored;
                let mut has = promise.default.is_some();
                if let Some(name) = &promise.placement {
                    for holder in &promise.holders {
                        let Some(placement) =
                            placements.held_by(holder).and_then(|held| held.get(name))
                        else {
                            continue;
                        };
                        if documents.has_value(workspace, &placement.file, &placement.key)? {
                            has = true;
                        } else {
                            open |= !placement.fallback.is_empty();
                        }
                    }
                }
                if has {
                    present.push((*member).to_owned());
                }
            }
            let satisfied = if mode == "exactly_one" {
                present.len() == 1 || (present.is_empty() && open)
            } else {
                !present.is_empty() || open
            };
            if !satisfied {
                findings.push(Finding::PresenceUnsatisfied {
                    profile: profile.clone(),
                    group: group.to_owned(),
                    mode,
                    members: members.iter().map(|member| (*member).to_owned()).collect(),
                    present,
                });
            }
        }
    }
    Ok(())
}

/// The vault's `.gitignore` covers the scratch creation rules file.
///
/// A no-op when no vault is declared: `vault_root` equals `root` then, and
/// nothing here is ever created for a `.gitignore` to have to cover.
fn vault_gitignore(workspace: &Workspace, findings: &mut Vec<Finding>) -> Result<()> {
    if workspace.vault_root() == workspace.root() {
        return Ok(());
    }
    if !workspace.vault_gitignore_covers_rules()? {
        findings.push(Finding::VaultGitignoreMissing);
    }
    if let Some(file) = workspace.changed_gitlink()? {
        findings.push(Finding::VaultCommitDiffers { file });
    }
    Ok(())
}

/// Every readable-layout path a vault migration has not yet moved.
///
/// A no-op when no vault is declared, for the reason [`vault_gitignore`]
/// gives: every placement's `logical_*` field is `null` then,
/// so [`crate::relocation`]'s enumerations find nothing to group.
///
/// One finding per distinct readable path — a ciphertext document, a public
/// output, a definition record, a stamp record, or a raw age audience record
/// — still present at the declaration root, deduplicated because a shared
/// secret's readable file is
/// one path named by every carrier's placement.
fn vault_relocation(workspace: &Workspace, findings: &mut Vec<Finding>) -> Result<()> {
    if workspace.vault_root() == workspace.root() {
        return Ok(());
    }
    let placements = workspace.placements()?;
    let mut pending = BTreeSet::new();
    for document in crate::relocation::secret_documents(placements) {
        if workspace.absolute(&document.logical_file)?.exists() {
            pending.insert(document.logical_file);
        }
    }
    for leaf in crate::relocation::public_leaves(placements)
        .into_iter()
        .chain(crate::relocation::record_leaves(placements))
        .chain(crate::relocation::stamp_leaves(placements))
        .chain(crate::relocation::audience_leaves(placements))
    {
        if workspace.absolute(&leaf.logical)?.exists() {
            pending.insert(leaf.logical);
        }
    }
    findings.extend(
        pending
            .into_iter()
            .map(|file| Finding::VaultRelocationPending { file }),
    );
    Ok(())
}

/// The committed `.sops.yaml` against the one the declarations imply.
///
/// The sops CLI reads this file off disk rather than out of an evaluation, so
/// it is an artifact that has to be regenerated and committed and can therefore
/// be stale in a way nothing else here can.
fn policy(workspace: &Workspace, findings: &mut Vec<Finding>) -> Result<()> {
    let generated = workspace.policy_text()?;
    let path = workspace.absolute(".sops.yaml")?;
    let committed = match std::fs::read(&path) {
        Ok(bytes) => bytes,
        Err(cause) if cause.kind() == std::io::ErrorKind::NotFound => {
            findings.push(Finding::PolicyMissing);
            return Ok(());
        }
        Err(cause) => {
            return Err(Error::FileUnreadable {
                path: path.display().to_string(),
                cause,
            });
        }
    };
    if committed != generated.as_bytes() {
        findings.push(Finding::PolicyDiffers);
    }
    Ok(())
}

/// Each governed file's actual recipients against the audience declared for it.
///
/// The two halves of the governed set are judged differently because they are
/// different claims. A required file has an audience of its own, and drift is
/// its stanzas disagreeing with it. A file named through `extraGovernedFiles`
/// has no audience — no declaration places a secret in it — so what holds it is
/// the rule whose directory covers it, which is also what `fix` will re-wrap it
/// to.
///
/// The two formats disclose different things, and each is judged by what it
/// discloses. A SOPS document names every recipient, so its drift is exact. A
/// raw age header names each SSH recipient by a four-byte tag of its key and
/// every other recipient by nothing, so [`raw_age`] compares tags and says no
/// more than a tag can.
fn recipients(
    workspace: &Workspace,
    documents: &mut Documents,
    findings: &mut Vec<Finding>,
) -> Result<()> {
    let audiences = workspace.audiences()?;
    let holders = workspace.recipients()?;
    let placements = workspace.placements()?;
    for file in &workspace.governed_files()?.managed {
        if crate::ciphertext::Format::from_path(Path::new(file))? == crate::ciphertext::Format::Age
        {
            raw_age(workspace, audiences, holders, placements, file, findings)?;
            continue;
        }
        let Some(text) = documents.text(workspace, file)? else {
            continue;
        };

        let held_to = audiences
            .for_file(file)
            .or_else(|| audiences.covering_dir(&parent_of(file)));
        let Some(declared) = held_to.map(|audience| &audience.recipients) else {
            findings.push(Finding::UngovernableExtra { file: file.clone() });
            continue;
        };

        let actual =
            document::recipients_of(text).map_err(|cause| Error::RecipientsUnreadable {
                file: file.clone(),
                cause: Box::new(cause),
            })?;
        let drift = document::drift(&actual, declared);
        let pending = recovery_keys_among(workspace, held_to, &drift.missing)?;
        if !pending.is_empty() {
            findings.push(Finding::RecoveryKeyPending {
                file: file.clone(),
                keys: pending,
                entries: mints_in(placements, file)
                    .into_iter()
                    .map(|mint| mint.name)
                    .collect(),
            });
        }
        if !drift.is_empty() {
            findings.push(Finding::RecipientDrift {
                file: file.clone(),
                narrowed: holders.holders_of(&drift.extra),
                mints: mints_in(placements, file),
                extra: drift.extra,
                missing: drift.missing,
            });
        }
    }
    Ok(())
}

/// The declared recovery keys of one audience whose recipient is among `missing`.
fn recovery_keys_among(
    workspace: &Workspace,
    audience: Option<&crate::model::Audience>,
    missing: &[String],
) -> Result<Vec<String>> {
    let declared = &workspace.governed_files()?.recovery_keys;
    let holders = workspace.recipients()?;
    Ok(audience
        .into_iter()
        .flat_map(|audience| &audience.audience)
        .filter(|name| declared.contains_key(*name))
        .filter(|name| {
            holders
                .0
                .get(*name)
                .is_some_and(|held| held.iter().any(|key| missing.contains(key)))
        })
        .cloned()
        .collect())
}

/// One raw age file's header, and its audience record, against the audience
/// declared for it.
///
/// Nothing for a file that does not exist, as for a SOPS document. The header
/// is read up to its MAC line and never decrypted; one that cannot be read
/// refuses naming the file, as an unreadable SOPS document does. See
/// [`judge_age`] for the comparison and [`audience_changed`] for the record.
fn raw_age(
    workspace: &Workspace,
    audiences: &Audiences,
    holders: &Recipients,
    placements: &Placements,
    file: &str,
    findings: &mut Vec<Finding>,
) -> Result<()> {
    let path = workspace.vault_absolute(file)?;
    let bytes = match std::fs::read(&path) {
        Ok(bytes) => bytes,
        Err(cause) if cause.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(cause) => {
            return Err(Error::FileUnreadable {
                path: path.display().to_string(),
                cause,
            });
        }
    };
    let held_to = audiences
        .for_file(file)
        .or_else(|| audiences.covering_dir(&parent_of(file)));
    let Some(audience) = held_to else {
        findings.push(Finding::UngovernableExtra {
            file: file.to_owned(),
        });
        return Ok(());
    };
    let stanzas = age_header::stanzas(&bytes).map_err(|cause| Error::RecipientsUnreadable {
        file: file.to_owned(),
        cause: Box::new(cause),
    })?;

    let mut judged = judge_age(
        file,
        &stanzas,
        &tagged(&audience.recipients),
        &tagged(holders.0.values().flatten()),
        holders,
        || mints_in(placements, file),
    );

    if let Some(record) = age_audience::record_for(placements, file) {
        let text = crate::records::Sidecar::Audience.read(workspace, record)?;
        let declared = age_audience::audience_digest(&audience.recipients);
        if workspace.signed.is_some()
            && text
                .as_deref()
                .and_then(age_audience::recorded)
                .is_some_and(|(readers, digest)| {
                    readers == declared && digest == age_audience::ciphertext_digest(&bytes)
                })
        {
            judged
                .retain(|finding| !matches!(finding, Finding::RecipientRosterUnverifiable { .. }));
        }
        judged.extend(audience_changed(
            file,
            record,
            text.as_deref(),
            &bytes,
            &declared,
        ));
    }
    findings.extend(judged);
    Ok(())
}

/// One declared recipient and its SSH tag, when it is an SSH recipient whose
/// key decodes.
#[derive(Debug, Clone)]
struct Tagged {
    key: String,
    tag: Option<(String, String)>,
}

fn tagged<'a>(keys: impl IntoIterator<Item = &'a String>) -> Vec<Tagged> {
    keys.into_iter()
        .map(|key| Tagged {
            key: key.clone(),
            tag: age_header::ssh_tag(key),
        })
        .collect()
}

/// A raw age file's stanzas against its declared audience, by SSH tag.
///
/// Expected multiplicity is keyed by `(type, tag)` and counts distinct declared
/// keys, so two declared keys whose tags collide expect two stanzas rather
/// than reading as a duplicate. A stanza whose `(type, tag)` the audience does
/// not declare is extra; stanzas beyond the expected count are duplicates; a
/// declared key whose `(type, tag)` has fewer stanzas than expected is missing.
///
/// An extra stanza is named as the full declared key when exactly one
/// declared key anywhere has its `(type, tag)` — the recovery agenix's
/// `--check` makes — and as `<type> <tag>` otherwise, because a tag two keys
/// share attributes to neither. A duplicate is named as the audience's own key
/// when the audience declares exactly one with its `(type, tag)`.
///
/// Independently of drift, a non-SSH stanza or a declared recipient with no
/// tag leaves the roster unverifiable; only a file with neither, and no drift,
/// is a tag match.
fn judge_age(
    file: &str,
    stanzas: &[age_header::Stanza],
    declared: &[Tagged],
    everywhere: &[Tagged],
    holders: &Recipients,
    mints: impl FnOnce() -> Vec<Mint>,
) -> Vec<Finding> {
    let mut unverifiable = declared.iter().any(|recipient| recipient.tag.is_none());
    let expected = by_tag(declared);
    let known = by_tag(everywhere);
    let mut actual: BTreeMap<(&str, &str), usize> = BTreeMap::new();
    let mut matched: usize = 0;
    for stanza in stanzas {
        if !stanza.is_ssh() {
            unverifiable = true;
            continue;
        }
        let count = actual
            .entry((
                stanza.kind.as_str(),
                stanza.first_argument.as_deref().unwrap_or(""),
            ))
            .or_default();
        *count = count.saturating_add(1);
        matched = matched.saturating_add(1);
    }

    let attributed = |key: &(&str, &str)| match known.get(key).map(BTreeSet::len) {
        Some(1) => known
            .get(key)
            .and_then(|keys| keys.first())
            .map(|&only| only.to_owned()),
        _ => None,
    };
    let named =
        |key: &(&str, &str)| attributed(key).unwrap_or_else(|| format!("{} {}", key.0, key.1));

    let mut missing = Vec::new();
    for (key, keys) in &expected {
        if actual.get(key).copied().unwrap_or(0) < keys.len() {
            missing.extend(keys.iter().map(|&declared| declared.to_owned()));
        }
    }
    let mut extra = Vec::new();
    let mut recovered = Vec::new();
    let mut duplicate = Vec::new();
    for (key, &count) in &actual {
        match expected.get(key) {
            None => {
                for _ in 0..count {
                    if let Some(holder) = attributed(key) {
                        recovered.push(holder);
                    }
                    extra.push(named(key));
                }
            }
            Some(keys) => {
                // The audience declares this tag, so its own key names the
                // surplus when it declares exactly one with it.
                let declared = match (keys.len(), keys.first()) {
                    (1, Some(&only)) => only.to_owned(),
                    _ => named(key),
                };
                for _ in keys.len()..count {
                    duplicate.push(declared.clone());
                }
            }
        }
    }

    let mut findings = Vec::new();
    let drifted = !(missing.is_empty() && extra.is_empty() && duplicate.is_empty());
    if drifted {
        recovered.dedup();
        findings.push(Finding::RecipientTagDrift {
            file: file.to_owned(),
            missing,
            extra,
            duplicate,
            narrowed: holders.holders_of(&recovered),
            mints: mints(),
        });
    }
    if unverifiable {
        findings.push(Finding::RecipientRosterUnverifiable {
            file: file.to_owned(),
        });
    } else if !drifted {
        findings.push(Finding::RecipientRosterTagMatched {
            file: file.to_owned(),
            matched,
        });
    }
    findings
}

/// The distinct keys carrying each `(type, tag)`, over the recipients that
/// have one.
fn by_tag(recipients: &[Tagged]) -> BTreeMap<(&str, &str), BTreeSet<&str>> {
    let mut keys: BTreeMap<(&str, &str), BTreeSet<&str>> = BTreeMap::new();
    for recipient in recipients {
        if let Some((kind, tag)) = &recipient.tag {
            keys.entry((kind.as_str(), tag.as_str()))
                .or_default()
                .insert(recipient.key.as_str());
        }
    }
    keys
}

/// What a raw age file's audience record says about the file as it is now.
///
/// The caller has already checked the format. Only a record naming these
/// exact bytes and another audience is a finding.
fn audience_changed(
    file: &str,
    record: &str,
    text: Option<&str>,
    bytes: &[u8],
    declared: &str,
) -> Option<Finding> {
    let (audience, ciphertext) = age_audience::recorded(text?)?;
    if ciphertext != age_audience::ciphertext_digest(bytes) || audience == declared {
        return None;
    }
    Some(Finding::AgeAudienceChanged {
        file: file.to_owned(),
        record: record.to_owned(),
    })
}

/// What mints a new value for each name one file holds, in name order.
///
/// One per name rather than one per placement: a shared name is one value in one
/// file, and any of its carriers mints it, so a second command naming a second
/// carrier would be the same value minted twice.
fn mints_in(placements: &Placements, file: &str) -> Vec<Mint> {
    let mut mints: BTreeMap<&str, Mint> = BTreeMap::new();
    for user in placements.users() {
        for (name, placement) in placements.held_by(user).into_iter().flatten() {
            if placement.file != file || placement.public.is_some() {
                continue;
            }
            mints.entry(name).or_insert_with(|| Mint {
                carrier: placements.minted_by(user, name).unwrap_or(user).to_owned(),
                name: name.clone(),
                generated: placement.generator.is_some(),
            });
        }
    }
    mints.into_values().collect()
}

/// A shared entry is one value, so a copy of its key anywhere but the file its
/// audience picks is a second value the audience does not hold.
///
/// Which of the two kinds it is comes off the copy's own stanzas rather than
/// out of any record of what the audience used to be. A copy a non-member can
/// open is a revocation: that reader has held the data key, so re-wrapping does
/// not unread what they read, and only a new value revokes. A copy every one of
/// whose readers is still in the audience is a migration.
///
/// Returns the `(file, key)` pairs reported, because a stray copy of a shared
/// name is an unclaimed value too and reporting it twice under two remedies —
/// one of which is "delete it", the other "declare it" — would invite the wrong
/// one.
fn shared(
    workspace: &Workspace,
    documents: &mut Documents,
    findings: &mut Vec<Finding>,
) -> Result<BTreeSet<(String, String)>> {
    let placements = workspace.placements()?;
    let audiences = workspace.audiences()?;
    let recipients = workspace.recipients()?;
    let managed = &workspace.governed_files()?.managed;

    let mut shared_entries: BTreeMap<String, Mint> = BTreeMap::new();
    let mut shared_files: BTreeMap<String, &Placement> = BTreeMap::new();
    for user in placements.users() {
        for (name, placement) in placements.held_by(user).into_iter().flatten() {
            if !placement.shared || shared_entries.contains_key(name) {
                continue;
            }
            shared_entries.insert(
                name.clone(),
                Mint {
                    carrier: placements.minted_by(user, name).unwrap_or(user).to_owned(),
                    name: name.clone(),
                    generated: placement.generator.is_some(),
                },
            );
            shared_files.insert(name.clone(), placement);
        }
    }

    let mut strays = BTreeSet::new();
    for (name, mint) in &shared_entries {
        let Some(placement) = shared_files.get(name) else {
            continue;
        };
        if placement.key.is_empty() {
            continue;
        }
        let audience_file = &placement.file;
        let readable_key = placement.logical_key.as_ref().unwrap_or(&placement.key);
        let declared = audiences
            .for_file(audience_file)
            .map_or(&[] as &[String], |audience| audience.recipients.as_slice());

        for file in managed {
            if file == audience_file
                || crate::ciphertext::Format::from_path(Path::new(file))?
                    == crate::ciphertext::Format::Age
            {
                continue;
            }
            let key = audiences
                .for_file(file)
                .and_then(|audience| audience.shared_keys.get(readable_key))
                .unwrap_or(&placement.key);
            if !documents.has_value(workspace, file, key)? {
                continue;
            }
            strays.insert((file.clone(), key.clone()));

            let Some(text) = documents.text(workspace, file)? else {
                continue;
            };
            let actual =
                document::recipients_of(text).map_err(|cause| Error::RecipientsUnreadable {
                    file: file.clone(),
                    cause: Box::new(cause),
                })?;
            let extra = document::drift(&actual, declared).extra;

            if extra.is_empty() {
                findings.push(Finding::SharedStrayMigration {
                    name: name.clone(),
                    audience_file: audience_file.clone(),
                    stray_file: workspace.display_document(file),
                    key: key.clone(),
                    mint: mint.clone(),
                });
                continue;
            }

            let Holders { named, orphaned } = recipients.holders_of(&extra);
            findings.push(Finding::SharedStrayRevocation {
                name: name.clone(),
                audience_file: audience_file.clone(),
                stray_file: workspace.display_document(file),
                key: key.clone(),
                named,
                orphaned,
                mint: mint.clone(),
            });
        }
    }
    Ok(strays)
}

/// Names the declarations make that hold no value, and values in a file the
/// declarations do place secrets in that no name claims.
///
/// The two are opposite directions of the same question and are reported apart
/// because their remedies differ: a valueless name is minted or typed, an
/// unclaimed value is declared or deleted.
///
/// A public output is asked of its own file rather than of the document its
/// placement names. The placement of an output declared `secret = false` still
/// carries a `file` and a `key`, because every placement does, but they
/// describe a document that is never written — see [`crate::model::Placement`]
/// — so asking whether that document holds a value answers "no" for every
/// public output in the tree, generated or not. The file that can answer is
/// [`crate::model::Placement::public`], which the resolver computes for exactly
/// these entries and which is already the vault-relative path in vault mode.
///
/// The unclaimed half walks the required files rather than the managed ones.
/// Every key in a file named through `extraGovernedFiles` is unclaimed by
/// construction — that is what naming it there means — so reporting those would
/// be a finding no declaration can ever resolve.
fn values(
    workspace: &Workspace,
    documents: &mut Documents,
    strays: &BTreeSet<(String, String)>,
    only: Option<&str>,
    findings: &mut Vec<Finding>,
) -> Result<()> {
    let placements = workspace.placements()?;
    let contract = workspace.contract()?;

    for user in placements.users() {
        if only.is_some_and(|wanted| wanted != user) {
            continue;
        }
        for (name, placement) in placements.held_by(user).into_iter().flatten() {
            let promise = promised(contract, name);
            if promise.is_some_and(|(profile, _)| !in_scope(workspace, profile)) {
                continue;
            }
            // An entry another person's generator mints is that person's to
            // fill, so it is reported once, naming them.
            let minter = placements.minted_by(user, name).unwrap_or(user);
            if minter != user && only.is_none() {
                continue;
            }
            if let Some(public) = placement.public.as_deref() {
                findings.extend(public_finding(workspace, placements, minter, name, public)?);
                continue;
            }
            if documents.has_value(workspace, &placement.file, &placement.key)? {
                continue;
            }
            if !placement.fallback.is_empty() {
                findings.push(Finding::RestsOnFallback {
                    user: user.to_owned(),
                    name: name.clone(),
                    file: placement.file.clone(),
                    fallback: placement.fallback.clone(),
                });
                continue;
            }
            if let Some((profile, entry)) = promise
                && (!entry.required
                    || !entry.presence.at_least_one.is_empty()
                    || !entry.presence.exactly_one.is_empty())
            {
                findings.push(Finding::ValuelessOptional {
                    user: user.to_owned(),
                    name: name.clone(),
                    file: placement.file.clone(),
                    profile: profile.to_owned(),
                    defaulted: entry.default.is_some(),
                });
                continue;
            }
            findings.push(Finding::ValuelessName {
                user: minter.to_owned(),
                name: name.clone(),
                file: placement.file.clone(),
                generated: placement.generator.is_some(),
            });
        }
    }

    unclaimed(workspace, documents, strays, findings)
}

/// The unclaimed half of [`values`].
///
/// A public output's placement names a document and a key and claims neither,
/// because its value is read from its plaintext file alone.
fn unclaimed(
    workspace: &Workspace,
    documents: &mut Documents,
    strays: &BTreeSet<(String, String)>,
    findings: &mut Vec<Finding>,
) -> Result<()> {
    let mut claimed: BTreeSet<(&str, &str)> = BTreeSet::new();
    let mut public: BTreeMap<(&str, &str), PublicCopy> = BTreeMap::new();
    for (name, placement) in workspace.placements()?.0.values().flatten() {
        let place = (placement.file.as_str(), placement.key.as_str());
        if let Some(plaintext) = &placement.public {
            public.insert(
                place,
                PublicCopy {
                    name: name.clone(),
                    plaintext: plaintext.clone(),
                },
            );
        } else {
            claimed.insert(place);
        }
    }

    for file in &workspace.governed_files()?.required {
        if claimed.contains(&(file.as_str(), "")) {
            continue;
        }
        if let Some(copy) = public.get(&(file.as_str(), "")) {
            if documents.has_value(workspace, file, "")? {
                findings.push(Finding::UnclaimedValue {
                    file: workspace.display_document(file),
                    key: String::new(),
                    output: Some(copy.clone()),
                });
            }
            continue;
        }
        for key in documents.keys(workspace, file)?.keys() {
            if claimed.contains(&(file.as_str(), key.as_str())) {
                continue;
            }
            if strays.contains(&(file.clone(), key.clone())) {
                continue;
            }
            findings.push(Finding::UnclaimedValue {
                file: workspace.display_document(file),
                key: key.clone(),
                output: public.get(&(file.as_str(), key.as_str())).cloned(),
            });
        }
    }
    Ok(())
}

/// Every path [`workspace::storage_paths`] names that is or sits under a
/// symbolic link or a `.git` directory: one finding per first offending
/// component, in the order met, directories before files.
///
/// The walk is [`workspace::unwalkable`] over the paths
/// [`Workspace::refuse_unwalkable_storage`] refuses on; here its answer is
/// reported rather than refused.
/// [`run`] asks this before any other read under a storage root and reads
/// nothing under one when it answers anything, so no link is followed out of
/// the repository and no entry under a fenced root is reported as merely
/// absent: the finding stands for everything below it, and fails the run.
fn fenced(
    workspace: &Workspace,
    governed: &GovernedFiles,
    placements: &Placements,
) -> Result<Vec<Finding>> {
    let in_vault = workspace.vault_root() != workspace.root();
    let mut seen = BTreeSet::new();
    let mut found = Vec::new();
    for (root, vault) in workspace::storage_paths(in_vault, governed, placements) {
        let base = if vault {
            workspace.vault_root()
        } else {
            workspace.root()
        };
        if let Some(blocked) = workspace::unwalkable(base, &root)?
            && seen.insert((vault, blocked.at.clone()))
        {
            found.push(Finding::StorageRootUnwalkable {
                root,
                at: blocked.at,
                in_vault: vault,
            });
        }
    }
    Ok(found)
}

/// Every encrypted file under a storage root that no placement names.
///
/// The governed set is computed from the audiences the declarations imply now,
/// so a file a changed audience left behind is in none of its lists, and
/// neither [`recipients`] nor [`values`] ever reads it. This walks the trees a
/// placement can name a ciphertext document in instead — the encrypted root,
/// and with a vault declared the declaration-root tree a migration empties —
/// and reports what is there that nothing names.
///
/// Never narrowed by user, for the reason the unclaimed half of [`values`]
/// is not: a file nothing names has no custody to filter it by.
fn stranded(workspace: &Workspace, findings: &mut Vec<Finding>) -> Result<()> {
    let judge = Strays::new(
        workspace.placements()?,
        workspace.audiences()?,
        workspace.recipients()?,
    );
    findings.extend(judge.findings(workspace, workspace.governed_files()?)?);
    Ok(())
}

/// Declared recovery keys nothing names, and entries whose recovery keys
/// changed while a value stayed behind in the file they left.
///
/// An old file is recognised by its path, which names the audience it was
/// written for: the same audience as the entry's now apart from recovery keys,
/// under the same file name, holding a value no placement claims. With a vault
/// declared a path names nothing, so only [`Finding::StrandedValue`] and
/// [`Finding::ValuelessName`] speak there.
fn recovery(
    workspace: &Workspace,
    documents: &mut Documents,
    only: Option<&str>,
    findings: &mut Vec<Finding>,
) -> Result<()> {
    let governed = workspace.governed_files()?;
    let declared = &governed.recovery_keys;
    if declared.is_empty() {
        return Ok(());
    }
    let placements = workspace.placements()?;
    let audiences = workspace.audiences()?;
    let placed: Vec<Held<'_>> = Strays::new(placements, audiences, workspace.recipients()?)
        .placed()
        .collect();
    for (key, note) in declared {
        if !placed
            .iter()
            .any(|held| held.placement.recoverable_by.contains(key))
        {
            findings.push(Finding::RecoveryKeyUnused {
                key: key.clone(),
                note: note.clone(),
            });
        }
    }
    if workspace.vault_root() != workspace.root() {
        return Ok(());
    }
    let claimed: BTreeSet<(&str, &str)> = placed
        .iter()
        .map(|held| (held.placement.file.as_str(), held.placement.key.as_str()))
        .collect();
    let in_use: BTreeSet<&str> = claimed.iter().map(|(file, _)| *file).collect();
    let files = ciphertext_files(workspace.vault_root(), &governed.encrypted_root)?;
    let mut judged: BTreeSet<(&str, &str)> = BTreeSet::new();
    for held in &placed {
        let placement = held.placement;
        let (file, key) = (placement.file.as_str(), placement.key.as_str());
        if only.is_some_and(|wanted| wanted != held.user)
            || placement.owner != held.user
            || !judged.insert((file, key))
        {
            continue;
        }
        let Some(audience) = audiences.for_file(file) else {
            continue;
        };
        for old_file in &files {
            let Some(old) = audience_of_path(&governed.encrypted_root, old_file) else {
                continue;
            };
            if old_file == file
                || Path::new(old_file).file_name() != Path::new(file).file_name()
                || claimed.contains(&(old_file.as_str(), key))
            {
                continue;
            }
            let (removed, before): (Vec<&str>, Vec<&str>) = old
                .into_iter()
                .partition(|name| declared.contains_key(*name));
            let now: Vec<&str> = audience
                .audience
                .iter()
                .map(String::as_str)
                .filter(|name| !declared.contains_key(*name))
                .collect();
            if before != now || !documents.has_value(workspace, old_file, key)? {
                continue;
            }
            let added = placement
                .recoverable_by
                .iter()
                .filter(|name| !removed.contains(&name.as_str()))
                .cloned()
                .collect();
            let removed = removed
                .into_iter()
                .filter(|name| !placement.recoverable_by.iter().any(|kept| kept == name))
                .map(str::to_owned)
                .collect();
            findings.push(Finding::RecoveryAudienceChanged {
                user: held.user.to_owned(),
                name: held.name.to_owned(),
                file: file.to_owned(),
                old_file: old_file.clone(),
                old_key: key.to_owned(),
                added,
                removed,
                written: documents.has_value(workspace, file, key)?,
                old_file_in_use: in_use.contains(old_file.as_str()),
                mint: Mint {
                    carrier: placements
                        .minted_by(held.user, held.name)
                        .unwrap_or(held.user)
                        .to_owned(),
                    name: held.name.to_owned(),
                    generated: placement.generator.is_some(),
                },
            });
        }
    }
    Ok(())
}

/// The audience a readable path names: `<root>/users/<one>/…` or
/// `<root>/shared/<a>,<b>/…`, one directory deep.
fn audience_of_path<'p>(root: &str, file: &'p str) -> Option<Vec<&'p str>> {
    let (audience, _) = file
        .strip_prefix(root)?
        .strip_prefix('/')?
        .rsplit_once('/')?;
    if let Some(one) = audience.strip_prefix("users/") {
        (!one.contains('/')).then(|| vec![one])
    } else {
        let names = audience.strip_prefix("shared/")?;
        (!names.contains('/')).then(|| names.split(',').collect())
    }
}

/// Every generated file no placement names, reported one finding each.
fn orphaned(workspace: &Workspace, findings: &mut Vec<Finding>) -> Result<()> {
    let in_vault = workspace.vault_root() != workspace.root();
    findings.extend(
        orphaned_files(workspace)?
            .into_iter()
            .map(|file| Finding::GeneratedOrphan { file, in_vault }),
    );
    Ok(())
}

/// Every file under the public-output root and the generator-records root
/// that no placement names, in path order.
///
/// A placement names its public output, its definition record, its stamps
/// record and its audience record; anything else under those two roots was
/// written for a declaration that no longer exists. Paths are relative to
/// the root the placements' own paths are, the vault root with a vault
/// declared. A root that does not exist holds nothing.
///
/// # Errors
///
/// [`Error::FileUnreadable`] when a directory under a root cannot be listed.
pub fn orphaned_files(workspace: &Workspace) -> Result<Vec<String>> {
    let governed = workspace.governed_files()?;
    let placements = workspace.placements()?;
    let mut named: BTreeSet<String> = BTreeSet::new();
    for user in placements.users() {
        for placement in placements
            .held_by(user)
            .into_iter()
            .flatten()
            .map(|(_, p)| p)
        {
            named.insert(definition::record_path(placement));
            if crate::service_rotation::declared(placement) {
                named.insert(crate::service_rotation::path(placement));
            }
            named.insert(placement.stamp_record.clone());
            named.extend(placement.public.iter().cloned());
            named.extend(placement.audience_record.iter().cloned());
        }
    }
    let mut found = Vec::new();
    for root in [&governed.public_root, &governed.records_root] {
        // The walk that refuses a symbolic link or a `.git` component, so a
        // root that leaves the repository is refused rather than followed.
        workspace.vault_absolute(root)?;
        for file in files_under(workspace.vault_root(), root)? {
            if !named.contains(&file) {
                found.push(file);
            }
        }
    }
    found.sort();
    found.dedup();
    Ok(found)
}

/// Every regular file under `root`, relative to `base`, a `.git` directory
/// and symbolic links left out; [`fenced`] has already refused a root that
/// is or sits under one.
pub(crate) fn files_under(base: &Path, root: &str) -> Result<Vec<String>> {
    let unreadable = |path: &Path, cause| Error::FileUnreadable {
        path: path.display().to_string(),
        cause,
    };
    let mut found = Vec::new();
    let mut open = vec![root.to_owned()];
    while let Some(dir) = open.pop() {
        let path = base.join(&dir);
        let listing = match std::fs::read_dir(&path) {
            Ok(listing) => listing,
            Err(cause) if cause.kind() == std::io::ErrorKind::NotFound => continue,
            Err(cause) => return Err(unreadable(&path, cause)),
        };
        for item in listing {
            let item = item.map_err(|cause| unreadable(&path, cause))?;
            let kind = item.file_type().map_err(|cause| unreadable(&path, cause))?;
            let Some(name) = item.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            if kind.is_dir() && name != ".git" {
                open.push(format!("{dir}/{name}"));
            } else if kind.is_file() {
                found.push(format!("{dir}/{name}"));
            }
        }
    }
    Ok(found)
}

/// What [`stranded`] judges a file against: the placements, the audience of
/// each file they name, and every declared subject's keys.
struct Strays<'a> {
    placements: &'a Placements,
    audiences: &'a Audiences,
    holders: &'a Recipients,
    everywhere: Vec<Tagged>,
}

/// One placement an encrypted file holds an old value of, and who holds it.
struct Held<'a> {
    user: &'a str,
    name: &'a str,
    placement: &'a crate::model::Placement,
}

impl<'a> Strays<'a> {
    fn new(placements: &'a Placements, audiences: &'a Audiences, holders: &'a Recipients) -> Self {
        Self {
            placements,
            audiences,
            holders,
            everywhere: tagged(holders.0.values().flatten()),
        }
    }

    /// One finding per file nothing names, in path order: the encrypted root
    /// first, then the readable root a vault migration has not emptied.
    ///
    /// Under the encrypted root a file is named when a placement's `file` or
    /// the governed set names it; the governed set is what carries a file
    /// named through `extraGovernedFiles`, which no placement names and which
    /// is governed by being named there. Under the readable root a file is
    /// named when a placement's readable twin names it, and that file is
    /// [`Finding::VaultRelocationPending`]'s rather than this one's.
    ///
    /// [`run`] does not come here when either root is fenced.
    fn findings(&self, workspace: &Workspace, governed: &GovernedFiles) -> Result<Vec<Finding>> {
        let in_vault = workspace.vault_root() != workspace.root();
        let named: BTreeSet<&str> = self
            .placed()
            .map(|held| held.placement.file.as_str())
            .chain(governed.managed.iter().map(String::as_str))
            .collect();
        let mut found = Vec::new();
        let inspect = |file: String, readable: bool| -> Result<Finding> {
            if workspace.signed.is_some() {
                return Ok(Finding::SignatureInvalid {
                    reason: format!(
                        "Unexpected unsigned ciphertext {file}. Review it and restore the declaration or remove the file."
                    ),
                });
            }
            let path = if readable {
                workspace.absolute(&file)?
            } else {
                workspace.vault_absolute(&file)?
            };
            self.judge(file, &read_bytes(&path)?, in_vault && !readable, readable)
        };
        for file in ciphertext_files(workspace.vault_root(), &governed.encrypted_root)? {
            if !named.contains(file.as_str()) {
                found.push(inspect(file, false)?);
            }
        }
        if let Some(readable) = governed.readable_root.as_deref() {
            let twins: BTreeSet<&str> = self
                .placed()
                .filter_map(|held| held.placement.logical_file.as_deref())
                .collect();
            for file in ciphertext_files(workspace.root(), readable)? {
                if !twins.contains(file.as_str()) {
                    found.push(inspect(file, true)?);
                }
            }
        }
        Ok(found)
    }

    /// Every placement of an encrypted value, public outputs left out: a
    /// public output's `file` names a document that is never written.
    fn placed(&self) -> impl Iterator<Item = Held<'a>> {
        let placements = self.placements;
        placements.users().flat_map(move |user| {
            placements
                .held_by(user)
                .into_iter()
                .flatten()
                .filter(|(_, placement)| placement.public.is_none())
                .map(move |(name, placement)| Held {
                    user,
                    name,
                    placement,
                })
        })
    }

    /// One file nothing names, judged.
    ///
    /// What it holds is read off its structure and never decrypted. A file
    /// whose name is a declared whole-document entry's holds that entry. A
    /// YAML file otherwise holds one entry per key with a value in it: the
    /// declared entry whose key it is — its readable key, under the readable
    /// root — or the key itself where no declared entry's key it is. Any
    /// other file holds the entry its name is, declared or not.
    ///
    /// A reader is beyond the audience unless the current audience of every
    /// declared entry the file holds names it, and anything the file holds
    /// that no declaration answers to has no audience at all. Where one name
    /// is two entries — a private entry two people each declare — both
    /// audiences have to name the reader. Both rules can list a reader who
    /// never held the value, and neither can omit one who did.
    fn judge(&self, file: String, bytes: &[u8], in_vault: bool, readable: bool) -> Result<Finding> {
        let path = Path::new(&file);
        let format = crate::ciphertext::Format::from_path(path)?;
        let readers = self.readers(&file, bytes, format)?;
        let stem = path
            .file_stem()
            .and_then(|stem| stem.to_str())
            .unwrap_or_default();

        let whole: Vec<Held<'a>> = self
            .placed()
            .filter(|held| held.placement.key.is_empty() && held.name == stem)
            .collect();
        let mut entries = BTreeSet::new();
        let mut matched = Vec::new();
        let mut unanswered = false;
        if format == crate::ciphertext::Format::Yaml && whole.is_empty() {
            let keys = std::str::from_utf8(bytes)
                .ok()
                .map(document::keys_of)
                .transpose()
                .map_err(|cause| Error::RecipientsUnreadable {
                    file: file.clone(),
                    cause: Box::new(cause),
                })?
                .unwrap_or_default();
            for (key, _) in keys.into_iter().filter(|(_, state)| !state.empty) {
                let answering: Vec<Held<'a>> = self
                    .placed()
                    .filter(|held| {
                        let placed = if readable {
                            held.placement.logical_key.as_deref()
                        } else {
                            Some(held.placement.key.as_str())
                        };
                        !held.placement.key.is_empty() && placed == Some(key.as_str())
                    })
                    .collect();
                if let Some(first) = answering.first() {
                    entries.insert(first.name.to_owned());
                    matched.extend(answering);
                } else {
                    entries.insert(key);
                    unanswered = true;
                }
            }
        } else {
            entries.insert(stem.to_owned());
            unanswered = whole.is_empty();
            matched = whole;
        }

        let mut within: Option<BTreeSet<&str>> = unanswered.then(BTreeSet::new);
        let mut mints: BTreeMap<(&str, &str), Mint> = BTreeMap::new();
        for held in &matched {
            let audience: BTreeSet<&str> = self
                .audiences
                .for_file(&held.placement.file)
                .map(|audience| audience.recipients.iter().map(String::as_str).collect())
                .unwrap_or_default();
            within = Some(match within {
                None => audience,
                Some(so_far) => so_far.intersection(&audience).copied().collect(),
            });
            mints
                .entry((held.placement.file.as_str(), held.placement.key.as_str()))
                .or_insert_with(|| Mint {
                    carrier: self
                        .placements
                        .minted_by(held.user, held.name)
                        .unwrap_or(held.user)
                        .to_owned(),
                    name: held.name.to_owned(),
                    generated: held.placement.generator.is_some(),
                });
        }
        let within = within.unwrap_or_default();
        let beyond: Vec<String> = readers
            .into_iter()
            .filter(|reader| !within.contains(reader.as_str()))
            .collect();
        let mut mints: Vec<Mint> = mints.into_values().collect();
        mints.sort_by(|a, b| (&a.name, &a.carrier).cmp(&(&b.name, &b.carrier)));

        Ok(Finding::StrandedValue {
            file,
            in_vault,
            entries: entries.into_iter().collect(),
            beyond: self.holders.holders_of(&beyond),
            mints,
        })
    }

    /// Everyone the file's own metadata says can open it, sorted and distinct.
    ///
    /// A SOPS document names each recipient in full. A raw age header names an
    /// SSH recipient by its tag, which is read back to the one declared key
    /// carrying it, as [`judge_age`] reads an extra stanza, or left as
    /// `<type> <tag>` when no single declared key carries it; any other stanza
    /// names nobody and is listed by its type. Bytes that are not text carry
    /// no SOPS metadata at all, which [`document::NO_METADATA`] says.
    fn readers(
        &self,
        file: &str,
        bytes: &[u8],
        format: crate::ciphertext::Format,
    ) -> Result<Vec<String>> {
        let unreadable = |cause: Error| Error::RecipientsUnreadable {
            file: file.to_owned(),
            cause: Box::new(cause),
        };
        if format == crate::ciphertext::Format::Age {
            let known = by_tag(&self.everywhere);
            let readers: BTreeSet<String> = age_header::stanzas(bytes)
                .map_err(unreadable)?
                .iter()
                .map(|stanza| {
                    if !stanza.is_ssh() {
                        return format!("<{} stanza names no recipient>", stanza.kind);
                    }
                    let tag = (
                        stanza.kind.as_str(),
                        stanza.first_argument.as_deref().unwrap_or(""),
                    );
                    match known.get(&tag) {
                        Some(keys) if keys.len() == 1 => {
                            keys.first().map_or_else(String::new, |&key| key.to_owned())
                        }
                        _ => format!("{} {}", tag.0, tag.1),
                    }
                })
                .collect();
            return Ok(readers.into_iter().collect());
        }
        match std::str::from_utf8(bytes) {
            Ok(text) => document::recipients_of(text).map_err(unreadable),
            Err(_) => Ok(vec![document::NO_METADATA.to_owned()]),
        }
    }
}

/// Every file under `root` whose name is a ciphertext format's, as
/// `root/...` paths relative to `base`, in path order.
///
/// A name no format claims is not one a placement can carry, so a note or a
/// `.gitkeep` beside the ciphertext is left alone. Symbolic links are not
/// followed and `.git` is not entered: neither is a file a writer placed.
fn ciphertext_files(base: &Path, root: &str) -> Result<Vec<String>> {
    let unreadable = |path: &Path, cause| Error::FileUnreadable {
        path: path.display().to_string(),
        cause,
    };
    let mut found = Vec::new();
    let mut open = vec![root.to_owned()];
    while let Some(dir) = open.pop() {
        let path = base.join(&dir);
        let listing = match std::fs::read_dir(&path) {
            Ok(listing) => listing,
            Err(cause) if cause.kind() == std::io::ErrorKind::NotFound => continue,
            Err(cause) => return Err(unreadable(&path, cause)),
        };
        for item in listing {
            let item = item.map_err(|cause| unreadable(&path, cause))?;
            let kind = item.file_type().map_err(|cause| unreadable(&path, cause))?;
            let Some(name) = item.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            if kind.is_dir() && name != ".git" {
                open.push(format!("{dir}/{name}"));
            } else if kind.is_file()
                && crate::ciphertext::Format::from_path(Path::new(&name)).is_ok()
            {
                found.push(format!("{dir}/{name}"));
            }
        }
    }
    found.sort();
    Ok(found)
}

fn read_bytes(path: &Path) -> Result<Vec<u8>> {
    std::fs::read(path).map_err(|cause| Error::FileUnreadable {
        path: path.display().to_string(),
        cause,
    })
}

/// What one public output's own file says, and who to name when it says
/// nothing.
///
/// Nothing when the file holds bytes: a minted public output is converged, and
/// the fact that no ciphertext anywhere holds it is what being public means
/// rather than a disagreement to report.
///
/// The remedy names the entry the generator is declared on rather than the
/// output, because that is the entry the run is of: one run of one generator
/// writes every one of its outputs, and naming each output separately would
/// read as several runs to make.
///
/// The producer is looked up rather than assumed, and the output's own name is
/// the fallback, so that a tree whose resolver said "public" and whose
/// placements name no producer still prints a command `generate` accepts.
fn public_finding(
    workspace: &Workspace,
    placements: &Placements,
    user: &str,
    name: &str,
    public: &str,
) -> Result<Option<Finding>> {
    if crate::public::holds_a_value(&workspace.vault_absolute(public)?) {
        return Ok(None);
    }
    Ok(Some(Finding::ValuelessPublic {
        user: user.to_owned(),
        name: name.to_owned(),
        file: public.to_owned(),
        generator: placements
            .producer_of(user, name)
            .map_or_else(|| name.to_owned(), |(entry, _)| entry.to_owned()),
    }))
}

/// The three questions asked of one entry at a time: whether a generated
/// value's recorded definition is the declared one, whether a value it read
/// has been written since it ran, and whether an opted-in value has outlived
/// its rotation policy.
///
/// Last, because none is about a file's contents or its recipients: the four
/// questions before this one read the tree the operator is converging, and
/// these read what past runs recorded about a declaration and about a
/// write. An operator who has just fixed the policy expects the recipient
/// findings under it, and one who has just edited a generator expects this at
/// the end.
///
/// One walk rather than three. The deadline, the definition and the inputs'
/// dates are facts about one entry, read out of records in one tree, and a
/// second walk over the same placements would be a second order for the report
/// to be read in. For each entry the order is its deadline, its definition,
/// then — on the entry a generator is declared on — its inputs' dates.
///
/// # Definition drift
///
/// A missing record predates drift checking. A v1 digest predates the
/// network grant and cannot be compared to v2. Refuse other formats.
///
/// One finding per record rather than per carrier. A shared entry is one value
/// under one record, and reporting it once per person who holds it would be three
/// findings with one remedy between them.
///
/// # Derived values older than their inputs
///
/// Asked of each entry a generator is declared on, by [`stale`]. A value
/// written by `set`, `edit` or `sync` runs no generator, so a generator that
/// read it still holds a value derived from what it replaced — the state the
/// rotation cascade exists to prevent, and one that reads exactly like a
/// value derived after. The stamps date both writes, so the question is
/// answered from them alone; an absent stamp on either side makes no claim,
/// by the rule [`crate::stamps`] states for an absent record.
///
/// One finding per pair of stamp records, for the reason a definition record
/// is reported once: a shared generator held by two carriers is one run with
/// one remedy.
///
/// # The deadline
///
/// The same one-per-record rule, over the stamp record: a shared value has one
/// write, one deadline and one remedy, whoever holds it. An entry with no
/// policy is silent, and an entry with a policy and no stamp record is due —
/// [`crate::stamps::Deadline::of`] is the single place that decides which, so
/// the report and the countdown cannot disagree.
///
/// The clock is read once, before the walk, so every finding in one report is
/// judged against one instant.
fn entry_records(
    workspace: &Workspace,
    only: Option<&str>,
    findings: &mut Vec<Finding>,
    progress: Option<&dyn crate::Progress>,
) -> Result<()> {
    let placements = workspace.placements()?;
    let mut reported: BTreeSet<String> = BTreeSet::new();
    let mut stale_pairs: BTreeSet<(String, String)> = BTreeSet::new();
    let mut dated: BTreeSet<String> = BTreeSet::new();
    let now = stamps::now();
    let exposures = crate::exposure::Record::load_reporting(workspace, progress)?;
    let mut exposed = BTreeSet::new();

    for user in placements.users() {
        if only.is_some_and(|wanted| wanted != user) {
            continue;
        }
        for (name, placement) in placements.held_by(user).into_iter().flatten() {
            let producer = placements.producer_of(user, name);
            if exposures.open(workspace, placement)? && exposed.insert(&placement.stamp_record) {
                let owner = placements.minted_by(user, name).unwrap_or(user);
                findings.push(Finding::Exposed {
                    user: owner.to_owned(),
                    name: name.clone(),
                    remedy: crate::exposure::remedy(workspace, owner, name, placement)?,
                });
            }
            if matches!(
                crate::service_rotation::phase(workspace, placement)?,
                Some(crate::service_rotation::Phase::Pending)
            ) && dated.insert(placement.stamp_record.clone())
            {
                findings.push(Finding::RotationPending {
                    user: placements.minted_by(user, name).unwrap_or(user).to_owned(),
                    name: name.clone(),
                });
            }

            if (placement.rotation.is_some() || placement.expires.is_some())
                && dated.insert(placement.stamp_record.clone())
            {
                let recorded = stamps::read(workspace, placement)?;
                let deadline = Deadline::at(recorded, placement, now);
                let holder = placements.minted_by(user, name).unwrap_or(user);
                if let Some(date) = &placement.expires
                    && let Some(at) = stamps::expiration(date)
                {
                    if now >= at {
                        findings.push(Finding::Expired {
                            user: holder.to_owned(),
                            name: name.clone(),
                            expires: date.clone(),
                        });
                    } else {
                        findings.push(Finding::RotationUpcoming {
                            user: holder.to_owned(),
                            name: name.clone(),
                            remaining_seconds: at.saturating_sub(now),
                            expires: Some(date.clone()),
                        });
                    }
                }
                if let Some(left) = deadline.warning(placement) {
                    findings.push(Finding::RotationUpcoming {
                        user: holder.to_owned(),
                        name: name.clone(),
                        remaining_seconds: left,
                        expires: None,
                    });
                }
                if let Some(overdue) = deadline.overdue() {
                    let minter = placements.minted_by(user, name);
                    let policy = placement
                        .rotation
                        .as_ref()
                        .map(|rotation| rotation.policy.clone())
                        .unwrap_or_default();
                    findings.push(Finding::RotationDue {
                        user: minter.unwrap_or(user).to_owned(),
                        name: name.clone(),
                        policy,
                        overdue_seconds: overdue,
                        generator: minter.is_some(),
                    });
                }
            }

            let Some((generator, declared)) = producer else {
                continue;
            };
            if let Some(drift) = definition_drift(
                workspace,
                user,
                name,
                placement,
                generator,
                declared,
                &mut reported,
            )? {
                findings.push(drift);
            }
            if placement.generator.is_some() {
                findings.extend(stale(workspace, placements, user, name, &mut stale_pairs)?);
            }
        }
    }
    Ok(())
}

/// Whether this entry's recorded definition is not the declared one; see
/// [`entry_records`]'s note.
fn definition_drift(
    workspace: &Workspace,
    user: &str,
    name: &str,
    placement: &crate::model::Placement,
    generator: &str,
    declared: &crate::model::Generator,
    reported: &mut BTreeSet<String>,
) -> Result<Option<Finding>> {
    let record = definition::record_path(placement);
    if !reported.insert(record.clone()) {
        return Ok(None);
    }
    let Some(text) = crate::records::Sidecar::Definition.read(workspace, &record)? else {
        return Ok(None);
    };
    let Some(recorded) = definition::recorded(&text) else {
        return Ok(None);
    };
    if recorded == definition::digest(declared) {
        return Ok(None);
    }
    Ok(Some(Finding::DefinitionDrift {
        user: user.to_owned(),
        name: name.to_owned(),
        generator: generator.to_owned(),
        record,
    }))
}

/// Every dependency of the generator declared on `entry` written after the
/// values that generator wrote.
///
/// The reference is the earliest `updated` among the stamps of every value the
/// generator writes — every held entry whose producer is this generator — that
/// has one. The earliest, because an output re-set by hand moves its own stamp
/// forward, and the oldest output still standing is the one derived from the
/// oldest inputs. A dependency is stale when its own `updated` is strictly
/// later: a cascade stamps the dependency and then the dependent from two
/// readings of the clock that may fall in the same second.
///
/// `reported` holds the `(dependent stamp, dependency stamp)` pairs already
/// reported in this walk.
///
/// # Errors
///
/// [`Error::StampRecordUnparsable`] and [`Error::FileUnreadable`] from
/// [`stamps::read`].
fn stale(
    workspace: &Workspace,
    placements: &Placements,
    user: &str,
    entry: &str,
    reported: &mut BTreeSet<(String, String)>,
) -> Result<Vec<Finding>> {
    let mut found = Vec::new();
    let Some(held) = placements.held_by(user) else {
        return Ok(found);
    };
    let Some((placement, generator)) = held
        .get(entry)
        .and_then(|placement| Some((placement, placement.generator.as_ref()?)))
    else {
        return Ok(found);
    };

    let mut reference: Option<u64> = None;
    for (name, output) in held {
        if placements
            .producer_of(user, name)
            .map(|(producer, _)| producer)
            != Some(entry)
        {
            continue;
        }
        if let Some(written) = stamps::read(workspace, output)? {
            reference =
                Some(reference.map_or(written.updated, |earliest| earliest.min(written.updated)));
        }
    }
    let Some(reference) = reference else {
        return Ok(found);
    };

    for dependency in &generator.dependencies {
        // Through the same lookup the run stages with, so a granted entry and
        // another person's `<owner>/<name>` public output are dated off their
        // owner's stamps exactly as an own dependency is.
        let Some(input) = placements
            .dependency(user, dependency)
            .map(|found| found.placement)
        else {
            continue;
        };
        let Some(written) = stamps::read(workspace, input)? else {
            continue;
        };
        if written.updated > reference
            && reported.insert((placement.stamp_record.clone(), input.stamp_record.clone()))
        {
            found.push(Finding::DerivedValueStale {
                user: user.to_owned(),
                generator: entry.to_owned(),
                dependency: dependency.clone(),
                record: input.stamp_record.clone(),
            });
        }
    }
    Ok(found)
}

/// The governed files read during one report, each read once.
///
/// The shell runtime shells out to the key reader once per question and reads
/// each file again every time; caching here changes how often the bytes are
/// read and nothing about the answers, because nothing in a report writes.
#[derive(Debug, Default)]
pub(crate) struct Documents {
    text: HashMap<String, Option<String>>,
    keys: HashMap<String, BTreeMap<String, KeyState>>,
}

impl Documents {
    fn text(&mut self, workspace: &Workspace, file: &str) -> Result<Option<&String>> {
        if !self.text.contains_key(file) {
            let text = workspace.read_vault_relative(file)?;
            self.text.insert(file.to_owned(), text);
        }
        Ok(self.text.get(file).and_then(Option::as_ref))
    }

    /// A document whose keys cannot be read reports none.
    ///
    /// This is the shell runtime's behaviour rather than a choice made here:
    /// its key reader runs inside a pipeline whose failure is a false answer to
    /// "does this hold a value", and inside a process substitution whose
    /// failure ends the loop over keys. Both runtimes are therefore silent
    /// about a governed path holding something that is not a YAML document; the
    /// recipient half of the report is what speaks about it, and does.
    fn keys(&mut self, workspace: &Workspace, file: &str) -> Result<&BTreeMap<String, KeyState>> {
        if !self.keys.contains_key(file) {
            let keys = match self.text(workspace, file)? {
                Some(text) => document::keys_of(text)?,
                None => BTreeMap::new(),
            };
            self.keys.insert(file.to_owned(), keys);
        }
        self.keys.get(file).ok_or(Error::SopsPipeMissing)
    }

    pub(crate) fn has_value(
        &mut self,
        workspace: &Workspace,
        file: &str,
        key: &str,
    ) -> Result<bool> {
        if key.is_empty() {
            return Ok(crate::public::holds_a_value(
                &workspace.vault_absolute(file)?,
            ));
        }
        Ok(self
            .keys(workspace, file)?
            .get(key)
            .is_some_and(|state| !state.empty))
    }
}

/// `dirname`, as the shell runtime's `dirname` answers it.
///
/// A path with no separator has parent `.`, which is what makes the directory
/// comparison against an audience's `dir` meaningful for a file at the
/// repository root.
fn parent_of(path: &str) -> String {
    match path.rfind('/') {
        None => ".".to_owned(),
        Some(0) => "/".to_owned(),
        Some(index) => path.get(..index).unwrap_or(".").to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parent_matches_dirname_on_the_shapes_placements_produce() {
        assert_eq!(
            parent_of("secrets/safix/users/alice/secrets.yaml"),
            "secrets/safix/users/alice"
        );
        assert_eq!(parent_of("secrets.yaml"), ".");
        assert_eq!(parent_of("/secrets.yaml"), "/");
    }

    /// One generator, two outputs: the entry it is declared on, which is
    /// encrypted, and a public half it writes.
    ///
    /// The shape `resolve.nix` emits, and the one the false positive lived in:
    /// the public entry carries the audience's document and a key inside it
    /// like every placement, carries no generator of its own because the
    /// generator is declared on its sibling, and carries `public` because it is
    /// an output declared `secret = false`. `logicalPublic` is `null`, which is
    /// what every placement outside vault mode carries and what a check reading
    /// it instead of `public` would find nothing in.
    fn keypair() -> Placements {
        serde_json::from_value(serde_json::json!({
            "alice": {
                "wg-private": {
                    "file": "secrets/safix/users/alice/secrets.yaml", "key": "wg-private",
                    "origin": "private", "owner": "alice", "shared": false,
                    "generator": {
                        "script": "true", "network": false, "runtimeInputs": [],
                        "prompts": {}, "dependencies": [],
                        "files": { "wg-public": { "secret": false } },
                        "share": false, "validation": null, "description": null,
                    },
                    "public": null,
                    "definitionRecord": "state/safix/definitions/alice/wg-private",
                    "logicalFile": null, "logicalKey": null, "logicalPublic": null,
                    "logicalRecord": null,
                    "stampRecord": "state/safix/definitions/alice/wg-private.stamps",
                    "logicalStamp": null, "rotation": null,
                },
                "wg-public": {
                    "file": "secrets/safix/users/alice/secrets.yaml", "key": "wg-public",
                    "origin": "private", "owner": "alice", "shared": false,
                    "generator": null,
                    "public": PUBLIC,
                    "definitionRecord": "state/safix/definitions/alice/wg-public",
                    "logicalFile": null, "logicalKey": null, "logicalPublic": null,
                    "logicalRecord": null,
                    "stampRecord": "state/safix/definitions/alice/wg-public.stamps",
                    "logicalStamp": null, "rotation": null,
                },
            }
        }))
        .expect("the fixture is the shape the resolver emits")
    }

    const PUBLIC: &str = "public/safix/users/alice/wg-public/value";

    /// A tree with no git and no nix in it: [`public_finding`] resolves a path
    /// under the vault root and reads a plaintext file, and reaches neither.
    struct Tree(std::path::PathBuf);

    impl Tree {
        fn new(label: &str) -> Self {
            let root =
                std::env::temp_dir().join(format!("safix-check-{label}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&root);
            std::fs::create_dir_all(&root).expect("a temporary directory can be made");
            Self(root)
        }

        fn workspace(&self) -> Workspace {
            Workspace::at(
                self.0.clone(),
                self.0.clone(),
                crate::git::Git::default(),
                crate::nix::Nix::from_environment(),
                crate::sops::Sops::from_environment(),
            )
        }

        fn mint(&self, relative: &str, bytes: &str) {
            let path = self.0.join(relative);
            std::fs::create_dir_all(path.parent().expect("the value has a parent"))
                .expect("the value's directory can be made");
            std::fs::write(path, bytes).expect("the value can be written");
        }
    }

    impl Drop for Tree {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// A minted public output is converged, and the ciphertext that does not
    /// hold it is not a disagreement.
    ///
    /// The regression this pins: every field the old reading consulted says
    /// "no value" here. The document the placement names does not exist, the
    /// key inside it holds nothing, the entry carries no generator of its own,
    /// and `logicalPublic` is `null`. The one field that can answer is
    /// `public`, and the file it names holds bytes.
    #[test]
    fn a_minted_public_output_is_not_a_finding() {
        let tree = Tree::new("minted");
        tree.mint(PUBLIC, "CANARY-a-public-key\n");
        assert_eq!(
            public_finding(&tree.workspace(), &keypair(), "alice", "wg-public", PUBLIC)
                .expect("the path walks"),
            None
        );
    }

    /// An empty file is what a truncated write leaves behind, so it holds
    /// nothing — the same answer [`crate::public::holds_a_value`] gives the
    /// executor, asked here so the two cannot disagree about whether a run is
    /// still owed.
    #[test]
    fn an_empty_public_file_holds_nothing() {
        let tree = Tree::new("empty");
        tree.mint(PUBLIC, "");
        assert!(
            public_finding(&tree.workspace(), &keypair(), "alice", "wg-public", PUBLIC)
                .expect("the path walks")
                .is_some()
        );
    }

    /// An unminted public output is reported against its own file, and the
    /// remedy names the entry the generator is declared on rather than the
    /// output, which is never typed and has no `set`.
    #[test]
    fn an_unminted_public_output_names_the_generator_that_writes_it() {
        let tree = Tree::new("unminted");
        assert_eq!(
            public_finding(&tree.workspace(), &keypair(), "alice", "wg-public", PUBLIC)
                .expect("the path walks"),
            Some(Finding::ValuelessPublic {
                user: String::from("alice"),
                name: String::from("wg-public"),
                file: String::from(PUBLIC),
                generator: String::from("wg-private"),
            })
        );
    }

    /// One placement of `name` for `user`, with its stamp under the default
    /// root and, when given, a generator declared on it.
    fn placed(user: &str, name: &str, generator: Option<&serde_json::Value>) -> serde_json::Value {
        serde_json::json!({
            "file": format!("secrets/safix/users/{user}/secrets.yaml"), "key": name,
            "origin": "private", "owner": user, "shared": false,
            "generator": generator, "public": null,
            "definitionRecord": format!("state/safix/definitions/{user}/{name}"),
            "logicalFile": null, "logicalKey": null, "logicalPublic": null,
            "logicalRecord": null,
            "stampRecord": format!("state/safix/definitions/{user}/{name}.stamps"),
            "logicalStamp": null, "rotation": null,
        })
    }

    /// A generator reading `db-password` and writing `db-hash`, the entry it
    /// is declared on, and `db-salt`.
    fn hashing() -> serde_json::Value {
        serde_json::json!({
            "script": "true", "network": false, "runtimeInputs": [],
            "prompts": {}, "dependencies": ["db-password"],
            "files": { "db-salt": { "secret": true } },
            "share": false, "validation": null, "description": null,
        })
    }

    fn chain(user: &str) -> serde_json::Value {
        serde_json::json!({
            "db-password": placed(user, "db-password", None),
            "db-hash": placed(user, "db-hash", Some(&hashing())),
            "db-salt": placed(user, "db-salt", None),
        })
    }

    fn alice_chain() -> Placements {
        serde_json::from_value(serde_json::json!({ "alice": chain("alice") }))
            .expect("the fixture is the shape the resolver emits")
    }

    impl Tree {
        fn stamp(&self, user: &str, name: &str, updated: u64) {
            self.mint(
                &format!("state/safix/definitions/{user}/{name}.stamps"),
                &format!("v1 created=1 updated={updated}\n"),
            );
        }

        fn stale(&self, placements: &Placements, user: &str) -> Vec<Finding> {
            stale(
                &self.workspace(),
                placements,
                user,
                "db-hash",
                &mut BTreeSet::new(),
            )
            .expect("the stamps parse")
        }
    }

    #[test]
    fn a_dependency_updated_after_its_dependent_is_stale() {
        let tree = Tree::new("stale");
        tree.stamp("alice", "db-hash", 100);
        tree.stamp("alice", "db-salt", 100);
        tree.stamp("alice", "db-password", 101);
        assert_eq!(
            tree.stale(&alice_chain(), "alice"),
            vec![Finding::DerivedValueStale {
                user: "alice".into(),
                generator: "db-hash".into(),
                dependency: "db-password".into(),
                record: "state/safix/definitions/alice/db-password.stamps".into(),
            }]
        );
    }

    /// A cascade stamps the dependency and then the dependent, and both may
    /// fall in one second.
    #[test]
    fn equal_stamps_are_not_stale() {
        let tree = Tree::new("equal");
        tree.stamp("alice", "db-hash", 100);
        tree.stamp("alice", "db-salt", 100);
        tree.stamp("alice", "db-password", 100);
        assert_eq!(tree.stale(&alice_chain(), "alice"), Vec::new());
    }

    #[test]
    fn a_missing_stamp_on_either_side_makes_no_claim() {
        let tree = Tree::new("missing-dependency");
        tree.stamp("alice", "db-hash", 100);
        tree.stamp("alice", "db-salt", 100);
        assert_eq!(tree.stale(&alice_chain(), "alice"), Vec::new());

        let tree = Tree::new("missing-outputs");
        tree.stamp("alice", "db-password", 500);
        assert_eq!(tree.stale(&alice_chain(), "alice"), Vec::new());
    }

    /// An output re-set by hand moves its own stamp forward; the oldest output
    /// still standing is what the dependency is compared against.
    #[test]
    fn the_earliest_output_stamp_is_the_reference() {
        let tree = Tree::new("earliest");
        tree.stamp("alice", "db-hash", 300);
        tree.stamp("alice", "db-salt", 100);
        tree.stamp("alice", "db-password", 200);
        assert_eq!(tree.stale(&alice_chain(), "alice").len(), 1);

        let tree = Tree::new("only-one-output");
        tree.stamp("alice", "db-hash", 300);
        tree.stamp("alice", "db-password", 200);
        assert_eq!(tree.stale(&alice_chain(), "alice"), Vec::new());
    }

    /// Two carriers resolving one generator's records to one set of paths are
    /// one run, reported once.
    #[test]
    fn a_shared_generator_is_reported_once() {
        let tree = Tree::new("shared");
        tree.stamp("alice", "db-hash", 100);
        tree.stamp("alice", "db-salt", 100);
        tree.stamp("alice", "db-password", 200);
        let both: Placements = serde_json::from_value(serde_json::json!({
            "alice": chain("alice"),
            "bob": chain("alice"),
        }))
        .expect("the fixture is the shape the resolver emits");
        let workspace = tree.workspace();
        let mut reported = BTreeSet::new();
        let mut found = Vec::new();
        for user in ["alice", "bob"] {
            found.extend(
                stale(&workspace, &both, user, "db-hash", &mut reported).expect("the stamps parse"),
            );
        }
        assert_eq!(found.len(), 1, "{found:?}");
    }

    /// A declared key and the tag its stanza would carry.
    fn key(name: &str, tag: &str) -> Tagged {
        Tagged {
            key: format!("ssh-ed25519 AAAA{name}"),
            tag: Some(("ssh-ed25519".into(), tag.into())),
        }
    }

    fn untagged(key: &str) -> Tagged {
        Tagged {
            key: key.into(),
            tag: None,
        }
    }

    fn stanza(kind: &str, tag: &str) -> age_header::Stanza {
        age_header::Stanza {
            kind: kind.into(),
            first_argument: Some(tag.into()),
        }
    }

    fn ssh(tag: &str) -> age_header::Stanza {
        stanza("ssh-ed25519", tag)
    }

    fn nobody() -> Recipients {
        Recipients(BTreeMap::new())
    }

    const FILE: &str = "secrets/safix/users/alice/token.age";

    fn judged(stanzas: &[age_header::Stanza], declared: &[Tagged]) -> Vec<Finding> {
        judge_age(FILE, stanzas, declared, declared, &nobody(), Vec::new)
    }

    fn no_holders() -> Holders {
        Holders {
            named: Vec::new(),
            orphaned: Vec::new(),
        }
    }

    #[test]
    fn extra_missing_and_duplicate_ssh_stanzas_are_drift() {
        let declared = [key("alice", "AAAAAA"), key("bob", "BBBBBB")];
        let findings = judged(&[ssh("AAAAAA"), ssh("CCCCCC"), ssh("AAAAAA")], &declared);
        assert_eq!(
            findings,
            vec![Finding::RecipientTagDrift {
                file: FILE.into(),
                missing: vec!["ssh-ed25519 AAAAbob".into()],
                extra: vec!["ssh-ed25519 CCCCCC".into()],
                duplicate: vec!["ssh-ed25519 AAAAalice".into()],
                narrowed: no_holders(),
                mints: Vec::new(),
            }]
        );
        assert!(findings.iter().all(Finding::fails));
    }

    /// Two declared keys sharing a tag expect two stanzas: two are a match,
    /// and one leaves both keys missing because the tag cannot say which.
    #[test]
    fn colliding_declared_tags_expect_two_stanzas() {
        let declared = [key("alice", "AAAAAA"), key("carol", "AAAAAA")];
        assert_eq!(
            judged(&[ssh("AAAAAA"), ssh("AAAAAA")], &declared),
            vec![Finding::RecipientRosterTagMatched {
                file: FILE.into(),
                matched: 2,
            }]
        );
        assert_eq!(
            judged(&[ssh("AAAAAA")], &declared),
            vec![Finding::RecipientTagDrift {
                file: FILE.into(),
                missing: vec![
                    "ssh-ed25519 AAAAalice".into(),
                    "ssh-ed25519 AAAAcarol".into()
                ],
                extra: Vec::new(),
                duplicate: Vec::new(),
                narrowed: no_holders(),
                mints: Vec::new(),
            }]
        );
    }

    /// A stanza whose tag exactly one declared key anywhere has is named as
    /// that key, and its holder is the narrowing; a tag two keys share is
    /// named by type and tag.
    #[test]
    fn an_extra_tag_held_by_one_declared_subject_is_named() {
        let alice = key("alice", "AAAAAA");
        let bob = key("bob", "BBBBBB");
        let holders = Recipients(BTreeMap::from([
            ("alice".to_owned(), vec![alice.key.clone()]),
            ("bob".to_owned(), vec![bob.key.clone()]),
        ]));
        let mint = || {
            vec![Mint {
                carrier: "alice".into(),
                name: "token".into(),
                generated: false,
            }]
        };
        let everywhere = [alice.clone(), bob.clone()];
        assert_eq!(
            judge_age(
                FILE,
                &[ssh("AAAAAA"), ssh("BBBBBB")],
                std::slice::from_ref(&alice),
                &everywhere,
                &holders,
                mint,
            ),
            vec![Finding::RecipientTagDrift {
                file: FILE.into(),
                missing: Vec::new(),
                extra: vec![bob.key.clone()],
                duplicate: Vec::new(),
                narrowed: Holders {
                    named: vec!["bob".into()],
                    orphaned: Vec::new(),
                },
                mints: mint(),
            }]
        );

        let everywhere = [alice.clone(), bob, key("dave", "BBBBBB")];
        let findings = judge_age(
            FILE,
            &[ssh("AAAAAA"), ssh("BBBBBB")],
            std::slice::from_ref(&alice),
            &everywhere,
            &holders,
            Vec::new,
        );
        let [
            Finding::RecipientTagDrift {
                extra, narrowed, ..
            },
        ] = findings.as_slice()
        else {
            unreachable!("one drift finding, got {findings:?}");
        };
        assert_eq!(extra, &vec![String::from("ssh-ed25519 BBBBBB")]);
        assert_eq!(narrowed, &no_holders());
    }

    #[test]
    fn a_non_ssh_stanza_keeps_the_file_unverifiable() {
        let declared = [key("alice", "AAAAAA")];
        assert_eq!(
            judged(&[ssh("AAAAAA"), stanza("X25519", "c2hhcmU")], &declared),
            vec![Finding::RecipientRosterUnverifiable { file: FILE.into() }]
        );
        assert_eq!(
            judged(&[ssh("CCCCCC"), stanza("piv-p256", "dGFn")], &declared),
            vec![
                Finding::RecipientTagDrift {
                    file: FILE.into(),
                    missing: vec!["ssh-ed25519 AAAAalice".into()],
                    extra: vec!["ssh-ed25519 CCCCCC".into()],
                    duplicate: Vec::new(),
                    narrowed: no_holders(),
                    mints: Vec::new(),
                },
                Finding::RecipientRosterUnverifiable { file: FILE.into() },
            ],
            "an SSH disagreement in an unverifiable file is reported as well"
        );
    }

    #[test]
    fn a_non_ssh_declared_recipient_keeps_the_file_unverifiable() {
        let declared = [key("alice", "AAAAAA"), untagged("age1someone")];
        assert_eq!(
            judged(&[ssh("AAAAAA")], &declared),
            vec![Finding::RecipientRosterUnverifiable { file: FILE.into() }]
        );
    }

    #[test]
    fn an_exact_all_ssh_match_is_a_note_that_does_not_fail() {
        let declared = [key("alice", "AAAAAA"), key("bob", "BBBBBB")];
        let findings = judged(&[ssh("BBBBBB"), ssh("AAAAAA")], &declared);
        assert_eq!(
            findings,
            vec![Finding::RecipientRosterTagMatched {
                file: FILE.into(),
                matched: 2,
            }]
        );
        assert!(!findings.iter().any(Finding::fails));
    }

    const RECORD: &str = "state/safix/definitions/alice/token.audience";

    fn digest_of(recipients: &[&str]) -> String {
        age_audience::audience_digest(
            &recipients
                .iter()
                .map(|recipient| (*recipient).to_owned())
                .collect::<Vec<_>>(),
        )
    }

    /// The file was rewritten after its record, so the record says nothing
    /// about it — even naming an audience no longer declared.
    #[test]
    fn a_record_for_other_bytes_is_silent() {
        let text = age_audience::line(&digest_of(&["age1alice", "age1bob"]), b"older bytes");
        assert_eq!(
            audience_changed(
                FILE,
                RECORD,
                Some(&text),
                b"newer bytes",
                &digest_of(&["age1alice"])
            ),
            None
        );
    }

    #[test]
    fn an_absent_record_is_silent() {
        assert_eq!(
            audience_changed(FILE, RECORD, None, b"bytes", &digest_of(&["age1alice"])),
            None
        );
        assert_eq!(
            audience_changed(
                FILE,
                RECORD,
                Some("safix-age-audience-v0 x y\n"),
                b"bytes",
                &digest_of(&["age1alice"])
            ),
            None
        );
    }

    #[test]
    fn a_recorded_audience_no_longer_declared_is_reported() {
        let text = age_audience::line(&digest_of(&["age1alice", "age1bob"]), b"bytes");
        assert_eq!(
            audience_changed(
                FILE,
                RECORD,
                Some(&text),
                b"bytes",
                &digest_of(&["age1alice"])
            ),
            Some(Finding::AgeAudienceChanged {
                file: FILE.into(),
                record: RECORD.into(),
            })
        );
        assert_eq!(
            audience_changed(
                FILE,
                RECORD,
                Some(&text),
                b"bytes",
                &digest_of(&["age1bob", "age1alice"])
            ),
            None,
            "the declared audience, in any order, is no finding"
        );
    }

    const ALICE_DOC: &str = "secrets/safix/users/alice/secrets.yaml";
    const SHARED_DOC: &str = "secrets/safix/shared/alice,bob/secrets.yaml";

    /// A SOPS document's public shape: one encrypted leaf per key, and the
    /// metadata naming each age recipient.
    fn sops_doc(keys: &[&str], recipients: &[&str]) -> String {
        let mut text = String::new();
        for key in keys {
            text.push_str(key);
            text.push_str(": ENC[AES256_GCM,data:dmFsdWU=,iv:aXY=,tag:dGFn,type:str]\n");
        }
        text.push_str("sops:\n    age:\n");
        for recipient in recipients {
            text.push_str("        - recipient: ");
            text.push_str(recipient);
            text.push_str("\n          enc: opaque\n");
        }
        text
    }

    fn at(user: &str, name: &str, file: &str, key: &str) -> serde_json::Value {
        serde_json::json!({
            "file": file, "key": key,
            "origin": "private", "owner": user, "shared": false,
            "generator": null, "public": null,
            "definitionRecord": format!("state/safix/definitions/{user}/{name}"),
            "logicalFile": null, "logicalKey": null, "logicalPublic": null,
            "logicalRecord": null,
            "stampRecord": format!("state/safix/definitions/{user}/{name}.stamps"),
            "logicalStamp": null, "rotation": null,
        })
    }

    fn parsed<T: serde::de::DeserializeOwned>(value: serde_json::Value) -> T {
        serde_json::from_value(value).expect("the fixture is the shape the resolver emits")
    }

    /// alice's own file is read by alice alone; bob is declared beside her.
    fn alone(file: &str, keys: &[&str]) -> Audiences {
        parsed(serde_json::json!({
            file: { "audience": ["alice"], "dir": parent_of(file), "recipients": keys },
        }))
    }

    fn both() -> Recipients {
        parsed(serde_json::json!({ "alice": ["age1alice"], "bob": ["age1bob"] }))
    }

    fn governed(encrypted: &str, readable: Option<&str>, managed: &[&str]) -> GovernedFiles {
        parsed(serde_json::json!({
            "encryptedRoot": encrypted, "readableRoot": readable,
            "extra": [], "managed": managed, "required": managed,
            "publicRoot": "public/safix", "recordsRoot": "state/safix/definitions",
        }))
    }

    fn token_for_alice() -> Placements {
        parsed(
            serde_json::json!({ "alice": { "token": at("alice", "token", ALICE_DOC, "token") } }),
        )
    }

    fn minted(carrier: &str, name: &str) -> Mint {
        Mint {
            carrier: carrier.into(),
            name: name.into(),
            generated: false,
        }
    }

    fn stranded_in(
        workspace: &Workspace,
        placements: &Placements,
        audiences: &Audiences,
        recipients: &Recipients,
        governed: &GovernedFiles,
    ) -> Vec<Finding> {
        Strays::new(placements, audiences, recipients)
            .findings(workspace, governed)
            .expect("the tree reads")
    }

    /// An entry alice and bob held in their shared file, narrowed to alice:
    /// the entry's placement now names alice's own file, nothing names the
    /// shared one, and bob can still open the value it holds.
    #[test]
    fn a_narrowed_entry_strands_its_old_file_and_names_who_is_beyond_the_new_audience() {
        let tree = Tree::new("stranded-narrowed");
        tree.mint(ALICE_DOC, &sops_doc(&["token"], &["age1alice"]));
        tree.mint(SHARED_DOC, &sops_doc(&["token"], &["age1alice", "age1bob"]));
        assert_eq!(
            stranded_in(
                &tree.workspace(),
                &token_for_alice(),
                &alone(ALICE_DOC, &["age1alice"]),
                &both(),
                &governed("secrets/safix", None, &[ALICE_DOC]),
            ),
            vec![Finding::StrandedValue {
                file: SHARED_DOC.into(),
                in_vault: false,
                entries: vec!["token".into()],
                beyond: Holders {
                    named: vec!["bob".into()],
                    orphaned: Vec::new(),
                },
                mints: vec![minted("alice", "token")],
            }]
        );
    }

    /// A user removed from the declarations altogether still holds the key
    /// the old file is wrapped to, and it is reported as answering to nobody.
    #[test]
    fn a_removed_users_key_is_reported_as_an_orphan() {
        let tree = Tree::new("stranded-removed");
        tree.mint(SHARED_DOC, &sops_doc(&["token"], &["age1alice", "age1bob"]));
        let only_alice: Recipients = parsed(serde_json::json!({ "alice": ["age1alice"] }));
        let findings = stranded_in(
            &tree.workspace(),
            &token_for_alice(),
            &alone(ALICE_DOC, &["age1alice"]),
            &only_alice,
            &governed("secrets/safix", None, &[ALICE_DOC]),
        );
        let beyond: Vec<&Holders> = findings
            .iter()
            .filter_map(|finding| {
                if let Finding::StrandedValue { beyond, .. } = finding {
                    Some(beyond)
                } else {
                    None
                }
            })
            .collect();
        assert_eq!(
            beyond,
            vec![&Holders {
                named: Vec::new(),
                orphaned: vec!["age1bob".into()],
            }],
            "{findings:?}"
        );
    }

    /// A file readable only by the entry's current audience is still a file
    /// nothing names, and is reported with nobody beyond; a key no entry
    /// answers to has no audience, so everyone who can open it is beyond; and
    /// plaintext under the encrypted root names no recipient at all.
    #[test]
    fn what_a_stranded_file_holds_decides_who_is_beyond() {
        let tree = Tree::new("stranded-holdings");
        let leftover = "secrets/safix/users/alice/old/secrets.yaml";
        let unanswered = "secrets/safix/users/alice/gone/secrets.yaml";
        let plaintext = "secrets/safix/users/alice/notes.yaml";
        tree.mint(leftover, &sops_doc(&["token"], &["age1alice"]));
        tree.mint(unanswered, &sops_doc(&["gone", "token"], &["age1alice"]));
        tree.mint(plaintext, "password: CANARY-plaintext\n");
        let findings = stranded_in(
            &tree.workspace(),
            &token_for_alice(),
            &alone(ALICE_DOC, &["age1alice"]),
            &both(),
            &governed("secrets/safix", None, &[ALICE_DOC]),
        );
        let nobody = Holders {
            named: Vec::new(),
            orphaned: Vec::new(),
        };
        assert_eq!(
            findings,
            vec![
                Finding::StrandedValue {
                    file: unanswered.into(),
                    in_vault: false,
                    entries: vec!["gone".into(), "token".into()],
                    beyond: Holders {
                        named: vec!["alice".into()],
                        orphaned: Vec::new(),
                    },
                    mints: vec![minted("alice", "token")],
                },
                Finding::StrandedValue {
                    file: plaintext.into(),
                    in_vault: false,
                    entries: vec!["password".into()],
                    beyond: Holders {
                        named: Vec::new(),
                        orphaned: vec![document::NO_METADATA.into()],
                    },
                    mints: Vec::new(),
                },
                Finding::StrandedValue {
                    file: leftover.into(),
                    in_vault: false,
                    entries: vec!["token".into()],
                    beyond: nobody,
                    mints: vec![minted("alice", "token")],
                },
            ]
        );
    }

    const PINNED_ED25519: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMUA89S5n5XLYHBkf8mURxfcJhDmBuQ1/4PB7m/AjIGR pinned-ed25519";

    /// A raw age file names an SSH reader by tag, read back to the one
    /// declared key carrying it, and any other reader by nothing, which no
    /// audience can be shown to cover.
    #[test]
    fn a_stranded_raw_age_file_names_its_readers_by_tag() {
        let tree = Tree::new("stranded-age");
        let current = "secrets/safix/users/alice/deploy.age";
        let old = "secrets/safix/shared/alice,bob/deploy.age";
        tree.mint(
            old,
            "age-encryption.org/v1\n\
             -> ssh-ed25519 ySQJdg bAjIJIyPF5GzDkegI84A6vNpZAehOxCzhD4hgfBcxW0\n\
             5UsE6Z0Qb7BA3od5KDaCsyfy9Z3P/D+Er8//t5reWLI\n\
             -> X25519 c2hhcmU\n\
             Ym9keQ\n\
             --- 5x6v1f6TtDu3Vrv6c0n3bCqVQqrOM4Z7ePg+o1fswGI\n\
             payload",
        );
        let placements: Placements = parsed(
            serde_json::json!({ "alice": { "deploy": at("alice", "deploy", current, "") } }),
        );
        let recipients: Recipients =
            parsed(serde_json::json!({ "alice": ["age1alice"], "bob": [PINNED_ED25519] }));
        assert_eq!(
            stranded_in(
                &tree.workspace(),
                &placements,
                &alone(current, &["age1alice"]),
                &recipients,
                &governed("secrets/safix", None, &[current]),
            ),
            vec![Finding::StrandedValue {
                file: old.into(),
                in_vault: false,
                entries: vec!["deploy".into()],
                beyond: Holders {
                    named: vec!["bob".into()],
                    orphaned: vec!["<X25519 stanza names no recipient>".into()],
                },
                mints: vec![minted("alice", "deploy")],
            }]
        );
    }

    /// Everything the storage layout puts outside a placement's file is left
    /// alone: the file a placement names, a raw age file and its audience
    /// record, a file named through `extraGovernedFiles`, definition and stamp
    /// records, public outputs, the policy, a note and a `.gitkeep` beside the
    /// ciphertext, a repository's own store, and a link.
    #[test]
    fn files_the_layout_places_outside_placements_are_not_stranded() {
        let tree = Tree::new("stranded-legitimate");
        let age = "secrets/safix/users/alice/deploy.age";
        let extra = "secrets/safix/users/alice/ops-tooling.yaml";
        let outside = sops_doc(&["token"], &["age1alice", "age1bob"]);
        tree.mint(ALICE_DOC, &sops_doc(&["token"], &["age1alice"]));
        tree.mint(age, "not read: a placement names it");
        tree.mint(extra, &outside);
        tree.mint(".sops.yaml", "creation_rules: []\n");
        tree.mint("secrets/safix/README.md", "notes\n");
        tree.mint("secrets/safix/users/alice/.gitkeep", "");
        tree.mint("secrets/safix/.git/objects/stray.yaml", &outside);
        tree.mint("state/safix/definitions/alice/token", "v1 digest\n");
        tree.mint(
            "state/safix/definitions/alice/token.stamps",
            "v1 created=1 updated=1\n",
        );
        tree.mint(
            "state/safix/definitions/alice/deploy.audience",
            "safix-age-audience-v1 a b\n",
        );
        tree.mint("public/safix/users/alice/wg-public/value", "public\n");
        tree.mint("elsewhere.yaml", &outside);
        std::os::unix::fs::symlink(
            tree.0.join("elsewhere.yaml"),
            tree.0.join("secrets/safix/users/alice/link.yaml"),
        )
        .expect("a link can be made");
        let placements: Placements = parsed(serde_json::json!({
            "alice": {
                "token": at("alice", "token", ALICE_DOC, "token"),
                "deploy": at("alice", "deploy", age, ""),
            }
        }));
        let mut managed = vec![ALICE_DOC, age, extra];
        managed.sort_unstable();
        let governed: GovernedFiles = parsed(serde_json::json!({
            "encryptedRoot": "secrets/safix", "readableRoot": null,
            "extra": [extra], "managed": managed, "required": [ALICE_DOC, age],
            "publicRoot": "public/safix", "recordsRoot": "state/safix/definitions",
        }));
        assert_eq!(
            stranded_in(
                &tree.workspace(),
                &placements,
                &alone(ALICE_DOC, &["age1alice"]),
                &both(),
                &governed,
            ),
            Vec::new()
        );
    }

    /// With a vault declared both trees are walked: the vault's bucket by
    /// the opaque names placements carry, and the declaration-root tree by
    /// their readable twins. A twin still there is a pending relocation, the
    /// vault's own files sit outside its bucket, and an opaque key nothing
    /// carries answers to no entry.
    #[test]
    fn under_a_vault_both_trees_are_walked_and_the_vaults_own_files_are_not() {
        let tree = Tree::new("stranded-vault");
        let declaration = tree.0.join("declaration");
        let vault = tree.0.join("vault");
        let opaque = "secrets/0aa1.yaml";
        let mint = |root: &std::path::Path, relative: &str, text: &str| {
            let path = root.join(relative);
            std::fs::create_dir_all(path.parent().expect("a parent")).expect("a directory");
            std::fs::write(path, text).expect("a file");
        };
        mint(&vault, opaque, &sops_doc(&["k0aa1"], &["age1alice"]));
        mint(
            &vault,
            "secrets/0bb2.yaml",
            &sops_doc(&["k0bb2"], &["age1alice", "age1bob"]),
        );
        mint(&vault, ".gitignore", "/.sops-vault-rules.yaml\n");
        mint(
            &vault,
            crate::workspace::VAULT_RULES_FILE,
            "creation_rules: []\n",
        );
        mint(&vault, "state/0cc3.stamps", "v1 created=1 updated=1\n");
        mint(
            &declaration,
            ALICE_DOC,
            &sops_doc(&["token"], &["age1alice"]),
        );
        mint(
            &declaration,
            SHARED_DOC,
            &sops_doc(&["token"], &["age1alice", "age1bob"]),
        );
        let mut token = at("alice", "token", opaque, "k0aa1");
        let fields = token.as_object_mut().expect("a placement is an object");
        fields.insert("logicalFile".into(), serde_json::json!(ALICE_DOC));
        fields.insert("logicalKey".into(), serde_json::json!("token"));
        let placements: Placements = parsed(serde_json::json!({ "alice": { "token": token } }));
        let workspace = Workspace::at(
            declaration,
            vault,
            crate::git::Git::default(),
            crate::nix::Nix::from_environment(),
            crate::sops::Sops::from_environment(),
        );
        assert_eq!(
            stranded_in(
                &workspace,
                &placements,
                &alone(opaque, &["age1alice"]),
                &both(),
                &governed("secrets", Some("secrets/safix"), &[opaque]),
            ),
            vec![
                Finding::StrandedValue {
                    file: "secrets/0bb2.yaml".into(),
                    in_vault: true,
                    entries: vec!["k0bb2".into()],
                    beyond: Holders {
                        named: vec!["alice".into(), "bob".into()],
                        orphaned: Vec::new(),
                    },
                    mints: Vec::new(),
                },
                Finding::StrandedValue {
                    file: SHARED_DOC.into(),
                    in_vault: false,
                    entries: vec!["token".into()],
                    beyond: Holders {
                        named: vec!["bob".into()],
                        orphaned: Vec::new(),
                    },
                    mints: vec![minted("alice", "token")],
                },
            ]
        );
    }

    /// A repository at `tree/repo`, and a directory outside it holding a
    /// ciphertext-shaped file bob can open under every path `check` could
    /// reach it by.
    fn outside_and_repository(tree: &Tree) -> (std::path::PathBuf, std::path::PathBuf) {
        let repository = tree.0.join("repo");
        let outside = tree.0.join("outside");
        let doc = sops_doc(&["token"], &["age1alice", "age1bob"]);
        for relative in ["secrets.yaml", "safix/shared/alice,bob/secrets.yaml"] {
            let path = outside.join(relative);
            std::fs::create_dir_all(path.parent().expect("a parent")).expect("a directory");
            std::fs::write(path, &doc).expect("a file");
        }
        std::fs::create_dir_all(&repository).expect("a directory");
        (repository, outside)
    }

    fn unwalked(repository: std::path::PathBuf, root: &str) -> Vec<Finding> {
        let workspace = Workspace::at(
            repository.clone(),
            repository,
            crate::git::Git::default(),
            crate::nix::Nix::from_environment(),
            crate::sops::Sops::from_environment(),
        );
        fenced(
            &workspace,
            &governed(root, None, &[ALICE_DOC]),
            &token_for_alice(),
        )
        .expect("the tree reads")
    }

    /// A storage root that is itself a link to a directory outside the
    /// repository is reported, and nothing under the link is read.
    #[test]
    fn a_linked_storage_root_is_reported_and_not_followed() {
        let tree = Tree::new("stranded-linked-root");
        let (repository, outside) = outside_and_repository(&tree);
        std::fs::create_dir_all(repository.join("secrets")).expect("a directory");
        std::os::unix::fs::symlink(&outside, repository.join("secrets/safix")).expect("a link");
        assert_eq!(
            unwalked(repository, "secrets/safix"),
            vec![Finding::StorageRootUnwalkable {
                root: "secrets/safix".into(),
                at: "secrets/safix".into(),
                in_vault: false,
            }]
        );
    }

    /// A link anywhere above the root is the same escape, and is named.
    #[test]
    fn a_linked_ancestor_of_the_storage_root_is_reported_and_not_followed() {
        let tree = Tree::new("stranded-linked-ancestor");
        let (repository, outside) = outside_and_repository(&tree);
        std::os::unix::fs::symlink(&outside, repository.join("secrets")).expect("a link");
        assert_eq!(
            unwalked(repository, "secrets/safix"),
            vec![Finding::StorageRootUnwalkable {
                root: "secrets/safix".into(),
                at: "secrets".into(),
                in_vault: false,
            }]
        );
    }

    /// A root inside a repository's own store is not walked either.
    #[test]
    fn a_storage_root_inside_git_is_reported_and_not_walked() {
        let tree = Tree::new("stranded-git-root");
        let (repository, _) = outside_and_repository(&tree);
        let stored = repository.join(".git/safix/users/alice/secrets.yaml");
        std::fs::create_dir_all(stored.parent().expect("a parent")).expect("a directory");
        std::fs::write(stored, sops_doc(&["token"], &["age1alice", "age1bob"])).expect("a file");
        assert_eq!(
            unwalked(repository, ".git/safix"),
            vec![Finding::StorageRootUnwalkable {
                root: ".git/safix".into(),
                at: ".git".into(),
                in_vault: false,
            }]
        );
    }
}

#[cfg(test)]
mod properties {
    use proptest::prelude::*;

    use super::parent_of;

    proptest! {
        /// A file placed in a directory has that directory as its parent, which
        /// is the whole of what the extra-governed-file lookup asks of it: the
        /// directory it computes is matched against an audience's own `dir`, and
        /// a parent that disagreed by a separator would report every consumer
        /// file as covered by no rule.
        #[test]
        fn a_placed_file_has_the_directory_it_was_placed_in(
            directory in "[a-z][a-z0-9/,_-]{0,20}[a-z0-9]",
            name in "[a-z][a-z0-9._-]{0,10}",
        ) {
            prop_assert_eq!(parent_of(&format!("{directory}/{name}")), directory);
        }

        /// A path with no separator is at the root, and reports the directory
        /// `dirname` reports for it.
        #[test]
        fn a_bare_name_is_at_the_current_directory(name in "[a-z][a-z0-9._-]{0,10}") {
            prop_assert_eq!(parent_of(&name), ".");
        }
    }
}
