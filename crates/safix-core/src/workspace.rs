//! One run's view of one repository.
//!
//! Every subcommand needs some of the same four evaluations, and needs each of
//! them at most once: the shell runtime caches them in temporary files for the
//! length of a run, and this is the same cache with the temporary files gone.
//! Holding them here rather than passing them around is also what keeps the two
//! sides of a drift judgement from being read twice and disagreeing.
//!
//! The evaluations are separate `nix eval` calls rather than one call fetching
//! everything, because the hermetic checks' stubbed `nix` dispatches on the
//! attribute each call names: a rename of one fails a check rather than an
//! operator's terminal, and the flake's evaluation cache makes the later calls
//! cheap.

use crate::declared::Declared;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::OnceLock;

use serde::de::DeserializeOwned;

use crate::declaration_file::{self, DEFAULT_PROFILE, Projection, Resolver};
use crate::error::{Error, Result};
use crate::git::Git;
use crate::model::{
    Audiences, Bitwarden, Bridge, Contract, Delegation, GeneratorPlan, GovernedFiles, Keepassxc,
    OnePassword, Pass, Placement, Placements, Recipients, RotationPolicies, Subjects,
};
use crate::nix::{Attribute, Nix};
use crate::sops::Sops;

pub(crate) mod portable_vault;

/// The repository a run is operating on, and what has been evaluated about it.
#[derive(Debug)]
pub struct Workspace {
    root: PathBuf,
    vault_root: PathBuf,
    nix: Nix,
    git: Git,
    sops: Sops,
    pub(crate) signed: Option<crate::signing::Session>,
    pub(crate) rotation_guard: Option<crate::service_rotation::Guard>,
    pub(crate) staged: bool,
    unmerged: OnceLock<crate::merge::Index>,
    placements: OnceLock<Placements>,
    audiences: OnceLock<Audiences>,
    governed_files: OnceLock<GovernedFiles>,
    recipients: OnceLock<Recipients>,
    delegation: OnceLock<Delegation>,
    generator_plan: OnceLock<GeneratorPlan>,
    bridge: OnceLock<Bridge>,
    keepassxc: OnceLock<Keepassxc>,
    pass: OnceLock<Pass>,
    bitwarden: OnceLock<Bitwarden>,
    onepassword: OnceLock<OnePassword>,
    stores: OnceLock<crate::target_report::Stores>,
    subjects: OnceLock<Subjects>,
    age_plugins: OnceLock<crate::recipient::Plugins>,
    rotation: OnceLock<RotationPolicies>,
    vault_creation_rules_text: OnceLock<Option<String>>,
    source: DeclarationSource,
    profile: Option<String>,
    projection: OnceLock<Projection>,
    // Check and consume the same Nix evaluation, including during a declaration edit.
    signed_inputs: OnceLock<Box<[OnceLock<serde_json::Value>]>>,
    contract: OnceLock<Contract>,
}

/// Where a run's declarations come from, and so which resolver answers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeclarationSource {
    /// The flake at the repository root, evaluated by nix.
    Flake {
        /// The repository root the flake is.
        root: PathBuf,
    },
    /// A plain nix file `--entry` or `SAFIX_ENTRY` named, evaluated by nix.
    NixEntry {
        /// The file, as named.
        path: PathBuf,
    },
    /// A `safix.toml`, resolved by the resolver built into this crate.
    DeclarationFile {
        /// The file, as named or found.
        path: PathBuf,
    },
}

/// The scratch rules file's name, chosen to read unmistakably as generated
/// and disposable rather than as a second `.sops.yaml`.
pub const VAULT_RULES_FILE: &str = ".sops-vault-rules.yaml";

impl Workspace {
    /// The repository this process is inside, with every driver taken from the
    /// environment.
    ///
    /// # Errors
    ///
    /// [`Error::NotInsideRepository`] when git reports none.
    pub fn discover() -> Result<Self> {
        Self::discover_with(Nix::from_environment())
    }

    /// The repository this process is inside, with git and sops taken from the
    /// environment and the nix driver given.
    ///
    /// [`Workspace::discover`] is the environment-only form this specializes;
    /// this exists so that the command can apply `--entry`'s precedence over
    /// `SAFIX_ENTRY` before building the `Nix` root discovery reads through:
    /// `--entry` changes only how declarations are evaluated, never where a run
    /// stages or commits.
    ///
    /// # Errors
    ///
    /// [`Error::NotInsideRepository`] when git reports none.
    pub fn discover_with(nix: Nix) -> Result<Self> {
        Self::discover_for(nix, crate::signing::Options::default())
    }

    /// Discover and authenticate a workspace before returning it to a command.
    ///
    /// # Errors
    /// Refuses untrusted declarations, invalid signatures and unexpected rollbacks.
    pub fn discover_for(nix: Nix, options: crate::signing::Options) -> Result<Self> {
        let ws = Self::discover_roots(nix)?;
        crate::service_rotation::require_finished_edit(&ws)?;
        ws.authenticate(options)
    }

    /// Read verified files without completing a pending edit.
    ///
    /// # Errors
    /// Refuses unverifiable files, after giving the recovery command.
    pub fn discover_reading(
        nix: Nix,
        options: crate::signing::Options,
        progress: &dyn crate::Progress,
    ) -> Result<Self> {
        let ws = Self::discover_roots(nix)?;
        if let Some(notice) = crate::service_rotation::edit_notice(&ws)? {
            crate::progress::note(progress, notice);
        }
        ws.authenticate(options)
    }

    /// Repair an interrupted edit before consulting the signed files.
    ///
    /// # Errors
    /// Refuses concurrent changes or unverifiable declarations.
    pub fn discover_edit(
        nix: Nix,
        options: crate::signing::Options,
        progress: &dyn crate::Progress,
    ) -> Result<Self> {
        Self::discover_roots(nix)?.recover_edit(options, progress)
    }

    pub(crate) fn recover_edit(
        self,
        options: crate::signing::Options,
        progress: &dyn crate::Progress,
    ) -> Result<Self> {
        let guard = crate::service_rotation::acquire(&self)?;
        let mut fresh = if let Some((action, landed)) = &guard.recovered {
            crate::progress::note(progress, action.outcome(*landed));
            let recovered = Self::discover_roots(self.nix.clone())?;
            if recovered.vault_root() != self.vault_root() {
                return Err(crate::service_rotation::fail(
                    "Vault location changed during recovery.",
                ));
            }
            recovered
        } else {
            self
        };
        fresh.rotation_guard = Some(guard);
        fresh.authenticate(options)
    }

    fn authenticate(mut self, options: crate::signing::Options) -> Result<Self> {
        let ws = &mut self;
        ws.signed = crate::signing::Session::open(ws, options)?;
        ws.verify_rules(|| crate::signing::declarations::Selection::one("policy/vault"))?;
        Ok(self)
    }

    /// Lock the writer and repair interrupted publication before verifying files.
    ///
    /// # Errors
    /// Refuses a busy checkout, an unrelated edit or unverified declarations.
    pub fn discover_rotation(nix: Nix, options: crate::signing::Options) -> Result<Self> {
        use std::os::unix::fs::MetadataExt;
        let git = Git::from_environment();
        let root = if rustix::process::geteuid().is_root() {
            let refused = || {
                crate::service_rotation::fail(
                    "Cannot confirm a root-owned checkout; run rotation as the checkout owner, not with sudo.",
                )
            };
            let root = git.repository_root().map_err(|_| refused())?;
            if std::fs::metadata(&root).map_err(|_| refused())?.uid() != 0 {
                return Err(refused());
            }
            root
        } else {
            git.repository_root()?
        };
        let mut ws = Self::open_roots(nix, git, root)?;
        crate::service_rotation::require_finished_edit(&ws)?;
        if ws
            .placements()?
            .0
            .values()
            .any(|entries| entries.values().any(crate::service_rotation::declared))
        {
            ws.rotation_guard = Some(crate::service_rotation::acquire(&ws)?);
        }
        crate::service_rotation::check_paths(&ws)?;
        ws.signed = crate::signing::Session::open(&ws, options)?;
        ws.verify_rules(|| crate::signing::declarations::Selection::one("policy/vault"))?;
        Ok(ws)
    }

    /// Identify the declarations for a failed verification without exposing
    /// a workspace whose files did not pass verification.
    ///
    /// # Errors
    /// Returns the discovery error if the declaration source cannot be found.
    pub fn origin(nix: &Nix) -> Result<(PathBuf, DeclarationSource)> {
        let root = Git::from_environment().repository_root()?;
        let source = declaration_source(nix, &root)?;
        Ok((root, source))
    }

    pub(crate) fn signing_declaration(&self) -> Result<Option<crate::signing::Declaration>> {
        let declaration: Option<crate::signing::Declaration> = self.eval(Attribute::Signing)?;
        if declaration.is_some() && !self.resolved_without_nix() {
            self.signed_inputs
                .get_or_init(|| Attribute::ALL.map(|_| OnceLock::new()).into());
        }
        Ok(declaration)
    }

    pub(crate) fn discover_roots(nix: Nix) -> Result<Self> {
        let git = Git::from_environment();
        let root = git.repository_root()?;
        Self::open_roots(nix, git, root)
    }

    fn open_roots(nix: Nix, git: Git, root: PathBuf) -> Result<Self> {
        let source = declaration_source(&nix, &root)?;
        let (vault_root, projection) = if let DeclarationSource::DeclarationFile { path } = &source
        {
            let declarations = declaration_file::load(path, &root)?;
            let vault_root = declaration_file::vault_root_for(&root, &declarations)?;
            if let Some(named) = std::env::var_os("SAFIX_VAULT_ROOT").filter(|p| !p.is_empty())
                && (vault_root == root || crate::git::named_root(named.into(), true)? != vault_root)
            {
                return Err(Error::DeclarationInvalid {
                    file: declarations.file.clone(),
                    table: "[vault]".to_owned(),
                    rule: "SAFIX_VAULT_ROOT does not match the declared checkout; unset it"
                        .to_owned(),
                });
            }
            (vault_root, Some(declaration_file::resolve(&declarations)?))
        } else {
            (resolve_vault_root(&git, &nix, &root)?, None)
        };
        let profile = std::env::var("SAFIX_PROFILE")
            .ok()
            .filter(|profile| !profile.is_empty());
        let mut workspace = Self::at(root, vault_root, git, nix, Sops::from_environment())
            .with_source(source)
            .with_profile(profile);
        if let Some(projection) = projection {
            workspace.projection = OnceLock::from(projection);
        }
        Ok(workspace)
    }

    /// The same workspace, reading its declarations from `source`.
    #[must_use]
    pub fn with_source(mut self, source: DeclarationSource) -> Self {
        self.source = source;
        self
    }

    /// The same workspace, with a profile selected, or the default profile
    /// when `profile` is `None`. `--profile` is applied through this after
    /// discovery has read `SAFIX_PROFILE`, so the flag wins.
    #[must_use]
    pub fn with_profile(mut self, profile: Option<String>) -> Self {
        if profile.is_some() {
            self.profile = profile;
        }
        self
    }

    /// Where this run's declarations come from.
    #[must_use]
    pub fn declaration_source(&self) -> &DeclarationSource {
        &self.source
    }

    /// Where the declarations are written, as a message names it: the
    /// declaration file by its path relative to the repository root, or the
    /// `flake.safix` namespace.
    #[must_use]
    pub fn declared(&self) -> Declared {
        match &self.source {
            DeclarationSource::DeclarationFile { path } => Declared::File(
                path.strip_prefix(&self.root)
                    .unwrap_or(path)
                    .display()
                    .to_string(),
            ),
            DeclarationSource::Flake { .. } | DeclarationSource::NixEntry { .. } => Declared::Flake,
        }
    }

    /// Whether the declarations are a declaration file resolved without nix.
    #[must_use]
    pub fn resolved_without_nix(&self) -> bool {
        matches!(self.source, DeclarationSource::DeclarationFile { .. })
    }

    pub(crate) fn managed_machines(&self) -> Result<std::collections::BTreeSet<String>> {
        if self.resolved_without_nix() {
            return Ok(std::collections::BTreeSet::new());
        }
        self.nix.managed_machines(&self.root)
    }

    pub(crate) fn machine_install(
        &self,
        machine: &str,
        user: Option<&str>,
    ) -> Result<declaration_file::MachineInstall> {
        match &self.source {
            DeclarationSource::DeclarationFile { path } => {
                let declarations = declaration_file::load(path, &self.root)?;
                declaration_file::select_machine(&declarations, machine, user)
            }
            DeclarationSource::Flake { .. } | DeclarationSource::NixEntry { .. } => {
                self.nix.machine_install(&self.root, machine, user)
            }
        }
    }

    /// Refuse a verb that edits nix declarations when there are none to edit.
    ///
    /// Called by such a verb before it reads or writes anything, so a refusal
    /// leaves the tree as it found it. `remedy` is what to write in
    /// `safix.toml` instead, starting with its own separator, or empty.
    ///
    /// # Errors
    ///
    /// [`Error::NeedsNix`] under a declaration file.
    pub fn require_nix(
        &self,
        verb: &'static str,
        reason: &'static str,
        remedy: String,
    ) -> Result<()> {
        if self.resolved_without_nix() {
            return Err(Error::NeedsNix {
                verb,
                reason,
                remedy,
            });
        }
        Ok(())
    }

    /// The selected profile: `--profile`, else `SAFIX_PROFILE`, else
    /// `default`.
    #[must_use]
    pub fn profile(&self) -> &str {
        self.profile.as_deref().unwrap_or(DEFAULT_PROFILE)
    }

    /// Whether a profile was selected explicitly rather than defaulted.
    #[must_use]
    pub fn profile_selected(&self) -> bool {
        self.profile.is_some()
    }

    /// Refuse a selected profile the declarations do not declare.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownProfile`], or whatever reading the contract refuses.
    pub fn require_profile(&self) -> Result<()> {
        let Some(profile) = &self.profile else {
            return Ok(());
        };
        let contract = self.contract()?;
        if contract.profiles.contains_key(profile) {
            return Ok(());
        }
        Err(Error::UnknownProfile {
            profile: profile.clone(),
            declared: contract.profiles().map(str::to_owned).collect(),
        })
    }

    /// What each declaration promises its consumer, per profile.
    ///
    /// # Errors
    ///
    /// [`Error::NixEvalFailed`] or [`Error::NixSchemaMismatch`] from nix, or a
    /// declaration-file refusal from the resolver built in.
    pub fn contract(&self) -> Result<&Contract> {
        cached(&self.contract, || self.eval(Attribute::Contract))
    }

    /// [`Workspace::contract`] where reading it evaluates no nix: under a
    /// declaration file the built-in resolver reads, or once it has been read.
    ///
    /// # Errors
    ///
    /// As [`Workspace::contract`].
    pub fn contract_at_hand(&self) -> Result<Option<&Contract>> {
        if self.resolved_without_nix() {
            return self.contract().map(Some);
        }
        Ok(self.contract.get())
    }

    /// How strictly the repository requires a reason before a value is
    /// revealed, as the declarations state it.
    ///
    /// # Errors
    ///
    /// [`Error::NixEvalFailed`] or [`Error::NixSchemaMismatch`] from nix, or a
    /// declaration-file refusal from the resolver built in.
    pub fn require_reason(&self) -> Result<crate::access::Level> {
        self.verify_rules(|| crate::signing::declarations::Selection::one("policy/requireReason"))?;
        self.eval(Attribute::RequireReason)
    }

    /// The placement name `name` is stored under in the selected profile.
    ///
    /// The name itself in the default profile and for an entry the selected
    /// profile does not declare, so a name a declaration file does not reach
    /// resolves exactly as it always has.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownProfile`], [`Error::EntryNotStored`] for an entry the
    /// profile asks for each run, or whatever reading the contract refuses.
    pub fn placement_name(&self, name: &str) -> Result<String> {
        if self.profile() == DEFAULT_PROFILE {
            return Ok(name.to_owned());
        }
        self.require_profile()?;
        let declared = self.contract()?.entry(self.profile(), name);
        // The default profile's value of the same name must not stand in.
        if declared.is_some_and(|entry| !entry.stored) {
            return Err(Error::EntryNotStored {
                name: name.to_owned(),
                read_by: None,
            });
        }
        Ok(declared
            .and_then(|entry| entry.placement.clone())
            .unwrap_or_else(|| name.to_owned()))
    }

    /// [`Workspace::resolve`], with `name` read in the selected profile.
    ///
    /// # Errors
    ///
    /// Every refusal of [`Workspace::resolve`] and of
    /// [`Workspace::placement_name`].
    pub fn resolve_in_profile(&self, user: &str, name: &str) -> Result<&Placement> {
        let placement = self.placement_name(name)?;
        self.resolve(user, &placement)
    }

    /// The projection of the declaration file, resolved once.
    pub(crate) fn projection(&self) -> Result<&Projection> {
        cached(&self.projection, || {
            let DeclarationSource::DeclarationFile { path } = &self.source else {
                return Err(Error::NeedsNix {
                    verb: "resolve",
                    reason: "these declarations are evaluated by nix",
                    remedy: String::new(),
                });
            };
            declaration_file::resolve(&declaration_file::load(path, &self.root)?)
        })
    }

    // A review compares several projections. Evaluate them together from one Nix tree.
    pub(crate) fn snapshot_inputs(&self, attributes: &[Attribute]) -> Result<()> {
        if self.resolved_without_nix() {
            return Ok(());
        }
        let inputs = self
            .signed_inputs
            .get_or_init(|| Attribute::ALL.map(|_| OnceLock::new()).into());
        let values = self.nix.inputs(&self.root, attributes)?;
        let changed = || Error::RemovalRefused {
            reason: "The declarations changed during review. Start again.".to_owned(),
        };
        if values.len() != attributes.len() {
            return Err(changed());
        }
        for (attribute, value) in attributes.iter().zip(values) {
            let cell = inputs.get(*attribute as usize).ok_or_else(changed)?;
            if let Err(other) = cell.set(value)
                && cell.get() != Some(&other)
            {
                return Err(changed());
            }
        }
        Ok(())
    }

    /// One attribute, from whichever resolver this run's declarations need.
    pub(crate) fn signed_input(&self, attribute: Attribute) -> Result<&serde_json::Value> {
        if self.resolved_without_nix() {
            return Ok(self.projection()?.value(attribute));
        }
        let input = self
            .signed_inputs
            .get()
            .and_then(|inputs| inputs.get(attribute as usize))
            .ok_or_else(|| Error::SigningRefused {
                reason: "No signed projection. Reload the declarations.".to_owned(),
            })?;
        cached(input, || self.nix.eval_json(&self.root, attribute))
    }

    fn eval<T: DeserializeOwned>(&self, attribute: Attribute) -> Result<T> {
        if self.resolved_without_nix() || self.signed_inputs.get().is_some() {
            T::deserialize(self.signed_input(attribute)?).map_err(|cause| {
                Error::NixSchemaMismatch {
                    attribute: attribute.declared_as(),
                    cause: cause.to_string(),
                }
            })
        } else {
            self.nix.eval_json(&self.root, attribute)
        }
    }

    /// Write the recipient policy to `destination`, creating it first.
    ///
    /// The file is left behind when the evaluation fails, as
    /// [`Nix::eval_raw_to`] leaves it; the caller renames it into place on
    /// success.
    ///
    /// # Errors
    ///
    /// [`Error::FileUnwritable`], or whatever the resolver refuses.
    pub fn write_policy_to(&self, destination: &Path) -> Result<()> {
        if self.resolved_without_nix() {
            let text = self.projection()?.policy_text();
            std::fs::write(destination, text).map_err(|cause| Error::FileUnwritable {
                path: destination.display().to_string(),
                cause,
            })
        } else {
            self.nix
                .eval_raw_to(&self.root, Attribute::PolicyText, destination)
        }
    }

    /// A workspace at a named root, with drivers given rather than discovered.
    #[must_use]
    pub fn at(root: PathBuf, vault_root: PathBuf, git: Git, nix: Nix, sops: Sops) -> Self {
        Self {
            source: DeclarationSource::Flake { root: root.clone() },
            root,
            vault_root,
            nix,
            git,
            sops,
            signed: None,
            rotation_guard: None,
            staged: false,
            unmerged: OnceLock::new(),
            placements: OnceLock::new(),
            audiences: OnceLock::new(),
            governed_files: OnceLock::new(),
            recipients: OnceLock::new(),
            delegation: OnceLock::new(),
            generator_plan: OnceLock::new(),
            bridge: OnceLock::new(),
            keepassxc: OnceLock::new(),
            pass: OnceLock::new(),
            bitwarden: OnceLock::new(),
            onepassword: OnceLock::new(),
            stores: OnceLock::new(),
            subjects: OnceLock::new(),
            age_plugins: OnceLock::new(),
            rotation: OnceLock::new(),
            vault_creation_rules_text: OnceLock::new(),
            profile: None,
            projection: OnceLock::new(),
            signed_inputs: OnceLock::new(),
            contract: OnceLock::new(),
        }
    }

    /// The repository root every path here is relative to.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// The git driver.
    #[must_use]
    pub fn git(&self) -> &Git {
        &self.git
    }

    /// The sops driver.
    #[must_use]
    pub fn sops(&self) -> &Sops {
        &self.sops
    }

    /// The nix driver.
    #[must_use]
    pub fn nix(&self) -> &Nix {
        &self.nix
    }

    /// The absolute path of a repository-relative one, after walking it.
    ///
    /// Every component is read with `symlink_metadata` from the repository
    /// root down, so no link is followed to find out; the first missing one
    /// ends the walk, since a writer creates what is below it.
    ///
    /// # Errors
    ///
    /// [`Error::StoragePathUnwalkable`] when a component is a symbolic link,
    /// is named `.git`, or is not a plain name, and [`Error::FileUnreadable`]
    /// when one cannot be read.
    pub fn absolute(&self, relative: &str) -> Result<PathBuf> {
        beneath(&self.root, relative, false)
    }

    /// The vault repository root, which equals [`Workspace::root`] when no
    /// vault is declared.
    #[must_use]
    pub fn vault_root(&self) -> &Path {
        &self.vault_root
    }

    pub(crate) fn display_document(&self, file: &str) -> String {
        if self.signed.is_none() || self.vault_root() == self.root() {
            return file.to_owned();
        }
        let root = self
            .vault_root()
            .strip_prefix(self.root())
            .unwrap_or(self.vault_root());
        root.join(file).display().to_string()
    }

    pub(crate) fn document_root(&self) -> &Path {
        self.signed
            .as_ref()
            .map_or_else(|| self.vault_root(), crate::signing::Session::root)
    }

    /// Challenge the signer before consuming a source whose target files are not yet known.
    ///
    /// # Errors
    ///
    /// Returns a signing refusal when no declared signer can sign the challenge.
    pub fn prepare_import(&self) -> Result<()> {
        if let Some(session) = &self.signed {
            session.author(self)?;
        }
        Ok(())
    }

    pub(crate) fn prepare_write(&self, entry: &Placement) -> Result<()> {
        self.prepare_writes(&[entry])
    }

    /// Everything one command writes, so that it asks about access once.
    pub(crate) fn prepare_writes(&self, entries: &[&Placement]) -> Result<()> {
        for entry in entries {
            crate::stamps::read(self, entry)?;
            crate::service_rotation::refuse_replacement(self, entry)?;
        }
        if let Some(session) = &self.signed {
            let writes: Vec<_> = entries.iter().map(|p| (*p).into()).collect();
            session.approve(self, &writes, crate::signing::Losses::Ignore)?;
        }
        Ok(())
    }

    /// Ask before a value from outside safix's own files is signed, when it
    /// comes from a file that anyone who can push may have replaced.
    pub(crate) fn admit_foreign(&self, from: Option<&Path>, entry: &str) -> Result<()> {
        match (&self.signed, from) {
            (Some(_), Some(path)) if self.shares(path) => {
                crate::signing::admit_foreign(path, entry)
            }
            _ => Ok(()),
        }
    }

    /// Whether a path lies in the declaration repository or the vault.
    pub(crate) fn shares(&self, path: &Path) -> bool {
        let path = crate::foreign::canonical(path);
        [self.root(), self.vault_root()]
            .into_iter()
            .any(|root| path.starts_with(crate::foreign::canonical(root)))
    }

    pub(crate) fn commit_documents(
        &self,
        progress: &dyn crate::progress::Progress,
        message: &str,
        paths: &[String],
    ) -> Result<()> {
        if self.staged {
            if let Some(session) = &self.signed {
                session.commit(self, progress, message, paths)?;
            }
            return Ok(());
        }
        let identity = self.git.author_identity(self.root())?;
        self.commit_vault_files(progress, message, paths, &identity)
    }

    /// The message a commit at the vault root carries: `message` with no vault
    /// declared, and one naming nothing with one, because a commit message is
    /// as visible to the vault's host as a file name is.
    #[must_use]
    pub(crate) fn vault_message<'a>(&self, message: &'a str) -> &'a str {
        if self.vault_root == self.root {
            message
        } else {
            "chore(safix): update the vault"
        }
    }

    /// The absolute path of a vault-relative one, walked as
    /// [`Workspace::absolute`] walks a repository-relative one.
    ///
    /// # Errors
    ///
    /// Those of [`Workspace::absolute`].
    pub fn vault_absolute(&self, relative: &str) -> Result<PathBuf> {
        if self.vault_root.join(".git").exists()
            && cached(&self.unmerged, || crate::merge::index(self))?.contains_key(relative)
        {
            return Err(Error::ConflictEntries {
                file: relative.to_owned(),
            });
        }
        if let Some(session) = &self.signed {
            return session.path(self, relative);
        }
        beneath(&self.vault_root, relative, self.vault_root != self.root)
    }

    /// Whether a vault-relative file exists, answered after the walk
    /// [`Workspace::vault_absolute`] makes.
    ///
    /// # Errors
    ///
    /// Those of [`Workspace::absolute`].
    pub fn vault_exists(&self, relative: &str) -> Result<bool> {
        Ok(self.vault_absolute(relative)?.exists())
    }

    /// `user -> name -> placement`.
    ///
    /// # Errors
    ///
    /// [`Error::NixEvalFailed`] or [`Error::NixSchemaMismatch`].
    pub fn placements(&self) -> Result<&Placements> {
        cached(&self.placements, || self.eval(Attribute::Placements))
    }

    /// `file -> who can open it`.
    ///
    /// # Errors
    ///
    /// [`Error::NixEvalFailed`] or [`Error::NixSchemaMismatch`].
    pub fn audiences(&self) -> Result<&Audiences> {
        cached(&self.audiences, || self.eval(Attribute::Audiences))
    }

    /// `policy -> { every_seconds }`, every declared rotation policy.
    ///
    /// # Errors
    ///
    /// [`Error::NixEvalFailed`] or [`Error::NixSchemaMismatch`].
    pub fn rotation_policies(&self) -> Result<&RotationPolicies> {
        cached(&self.rotation, || self.eval(Attribute::Rotation))
    }

    /// Which files the recipient policy governs.
    ///
    /// # Errors
    ///
    /// [`Error::NixEvalFailed`] or [`Error::NixSchemaMismatch`].
    pub fn governed_files(&self) -> Result<&GovernedFiles> {
        cached(&self.governed_files, || self.eval(Attribute::GovernedFiles))
    }

    /// `user -> every age key that user can open a file with`.
    ///
    /// # Errors
    ///
    /// [`Error::NixEvalFailed`] or [`Error::NixSchemaMismatch`].
    pub fn recipients(&self) -> Result<&Recipients> {
        cached(&self.recipients, || self.eval(Attribute::Recipients))
    }

    /// Who may scaffold for whom, and over which groups.
    ///
    /// # Errors
    ///
    /// [`Error::NixEvalFailed`] or [`Error::NixSchemaMismatch`].
    pub fn delegation(&self) -> Result<&Delegation> {
        cached(&self.delegation, || self.eval(Attribute::Delegation))
    }

    /// `user -> what may run, in which order, reading and writing what`.
    ///
    /// # Errors
    ///
    /// [`Error::NixEvalFailed`] or [`Error::NixSchemaMismatch`].
    pub fn generator_plan(&self) -> Result<&GeneratorPlan> {
        cached(&self.generator_plan, || self.eval(Attribute::GeneratorPlan))
    }

    /// The clan this consumer bridges to, and every mapping declared for it.
    ///
    /// # Errors
    ///
    /// [`Error::NixEvalFailed`] or [`Error::NixSchemaMismatch`].
    pub fn bridge(&self) -> Result<&Bridge> {
        cached(&self.bridge, || self.eval(Attribute::Bridge))
    }

    /// The password database this consumer mirrors into, and every mapping
    /// declared for it.
    ///
    /// # Errors
    ///
    /// [`Error::NixEvalFailed`] or [`Error::NixSchemaMismatch`].
    pub fn keepassxc(&self) -> Result<&Keepassxc> {
        cached(&self.keepassxc, || self.eval(Attribute::Keepassxc))
    }

    /// The `pass` store this consumer mirrors into, and every mapping declared
    /// for it.
    ///
    /// # Errors
    ///
    /// [`Error::NixEvalFailed`] or [`Error::NixSchemaMismatch`].
    pub fn pass(&self) -> Result<&Pass> {
        cached(&self.pass, || self.eval(Attribute::Pass))
    }

    /// The vault this consumer mirrors into, and every mapping declared for
    /// it.
    ///
    /// # Errors
    ///
    /// [`Error::NixEvalFailed`] or [`Error::NixSchemaMismatch`].
    pub fn bitwarden(&self) -> Result<&Bitwarden> {
        cached(&self.bitwarden, || self.eval(Attribute::Bitwarden))
    }

    /// The 1Password mirror this consumer declares, and every mapping declared
    /// for it.
    ///
    /// # Errors
    ///
    /// [`Error::NixEvalFailed`] or [`Error::NixSchemaMismatch`].
    pub fn onepassword(&self) -> Result<&OnePassword> {
        cached(&self.onepassword, || self.eval(Attribute::OnePassword))
    }

    /// Every store target added since the first four that this consumer
    /// declares, by word, with its settings and mappings.
    ///
    /// # Errors
    ///
    /// [`Error::NixEvalFailed`] or [`Error::NixSchemaMismatch`].
    pub fn stores(&self) -> Result<&crate::target_report::Stores> {
        cached(&self.stores, || self.eval(Attribute::Stores))
    }

    /// The subject records: every declared machine, service and group.
    ///
    /// # Errors
    ///
    /// [`Error::NixEvalFailed`] or [`Error::NixSchemaMismatch`].
    pub fn subjects(&self) -> Result<&Subjects> {
        cached(&self.subjects, || self.eval(Attribute::Subjects))
    }

    /// The alphabet a declared name is drawn from, unanchored.
    ///
    /// Uncached, because the one caller judges one name with it.
    ///
    /// # Errors
    ///
    /// [`Error::NixEvalFailed`] or [`Error::NixSchemaMismatch`].
    pub fn name_regex(&self) -> Result<String> {
        if self.resolved_without_nix() {
            return self.eval(Attribute::NameRegex);
        }
        self.nix.eval_raw(&self.root, Attribute::NameRegex)
    }

    /// The consumer's onboarding invocation, or the empty string when none is
    /// configured.
    ///
    /// A consumer who sets nothing is deliberately indistinguishable from one
    /// whose flake safix cannot see: both mean onboarding does less rather than
    /// that something is wrong.
    ///
    /// # Errors
    ///
    /// [`Error::NixEvalFailed`] or [`Error::NixSchemaMismatch`].
    pub fn onboarding_hook(&self) -> Result<String> {
        self.verify_rules(|| crate::signing::declarations::Selection::one("hook/onboarding"))?;
        let hook: Option<String> = self.eval(Attribute::OnboardingHook)?;
        Ok(hook.unwrap_or_default())
    }

    /// The consumer's enrollment invocation, or the empty string when none is
    /// configured.
    ///
    /// Absent and unset are the same answer, for the reason
    /// [`onboarding_hook`](Self::onboarding_hook) gives: both mean enrollment
    /// does less rather than that something is wrong.
    ///
    /// # Errors
    ///
    /// [`Error::NixEvalFailed`] or [`Error::NixSchemaMismatch`].
    pub fn enroll_hook(&self) -> Result<String> {
        self.verify_rules(|| crate::signing::declarations::Selection::one("hook/enroll"))?;
        let hook: Option<String> = self.eval(Attribute::EnrollHook)?;
        Ok(hook.unwrap_or_default())
    }

    /// The age plugins these declarations may encrypt to, the card plugin
    /// included; the card plugin alone when the flake publishes none.
    ///
    /// # Errors
    ///
    /// [`Error::NixEvalFailed`] or [`Error::NixSchemaMismatch`].
    pub fn age_plugins(&self) -> Result<&crate::recipient::Plugins> {
        cached(&self.age_plugins, || {
            self.verify_rules(|| {
                crate::signing::declarations::Selection::one("policy/agePlugins")
            })?;
            let declared: Option<crate::recipient::Plugins> = self.eval(Attribute::AgePlugins)?;
            Ok(declared.unwrap_or_default())
        })
    }

    /// The recipient policy the declarations imply, as text.
    ///
    /// Uncached, because the one caller compares it against the committed file
    /// once and a second reader of it would be a second answer to the same
    /// question.
    ///
    /// # Errors
    ///
    /// [`Error::NixEvalFailed`] or [`Error::NixSchemaMismatch`].
    pub fn policy_text(&self) -> Result<String> {
        if self.resolved_without_nix() {
            return Ok(self.projection()?.policy_text().to_owned());
        }
        self.nix.eval_raw(&self.root, Attribute::PolicyText)
    }

    /// The user a bare invocation means.
    ///
    /// The login name when the declarations name it, which is the case this
    /// exists for: the operator on their own workstation. A machine whose login
    /// name is not a declared user falls through to the sole declared holder
    /// when there is exactly one, and is otherwise told to name the user,
    /// because guessing between two people's custody is the one guess with a
    /// disclosure at the end of it.
    ///
    /// # Errors
    ///
    /// [`Error::NoDefaultUser`] when neither rule picks one.
    pub fn default_user(&self) -> Result<String> {
        let placements = self.placements()?;
        let login = login_name();
        default_user_among(
            &login,
            placements.users().map(|user| {
                let holds = placements
                    .held_by(user)
                    .is_some_and(|held| !held.is_empty());
                (user, holds)
            }),
        )
        .map_err(|holders| Error::NoDefaultUser {
            login,
            holders,
            declarations: self.declared(),
        })
    }

    /// Where one user's one name lives, refusing anything the declarations do
    /// not place.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownUser`], [`Error::UnknownName`], [`Error::NoFileForName`]
    /// or [`Error::NotAYamlPath`].
    pub fn resolve(&self, user: &str, name: &str) -> Result<&Placement> {
        let placements = self.placements()?;
        let held = placements.held_by(user).ok_or_else(|| Error::UnknownUser {
            user: user.to_owned(),
            declared: placements.users().map(str::to_owned).collect(),
            declarations: self.declared(),
        })?;
        let placement = held
            .get(name)
            .ok_or_else(|| self.unheld(user, name, held.keys().cloned().collect()))?;

        if placement.file.is_empty() {
            return Err(Error::NoFileForName {
                name: name.to_owned(),
            });
        }
        // Byte-wise and case-sensitive, because the suffix being matched is the
        // literal `\.yaml$` every generated `path_regex` ends in: a `.YAML`
        // path is one no creation rule covers, so treating it as equivalent
        // would admit exactly the file that fails closed at encryption time.
        if matches!(placement.format, crate::ciphertext::Format::Yaml)
            && !placement.file.as_bytes().ends_with(b".yaml")
        {
            return Err(Error::NotAYamlPath {
                name: name.to_owned(),
                file: placement.file.clone(),
            });
        }
        Ok(placement)
    }

    /// The refusal for a name `user` holds no placement of: that a run asks for
    /// it, when it is declared `stored = false`, and otherwise that nobody
    /// declares it for them.
    pub(crate) fn unheld(&self, user: &str, name: &str, held: Vec<String>) -> Error {
        let unstored = self.contract().is_ok_and(|contract| {
            contract.profiles.iter().any(|(profile, entries)| {
                entries.iter().any(|(entry, declared)| {
                    !declared.stored
                        && crate::declaration_file::names::placement_name(entry, profile) == name
                })
            })
        });
        if unstored {
            return Error::EntryNotStored {
                name: name.to_owned(),
                read_by: None,
            };
        }
        Error::UnknownName {
            user: user.to_owned(),
            name: name.to_owned(),
            held,
            declarations: self.declared(),
        }
    }

    /// The file holding an entry's value, or `None` where there is none yet: its
    /// document, or for a public output its plaintext file.
    ///
    /// A document that exists without the entry's key is not told apart here;
    /// [`Workspace::stored_value`] refuses it.
    ///
    /// # Errors
    ///
    /// Whatever [`Workspace::vault_absolute`] refuses.
    pub fn stored_at(&self, placement: &Placement) -> Result<Option<PathBuf>> {
        if let Some(public) = &placement.public {
            let path = self.vault_absolute(public)?;
            return Ok(crate::public::holds_a_value(&path).then_some(path));
        }
        let path = self.vault_absolute(&placement.file)?;
        Ok(path.exists().then_some(path))
    }

    /// The value [`Workspace::stored_at`] found at `path`: a document's,
    /// decrypted, and a public output's as it is.
    ///
    /// # Errors
    ///
    /// [`Error::FileUnreadable`] for a public output that cannot be opened, and
    /// whatever [`Sops::decrypt_key`] refuses.
    pub fn stored_value(
        &self,
        placement: &Placement,
        path: &Path,
    ) -> Result<crate::sops::Decrypted> {
        if placement.public.is_none() {
            return self.sops().decrypt_key(path, &placement.key);
        }
        let mut file = std::fs::File::open(path).map_err(|cause| Error::FileUnreadable {
            path: path.display().to_string(),
            cause,
        })?;
        Ok(crate::sops::Decrypted {
            value: crate::secret::Secret::read_from(&mut file)?,
            status: 0,
        })
    }

    /// The refusal for an entry [`Workspace::stored_at`] found nothing for.
    #[must_use]
    pub fn no_value_yet(user: &str, name: &str, placement: &Placement) -> Error {
        Error::NoValueYet {
            file: placement.stored_file().to_owned(),
            name: name.to_owned(),
            user: user.to_owned(),
            verb: if placement.public.is_some() {
                "generate"
            } else {
                "set"
            },
        }
    }

    /// Refuse to write a value onto a public output, which only its generator
    /// writes. Every verb that takes a value asks this before it asks for one.
    ///
    /// # Errors
    ///
    /// [`Error::PublicNotEditable`], and whatever reading the placements
    /// refuses.
    pub fn refuse_public_output(
        &self,
        user: &str,
        name: &str,
        placement: &Placement,
    ) -> Result<()> {
        let Some(public) = &placement.public else {
            return Ok(());
        };
        let placements = self.placements()?;
        let minter = placements.minted_by(user, name).unwrap_or(user);
        let entry = placements
            .producer_of(minter, name)
            .map_or(name, |(entry, _)| entry);
        let again = if self.stored_at(placement)?.is_some() {
            " --regenerate"
        } else {
            ""
        };
        Err(Error::PublicNotEditable {
            name: name.to_owned(),
            path: public.clone(),
            generate: format!("safix generate{again} {minter} {entry}"),
        })
    }

    /// Refuse a user the declarations do not name, without resolving a name.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownUser`].
    pub fn require_user(&self, user: &str) -> Result<()> {
        let placements = self.placements()?;
        if placements.declares(user) {
            return Ok(());
        }
        Err(Error::UnknownUser {
            user: user.to_owned(),
            declared: placements.users().map(str::to_owned).collect(),
            declarations: self.declared(),
        })
    }

    /// The text of a repository-relative file, or nothing when it does not
    /// exist.
    ///
    /// # Errors
    ///
    /// [`Error::StoragePathUnwalkable`] as [`Workspace::absolute`] raises it,
    /// and [`Error::FileUnreadable`] when the file exists and cannot be read.
    pub fn read_relative(&self, relative: &str) -> Result<Option<String>> {
        read_text(&self.absolute(relative)?)
    }

    /// The text of a vault-relative file, or nothing when it does not exist.
    ///
    /// # Errors
    ///
    /// [`Error::StoragePathUnwalkable`] as [`Workspace::vault_absolute`]
    /// raises it, and [`Error::FileUnreadable`] when the file exists and
    /// cannot be read.
    pub fn read_vault_relative(&self, relative: &str) -> Result<Option<String>> {
        read_text(&self.vault_absolute(relative)?)
    }

    /// The vault's disposable creation rules, `null` exactly when
    /// [`Attribute::VaultDeclared`] is `false`.
    ///
    /// Cached like every other evaluation here, and read only by
    /// [`Workspace::stage_vault_rules`] — a caller wanting to know whether a
    /// vault is declared reads `vault_root() != root()` instead, which needs
    /// no evaluation at all.
    ///
    /// # Errors
    ///
    /// [`Error::NixEvalFailed`] or [`Error::NixSchemaMismatch`].
    fn vault_creation_rules_text(&self) -> Result<Option<&str>> {
        cached(&self.vault_creation_rules_text, || {
            self.eval(Attribute::VaultCreationRulesText)
        })
        .map(Option::as_deref)
    }

    /// Render the vault's disposable creation rules to a scratch file inside
    /// the vault working tree, registered for removal before it is created —
    /// the mechanism for reaching a vault-rooted document with
    /// `encrypt` or `updatekeys` when no committed `.sops.yaml` sits there.
    ///
    /// `None` when no vault is declared, which is also when the caller's
    /// `--config` argument is omitted rather than pointed at an empty file:
    /// [`Attribute::VaultCreationRulesText`] answers `null` in exactly that
    /// case, so nothing is written and nothing is registered.
    ///
    /// # Errors
    ///
    /// Whatever evaluating [`Attribute::VaultCreationRulesText`] failed with,
    /// and [`Error::FileUnwritable`] when the scratch file cannot be written.
    pub fn stage_vault_rules(&self) -> Result<Option<PathBuf>> {
        if let Some(session) = &self.signed {
            let config = session.root().join(VAULT_RULES_FILE);
            if let Some(text) = self.vault_creation_rules_text()? {
                std::fs::write(&config, text).map_err(|cause| Error::FileUnwritable {
                    path: config.display().to_string(),
                    cause,
                })?;
            } else {
                self.write_policy_to(&config)?;
            }
            return Ok(Some(config));
        }
        let Some(text) = self.vault_creation_rules_text()? else {
            return Ok(None);
        };
        let path = self.vault_absolute(VAULT_RULES_FILE)?;
        crate::scratch::register_file(&path);
        std::fs::write(&path, text).map_err(|cause| Error::FileUnwritable {
            path: path.display().to_string(),
            cause,
        })?;
        Ok(Some(path))
    }

    /// Whether the vault's `.gitignore` already covers the scratch rules
    /// file [`Workspace::stage_vault_rules`] writes — the second,
    /// independent guarantee beside the scratch registry's own
    /// sweep-on-every-exit-path guarantee.
    ///
    /// Read by both [`crate::check`]'s drift finding and [`crate::fix`]'s
    /// `.gitignore` write during migration, so the two ask the same question
    /// rather than two that could disagree. Always `false` where no vault is
    /// declared, since nothing is ever created there for a `.gitignore` to
    /// have to cover — a caller wanting that distinction reads
    /// `vault_root() != root()` first.
    ///
    /// # Errors
    ///
    /// [`Error::FileUnreadable`] when a `.gitignore` exists and cannot be
    /// read.
    pub fn vault_gitignore_covers_rules(&self) -> Result<bool> {
        let anchored = format!("/{VAULT_RULES_FILE}");
        Ok(self.read_vault_relative(".gitignore")?.is_some_and(|text| {
            text.lines()
                .map(str::trim)
                .any(|line| line == VAULT_RULES_FILE || line == anchored)
        }))
    }

    /// The lock-bump disclosure printed after a vault-root commit
    /// lands: the requirement that a consuming build sees nothing until the
    /// declaring flake's lock entry for the vault is updated, plus the exact
    /// `nix flake update <name>` line when the declaring flake's lock
    /// file settles on exactly one input matching [`Workspace::vault_root`].
    ///
    /// Callers guard this behind `vault_root() != root()` themselves rather
    /// than this checking it internally: `set`, `generate` and `enroll` each
    /// already know whether their commit landed at the vault root before
    /// calling this, and a caller that answers `false` to that question has
    /// nothing to disclose in the first place.
    #[must_use]
    pub fn disclose_lock_bump(&self) -> String {
        crate::lock_bump::disclosure(&self.nix, &self.root, &self.vault_root)
    }

    /// Refuse when any path under a storage root the declarations name, or
    /// the recipient policy beside them, passes through a symbolic link, a
    /// `.git` directory or a component that is not a plain name.
    ///
    /// Every verb that writes asks this first, before any subprocess runs and
    /// before any staging is created, so a run that would have to refuse
    /// part-way through its writes refuses before the first instead. The
    /// paths are the ones [`crate::check`] reports on.
    ///
    /// # Errors
    ///
    /// [`Error::StoragePathUnwalkable`] for the first such path, and whatever
    /// evaluating the placements or the governed set refuses with.
    pub fn refuse_unwalkable_storage(&self) -> Result<()> {
        let in_vault = self.vault_root != self.root;
        for (relative, vault) in storage_paths(in_vault, self.governed_files()?, self.placements()?)
        {
            if vault {
                self.vault_absolute(&relative)?;
            } else {
                self.absolute(&relative)?;
            }
        }
        self.absolute(".sops.yaml")?;
        self.absolute(".sops.yaml.new")?;
        if in_vault {
            self.vault_absolute(".gitignore")?;
            self.vault_absolute(VAULT_RULES_FILE)?;
        }
        Ok(())
    }
}

/// The user a bare invocation means, given the login name and, for each
/// declared user, whether they hold anything: the login name when it is
/// declared, the sole holder otherwise.
///
/// Shared by [`Workspace::default_user`] and by anything that has the same
/// names from somewhere other than an evaluation, so the rule is stated once.
///
/// # Errors
///
/// The number of holders when neither rule picks one.
pub fn default_user_among<'a>(
    login: &str,
    users: impl IntoIterator<Item = (&'a str, bool)>,
) -> std::result::Result<String, usize> {
    let mut holders = Vec::new();
    for (user, holds) in users {
        if user == login {
            return Ok(login.to_owned());
        }
        if holds {
            holders.push(user);
        }
    }
    match holders.as_slice() {
        [only] => Ok((*only).to_owned()),
        _ => Err(holders.len()),
    }
}

/// `$USER`, or what `id -un` says when it is unset or empty.
///
/// A subprocess rather than a library call because that is what the shell
/// runtime does, and the two have to answer the same on a machine where the
/// environment and the password database disagree.
#[must_use]
pub fn login_name() -> String {
    if let Ok(user) = std::env::var("USER")
        && !user.is_empty()
    {
        return user;
    }
    Command::new("id")
        .arg("-un")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()
        .and_then(|output| String::from_utf8(output.stdout).ok())
        .map_or_else(String::new, |name| name.trim_end_matches('\n').to_owned())
}

/// `OnceLock::get_or_init` with a fallible initializer.
///
/// A racing second caller computes a value that is then dropped rather than
/// stored, which costs one duplicate evaluation and never two answers.
fn cached<T>(cell: &OnceLock<T>, load: impl FnOnce() -> Result<T>) -> Result<&T> {
    if let Some(value) = cell.get() {
        return Ok(value);
    }
    let value = load()?;
    Ok(cell.get_or_init(|| value))
}

/// The vault root discovery and cross-validation.
///
/// Resolved once, at [`Workspace::discover_with`], because both mismatch
/// refusals and the git-repository check below must run before anything is
/// evaluated or written.
/// Which declarations a run reads: a `.toml` entry is a declaration file, any
/// other entry is nix; without one, a `safix.toml` at the repository root is
/// a declaration file unless it asks for the nix resolver, and otherwise the
/// flake is.
pub(crate) fn declaration_source(nix: &Nix, root: &Path) -> Result<DeclarationSource> {
    if let Some(entry) = nix.entry() {
        let path = entry.to_path_buf();
        return Ok(
            if entry
                .extension()
                .is_some_and(|extension| extension == "toml")
            {
                let path = std::path::absolute(&path).map_err(|cause| Error::FileUnreadable {
                    path: path.display().to_string(),
                    cause,
                })?;
                DeclarationSource::DeclarationFile { path }
            } else {
                DeclarationSource::NixEntry { path }
            },
        );
    }
    let start = std::env::current_dir().unwrap_or_else(|_| root.to_path_buf());
    let source = declaration_source_from(&start, root)?;
    // Nix would search the parents and then explain itself at length.
    if matches!(source, DeclarationSource::Flake { .. }) && !root.join("flake.nix").exists() {
        return Err(Error::ProjectMissing {
            root: root.display().to_string(),
        });
    }
    Ok(source)
}

/// The declarations a run started in `start` reads when no entry is named: the
/// root's `safix.toml` unless it defers to nix, and otherwise the flake.
fn declaration_source_from(start: &Path, root: &Path) -> Result<DeclarationSource> {
    let Some(path) = declaration_file::find(start, root)? else {
        return Ok(DeclarationSource::Flake {
            root: root.to_path_buf(),
        });
    };
    Ok(match declaration_file::root_resolver(root)? {
        Resolver::Rust => DeclarationSource::DeclarationFile { path },
        Resolver::Nix => DeclarationSource::Flake {
            root: root.to_path_buf(),
        },
    })
}

fn resolve_vault_root(git: &Git, nix: &Nix, root: &Path) -> Result<PathBuf> {
    let named = std::env::var_os("SAFIX_VAULT_ROOT")
        .filter(|named| !named.is_empty())
        .map(PathBuf::from);
    let declared: bool = nix.eval_json(root, Attribute::VaultDeclared)?;
    let vault_root = match (named, declared) {
        (None, false) => root.to_path_buf(),
        (Some(path), true) => crate::git::named_root(path, true)?,
        (None, true) => return Err(Error::VaultDeclaredWithoutRoot),
        (Some(path), false) => {
            return Err(Error::VaultRootWithoutDeclaration {
                path: path.display().to_string(),
            });
        }
    };
    verify_vault_repository(git, &vault_root)?;
    Ok(vault_root)
}

/// The vault-is-a-git-repository refusal.
///
/// Applied to every resolved vault root, including the default one — where no
/// vault is declared `vault_root` equals `root`, and this is what would catch
/// a `SAFIX_REPO_ROOT` named at a non-repository, exactly as it catches a
/// misdirected `SAFIX_VAULT_ROOT`.
fn verify_vault_repository(git: &Git, vault_root: &Path) -> Result<()> {
    let found = git
        .show_toplevel(vault_root)
        .map_err(|_| Error::VaultNotARepository {
            path: vault_root.display().to_string(),
        })?;
    if canonicalized(&found) != canonicalized(vault_root) {
        return Err(Error::VaultRootNotTopLevel {
            named: vault_root.display().to_string(),
            found: found.display().to_string(),
        });
    }
    Ok(())
}

/// The canonical form of a path, or the path itself when it cannot be
/// resolved.
///
/// A path git has just reported as a repository's top level is not expected
/// to fail here; falling back to the path as given rather than propagating a
/// second failure keeps this a comparison rather than a third refusal.
///
/// `pub(crate)` because [`crate::lock_bump`] reuses it for the same
/// comparison against a lock node's own recorded path, which may not exist
/// on disk at all — a stale or speculative entry — and must not fail to
/// compare just because it does not resolve.
pub(crate) fn canonicalized(path: &Path) -> PathBuf {
    std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

/// The text of a file, or nothing when it does not exist.
fn read_text(path: &Path) -> Result<Option<String>> {
    match std::fs::read_to_string(path) {
        Ok(text) => Ok(Some(text)),
        Err(cause) if cause.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(cause) => Err(Error::FileUnreadable {
            path: path.display().to_string(),
            cause,
        }),
    }
}

/// `base` joined with `relative`, refused when [`unwalkable`] stops at a
/// component of `relative`.
///
/// `pub(crate)` for the writer of the declaration file, which is handed a
/// path rather than a workspace.
pub(crate) fn beneath(base: &Path, relative: &str, in_vault: bool) -> Result<PathBuf> {
    if let Some(blocked) = unwalkable(base, relative)? {
        return Err(Error::StoragePathUnwalkable {
            root: base.display().to_string(),
            path: relative.to_owned(),
            at: blocked.at,
            reason: blocked.barrier.reason(),
            in_vault,
            resolved: None,
        });
    }
    Ok(base.join(relative))
}

/// Every path under a storage root the declarations name, each with whether
/// it is vault-relative: the storage roots, then every directory a placement
/// names a file in, then the files themselves — each placement's document,
/// public output, definition record, stamp record and audience record, every
/// governed file, and with a vault declared every readable-layout path a
/// migration moves.
///
/// The set [`crate::check`] reports on and [`Workspace::refuse_unwalkable_storage`]
/// refuses on, so the two cannot disagree about which paths are walked.
pub(crate) fn storage_paths(
    in_vault: bool,
    governed: &GovernedFiles,
    placements: &Placements,
) -> Vec<(String, bool)> {
    let mut directories = vec![
        (governed.encrypted_root.clone(), in_vault),
        (governed.public_root.clone(), in_vault),
        (governed.records_root.clone(), in_vault),
    ];
    if let Some(readable) = &governed.readable_root {
        directories.push((readable.clone(), false));
    }
    let mut files: Vec<(String, bool)> = governed
        .managed
        .iter()
        .chain(&governed.required)
        .map(|file| (file.clone(), in_vault))
        .collect();
    for user in placements.users() {
        for (_, placement) in placements.held_by(user).into_iter().flatten() {
            let record = crate::definition::record_path(placement);
            for path in [
                Some(&placement.file),
                placement.public.as_ref(),
                Some(&record),
                Some(&placement.stamp_record),
                placement.audience_record.as_ref(),
            ]
            .into_iter()
            .flatten()
            {
                if let Some((directory, _)) = path.rsplit_once('/') {
                    directories.push((directory.to_owned(), in_vault));
                }
                files.push((path.clone(), in_vault));
            }
        }
    }
    if in_vault {
        files.extend(
            crate::relocation::secret_documents(placements)
                .into_iter()
                .map(|document| (document.logical_file, false)),
        );
        files.extend(
            crate::relocation::public_leaves(placements)
                .into_iter()
                .chain(crate::relocation::record_leaves(placements))
                .chain(crate::relocation::stamp_leaves(placements))
                .chain(crate::relocation::audience_leaves(placements))
                .map(|leaf| (leaf.logical, false)),
        );
    }
    directories.extend(files);
    directories
}

/// Why a walk stopped at a component.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Barrier {
    /// The component is a symbolic link.
    Link,
    /// The component is named `.git`.
    GitDirectory,
    /// The component is `.` or `..`.
    NotPlain,
    /// The path is absolute or empty, or holds an empty component; the
    /// blocked path is then the whole path, so a message never names an
    /// empty component.
    NotRelative,
}

impl Barrier {
    /// The clause a refusal names the component with.
    pub(crate) const fn reason(self) -> &'static str {
        match self {
            Self::Link => "a symbolic link",
            Self::GitDirectory => "a .git directory",
            Self::NotPlain => "not a plain name",
            Self::NotRelative => {
                "not a relative path of plain names: it is absolute or empty, or has an empty component"
            }
        }
    }
}

/// The component a walk stopped at, and why.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Blocked {
    /// `relative` up to and including the component.
    pub(crate) at: String,
    /// Why it stopped there.
    pub(crate) barrier: Barrier,
}

/// The first component of `relative`, walked from `base`, that is a symbolic
/// link, is named `.git`, or is not a plain name; nothing when every component
/// is neither.
///
/// The one walk every read and write under a repository root and
/// [`crate::check`]'s storage-root finding share. Each component is read with
/// `symlink_metadata`, so no link is followed to find out, and the last
/// component is walked like the rest: a governed file that is itself a link is
/// refused, since a reader would follow it and a writer would replace or
/// follow it depending on how it writes. Below a component that does not exist
/// nothing is read, since there is nothing there and a writer creates it, and
/// the names alone are still judged.
pub(crate) fn unwalkable(base: &Path, relative: &str) -> Result<Option<Blocked>> {
    let mut walked = String::new();
    let mut present = true;
    for component in relative.split('/') {
        if !walked.is_empty() {
            walked.push('/');
        }
        walked.push_str(component);
        let barrier = match component {
            "" => {
                return Ok(Some(Blocked {
                    at: relative.to_owned(),
                    barrier: Barrier::NotRelative,
                }));
            }
            "." | ".." => Some(Barrier::NotPlain),
            ".git" => Some(Barrier::GitDirectory),
            _ if !present => None,
            _ => {
                let path = base.join(&walked);
                match std::fs::symlink_metadata(&path) {
                    Ok(metadata) if metadata.file_type().is_symlink() => Some(Barrier::Link),
                    Ok(_) => None,
                    Err(cause) if cause.kind() == std::io::ErrorKind::NotFound => {
                        present = false;
                        None
                    }
                    Err(cause) => {
                        return Err(Error::FileUnreadable {
                            path: path.display().to_string(),
                            cause,
                        });
                    }
                }
            }
        };
        if let Some(barrier) = barrier {
            return Ok(Some(Blocked {
                at: walked,
                barrier,
            }));
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!("safix-source-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("sub")).unwrap();
        root.canonicalize().unwrap()
    }

    const DECLARED: &str = "[project]\nname = \"demo\"\nrevision = \"1.0\"\n";

    #[test]
    fn a_toml_entry_is_a_declaration_file_and_any_other_a_nix_entry() {
        let root = Path::new("/nonexistent");
        let toml = Nix::from_environment().with_entry(PathBuf::from("/x/safix.toml"));
        assert!(matches!(
            declaration_source(&toml, root).unwrap(),
            DeclarationSource::DeclarationFile { .. }
        ));
        let nix = Nix::from_environment().with_entry(PathBuf::from("/x/entry.nix"));
        assert!(matches!(
            declaration_source(&nix, root).unwrap(),
            DeclarationSource::NixEntry { .. }
        ));
    }

    #[test]
    fn the_roots_file_is_found_from_below_and_its_absence_is_the_flake() {
        let root = scratch("found");
        assert!(matches!(
            declaration_source_from(&root.join("sub"), &root).unwrap(),
            DeclarationSource::Flake { .. }
        ));
        std::fs::write(root.join(declaration_file::FILE_NAME), DECLARED).unwrap();
        let source = declaration_source_from(&root.join("sub"), &root).unwrap();
        let _ = std::fs::remove_dir_all(&root);
        assert!(matches!(source, DeclarationSource::DeclarationFile { .. }));
    }

    #[test]
    fn a_file_deferring_to_nix_is_the_flake() {
        let root = scratch("deferring");
        std::fs::write(
            root.join(declaration_file::FILE_NAME),
            format!("{DECLARED}resolver = \"nix\"\n"),
        )
        .unwrap();
        let source = declaration_source_from(&root, &root).unwrap();
        let _ = std::fs::remove_dir_all(&root);
        assert!(matches!(source, DeclarationSource::Flake { .. }));
    }

    #[test]
    fn a_file_below_the_root_is_refused() {
        let root = scratch("below");
        std::fs::write(root.join("sub").join(declaration_file::FILE_NAME), DECLARED).unwrap();
        let error = declaration_source_from(&root.join("sub"), &root).unwrap_err();
        let _ = std::fs::remove_dir_all(&root);
        assert_eq!(error.code().as_str(), "safix::declaration_not_at_root");
    }

    fn workspace(root: &Path, vault_root: &Path) -> Workspace {
        Workspace::at(
            root.to_path_buf(),
            vault_root.to_path_buf(),
            Git::from_environment(),
            Nix::from_environment(),
            Sops::from_environment(),
        )
    }

    /// `absolute`/`read_relative` join against `root`, and
    /// `vault_absolute`/`read_vault_relative` join against `vault_root`, even
    /// when the two differ — the property [`Workspace::at`] gaining the
    /// second root exists to hold.
    #[test]
    fn the_two_roots_are_joined_independently() {
        let scratch =
            std::env::temp_dir().join(format!("safix-workspace-roots-{}", std::process::id()));
        let root = scratch.join("declaration");
        let vault_root = scratch.join("vault");
        std::fs::create_dir_all(&root).expect("a temporary directory can be made");
        std::fs::create_dir_all(&vault_root).expect("a temporary directory can be made");
        std::fs::write(root.join("marker.txt"), "declaration")
            .expect("a temporary file can be written");
        std::fs::write(vault_root.join("marker.txt"), "vault")
            .expect("a temporary file can be written");

        let space = workspace(&root, &vault_root);

        assert_eq!(space.root(), root.as_path());
        assert_eq!(space.vault_root(), vault_root.as_path());
        assert_eq!(
            space.absolute("marker.txt").expect("the path walks"),
            root.join("marker.txt")
        );
        assert_eq!(
            space.vault_absolute("marker.txt").expect("the path walks"),
            vault_root.join("marker.txt")
        );
        assert_eq!(
            space.read_relative("marker.txt").expect("the file exists"),
            Some("declaration".to_owned())
        );
        assert_eq!(
            space
                .read_vault_relative("marker.txt")
                .expect("the file exists"),
            Some("vault".to_owned())
        );

        // Each side is also blind to the other root's file: a stray read
        // through the wrong accessor would silently pass this test.
        assert_eq!(
            space
                .read_vault_relative("does-not-exist.txt")
                .expect("a missing file reads as none"),
            None
        );

        std::fs::remove_dir_all(&scratch).expect("the fixture can be removed");
    }

    /// The walk stops at the first link, `.git` or non-plain component, the
    /// last component included, and passes a path whose missing tail a
    /// writer would create.
    #[test]
    fn the_walk_stops_at_links_git_and_non_plain_components() {
        let root = scratch("walk");
        let outside = root.join("outside");
        std::fs::create_dir_all(root.join("secrets/plain")).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::os::unix::fs::symlink(&outside, root.join("secrets/linked")).unwrap();
        std::os::unix::fs::symlink(outside.join("x"), root.join("secrets/plain/file.yaml"))
            .unwrap();
        let stop = |relative: &str| unwalkable(&root, relative).unwrap();
        let blocked = |at: &str, barrier| {
            Some(Blocked {
                at: at.to_owned(),
                barrier,
            })
        };
        let outcomes = [
            stop("secrets/linked/alice/x.yaml"),
            stop("secrets/plain/file.yaml"),
            stop("secrets/.git/x.yaml"),
            stop("secrets/../x.yaml"),
            stop("/etc/x.yaml"),
            stop("secrets/plain/new/dir/x.yaml"),
            stop("secrets/missing/.git/x.yaml"),
            stop("secrets//x.yaml"),
            stop(""),
        ];
        let _ = std::fs::remove_dir_all(&root);
        assert_eq!(outcomes[0], blocked("secrets/linked", Barrier::Link));
        assert_eq!(
            outcomes[1],
            blocked("secrets/plain/file.yaml", Barrier::Link)
        );
        assert_eq!(outcomes[2], blocked("secrets/.git", Barrier::GitDirectory));
        assert_eq!(outcomes[3], blocked("secrets/..", Barrier::NotPlain));
        assert_eq!(outcomes[4], blocked("/etc/x.yaml", Barrier::NotRelative));
        assert_eq!(outcomes[5], None);
        assert_eq!(
            outcomes[6],
            blocked("secrets/missing/.git", Barrier::GitDirectory)
        );
        assert_eq!(
            outcomes[7],
            blocked("secrets//x.yaml", Barrier::NotRelative)
        );
        assert_eq!(outcomes[8], blocked("", Barrier::NotRelative));
    }
}
