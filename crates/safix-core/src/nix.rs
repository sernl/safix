//! The nix driver.
//!
//! The nix half of safix is the consumer-facing option surface, and the
//! runtime's only view of it is `nix eval`. Nothing here interprets a
//! declaration: it evaluates one attribute of `flake.safix.lib` and hands the
//! bytes to serde, so the resolver's answers stay the resolver's.
//!
//! The attribute name is part of the contract with the nix half and with the
//! hermetic checks, whose stubbed `nix` dispatches on it. Naming each one in
//! [`Attribute`] rather than passing a string means a rename fails to compile
//! here and fails a check there, rather than at an operator's terminal.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde::de::DeserializeOwned;

use crate::error::{Error, Result};
use crate::sandbox::{self, Confinement};

/// An attribute of `flake.safix.lib` the runtime reads.
///
/// There is deliberately no variant for the generator-record root, nor for
/// any other `flake.safix.storage` value. A definition record's path
/// reaches the runtime already computed, on
/// [`crate::model::Placement::definition_record`], through `Placements`
/// below — so evaluating the root separately would buy a second `nix eval`
/// in order to rebuild a string the runtime was handed, and would put the
/// layout back in two languages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Attribute {
    /// `user -> name -> placement`.
    Placements,
    /// Required signatures and the public keys permitted to make them.
    Signing,
    /// `file -> who can open it`.
    Audiences,
    /// Which files the recipient policy governs.
    GovernedFiles,
    /// `user -> every age key that user can open a file with`.
    Recipients,
    /// Who may scaffold for whom, and over which groups.
    Delegation,
    /// The recipient policy these declarations imply, as text.
    PolicyText,
    /// `user -> what may run, in which order, reading and writing what`.
    GeneratorPlan,
    /// The alphabet a declared name is drawn from, as an unanchored pattern.
    NameRegex,
    /// The declared bridge: the clan flake, and every mapping under it.
    Bridge,
    /// The declared mirror: the database, the group, and every mapping under it.
    Keepassxc,
    /// The declared pass store: the store root, and every mapping under it.
    Pass,
    /// The declared vault: the server, and every mapping under it.
    Bitwarden,
    /// The declared 1Password mirror: the account, and every mapping under it.
    OnePassword,
    /// The consumer's onboarding invocation, or null when none is configured.
    OnboardingHook,
    /// The consumer's enrollment invocation, or null when none is configured.
    EnrollHook,
    /// The subject records: every declared machine, service and group.
    Subjects,
    /// The named rotation policies, `policy -> { everySeconds }`.
    ///
    /// Read only by the scaffold that assigns one, which has to refuse a
    /// policy the declarations do not define before it edits anything. A
    /// placement carries the policy governing it, so nothing that computes a
    /// deadline reads this: an unnamed policy would not appear here in the
    /// first place, and the scaffold's question is exactly the one placements
    /// cannot answer.
    Rotation,
    /// Whether `flake.safix.vault` is declared.
    VaultDeclared,
    /// The vault's disposable creation rules, or null when no vault is
    /// declared.
    VaultCreationRulesText,
    /// What each declaration of a declaration file promises its consumer, per
    /// profile; empty when the declarations are not a declaration file.
    Contract,
    /// How strictly the repository requires a reason before a value is
    /// revealed: `never`, `agents` or `always`.
    RequireReason,
    /// The age plugins a repository may encrypt to, `name -> { interactive;
    /// generate; }`, the card plugin included.
    AgePlugins,
    /// Every store target added since the first four, by word: each one's
    /// settings and mappings, as `crate::target_report` reads them.
    Stores,
}

impl Attribute {
    /// Every attribute, in declaration order.
    pub const ALL: [Self; 24] = [
        Self::Signing,
        Self::Placements,
        Self::Audiences,
        Self::GovernedFiles,
        Self::Recipients,
        Self::Delegation,
        Self::PolicyText,
        Self::GeneratorPlan,
        Self::NameRegex,
        Self::Bridge,
        Self::Keepassxc,
        Self::Pass,
        Self::Bitwarden,
        Self::OnePassword,
        Self::OnboardingHook,
        Self::EnrollHook,
        Self::Subjects,
        Self::Rotation,
        Self::VaultDeclared,
        Self::VaultCreationRulesText,
        Self::Contract,
        Self::RequireReason,
        Self::AgePlugins,
        Self::Stores,
    ];

    /// The attribute path under the flake, as `nix eval` takes it.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Placements => "safix.lib.placements",
            Self::Signing => "safix.lib.signing",
            Self::Audiences => "safix.lib.audiences",
            Self::GovernedFiles => "safix.lib.governedFiles",
            Self::Recipients => "safix.lib.recipients",
            Self::Delegation => "safix.lib.delegation",
            Self::PolicyText => "safix.lib.policyText",
            Self::GeneratorPlan => "safix.lib.generatorPlan",
            Self::NameRegex => "safix.lib.nameRegex",
            Self::Bridge => "safix.lib.bridge",
            Self::Keepassxc => "safix.lib.keepassxc",
            Self::Pass => "safix.lib.pass",
            Self::Bitwarden => "safix.lib.bitwarden",
            Self::OnePassword => "safix.lib.onepassword",
            Self::OnboardingHook => "safix.onboardingHook",
            Self::EnrollHook => "safix.enrollHook",
            Self::Subjects => "safix.lib.subjects",
            Self::Rotation => "safix.lib.rotation",
            Self::VaultDeclared => "safix.lib.vaultDeclared",
            Self::VaultCreationRulesText => "safix.lib.vaultCreationRulesText",
            Self::Contract => "safix.lib.contract",
            Self::RequireReason => "safix.lib.requireReason",
            Self::AgePlugins => "safix.lib.agePlugins",
            Self::Stores => "safix.lib.stores",
        }
    }

    /// How a refusal names this attribute, which is how a consumer declares it.
    #[must_use]
    pub const fn declared_as(self) -> &'static str {
        match self {
            Self::Placements => "flake.safix.lib.placements",
            Self::Signing => "flake.safix.signing",
            Self::Audiences => "flake.safix.lib.audiences",
            Self::GovernedFiles => "flake.safix.lib.governedFiles",
            Self::Recipients => "flake.safix.lib.recipients",
            Self::Delegation => "flake.safix.lib.delegation",
            Self::PolicyText => "flake.safix.lib.policyText",
            Self::GeneratorPlan => "flake.safix.lib.generatorPlan",
            Self::NameRegex => "flake.safix.lib.nameRegex",
            Self::Bridge => "flake.safix.lib.bridge",
            Self::Keepassxc => "flake.safix.lib.keepassxc",
            Self::Pass => "flake.safix.lib.pass",
            Self::Bitwarden => "flake.safix.lib.bitwarden",
            Self::OnePassword => "flake.safix.lib.onepassword",
            Self::OnboardingHook => "flake.safix.onboardingHook",
            Self::EnrollHook => "flake.safix.enrollHook",
            Self::Subjects => "flake.safix.lib.subjects",
            Self::Rotation => "flake.safix.lib.rotation",
            Self::VaultDeclared => "flake.safix.lib.vaultDeclared",
            Self::VaultCreationRulesText => "flake.safix.lib.vaultCreationRulesText",
            Self::Contract => "flake.safix.lib.contract",
            Self::RequireReason => "flake.safix.requireReason",
            Self::AgePlugins => "flake.safix.agePlugins",
            Self::Stores => "flake.safix.lib.stores",
        }
    }

    /// The name under `safix` of an attribute a flake may leave out, read with
    /// `or null` so that leaving it out means the same as setting it to null.
    ///
    /// The two hooks: a plain flake that writes `safix = { lib = ...; }` has
    /// neither, and that flake wants no hook rather than a failed evaluation.
    /// The plugin set too, for the same flake: it declares no plugin, which is
    /// the card plugin alone. A hook that is declared and does not evaluate
    /// still fails, because `or` catches only a missing attribute.
    #[must_use]
    pub const fn optional_leaf(self) -> Option<&'static str> {
        match self {
            Self::OnboardingHook => Some("onboardingHook"),
            Self::Signing => Some("lib.signing"),
            Self::EnrollHook => Some("enrollHook"),
            Self::AgePlugins => Some("lib.agePlugins"),
            _ => None,
        }
    }
}

/// One node of a flake's lock file, as `nix flake metadata --json` prints it
/// under `.locks.nodes` — read for the lock-bump disclosure alone.
///
/// The root node carries no `locked` field at all, which is exactly the case
/// this makes representable rather than refusing to parse: [`FlakeMetadata::nodes`]
/// is what skips it.
#[derive(Debug, serde::Deserialize)]
struct LockNode {
    locked: Option<LockedSource>,
}

/// Where a locked input's source resolved to, as much of it as the
/// lock-bump disclosure needs.
#[derive(Debug, serde::Deserialize)]
pub(crate) struct LockedSource {
    /// The local filesystem path this input resolved to: present for a
    /// `path:`-typed input and for a `git`/`tarball` input fetched from a
    /// `file://` reference, absent for anything fetched over the network.
    pub(crate) path: Option<String>,
    /// The NAR hash of the content this input resolved to. Every locked
    /// input carries one, which is what makes it the fallback when
    /// [`LockedSource::path`] cannot settle the question.
    #[serde(rename = "narHash")]
    pub(crate) nar_hash: Option<String>,
}

/// A flake's lock file, read for the lock-bump disclosure alone:
/// `.locks.nodes` rather than a `flake.safix.lib` attribute, which is why
/// [`Nix::flake_metadata`] is a separate subprocess call from
/// [`Nix::eval_json`] rather than a new [`Attribute`].
#[derive(Debug, serde::Deserialize)]
pub(crate) struct FlakeMetadata {
    locks: LocksSection,
    pub(crate) path: Option<PathBuf>,
}

#[derive(Debug, serde::Deserialize)]
struct LocksSection {
    nodes: std::collections::BTreeMap<String, LockNode>,
}

impl FlakeMetadata {
    /// Every lock node that names a locked source, by name.
    pub(crate) fn nodes(&self) -> impl Iterator<Item = (&str, &LockedSource)> {
        self.locks
            .nodes
            .iter()
            .filter_map(|(name, node)| Some((name.as_str(), node.locked.as_ref()?)))
    }
}

/// The nix binary, and how it is reached.
///
/// `SAFIX_NIX` overrides the program so that a hermetic check can drive the
/// runtime against a fixture evaluation: a flake evaluation is the one thing a
/// build sandbox cannot do.
#[derive(Debug, Clone)]
pub struct Nix {
    program: PathBuf,
    /// The plain file `--entry` or `SAFIX_ENTRY` named, when either did.
    ///
    /// Set, every evaluation targets `--file <entry> <attribute>` instead of
    /// `<root>#<attribute>` — see [`Nix::target`]. This changes only how the
    /// target is built; [`Attribute::as_str`] supplies the same string either
    /// way.
    entry: Option<PathBuf>,
    /// The flake reference `--nixpkgs` or `SAFIX_NIXPKGS` declared, when
    /// either did.
    ///
    /// Read by [`Nix::shell`], and only when [`entry`](Self::entry) is also
    /// set: flake mode already resolves the sandbox's tools through
    /// `--inputs-from`, so a declared reference with no `--entry` is ignored
    /// rather than consulted.
    nixpkgs: Option<String>,
    /// Whether an evaluation's standard error is discarded rather than
    /// inherited. Set by a caller drawing on an interactive line, where nix's
    /// diagnosis would land in the middle of what the operator is typing.
    quiet: bool,
    /// When every evaluation must have ended, set by a caller that holds a
    /// line nobody can interrupt. An evaluation still running then is killed.
    deadline: Option<std::time::Instant>,
}

impl Default for Nix {
    fn default() -> Self {
        Self::from_environment()
    }
}

impl Nix {
    /// The binary `SAFIX_NIX` names, or `nix`; the entry file `SAFIX_ENTRY`
    /// names, if any; and the nixpkgs reference `SAFIX_NIXPKGS` names, if any.
    #[must_use]
    pub fn from_environment() -> Self {
        Self {
            program: std::env::var_os("SAFIX_NIX")
                .map_or_else(|| PathBuf::from("nix"), PathBuf::from),
            entry: std::env::var_os("SAFIX_ENTRY").map(PathBuf::from),
            nixpkgs: std::env::var("SAFIX_NIXPKGS").ok(),
            quiet: false,
            deadline: None,
        }
    }

    /// Point every evaluation at a plain file instead of `<root>#<attribute>`.
    ///
    /// Takes the value rather than reading `--entry` itself, because the
    /// command parses it after already building a `Nix` from the
    /// environment; calling this is what lets `--entry` override
    /// `SAFIX_ENTRY` rather than merely duplicate it.
    #[must_use]
    pub fn with_entry(mut self, entry: PathBuf) -> Self {
        self.entry = Some(entry);
        self
    }

    /// Declare the nixpkgs reference `generate`'s sandbox resolves its tools
    /// against, overriding `SAFIX_NIXPKGS` the same way [`Nix::with_entry`]
    /// overrides `SAFIX_ENTRY`.
    #[must_use]
    pub fn with_nixpkgs(mut self, nixpkgs: String) -> Self {
        self.nixpkgs = Some(nixpkgs);
        self
    }

    /// Discard every evaluation's standard error.
    #[must_use]
    pub fn quiet(mut self) -> Self {
        self.quiet = true;
        self
    }

    /// Kill any evaluation still running at `deadline`, which then fails as
    /// [`Error::NixEvalFailed`] with a timed-out cause.
    #[must_use]
    pub fn with_deadline(mut self, deadline: std::time::Instant) -> Self {
        self.deadline = Some(deadline);
        self
    }

    /// The program evaluations run, as `SAFIX_NIX` or the default named it.
    #[must_use]
    pub fn program(&self) -> &Path {
        &self.program
    }

    /// Whether `--entry` or `SAFIX_ENTRY` named a plain file to evaluate.
    #[must_use]
    pub fn entry(&self) -> Option<&Path> {
        self.entry.as_deref()
    }

    /// The nixpkgs reference `--nixpkgs` or `SAFIX_NIXPKGS` declared, if any.
    #[must_use]
    pub fn nixpkgs(&self) -> Option<&str> {
        self.nixpkgs.as_deref()
    }

    /// The arguments naming what to evaluate: a plain file when `--entry` or
    /// `SAFIX_ENTRY` named one, the repository's flake output otherwise.
    ///
    /// Two arguments where a flake target is one — `--file <entry>` ahead of
    /// the attribute — but [`Attribute::as_str`] supplies the same string in
    /// the last position either way, so the twelve attribute spellings this
    /// runtime reads are unchanged by which form this returns.
    fn target(&self, root: &Path, attribute: Attribute) -> Vec<OsString> {
        let (path, apply) = match attribute.optional_leaf() {
            Some(leaf) => ("safix", Some(format!("safix: safix.{leaf} or null"))),
            None => (attribute.as_str(), None),
        };
        self.expression(root, path, apply)
    }

    fn expression(&self, root: &Path, path: &str, apply: Option<String>) -> Vec<OsString> {
        let mut target = if let Some(entry) = &self.entry {
            vec![
                OsString::from("--file"),
                entry.as_os_str().to_owned(),
                OsString::from(path),
            ]
        } else {
            let mut target = OsString::from(root);
            target.push("#");
            target.push(path);
            vec![target]
        };
        if let Some(apply) = apply {
            target.push(OsString::from("--apply"));
            target.push(OsString::from(apply));
        }
        target
    }

    /// Evaluate one attribute and deserialize its JSON.
    ///
    /// # Errors
    ///
    /// [`Error::NixEvalFailed`] when nix cannot be run or exits non-zero, and
    /// [`Error::NixSchemaMismatch`] when what it printed is not the shape this
    /// runtime reads. The two are separate because they have different
    /// remedies: one is a broken evaluation, the other a nix half that has
    /// moved without this one.
    pub fn eval_json<T: DeserializeOwned>(&self, root: &Path, attribute: Attribute) -> Result<T> {
        let output = self.eval(root, attribute, "--json")?;
        serde_json::from_slice(&output).map_err(|cause| Error::NixSchemaMismatch {
            attribute: attribute.declared_as(),
            cause: cause.to_string(),
        })
    }

    /// Evaluate one attribute whose value is a string, taking it verbatim.
    ///
    /// # Errors
    ///
    /// [`Error::NixEvalFailed`] when nix cannot be run or exits non-zero, and
    /// [`Error::NixSchemaMismatch`] when the bytes are not text.
    pub fn eval_raw(&self, root: &Path, attribute: Attribute) -> Result<String> {
        let output = self.eval(root, attribute, "--raw")?;
        String::from_utf8(output).map_err(|cause| Error::NixSchemaMismatch {
            attribute: attribute.declared_as(),
            cause: cause.to_string(),
        })
    }

    /// Evaluate one attribute whose value is a string, straight into a file.
    ///
    /// The file is created and truncated before nix runs and is left behind when
    /// nix fails, which is what the shell runtime's `>` redirection does. The
    /// caller renames it into place on success, so a failed evaluation never
    /// half-writes the file it was going to replace.
    ///
    /// # Errors
    ///
    /// [`Error::FileUnwritable`] when the destination cannot be created, and
    /// [`Error::NixEvalFailed`] when nix cannot be run or exits non-zero.
    pub fn eval_raw_to(&self, root: &Path, attribute: Attribute, destination: &Path) -> Result<()> {
        let out = std::fs::File::create(destination).map_err(|cause| Error::FileUnwritable {
            path: destination.display().to_string(),
            cause,
        })?;

        let status = Command::new(&self.program)
            .arg("eval")
            .arg("--raw")
            .args(self.target(root, attribute))
            .stdin(Stdio::null())
            .stdout(Stdio::from(out))
            .stderr(Stdio::inherit())
            .status()
            .map_err(|cause| Error::NixEvalFailed {
                attribute: attribute.declared_as(),
                root: root.display().to_string(),
                cause: Some(cause),
            })?;

        if status.success() {
            Ok(())
        } else {
            Err(Error::NixEvalFailed {
                attribute: attribute.declared_as(),
                root: root.display().to_string(),
                cause: None,
            })
        }
    }

    /// The command that runs one program with nixpkgs attributes on `PATH`, up
    /// to and including the `-c` the program follows.
    ///
    /// `--inputs-from` resolves each `nixpkgs#<attribute>` against this flake's
    /// own locked nixpkgs, which is what makes a generator mint the same value
    /// from the same declaration on every machine. When `--entry` and
    /// `--nixpkgs` are both set, there is no flake to resolve `--inputs-from`
    /// against, so each attribute is instead resolved directly against the
    /// declared reference — the refusal in `generate.rs` is what keeps this
    /// branch from being reached with `--entry` set and no reference declared.
    pub(crate) fn shell(&self, root: &Path, attributes: &[&str]) -> Command {
        let mut command = Command::new(&self.program);
        command.arg("shell");
        let reference = if let (Some(_), Some(nixpkgs)) = (&self.entry, &self.nixpkgs) {
            nixpkgs.clone()
        } else {
            command.arg("--inputs-from").arg(root);
            "nixpkgs".to_owned()
        };
        for attribute in attributes {
            command.arg(format!("{reference}#{attribute}"));
        }
        command.arg("-c");
        command
    }

    /// The command that runs one shell fragment inside the envelope, with a
    /// generator's declared tools on `PATH`.
    ///
    /// The tools are *prepended* to the caller's `PATH` rather than replacing
    /// it, which is why `runtimeInputs` has to name every tool the fragment
    /// runs: what the envelope leaves reachable is the store, so a tool the
    /// caller's `PATH` names through anything else — `/usr/bin`, a profile's
    /// symlink tree — is not there. The envelope's own words come first and the
    /// fragment's shell is the one they resolve, so the confinement is
    /// established before the fragment's first byte runs.
    ///
    /// Handed back rather than run, because how the three streams are connected
    /// differs between minting a value and judging one, and neither belongs to
    /// this driver.
    #[must_use]
    pub fn generator_shell(
        &self,
        root: &Path,
        runtime_inputs: &[String],
        script: &str,
        confinement: &Confinement,
    ) -> Command {
        let attributes: Vec<&str> = confinement
            .tools
            .iter()
            .copied()
            .chain(runtime_inputs.iter().map(String::as_str))
            .collect();
        let mut command = self.shell(root, &attributes);
        for word in &confinement.words {
            command.arg(word);
        }
        command
            .arg(sandbox::SHELL)
            .arg("-euo")
            .arg("pipefail")
            .arg("-c")
            .arg(script);
        command
    }

    /// Whether nix can parse this file at all.
    ///
    /// `nix-instantiate --parse` rather than an evaluation: the question is
    /// whether the bytes are a nix expression, and a scaffold that is not one
    /// would be committed beside a regenerated policy and found at the next
    /// evaluation, with the recipient policy already moved.
    ///
    /// Not routed through `SAFIX_NIX`, because that variable names the `nix`
    /// binary and this is a different one; a nix that cannot be found is a file
    /// that cannot be shown to parse, which is the same answer.
    #[must_use]
    pub fn parses(&self, path: &Path) -> bool {
        Command::new("nix-instantiate")
            .arg("--parse")
            .arg(path)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|status| status.success())
    }

    /// The flake metadata at `declaration_root`, read for the
    /// lock-bump disclosure alone — `.locks.nodes` rather than a
    /// `flake.safix.lib` attribute, so a plain `nix flake metadata` call
    /// rather than [`Nix::eval_json`]'s attribute machinery.
    ///
    /// `None` when nix cannot be run, exits non-zero, or prints something
    /// that does not parse as this shape — the same graceful degradation
    /// [`Nix::parses`] takes above, because a disclosure that cannot name
    /// the exact remedy falls back to the general phrasing rather than
    /// refusing a write that has already committed.
    #[must_use]
    pub(crate) fn flake_metadata(&self, declaration_root: &Path) -> Option<FlakeMetadata> {
        let output = Command::new(&self.program)
            .arg("flake")
            .arg("metadata")
            .arg(declaration_root)
            .arg("--json")
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
            .ok()?;
        if !output.status.success() {
            return None;
        }
        serde_json::from_slice(&output.stdout).ok()
    }

    /// The NAR hash of a path on disk, as `nix hash path` computes it by
    /// default — the fallback when no lock node's own
    /// recorded path settles the lock-bump disclosure's match.
    ///
    /// `None` for the same reasons [`Nix::flake_metadata`] answers `None`.
    #[must_use]
    pub(crate) fn nar_hash(&self, path: &Path) -> Option<String> {
        let output = Command::new(&self.program)
            .arg("hash")
            .arg("path")
            .arg(path)
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
            .ok()?;
        if !output.status.success() {
            return None;
        }
        String::from_utf8(output.stdout)
            .ok()
            .map(|text| text.trim().to_owned())
    }

    pub(crate) fn managed_machines(
        &self,
        root: &Path,
    ) -> Result<std::collections::BTreeSet<String>> {
        const ATTRIBUTE: &str = "system configuration names";
        let target = self.expression(root, if self.entry.is_some() { "" } else { "." }, Some(
            "outputs: builtins.attrNames ((outputs.nixosConfigurations or {}) // (outputs.darwinConfigurations or {}) // (outputs.systemConfigs or {}))".into(),
        ));
        let output = self.evaluate(root, ATTRIBUTE, "--json", target)?;
        serde_json::from_slice(&output).map_err(|cause| Error::NixSchemaMismatch {
            attribute: ATTRIBUTE,
            cause: cause.to_string(),
        })
    }

    pub(crate) fn machine_install(
        &self,
        root: &Path,
        machine: &str,
        user: Option<&str>,
    ) -> Result<crate::declaration_file::MachineInstall> {
        const ATTRIBUTE: &str = "flake.safix.lib.installation";
        // Only the declaration name alphabet can enter the Nix expression.
        if !crate::declaration_file::names::is_name(machine)
            || user.is_some_and(|name| !crate::declaration_file::names::is_name(name))
        {
            return Err(Error::DeclarationInvalid {
                file: ATTRIBUTE.to_owned(),
                table: "installation target".to_owned(),
                rule: "expected a machine or user name".to_owned(),
            });
        }
        let user = user.map_or_else(|| "null".to_owned(), |name| format!("\"{name}\""));
        let apply = format!(r#"lib: lib.installation {{ machine = "{machine}"; user = {user}; }}"#);
        let target = self.expression(root, "safix.lib", Some(apply));
        let output = self.evaluate(root, ATTRIBUTE, "--json", target)?;
        serde_json::from_slice(&output).map_err(|cause| Error::NixSchemaMismatch {
            attribute: ATTRIBUTE,
            cause: cause.to_string(),
        })
    }

    pub(crate) fn native_sources<T: DeserializeOwned>(&self, root: &Path) -> Result<Option<T>> {
        let apply = "s: s.lib.nativeSources or null";
        let target = self.expression(root, "safix", Some(apply.to_owned()));
        let output = self.evaluate(root, "flake.safix.lib.nativeSources", "--json", target)?;
        serde_json::from_slice(&output).map_err(|cause| Error::NixSchemaMismatch {
            attribute: "flake.safix.lib.nativeSources",
            cause: cause.to_string(),
        })
    }

    /// Read edit provenance only when a command is about to change a declaration.
    pub(crate) fn declaration_file<T: DeserializeOwned>(&self, root: &Path) -> Result<Option<T>> {
        let apply = "s: if s ? lib.declarationSources then s.lib.declarationSources else if (s.declarationFile or null) == null then null else {}";
        let target = self.expression(root, "safix", Some(apply.to_owned()));
        let output = self.evaluate(root, "flake.safix.declarationFile", "--json", target)?;
        serde_json::from_slice(&output).map_err(|_| Error::DeclarationInvalid {
            file: "flake.safix.declarationFile".to_owned(),
            table: "declaration sources".to_owned(),
            rule: "cannot tell which definitions come from nix; update the safix input or edit the declarations by hand".to_owned(),
        })
    }

    pub(crate) fn inputs(
        &self,
        root: &Path,
        attributes: &[Attribute],
    ) -> Result<Vec<serde_json::Value>> {
        use std::fmt::Write as _;
        let mut apply = String::from("safix: [");
        for attribute in attributes {
            let optional = if attribute.optional_leaf().is_some() {
                " or null"
            } else {
                ""
            };
            let _ = write!(apply, " ({}{optional})", attribute.as_str());
        }
        apply.push(']');
        let target = self.expression(root, "safix", Some(apply));
        let output = self.evaluate(root, "flake.safix", "--json", target)?;
        serde_json::from_slice(&output).map_err(|cause| Error::NixSchemaMismatch {
            attribute: "flake.safix",
            cause: cause.to_string(),
        })
    }

    /// Standard error is inherited unless [`Nix::quiet`] was asked for: nix's
    /// own diagnosis of a broken declaration is the useful half of the
    /// failure, and a refusal of ours that swallowed it would leave the
    /// operator with "could not evaluate".
    fn eval(&self, root: &Path, attribute: Attribute, format: &str) -> Result<Vec<u8>> {
        self.evaluate(
            root,
            attribute.declared_as(),
            format,
            self.target(root, attribute),
        )
    }

    fn evaluate(
        &self,
        root: &Path,
        attribute: &'static str,
        format: &str,
        target: Vec<OsString>,
    ) -> Result<Vec<u8>> {
        let failed = |cause| Error::NixEvalFailed {
            attribute,
            root: root.display().to_string(),
            cause,
        };
        let mut command = Command::new(&self.program);
        command
            .arg("eval")
            .arg(format)
            .args(target)
            .stdin(Stdio::null())
            .stderr(if self.quiet {
                Stdio::null()
            } else {
                Stdio::inherit()
            });
        let (status, stdout) = match self.deadline {
            Some(deadline) => run_until(&mut command, deadline),
            None => command
                .output()
                .map(|output| (output.status, output.stdout)),
        }
        .map_err(|cause| failed(Some(cause)))?;
        if !status.success() {
            return Err(failed(None));
        }
        Ok(stdout)
    }
}

/// Run `command` with its standard output captured, and kill it if it is still
/// running at `deadline`.
///
/// The child stays in the caller's process group, so a terminal interrupt
/// still reaches it where the caller's shell can deliver one. On the deadline
/// only the child is killed and its output reader is left behind rather than
/// joined: a process the child started may hold the pipe open, and the caller
/// is about to give up on the evaluation either way.
fn run_until(
    command: &mut Command,
    deadline: std::time::Instant,
) -> std::io::Result<(std::process::ExitStatus, Vec<u8>)> {
    use std::io::Read as _;
    let mut child = command.stdout(Stdio::piped()).spawn()?;
    let mut stdout = child
        .stdout
        .take()
        .ok_or_else(|| std::io::Error::other("the evaluation has no output pipe"))?;
    let reader = std::thread::spawn(move || {
        let mut bytes = Vec::new();
        stdout.read_to_end(&mut bytes).map(|_| bytes)
    });
    loop {
        if let Some(status) = child.try_wait()? {
            let bytes = reader
                .join()
                .map_err(|_| std::io::Error::other("the output reader panicked"))??;
            return Ok((status, bytes));
        }
        if std::time::Instant::now() >= deadline {
            child.kill()?;
            child.wait()?;
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "the evaluation was still running at its deadline",
            ));
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `--entry` changes only how the target is built, never the twelve
    /// attribute spellings — [`Attribute::as_str`] supplies the identical
    /// string either way.
    #[test]
    fn target_reads_a_plain_file_when_entry_is_set() {
        let nix = Nix::from_environment().with_entry(PathBuf::from("/fixture/entry.nix"));
        assert_eq!(
            nix.target(Path::new("/repo"), Attribute::GeneratorPlan),
            vec![
                OsString::from("--file"),
                OsString::from("/fixture/entry.nix"),
                OsString::from(Attribute::GeneratorPlan.as_str()),
            ]
        );
    }

    #[test]
    fn target_reads_the_flake_output_when_entry_is_not_set() {
        let nix = Nix {
            program: PathBuf::from("nix"),
            entry: None,
            nixpkgs: None,
            quiet: false,
            deadline: None,
        };
        assert_eq!(
            nix.target(Path::new("/repo"), Attribute::GeneratorPlan),
            vec![OsString::from(format!(
                "/repo#{}",
                Attribute::GeneratorPlan.as_str()
            ))]
        );
    }

    /// A hook is read through its parent with `or null`, so a flake that does
    /// not declare the attribute answers null where it used to fail, and a hook
    /// that is declared and does not evaluate still fails.
    #[test]
    fn a_hook_is_read_so_that_absent_is_null() {
        let nix = Nix {
            program: PathBuf::from("nix"),
            entry: None,
            nixpkgs: None,
            quiet: false,
            deadline: None,
        };
        assert_eq!(
            nix.target(Path::new("/repo"), Attribute::EnrollHook),
            vec![
                OsString::from("/repo#safix"),
                OsString::from("--apply"),
                OsString::from("safix: safix.enrollHook or null"),
            ]
        );
        assert_eq!(
            nix.target(Path::new("/repo"), Attribute::OnboardingHook)
                .last()
                .cloned(),
            Some(OsString::from("safix: safix.onboardingHook or null"))
        );
    }

    /// `--entry` overrides `SAFIX_ENTRY`: [`Nix::with_entry`] is applied after
    /// [`Nix::from_environment`] already read the variable, so the value it
    /// sets is the one [`Nix::target`] reads.
    #[test]
    fn with_entry_overrides_whatever_from_environment_already_read() {
        let nix = Nix {
            program: PathBuf::from("nix"),
            entry: Some(PathBuf::from("/env/entry.nix")),
            nixpkgs: None,
            quiet: false,
            deadline: None,
        }
        .with_entry(PathBuf::from("/cli/entry.nix"));
        assert_eq!(nix.entry(), Some(Path::new("/cli/entry.nix")));
    }

    /// The other half of `generate`'s flakeless refusal: `shell()` resolves
    /// directly against the declared reference only when both `entry` and
    /// `nixpkgs` are set; `nixpkgs` alone is ignored, which is `generate`'s
    /// "flake mode is unaffected" scenario.
    #[test]
    fn shell_ignores_a_declared_nixpkgs_reference_without_entry() {
        let nix = Nix {
            program: PathBuf::from("nix"),
            entry: None,
            nixpkgs: Some("github:example/nixpkgs".to_owned()),
            quiet: false,
            deadline: None,
        };
        let command = nix.shell(Path::new("/repo"), &["coreutils"]);
        let rendered = format!("{command:?}");
        assert!(rendered.contains("--inputs-from"));
        assert!(rendered.contains("nixpkgs#coreutils"));
        assert!(!rendered.contains("github:example/nixpkgs"));
    }

    #[test]
    fn shell_resolves_against_the_declared_reference_when_entry_and_nixpkgs_are_both_set() {
        let nix = Nix {
            program: PathBuf::from("nix"),
            entry: Some(PathBuf::from("/fixture/entry.nix")),
            nixpkgs: Some("github:example/nixpkgs".to_owned()),
            quiet: false,
            deadline: None,
        };
        let command = nix.shell(Path::new("/repo"), &["coreutils"]);
        let rendered = format!("{command:?}");
        assert!(!rendered.contains("--inputs-from"));
        assert!(rendered.contains("github:example/nixpkgs#coreutils"));
    }

    /// An evaluation still running at its deadline is killed and fails as
    /// timed out, rather than holding the caller until it ends on its own.
    ///
    /// The stub carries its directory in its command line from the moment
    /// it is executed — as the script's path while the shell starts, and as
    /// the path of the `sleep` it becomes — so whether the deadline lands
    /// before or after the stub reaches its `exec`, a surviving evaluation is
    /// a process naming that directory. A pid the stub wrote itself would be
    /// missing whenever the deadline beat the shell to its first line.
    #[test]
    fn an_evaluation_past_its_deadline_is_killed() {
        let directory =
            std::env::temp_dir().join(format!("safix-nix-deadline-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::create_dir_all(&directory).expect("a directory");
        let sleep = std::env::var_os("PATH")
            .and_then(|path| {
                std::env::split_paths(&path)
                    .map(|entry| entry.join("sleep"))
                    .find(|candidate| candidate.is_file())
            })
            .expect("sleep is on PATH");
        let named = directory.join("sleep");
        std::os::unix::fs::symlink(&sleep, &named).expect("the sleep link is made");
        let program = directory.join("nix");
        std::fs::write(
            &program,
            format!("#!/bin/sh\nexec '{}' 30\n", named.display()),
        )
        .expect("the stub is written");
        let mut permissions = std::fs::metadata(&program).expect("the stub").permissions();
        std::os::unix::fs::PermissionsExt::set_mode(&mut permissions, 0o755);
        std::fs::set_permissions(&program, permissions).expect("the stub is executable");
        let nix = Nix {
            program,
            entry: None,
            nixpkgs: None,
            quiet: true,
            deadline: None,
        }
        // Long enough for the stub to have started on a loaded machine: a
        // deadline that passes first kills nothing this test could look for.
        .with_deadline(std::time::Instant::now() + std::time::Duration::from_secs(3));

        let started = std::time::Instant::now();
        let failure = nix
            .eval_json::<serde_json::Value>(&directory, Attribute::Placements)
            .expect_err("the evaluation outlives its deadline");
        assert!(
            started.elapsed() < std::time::Duration::from_secs(10),
            "the caller waited {:?}",
            started.elapsed()
        );
        assert!(
            matches!(
                &failure,
                Error::NixEvalFailed { cause: Some(cause), .. }
                    if cause.kind() == std::io::ErrorKind::TimedOut
            ),
            "not a timed-out evaluation: {failure:?}"
        );
        #[cfg(target_os = "linux")]
        {
            let survivors = processes_naming(&directory);
            assert!(
                survivors.is_empty(),
                "the evaluation is still running as {survivors:?}"
            );
        }
        let _ = std::fs::remove_dir_all(&directory);
    }

    /// Every running process whose command line contains `path`.
    #[cfg(target_os = "linux")]
    fn processes_naming(path: &Path) -> Vec<String> {
        use std::os::unix::ffi::OsStrExt as _;
        let marker = path.as_os_str().as_bytes();
        std::fs::read_dir("/proc")
            .expect("/proc is readable")
            .filter_map(std::result::Result::ok)
            .filter(|entry| {
                entry
                    .file_name()
                    .to_str()
                    .is_some_and(|name| name.parse::<u32>().is_ok())
            })
            .filter(|entry| {
                std::fs::read(entry.path().join("cmdline"))
                    .is_ok_and(|line| line.windows(marker.len()).any(|window| window == marker))
            })
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .collect()
    }
}
