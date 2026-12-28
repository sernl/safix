//! The store targets added after the first four, declared, opened, selected
//! and reported through one shape.
//!
//! keepassxc, pass, bitwarden and 1password each carry their own declaration
//! type, report type, renderer and JSON section. A target added since is one
//! [`StoreTarget`] variant, one [`Endpoint`] implementation behind
//! [`StoreEndpoint`], one arm of [`open`] and one nix declaration module; its
//! declaration, its selection, its `sync` report and its `audit` findings are
//! the types here, and the command line renders them by the target's word.
//!
//! What stays per target is what differs per store: how it is opened, how a
//! mapping's store half names an address, which fields it can carry, and its
//! own refusals. What is shared is everything a report says about a mapping,
//! which is the same set of outcomes on every store.
//!
//! # The declaration, as nix projects it
//!
//! `flake.safix.lib.stores` is one attribute set keyed by target word. Each
//! value carries the target's own settings and its mappings, each mapping in
//! one uniform shape: `id`, `mode`, `safix`, `fields`, and `store`, the target's
//! own description of the address. `store` and `settings` stay JSON until the
//! target's own opener reads them into its own types, because only that target
//! knows their shape — and the nix half typed them already, so a value that
//! does not read is a defect in the projection rather than in a declaration.

use std::collections::BTreeMap;
use std::io::Write as _;
use std::process::{Command, Output, Stdio};

use serde::Deserialize;
use zeroize::Zeroizing;

use crate::endpoint::{Endpoint, Existing};
use crate::error::{Error, Result};
use crate::model::{Fields, SafixSide};
use crate::progress::Progress;
use crate::secret::Secret;
use crate::sync::{Outcome, Tally};
use crate::workspace::Workspace;

/// One store target added through this module.
///
/// A target is appended here, with an arm in each `match` below and in
/// [`open`]; the order of the variants is the order a bare run opens, converges
/// and reports them in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum StoreTarget {
    /// The freedesktop.org Secret Service, through libsecret's `secret-tool`.
    SecretService,
    /// The operator's `LastPass` vault, through `lpass`.
    LastPass,
    /// The operator's Proton Pass vaults, through `pass-cli`.
    ProtonPass,
    /// The operator's Dashlane vault, read through `dcli`.
    Dashlane,
    /// Bitwarden Secrets Manager projects, read through `bws`.
    Bws,
    /// The operator's Passbolt server, read through `passbolt`.
    Passbolt,
    /// The operator's Keeper vault, read through Keeper Commander.
    Keeper,
    /// Keys of SOPS files safix does not govern, through `sops`.
    SopsFile,
    /// Lines of dotenv files encrypted whole with age, through `age`.
    AgeDotenv,
    /// Entries of the stores gopass mounts, through `gopass`.
    Gopass,
    /// Entries of one passage store, through `passage`.
    Passage,
    /// Values in EJSON files, read through `ejson` and never written.
    Ejson,
    /// Keys of Kubernetes Secrets, through `kubectl`.
    Kubernetes,
    /// Generic password items in one macOS keychain, through `security`.
    MacosKeychain,
    /// Secrets on a setec server, through `setec`.
    Setec,
    /// `OpenBao`'s KV version 2 engine, through `bao`.
    OpenBao,
    /// `HashiCorp` Vault's KV version 2 engine, through `vault`.
    HashicorpVault,
    /// AWS Secrets Manager, through `aws`.
    AwsSecretsManager,
    /// AWS Systems Manager Parameter Store, through `aws`.
    AwsParameterStore,
    /// Google Secret Manager, through `gcloud`.
    GoogleSecretManager,
    /// Azure Key Vault secrets, through `az`.
    AzureKeyVault,
    /// Scaleway Secret Manager, through `scw`.
    ScalewaySecretManager,
    /// Doppler, through `doppler`.
    Doppler,
    /// Infisical, through `infisical`.
    Infisical,
    /// Fly.io app secrets, through `curl` and the Machines API.
    Fly,
    /// Cloudflare Secrets Store, through `curl` and Cloudflare's API.
    Cloudflare,
    /// One Cloudflare Worker's own secrets, staged through `curl` and
    /// Cloudflare's API.
    CloudflareWorker,
    /// Vercel sensitive environment variables, through `curl` and Vercel's API.
    Vercel,
    /// GitLab CI/CD variables, through `curl` and GitLab's API.
    Gitlab,
    /// Heroku config vars, through `curl` and Heroku's Platform API.
    Heroku,
}

impl StoreTarget {
    /// Every target, in the order a bare run reaches them.
    pub const ALL: &'static [Self] = &[
        Self::SecretService,
        Self::LastPass,
        Self::ProtonPass,
        Self::Dashlane,
        Self::Bws,
        Self::Passbolt,
        Self::Keeper,
        Self::SopsFile,
        Self::AgeDotenv,
        Self::Gopass,
        Self::Passage,
        Self::Ejson,
        Self::Kubernetes,
        Self::MacosKeychain,
        Self::Setec,
        Self::OpenBao,
        Self::HashicorpVault,
        Self::AwsSecretsManager,
        Self::AwsParameterStore,
        Self::GoogleSecretManager,
        Self::AzureKeyVault,
        Self::ScalewaySecretManager,
        Self::Doppler,
        Self::Infisical,
        Self::Fly,
        Self::Cloudflare,
        Self::CloudflareWorker,
        Self::Vercel,
        Self::Gitlab,
        Self::Heroku,
    ];

    /// The word the command line, the modes and the reports name this target
    /// by, and the key `flake.safix.lib.stores` projects it under.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::SecretService => "secret-service",
            Self::LastPass => "lastpass",
            Self::ProtonPass => "protonpass",
            Self::Dashlane => "dashlane",
            Self::Bws => "bws",
            Self::Passbolt => "passbolt",
            Self::Keeper => "keeper",
            Self::SopsFile => "sops-file",
            Self::AgeDotenv => "age-dotenv",
            Self::Gopass => "gopass",
            Self::Passage => "passage",
            Self::Ejson => "ejson",
            Self::Kubernetes => "kubernetes",
            Self::MacosKeychain => "macos-keychain",
            Self::Setec => "setec",
            Self::OpenBao => "openbao",
            Self::HashicorpVault => "hashicorp-vault",
            Self::AwsSecretsManager => "aws-secrets-manager",
            Self::AwsParameterStore => "aws-parameter-store",
            Self::GoogleSecretManager => "google-secret-manager",
            Self::AzureKeyVault => "azure-key-vault",
            Self::ScalewaySecretManager => "scaleway-secret-manager",
            Self::Doppler => "doppler",
            Self::Infisical => "infisical",
            Self::Fly => "fly",
            Self::Cloudflare => "cloudflare",
            Self::CloudflareWorker => "cloudflare-worker",
            Self::Vercel => "vercel",
            Self::Gitlab => "gitlab",
            Self::Heroku => "heroku",
        }
    }

    /// The option a consumer declares this target's mappings under, for a
    /// refusal that has to name it.
    #[must_use]
    pub const fn option(self) -> &'static str {
        match self {
            Self::SecretService => "flake.safix.secretService.mappings",
            Self::LastPass => "flake.safix.lastpass.mappings",
            Self::ProtonPass => "flake.safix.protonpass.mappings",
            Self::Dashlane => "flake.safix.dashlane.mappings",
            Self::Bws => "flake.safix.bws.mappings",
            Self::Passbolt => "flake.safix.passbolt.mappings",
            Self::Keeper => "flake.safix.keeper.mappings",
            Self::SopsFile => "flake.safix.sopsFile.mappings",
            Self::AgeDotenv => "flake.safix.ageDotenv.mappings",
            Self::Gopass => "flake.safix.gopass.mappings",
            Self::Passage => "flake.safix.passage.mappings",
            Self::Ejson => "flake.safix.ejson.mappings",
            Self::Kubernetes => "flake.safix.kubernetes.mappings",
            Self::MacosKeychain => "flake.safix.macosKeychain.mappings",
            Self::Setec => "flake.safix.setec.mappings",
            Self::OpenBao => "flake.safix.openbao.mappings",
            Self::HashicorpVault => "flake.safix.hashicorpVault.mappings",
            Self::AwsSecretsManager => "flake.safix.awsSecretsManager.mappings",
            Self::AwsParameterStore => "flake.safix.awsParameterStore.mappings",
            Self::GoogleSecretManager => "flake.safix.googleSecretManager.mappings",
            Self::AzureKeyVault => "flake.safix.azureKeyVault.mappings",
            Self::ScalewaySecretManager => "flake.safix.scalewaySecretManager.mappings",
            Self::Doppler => "flake.safix.doppler.mappings",
            Self::Infisical => "flake.safix.infisical.mappings",
            Self::Fly => "flake.safix.fly.mappings",
            Self::Cloudflare => "flake.safix.cloudflare.mappings",
            Self::CloudflareWorker => "flake.safix.cloudflareWorker.mappings",
            Self::Vercel => "flake.safix.vercel.mappings",
            Self::Gitlab => "flake.safix.gitlab.mappings",
            Self::Heroku => "flake.safix.heroku.mappings",
        }
    }

    /// How a refusal about the whole target names it.
    #[must_use]
    pub const fn phrase(self) -> &'static str {
        match self {
            Self::SecretService => "the Secret Service",
            Self::LastPass => "the lastpass target",
            Self::ProtonPass => "the protonpass target",
            Self::Dashlane => "the dashlane target",
            Self::Bws => "the bws target",
            Self::Passbolt => "the passbolt target",
            Self::Keeper => "the keeper target",
            Self::SopsFile => "the SOPS files safix does not govern",
            Self::AgeDotenv => "the age-encrypted dotenv files",
            Self::Gopass => "the gopass stores",
            Self::Passage => "the passage store",
            Self::Ejson => "the EJSON files",
            Self::Kubernetes => "the declared Kubernetes cluster",
            Self::MacosKeychain => "the macOS keychain",
            Self::Setec => "the setec server",
            Self::OpenBao => "the openbao target",
            Self::HashicorpVault => "the hashicorp-vault target",
            Self::AwsSecretsManager => "the aws-secrets-manager target",
            Self::AwsParameterStore => "the aws-parameter-store target",
            Self::GoogleSecretManager => "the google-secret-manager target",
            Self::AzureKeyVault => "the azure-key-vault target",
            Self::ScalewaySecretManager => "the scaleway-secret-manager target",
            Self::Doppler => "the doppler target",
            Self::Infisical => "the infisical target",
            Self::Fly => "the fly target",
            Self::Cloudflare => "the cloudflare target",
            Self::CloudflareWorker => "the cloudflare-worker target",
            Self::Vercel => "the vercel target",
            Self::Gitlab => "the gitlab target",
            Self::Heroku => "the heroku target",
        }
    }

    /// The two modes spelled with this target's word, `safix-to-<word>` and
    /// `<word>-to-safix`, as literals so a report can carry them for the whole
    /// run.
    #[must_use]
    pub const fn directed(self) -> [&'static str; 2] {
        match self {
            Self::SecretService => ["safix-to-secret-service", "secret-service-to-safix"],
            Self::LastPass => ["safix-to-lastpass", "lastpass-to-safix"],
            Self::ProtonPass => ["safix-to-protonpass", "protonpass-to-safix"],
            Self::Dashlane => ["safix-to-dashlane", "dashlane-to-safix"],
            Self::Bws => ["safix-to-bws", "bws-to-safix"],
            Self::Passbolt => ["safix-to-passbolt", "passbolt-to-safix"],
            Self::Keeper => ["safix-to-keeper", "keeper-to-safix"],
            Self::SopsFile => ["safix-to-sops-file", "sops-file-to-safix"],
            Self::AgeDotenv => ["safix-to-age-dotenv", "age-dotenv-to-safix"],
            Self::Gopass => ["safix-to-gopass", "gopass-to-safix"],
            Self::Passage => ["safix-to-passage", "passage-to-safix"],
            Self::Ejson => ["safix-to-ejson", "ejson-to-safix"],
            Self::Kubernetes => ["safix-to-kubernetes", "kubernetes-to-safix"],
            Self::MacosKeychain => ["safix-to-macos-keychain", "macos-keychain-to-safix"],
            Self::Setec => ["safix-to-setec", "setec-to-safix"],
            Self::OpenBao => ["safix-to-openbao", "openbao-to-safix"],
            Self::HashicorpVault => ["safix-to-hashicorp-vault", "hashicorp-vault-to-safix"],
            Self::AwsSecretsManager => [
                "safix-to-aws-secrets-manager",
                "aws-secrets-manager-to-safix",
            ],
            Self::AwsParameterStore => [
                "safix-to-aws-parameter-store",
                "aws-parameter-store-to-safix",
            ],
            Self::GoogleSecretManager => [
                "safix-to-google-secret-manager",
                "google-secret-manager-to-safix",
            ],
            Self::AzureKeyVault => ["safix-to-azure-key-vault", "azure-key-vault-to-safix"],
            Self::ScalewaySecretManager => [
                "safix-to-scaleway-secret-manager",
                "scaleway-secret-manager-to-safix",
            ],
            Self::Doppler => ["safix-to-doppler", "doppler-to-safix"],
            Self::Infisical => ["safix-to-infisical", "infisical-to-safix"],
            Self::Fly => ["safix-to-fly", "fly-to-safix"],
            Self::Cloudflare => ["safix-to-cloudflare", "cloudflare-to-safix"],
            Self::CloudflareWorker => ["safix-to-cloudflare-worker", "cloudflare-worker-to-safix"],
            Self::Vercel => ["safix-to-vercel", "vercel-to-safix"],
            Self::Gitlab => ["safix-to-gitlab", "gitlab-to-safix"],
            Self::Heroku => ["safix-to-heroku", "heroku-to-safix"],
        }
    }

    /// A declared mode as the literal this target spells it with.
    ///
    /// The nix half admits only the four modes, so a mode outside them is a
    /// defect in the projection rather than a state of a declaration — the
    /// rule `crate::sync`'s own `flow` keeps for the first four targets.
    #[must_use]
    pub fn mode(self, declared: &str) -> &'static str {
        match declared {
            "two-way" => "two-way",
            "backup" => "backup",
            other => self
                .directed()
                .into_iter()
                .find(|mode| *mode == other)
                .unwrap_or_else(|| {
                    unreachable!("{other} is not a mode of the {} target", self.word())
                }),
        }
    }

    /// The target a word names, or none where it names no target here.
    #[must_use]
    pub fn of(word: &str) -> Option<Self> {
        Self::ALL
            .iter()
            .copied()
            .find(|target| target.word() == word)
    }
}

/// One declared relationship between a safix entry and an address in a store.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoreMapping {
    /// The attribute name the mapping was declared under.
    pub id: String,
    /// How it converges, spelled with the target's own word.
    pub mode: String,
    /// The safix endpoint, which evaluation did verify.
    pub safix: SafixSide,
    /// What the store half carries beside the value.
    pub fields: Fields,
    /// The store half, in the target's own shape.
    pub store: serde_json::Value,
}

impl StoreMapping {
    /// The safix endpoint, as `<user>.<name>`.
    #[must_use]
    pub fn safix_endpoint(&self) -> String {
        format!("{}.{}", self.safix.user, self.safix.name)
    }

    /// The store half, read into the target's own type.
    ///
    /// # Errors
    ///
    /// [`Error::StoreDeclarationUnreadable`] when the projection does not carry
    /// the shape the target's nix module types it as.
    pub fn side<T: serde::de::DeserializeOwned>(&self, target: StoreTarget) -> Result<T> {
        serde_json::from_value(self.store.clone()).map_err(|cause| {
            Error::StoreDeclarationUnreadable {
                option: target.option(),
                mapping: Some(self.id.clone()),
                cause: cause.to_string(),
            }
        })
    }
}

/// One target's declaration: its settings and every mapping into it.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoreDeclared {
    /// The target's own settings, in its own shape.
    #[serde(default)]
    pub settings: serde_json::Value,
    /// Every mapping, in the order the attribute names sort.
    #[serde(default)]
    pub mappings: Vec<StoreMapping>,
}

impl StoreDeclared {
    /// The settings, read into the target's own type.
    ///
    /// # Errors
    ///
    /// [`Error::StoreDeclarationUnreadable`] for the reason
    /// [`StoreMapping::side`] gives.
    pub fn settings<T: serde::de::DeserializeOwned>(&self, target: StoreTarget) -> Result<T> {
        serde_json::from_value(self.settings.clone()).map_err(|cause| {
            Error::StoreDeclarationUnreadable {
                option: target.option(),
                mapping: None,
                cause: cause.to_string(),
            }
        })
    }

    /// Every declared mapping's name, for a refusal that has to list them.
    #[must_use]
    pub fn declared(&self) -> Vec<String> {
        self.mappings
            .iter()
            .map(|mapping| mapping.id.clone())
            .collect()
    }
}

/// `flake.safix.lib.stores`: each target's declaration, by word.
pub type Stores = BTreeMap<String, StoreDeclared>;

/// The far side of a target added here, as `sync` and `audit` open and name
/// it.
pub trait StoreEndpoint: Endpoint {
    /// The address one mapping's store half names, as every report and refusal
    /// spells it.
    fn address_of(&self, mapping: &StoreMapping) -> String;

    /// Where the run converged against, as the closing line names it.
    fn location(&self) -> String;

    /// Whether a listed address is safix's own record of a two-way agreement
    /// rather than an item a person made.
    fn is_companion(&self, _address: &str) -> bool {
        false
    }

    /// Where a value this run wrote waits to be deployed, for a store that
    /// takes one without putting it in service.
    fn staged(&self, _address: &str) -> Option<Staged> {
        None
    }

    /// Undo whatever opening the store did, on every path out of a run.
    fn close(&mut self) {}
}

/// Open one target's store, refusing before any mapping is read.
///
/// # Errors
///
/// The target's own refusal to open: a store that is not there, a session
/// that is not signed in, a tool that cannot be run.
pub(crate) fn open<'p>(
    target: StoreTarget,
    workspace: &Workspace,
    declared: &StoreDeclared,
    progress: &'p dyn Progress,
) -> Result<Box<dyn StoreEndpoint + 'p>> {
    match target {
        StoreTarget::SecretService => Ok(Box::new(crate::secret_service::SecretService::open(
            declared,
        )?)),
        StoreTarget::LastPass => crate::lastpass::open(declared, progress),
        StoreTarget::ProtonPass => crate::protonpass::open(declared, progress),
        StoreTarget::Dashlane => crate::dashlane::open(declared, progress),
        StoreTarget::Bws => crate::bws::open(declared, progress),
        StoreTarget::Passbolt => crate::passbolt::open(declared, progress),
        StoreTarget::Keeper => crate::keeper::open(declared, progress),
        StoreTarget::SopsFile => Ok(Box::new(crate::sops_file::SopsFile::open(
            workspace, declared,
        )?)),
        StoreTarget::AgeDotenv => Ok(Box::new(crate::age_dotenv::AgeDotenv::open(
            workspace, declared,
        )?)),
        StoreTarget::Gopass => Ok(Box::new(crate::pass_tree::PassTree::gopass(declared)?)),
        StoreTarget::Passage => Ok(Box::new(crate::pass_tree::PassTree::passage(declared)?)),
        StoreTarget::Ejson => Ok(Box::new(crate::ejson::Ejson::open(workspace, declared)?)),
        StoreTarget::Kubernetes => Ok(Box::new(crate::kubernetes::Kubernetes::open(declared)?)),
        StoreTarget::MacosKeychain => Ok(Box::new(crate::macos_keychain::MacosKeychain::open(
            workspace, declared,
        )?)),
        StoreTarget::Setec => Ok(Box::new(crate::setec::Setec::open(declared)?)),
        StoreTarget::OpenBao
        | StoreTarget::HashicorpVault
        | StoreTarget::AwsSecretsManager
        | StoreTarget::AwsParameterStore
        | StoreTarget::GoogleSecretManager
        | StoreTarget::AzureKeyVault
        | StoreTarget::ScalewaySecretManager
        | StoreTarget::Doppler
        | StoreTarget::Infisical
        | StoreTarget::Fly
        | StoreTarget::Cloudflare
        | StoreTarget::CloudflareWorker
        | StoreTarget::Vercel
        | StoreTarget::Gitlab
        | StoreTarget::Heroku => crate::secret_store::open(target, declared, progress),
    }
}

/// Whether two readings of one address found the same: the same bytes, or
/// nothing both times.
pub(crate) fn same(one: Option<&Secret>, other: Option<&Secret>) -> bool {
    match (one, other) {
        (Some(one), Some(other)) => one.equals(other),
        (None, None) => true,
        _ => false,
    }
}

/// A target's refusal for a pull that met nothing, in the shared wording.
pub(crate) fn absent(
    target: &'static str,
    mapping: &str,
    address: &str,
    mode: &'static str,
    existing: Existing,
) -> Error {
    Error::StoreItemAbsent {
        target,
        mapping: mapping.to_owned(),
        address: address.to_owned(),
        mode,
        empty: existing == Existing::Present,
    }
}

/// Whether a read error in the shared wording asks the operator to change
/// something, which refuses the mapping rather than leaving it unjudged.
pub(crate) const fn refuses(error: &Error) -> bool {
    matches!(
        error,
        Error::StoreUnusable { .. } | Error::StoreAddressAmbiguous { .. }
    )
}

/// A target's refusal for a pull safix's own write path did not land, in the
/// shared wording.
pub(crate) fn failed(target: &'static str, address: &str, output: String) -> Error {
    Error::StoreToolFailed {
        target,
        address: address.to_owned(),
        command: String::from("<the safix write path>"),
        output,
    }
}

/// One invocation of a target's own command, with `body` on its standard input,
/// or nothing at all there.
pub(crate) fn run(
    target: &'static str,
    variable: &'static str,
    command: &mut Command,
    body: Option<&[u8]>,
) -> Result<Output> {
    let program = command.get_program().to_string_lossy().into_owned();
    let unavailable = |cause| Error::StoreToolUnavailable {
        target,
        program: program.clone(),
        variable,
        cause,
    };
    let mut child = command
        .stdin(if body.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(unavailable)?;
    if let (Some(mut stdin), Some(body)) = (child.stdin.take(), body) {
        // A command that ends before reading says why on its own standard
        // error, which is the refusal worth showing.
        match stdin.write_all(body) {
            Err(cause) if cause.kind() != std::io::ErrorKind::BrokenPipe => {
                return Err(Error::SecretRead { cause });
            }
            _ => {}
        }
    }
    child.wait_with_output().map_err(unavailable)
}

/// What a finished command said on standard error.
pub(crate) fn said(finished: &Output) -> String {
    String::from_utf8_lossy(&finished.stderr).trim().to_owned()
}

/// A value's bytes, wiped when dropped.
pub(crate) fn bytes_of(value: &Secret) -> Result<Zeroizing<Vec<u8>>> {
    let mut bytes = Zeroizing::new(Vec::with_capacity(value.len()));
    value
        .write_to(&mut *bytes)
        .map_err(|cause| Error::SecretRead { cause })?;
    Ok(bytes)
}

/// The mappings one run acts on, refusing before any of them is touched.
///
/// # Errors
///
/// [`Error::UnknownSyncMapping`] when a named mapping is not declared.
pub(crate) fn selected<'a>(
    target: StoreTarget,
    declared: &'a StoreDeclared,
    only: &[String],
) -> Result<Vec<&'a StoreMapping>> {
    if only.is_empty() {
        return Ok(declared.mappings.iter().collect());
    }
    only.iter()
        .map(|id| {
            declared
                .mappings
                .iter()
                .find(|mapping| &mapping.id == id)
                .ok_or_else(|| Error::UnknownSyncMapping {
                    mapping: id.clone(),
                    option: target.option(),
                    declared: declared.declared(),
                })
        })
        .collect()
}

/// An address in the store no declared mapping accounts for.
#[derive(Debug, Clone)]
pub struct Lingering {
    /// The address, as the store lists it.
    pub address: String,
    /// Whether it is safix's own record of a two-way agreement.
    pub companion: bool,
}

/// A write that is in the store and in service nowhere yet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Staged {
    /// The id of the version holding the value.
    pub version: String,
    /// That version's number.
    pub number: u64,
    /// The command that puts it in service, with everything else this run
    /// staged in the same place.
    pub deploy: String,
}

/// One mapping's line in a `sync` run's report.
pub struct Converged {
    /// The mapping's declared name.
    pub mapping: String,
    /// How it converges, as declared.
    pub mode: &'static str,
    /// The safix endpoint, as `<user>.<name>`.
    pub safix: String,
    /// The store endpoint, as the target addresses it.
    pub address: String,
    /// What happened.
    pub outcome: Outcome,
    /// Where the value written waits to be deployed, where the store has such
    /// a place.
    pub staged: Option<Staged>,
}

/// What one `sync` run did on one target.
pub struct Report {
    /// The target's word.
    pub target: &'static str,
    /// Where the run converged against; none where no mapping was selected and
    /// the store was never opened.
    pub location: Option<String>,
    /// One entry per selected mapping, in declaration order.
    pub converged: Vec<Converged>,
    /// Addresses no declared mapping names. Information, and never a failure.
    pub lingering: Vec<Lingering>,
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

/// What one `audit` comparison found for one mapping.
///
/// No `Debug`: an unjudgeable comparison carries an error, and errors are not
/// printed by a stray formatting call.
pub enum Found {
    /// Both sides hold the same value, or neither holds one.
    Agreeing,
    /// The two sides hold different content.
    Diverged,
    /// The same value, and the named declared fields differ.
    FieldsDiverged(Vec<&'static str>),
    /// The two sides could not be compared, and this is why.
    Unjudgeable(Error),
}

impl Found {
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

/// One mapping's compared outcome.
pub struct Finding {
    /// The mapping's declared name.
    pub mapping: String,
    /// How it converges, as declared.
    pub mode: &'static str,
    /// The safix endpoint, as `<user>.<name>`.
    pub safix: String,
    /// The store endpoint, as the target addresses it.
    pub address: String,
    /// What was found.
    pub found: Found,
}

/// What one `audit` run compared on one target.
pub struct Audit {
    /// The target's word.
    pub target: &'static str,
    /// Where the run compared against; none where the store was never opened.
    pub location: Option<String>,
    /// One entry per compared mapping, in declaration order.
    pub compared: Vec<Finding>,
    /// Addresses no declared mapping names. Information, and never a finding.
    pub lingering: Vec<Lingering>,
}

impl Audit {
    /// Whether every compared mapping agreed.
    #[must_use]
    pub fn is_clean(&self) -> bool {
        self.compared
            .iter()
            .all(|entry| matches!(entry.found, Found::Agreeing))
    }
}
