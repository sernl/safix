//! Writing a migration plan, and the declarations its values land in, from
//! another tool's own configuration.
//!
//! Three tools, read the way each reads itself:
//!
//! - agenix: the rules file mapping each `.age` path to its `publicKeys`, and,
//!   where hosts are given, each host's `age.secrets` for the name, the file
//!   and the placement (`modules/age.nix` at agenix 0.18.0).
//! - agenix-rekey: each host's `age.rekey` (the master identities, the extra
//!   encryption keys, the host's own key, the storage mode) and its
//!   `age.secrets` with their `rekeyFile` and `generator`.
//! - sops-nix: each host's `sops.secrets`, with the recipients read from the
//!   metadata of the SOPS file each one names, and `.sops.yaml`'s key anchors
//!   to name a key in a refusal.
//!
//! The result is a plan whose destinations are declared entries, a Nix module
//! declaring those entries, their holders and the machines and groups they are
//! granted to, and the same declarations
//! as a `safix.toml`. Every public key becomes a subject named by the subjects
//! file or by the host whose key it is; a key nothing names is refused by name
//! rather than given one.
//!
//! # Evaluation
//!
//! Every input but `.sops.yaml` and the subjects file is Nix, and evaluating
//! Nix runs its author's code. The rules file is evaluated by
//! `nix-instantiate` with `restrict-eval`: it may read files under its own
//! repository and nothing else, and may fetch nothing. A hosts file is
//! evaluated by `nix-instantiate` with nix's defaults, because a host
//! configuration imports nixpkgs from wherever its author keeps it; that is
//! the trust `nixos-rebuild` already gives the same file. A flake is
//! evaluated by `nix eval` in nix's pure flake mode, exactly as every other
//! safix command evaluates the repository's own flake. In each case what is
//! printed is a projection of public metadata; no secret is decrypted until
//! `safix migrate` runs the plan.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde::Deserialize;
use serde_json::{Value, json};

use super::{identity, refused};
use crate::ciphertext::{self, Format};
use crate::nix::Nix;
use crate::{Progress, Result};

/// The tool a plan is generated from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tool {
    /// agenix, from its rules file and the hosts' `age.secrets`.
    Agenix,
    /// agenix-rekey, from the hosts' `age.rekey` and `age.secrets`.
    AgenixRekey,
    /// sops-nix, from the hosts' `sops.secrets` and the files they name.
    SopsNix,
}

impl Tool {
    /// Every word `--from` takes.
    pub const NAMES: &'static [&'static str] = &["agenix", "agenix-rekey", "sops-nix"];

    /// The tool a `--from` word names.
    #[must_use]
    pub fn named(word: &str) -> Option<Self> {
        match word {
            "agenix" => Some(Self::Agenix),
            "agenix-rekey" => Some(Self::AgenixRekey),
            "sops-nix" => Some(Self::SopsNix),
            _ => None,
        }
    }

    const fn as_str(self) -> &'static str {
        match self {
            Self::Agenix => "agenix",
            Self::AgenixRekey => "agenix-rekey",
            Self::SopsNix => "sops-nix",
        }
    }
}

/// Where the host configurations come from.
#[derive(Debug, Clone)]
pub enum Hosts {
    /// A Nix file evaluating to an attribute set of host name to a value with
    /// a `config`, such as what `nixpkgs.lib.nixosSystem` returns.
    File(PathBuf),
    /// A local flake directory, whose `nixosConfigurations` and
    /// `darwinConfigurations` are read.
    Flake(PathBuf),
}

/// What `safix migrate plan` is asked to read and where it writes.
#[derive(Debug, Clone)]
pub struct Request {
    /// The tool the configuration belongs to.
    pub tool: Tool,
    /// agenix's rules file, `agenix-rules.nix` or the legacy `secrets.nix`.
    pub rules: Option<PathBuf>,
    /// sops's `.sops.yaml`, read for its key anchors.
    pub sops_config: Option<PathBuf>,
    /// The host configurations.
    pub hosts: Option<Hosts>,
    /// The subjects file naming each public key.
    pub subjects: Option<PathBuf>,
    /// The person who holds an entry whose audience names several people, or
    /// none; and, for agenix-rekey, the person the master identities belong to.
    pub holder: Option<String>,
    /// Entry names to use instead of the derived ones, keyed by the source
    /// label a refusal prints.
    pub renames: Vec<(String, String)>,
    /// Identity files the sources are decrypted with; nothing takes the tool's
    /// own default.
    pub source_identities: Vec<PathBuf>,
    /// Identity files the written values are verified with; nothing takes the
    /// source identities.
    pub target_identities: Vec<PathBuf>,
    /// The existing directory the plan and the declarations are written into.
    pub out: PathBuf,
}

/// The projection every host configuration is evaluated through: names,
/// files, placements and public keys, never a value.
const PROJECTION: &str = r#"
hosts:
let
  str = p: if p == null then null else toString p;
  enabled = secrets: builtins.removeAttrs secrets (builtins.filter (n: !(secrets.${n}.enable or true)) (builtins.attrNames secrets));
  keyText = k: if builtins.isPath k then builtins.readFile k else k;
  dependencyName = d: if builtins.isAttrs d then (d.id or d.name or "") else toString d;
  generatorOf = g: if g == null then null else {
    script = if builtins.isString g.script then g.script else null;
    dependencies = map dependencyName (if builtins.isAttrs g.dependencies then builtins.attrValues g.dependencies else g.dependencies);
    tags = g.tags or [ ];
  };
  rekeyOf = r: {
    hostPubkey = keyText r.hostPubkey;
    masterIdentities = map (m: if builtins.isAttrs m then { identity = str m.identity; pubkey = m.pubkey or null; } else { identity = str m; pubkey = null; }) r.masterIdentities;
    extraEncryptionPubkeys = map keyText r.extraEncryptionPubkeys;
    storageMode = r.storageMode;
    localStorageDir = str (r.localStorageDir or null);
    cacheDir = r.cacheDir or null;
  };
  ageSecretOf = rekeyed: s: {
    name = s.name;
    enable = s.enable or true;
    rekeyFile = if rekeyed then str s.rekeyFile else null;
    file = if rekeyed && s.rekeyFile != null then null else str s.file;
    inherit (s) path mode owner group;
    symlink = s.symlink or true;
    intermediary = s.intermediary or false;
    generator = if rekeyed then generatorOf s.generator else null;
  };
  agenixOf = c: if !(c ? age) then null else
    let rekeyed = c.age ? rekey; in {
      secretsDir = c.age.secretsDir or null;
      secrets = builtins.mapAttrs (_: ageSecretOf rekeyed) (enabled c.age.secrets);
      rekey = if rekeyed then rekeyOf c.age.rekey else null;
    };
  sopsOf = c: if !(c ? sops) then null else {
    secrets = builtins.mapAttrs (_: s: {
      inherit (s) name key format path mode owner group uid gid restartUnits reloadUnits neededForUsers;
      sopsFile = str s.sopsFile;
    }) c.sops.secrets;
    placeholders = c.sops.placeholder or { };
    templates = builtins.mapAttrs (_: t:
      (builtins.intersectAttrs {
        path = null; mode = null; owner = null; group = null; uid = null; gid = null;
        restartUnits = null; reloadUnits = null;
      } t) // {
        content = if (t.content or "") != "" then t.content
          else if (t.file or null) != null && builtins.isPath t.file then builtins.readFile t.file
          else null;
      }) (c.sops.templates or { });
  };
in builtins.mapAttrs (_: host: { agenix = agenixOf host.config; sops = sopsOf host.config; }) hosts
"#;

/// The public key agenix-rekey defaults `hostPubkey` to, whose private half
/// nobody holds (`modules/agenix-rekey.nix`, `dummyPubkey`).
const REKEY_DUMMY: &str = "age1qyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqs3290gq";

#[derive(Debug, Deserialize)]
struct HostView {
    agenix: Option<AgenixView>,
    sops: Option<SopsView>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct AgenixView {
    secrets_dir: Option<String>,
    secrets: BTreeMap<String, AgeSecretView>,
    rekey: Option<RekeyView>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct AgeSecretView {
    name: String,
    enable: bool,
    rekey_file: Option<String>,
    file: Option<String>,
    path: String,
    mode: String,
    owner: String,
    group: String,
    symlink: bool,
    intermediary: bool,
    generator: Option<GeneratorView>,
}

#[derive(Debug, Deserialize)]
struct GeneratorView {
    script: Option<String>,
    dependencies: Vec<String>,
    tags: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RekeyView {
    host_pubkey: String,
    master_identities: Vec<MasterView>,
    extra_encryption_pubkeys: Vec<String>,
    storage_mode: String,
    local_storage_dir: Option<String>,
    cache_dir: Option<String>,
}

#[derive(Debug, Deserialize)]
struct MasterView {
    identity: String,
    pubkey: Option<String>,
}

#[derive(Debug, Deserialize)]
struct SopsView {
    secrets: BTreeMap<String, SopsSecretView>,
    placeholders: BTreeMap<String, String>,
    templates: BTreeMap<String, SopsTemplate>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SopsTemplate {
    content: Option<String>,
    path: Option<String>,
    mode: Option<String>,
    owner: Option<String>,
    group: Option<String>,
    uid: Option<u32>,
    gid: Option<u32>,
    #[serde(default)]
    restart_units: Vec<String>,
    #[serde(default)]
    reload_units: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SopsSecretView {
    name: String,
    key: String,
    sops_file: Option<String>,
    format: String,
    path: String,
    mode: String,
    owner: Option<String>,
    group: Option<String>,
    uid: u32,
    gid: u32,
    restart_units: Vec<String>,
    reload_units: Vec<String>,
    needed_for_users: bool,
}

#[derive(Debug, Deserialize)]
struct RuleView {
    #[serde(rename = "publicKeys")]
    public_keys: Vec<String>,
    armor: bool,
}

/// Where a subject's name came from, for the report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Origin {
    SubjectsFile,
    Host,
    Holder,
    Extra,
}

impl Origin {
    const fn describe(self) -> &'static str {
        match self {
            Self::SubjectsFile => "the subjects file",
            Self::Host => "the host configuration whose key it is",
            Self::Holder => "--holder, for the master identities",
            Self::Extra => "agenix-rekey's extraEncryptionPubkeys, as the holder's recovery keys",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Kind {
    User,
    Machine,
}

impl Kind {
    const fn describe(self) -> &'static str {
        match self {
            Self::User => "user",
            Self::Machine => "machine",
        }
    }
}

/// One person or machine, with every key it is named by.
#[derive(Debug, Clone)]
struct Subject {
    kind: Kind,
    name: String,
    keys: Vec<String>,
    aliases: Vec<String>,
    origin: Origin,
}

/// A name claiming keys, before claims sharing a key are made one subject.
struct Claim {
    kind: Kind,
    name: String,
    keys: Vec<String>,
    origin: Origin,
}

/// Each group of the subjects file and its members.
type Groups = BTreeMap<String, Vec<String>>;

#[derive(Default)]
struct Subjects {
    list: Vec<Subject>,
    /// Comparable key to the subject it belongs to.
    by_key: BTreeMap<String, usize>,
    groups: Groups,
}

/// A key as the mapping compares it: an SSH key by type and key alone, a PGP
/// fingerprint upper-cased.
fn comparable(key: &str) -> String {
    let key = key.trim();
    if ciphertext::is_ssh_recipient(key) {
        return key
            .split_ascii_whitespace()
            .take(2)
            .collect::<Vec<_>>()
            .join(" ");
    }
    if let Some(fingerprint) = key.strip_prefix("pgp:") {
        return format!("pgp:{}", fingerprint.to_ascii_uppercase());
    }
    key.to_owned()
}

/// Whether a subject or entry name is one safix declares.
fn safe_name(name: &str) -> bool {
    let mut characters = name.chars();
    characters
        .next()
        .is_some_and(|first| first.is_ascii_lowercase() || first.is_ascii_digit())
        && characters.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-')
        && !name.contains("--")
        && !name.ends_with('-')
}

/// A card or a plugin recipient, which safix never makes a person's primary.
fn hardware(key: &str) -> bool {
    crate::recipient::declared_type(key).is_some_and(|kind| kind != "pq")
}

/// The claim a set of joined claims is known by.
fn root(parent: &[usize], mut index: usize) -> usize {
    while let Some(&above) = parent.get(index) {
        if above == index {
            break;
        }
        index = above;
    }
    index
}

impl Subjects {
    /// Make one subject of every set of claims that share a key.
    #[expect(
        clippy::too_many_lines,
        reason = "joining the claims, naming each subject and judging it are one sequence over \
                  the same indices"
    )]
    fn from_claims(claims: &[Claim]) -> Result<Self> {
        let mut parent: Vec<usize> = (0..claims.len()).collect();
        let mut first_claim: BTreeMap<String, usize> = BTreeMap::new();
        for (index, claim) in claims.iter().enumerate() {
            for key in &claim.keys {
                match first_claim.get(&comparable(key)) {
                    Some(&other) => {
                        let (a, b) = (root(&parent, other), root(&parent, index));
                        if a != b {
                            let (low, high) = (a.min(b), a.max(b));
                            if let Some(slot) = parent.get_mut(high) {
                                *slot = low;
                            }
                        }
                    }
                    None => {
                        first_claim.insert(comparable(key), index);
                    }
                }
            }
        }
        let mut subjects = Self::default();
        let mut subject_of_root: BTreeMap<usize, usize> = BTreeMap::new();
        for index in 0..claims.len() {
            let top = root(&parent, index);
            let Some(claim) = claims.get(index) else {
                continue;
            };
            match subject_of_root.get(&top) {
                None => {
                    subject_of_root.insert(top, subjects.list.len());
                    subjects.list.push(Subject {
                        kind: claim.kind,
                        name: claim.name.clone(),
                        keys: Vec::new(),
                        aliases: Vec::new(),
                        origin: claim.origin,
                    });
                }
                Some(&at) => {
                    let Some(subject) = subjects.list.get_mut(at) else {
                        continue;
                    };
                    if subject.kind != claim.kind {
                        return Err(refused(format!(
                            "{} {} and {} {} share a public key; one key cannot be both a person and a machine",
                            subject.kind.describe(),
                            subject.name,
                            claim.kind.describe(),
                            claim.name
                        )));
                    }
                    if subject.name != claim.name && !subject.aliases.contains(&claim.name) {
                        subject.aliases.push(claim.name.clone());
                    }
                }
            }
            let at = subject_of_root.get(&top).copied().unwrap_or_default();
            if let Some(subject) = subjects.list.get_mut(at) {
                for key in &claim.keys {
                    if !subject
                        .keys
                        .iter()
                        .any(|held| comparable(held) == comparable(key))
                    {
                        subject.keys.push(key.clone());
                    }
                }
            }
        }
        for (index, subject) in subjects.list.iter().enumerate() {
            if !safe_name(&subject.name) {
                return Err(refused(format!(
                    "{} is not a name safix declares a {} under: lower-case letters, digits, '_' and '-', starting with a letter or digit; name it otherwise in the subjects file",
                    subject.name,
                    subject.kind.describe()
                )));
            }
            if subject.kind == Kind::Machine && subject.keys.len() > 1 {
                return Err(refused(format!(
                    "machine {} is named by {} keys; a machine has one recipient",
                    subject.name,
                    subject.keys.len()
                )));
            }
            if subject.kind == Kind::User && subject.keys.iter().all(|key| hardware(key)) {
                return Err(refused(format!(
                    "user {} is named only by card or plugin keys, and a person's primary recipient is a software key; add one to the subjects file and keep the others as recovery keys",
                    subject.name
                )));
            }
            for key in &subject.keys {
                subjects.by_key.insert(comparable(key), index);
            }
        }
        let names: BTreeSet<(&str, Kind)> = subjects
            .list
            .iter()
            .map(|subject| (subject.name.as_str(), subject.kind))
            .collect();
        let mut seen = BTreeSet::new();
        for (name, _) in &names {
            if !seen.insert(*name) {
                return Err(refused(format!(
                    "{name} names both a person and a machine; give one of them another name"
                )));
            }
        }
        Ok(subjects)
    }

    fn subject(&self, key: &str) -> Option<usize> {
        self.by_key.get(&comparable(key)).copied()
    }
}

/// Read the subjects file: `[users.<name>] keys = [...]`,
/// `[machines.<name>] key = "..."` and `[groups.<name>] members = [...]`.
fn read_subjects(path: &Path) -> Result<(Vec<Claim>, Groups)> {
    let text = fs::read_to_string(path)
        .map_err(|_| refused(format!("cannot read the subjects file {}", path.display())))?;
    let document: toml_edit::DocumentMut = text
        .parse()
        .map_err(|_| refused(format!("the subjects file {} is not TOML", path.display())))?;
    let invalid = |what: &str| refused(format!("the subjects file {}: {what}", path.display()));
    let strings = |item: &toml_edit::Item, what: &str| -> Result<Vec<String>> {
        item.as_array()
            .ok_or_else(|| invalid(&format!("{what} is not an array of strings")))?
            .iter()
            .map(|value| {
                value
                    .as_str()
                    .map(str::to_owned)
                    .ok_or_else(|| invalid(&format!("{what} is not an array of strings")))
            })
            .collect()
    };
    let mut claims = Vec::new();
    let mut groups = BTreeMap::new();
    for (table, item) in document.iter() {
        let entries = item
            .as_table_like()
            .ok_or_else(|| invalid(&format!("[{table}] is not a table")))?;
        for (name, body) in entries.iter() {
            let body = body
                .as_table_like()
                .ok_or_else(|| invalid(&format!("[{table}.{name}] is not a table")))?;
            for (field, _) in body.iter() {
                let expected = match table {
                    "users" => "keys",
                    "machines" => "key",
                    "groups" => "members",
                    _ => {
                        return Err(invalid(&format!(
                            "[{table}] is not users, machines or groups"
                        )));
                    }
                };
                if field != expected {
                    return Err(invalid(&format!(
                        "[{table}.{name}] takes {expected} and nothing else, not {field}"
                    )));
                }
            }
            let what = format!("[{table}.{name}]");
            match table {
                "users" => claims.push(Claim {
                    kind: Kind::User,
                    name: name.to_owned(),
                    keys: strings(
                        body.get("keys")
                            .ok_or_else(|| invalid(&format!("{what} has no keys")))?,
                        &format!("{what} keys"),
                    )?,
                    origin: Origin::SubjectsFile,
                }),
                "machines" => claims.push(Claim {
                    kind: Kind::Machine,
                    name: name.to_owned(),
                    keys: vec![
                        body.get("key")
                            .and_then(toml_edit::Item::as_str)
                            .ok_or_else(|| invalid(&format!("{what} key is not a string")))?
                            .to_owned(),
                    ],
                    origin: Origin::SubjectsFile,
                }),
                _ => {
                    if !safe_name(name) {
                        return Err(invalid(&format!(
                            "{name} is not a group name safix declares"
                        )));
                    }
                    groups.insert(
                        name.to_owned(),
                        strings(
                            body.get("members")
                                .ok_or_else(|| invalid(&format!("{what} has no members")))?,
                            &format!("{what} members"),
                        )?,
                    );
                }
            }
        }
    }
    Ok((claims, groups))
}

/// Run one evaluation and parse its JSON.
fn evaluate<T: for<'de> Deserialize<'de>>(mut command: Command, what: &str) -> Result<T> {
    let output = command
        .stdin(Stdio::null())
        .stderr(Stdio::inherit())
        .output()
        .map_err(|_| refused(format!("cannot run nix to evaluate {what}")))?;
    if !output.status.success() {
        return Err(refused(format!(
            "nix could not evaluate {what}; its own diagnosis is above"
        )));
    }
    serde_json::from_slice(&output.stdout).map_err(|cause| {
        refused(format!(
            "{what} evaluated to something other than the shape safix reads: {cause}"
        ))
    })
}

fn nix_instantiate() -> Command {
    Command::new(
        std::env::var_os("SAFIX_NIX_INSTANTIATE")
            .filter(|value| !value.is_empty())
            .unwrap_or_else(|| "nix-instantiate".into()),
    )
}

/// A path given relative to the working directory, as nix reads only an
/// absolute one: `import` refuses a relative string, and a flake reference
/// that is not absolute names a registry entry.
fn absolute(path: &Path) -> Result<PathBuf> {
    std::path::absolute(path)
        .map_err(|cause| refused(format!("cannot resolve {}: {cause}", path.display())))
}

/// The root a file's evaluation may read under: its repository, or its
/// directory outside one.
fn evaluation_root(file: &Path) -> PathBuf {
    let directory = file
        .parent()
        .map_or_else(|| PathBuf::from("/"), Path::to_owned);
    let mut probe = directory.clone();
    loop {
        if probe.join(".git").exists() {
            return probe;
        }
        if !probe.pop() {
            return directory;
        }
    }
}

/// agenix's rules file, evaluated with `restrict-eval` under its repository.
fn read_rules(rules: &Path) -> Result<BTreeMap<String, RuleView>> {
    let rules = &absolute(rules)?;
    let mut command = nix_instantiate();
    command
        .arg("--eval")
        .arg("--strict")
        .arg("--json")
        .env_remove("NIX_PATH")
        .arg("--option")
        .arg("nix-path")
        .arg("")
        .arg("--option")
        .arg("restrict-eval")
        .arg("true")
        .arg("-I")
        .arg(evaluation_root(rules))
        .arg("--argstr")
        .arg("file")
        .arg(rules)
        .arg("--expr")
        .arg("{ file }: builtins.mapAttrs (_: rule: { publicKeys = rule.publicKeys or [ ]; armor = rule.armor or false; }) (import file)");
    evaluate(command, &format!("the rules file {}", rules.display()))
}

/// Every host's projection, keyed by host name.
fn read_hosts(hosts: &Hosts, nix: &Nix) -> Result<BTreeMap<String, HostView>> {
    #[derive(Deserialize)]
    struct Kinds {
        nixos: BTreeMap<String, HostView>,
        darwin: BTreeMap<String, HostView>,
    }
    let kinds: Kinds = match hosts {
        Hosts::File(file) => {
            let mut command = nix_instantiate();
            command
                .arg("--eval")
                .arg("--strict")
                .arg("--json")
                .arg("--argstr")
                .arg("file")
                .arg(absolute(file)?)
                .arg("--expr")
                .arg(format!(
                    "{{ file }}: {{ nixos = ({PROJECTION}) (import file); darwin = {{ }}; }}"
                ));
            evaluate(command, &format!("the hosts file {}", file.display()))?
        }
        Hosts::Flake(directory) => {
            let mut command = Command::new(nix.program());
            let mut target = absolute(directory)?.into_os_string();
            target.push("#.");
            command.arg("eval").arg("--json").arg(target).arg("--apply").arg(format!(
                "outputs: let project = ({PROJECTION}); in {{ nixos = project (outputs.nixosConfigurations or {{ }}); darwin = project (outputs.darwinConfigurations or {{ }}); }}"
            ));
            evaluate(command, &format!("the flake {}", directory.display()))?
        }
    };
    let mut merged = kinds.nixos;
    for (name, host) in kinds.darwin {
        if merged.contains_key(&name) {
            return Err(refused(format!(
                "{name} is both a nixosConfiguration and a darwinConfiguration; a machine has one name"
            )));
        }
        merged.insert(name, host);
    }
    Ok(merged)
}

/// The file a path from an evaluation names on this machine.
///
/// A flake's files reach its evaluation as copies in the store. The copy is
/// mapped back to the same relative path under the flake's repository when the
/// two hold the same bytes, which is what a source that has been committed
/// looks like; otherwise the store copy itself is the source, because it is
/// the ciphertext the hosts deploy.
fn local_file(evaluated: &str, hosts: Option<&Hosts>) -> PathBuf {
    let path = PathBuf::from(evaluated);
    let Some(Hosts::Flake(directory)) = hosts else {
        return path;
    };
    let Some(rest) = within_store_object(&path) else {
        return path;
    };
    let Ok(directory) = std::path::absolute(directory) else {
        return path;
    };
    let root = evaluation_root(&directory.join("flake.nix"));
    for base in [root.as_path(), directory.as_path()] {
        let candidate = base.join(&rest);
        if fs::read(&candidate)
            .is_ok_and(|local| fs::read(&path).is_ok_and(|stored| stored == local))
        {
            return candidate;
        }
    }
    path
}

/// The part of a path below the store object it is in, whatever the store
/// directory: the components after the first one shaped as a store object's
/// name, 32 characters of nix's base-32 alphabet, a hyphen and a name.
fn within_store_object(path: &Path) -> Option<PathBuf> {
    const NIX_BASE32: &[u8] = b"0123456789abcdfghijklmnpqrsvwxyz";
    let mut components = path.components();
    for component in components.by_ref() {
        let name = component.as_os_str().as_encoded_bytes();
        if let Some((hash, [b'-', _, ..])) = name.split_first_chunk::<32>()
            && hash.iter().all(|byte| NIX_BASE32.contains(byte))
        {
            let rest = components.as_path();
            return (!rest.as_os_str().is_empty()).then(|| rest.to_owned());
        }
    }
    None
}

/// The public key of a master identity, from what it says of itself.
fn master_pubkey(master: &MasterView) -> Result<Option<String>> {
    if let Some(pubkey) = &master.pubkey {
        return Ok(Some(pubkey.clone()));
    }
    let path = Path::new(&master.identity);
    if !path.is_file() || identity::passphrase_protected(path)? {
        return Ok(None);
    }
    let text = fs::read(path).map_err(|_| {
        refused(format!(
            "cannot read the master identity {}",
            path.display()
        ))
    })?;
    let text = zeroize::Zeroizing::new(text);
    for line in text.split(|byte| *byte == b'\n') {
        let Ok(line) = std::str::from_utf8(line) else {
            continue;
        };
        let line = line.trim();
        if !line.starts_with('#') {
            continue;
        }
        let body = line.trim_start_matches('#').trim();
        for label in ["public key:", "Recipient:"] {
            if let Some(key) = body.strip_prefix(label) {
                return Ok(Some(key.trim().to_owned()));
            }
        }
    }
    let output = Command::new(
        std::env::var_os("SAFIX_AGE_KEYGEN")
            .filter(|value| !value.is_empty())
            .unwrap_or_else(|| "age-keygen".into()),
    )
    .arg("-y")
    .arg(path)
    .stdin(Stdio::null())
    .stderr(Stdio::null())
    .output();
    Ok(output
        .ok()
        .filter(|output| output.status.success())
        .and_then(|output| String::from_utf8(output.stdout).ok())
        .and_then(|text| text.lines().next().map(str::to_owned))
        .filter(|key| key.starts_with("age1")))
}

/// How the value of an entry lands on a host, as the source declared it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct Placement {
    path: Option<String>,
    mode: Option<String>,
    owner: Option<String>,
    group: Option<String>,
    restart_units: Vec<String>,
    reload_units: Vec<String>,
    needed_for_users: bool,
    /// agenix's `symlink = false`: the value is installed as a regular file.
    copy: bool,
}

/// A safix generator an agenix-rekey built-in maps to.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Generator {
    kind: &'static str,
    options: Vec<(&'static str, Value)>,
    tags: Vec<String>,
}

/// One secret of the source tool, as it will become one entry.
#[derive(Debug, Clone)]
struct Item {
    label: String,
    name: String,
    source: PathBuf,
    format: Format,
    key: String,
    keys: Vec<String>,
    placement: Placement,
    generator: Option<Generator>,
    hosts: BTreeSet<String>,
    /// Whether every host declaring it calls it `intermediary`.
    intermediary: bool,
    notes: Vec<String>,
}

fn file_name_stem(path: &str) -> String {
    let file = Path::new(path).file_name().map_or_else(
        || path.to_owned(),
        |name| name.to_string_lossy().into_owned(),
    );
    file.strip_suffix(".age")
        .map_or(file.clone(), str::to_owned)
}

/// What an agenix-rekey generator maps to, or the note saying why nothing.
fn rekey_generator(generator: &GeneratorView, name: &str) -> (Option<Generator>, Vec<String>) {
    let mut notes = Vec::new();
    if !generator.dependencies.is_empty() {
        notes.push(format!(
            "agenix-rekey generator dependencies ({}) are not carried: agenix-rekey's built-in generators read none, and a typed safix generator takes none",
            generator.dependencies.join(", ")
        ));
    }
    let mapped = match generator.script.as_deref() {
        Some("alnum") => Some(Generator {
            kind: "password",
            options: vec![("length", json!(48)), ("charset", json!("alphanumeric"))],
            tags: Vec::new(),
        }),
        Some("base64") => Some(Generator {
            kind: "base64",
            options: vec![("bytes", json!(32))],
            tags: Vec::new(),
        }),
        Some("hex") => Some(Generator {
            kind: "hex",
            options: vec![("bytes", json!(24))],
            tags: Vec::new(),
        }),
        Some("passphrase") => {
            notes.push(
                "the passphrase generator draws its six words from the BIP-39 English list, where agenix-rekey's xkcdpass draws from its own"
                    .to_owned(),
            );
            Some(Generator {
                kind: "passphrase",
                options: vec![("words", json!(6)), ("separator", json!(" "))],
                tags: Vec::new(),
            })
        }
        Some("dhparams") => Some(Generator {
            kind: "dhparams",
            options: vec![("group", json!("generated")), ("bits", json!(4096))],
            tags: Vec::new(),
        }),
        Some("ssh-ed25519") => {
            notes.push(format!(
                "the key's comment is not carried: agenix-rekey writes <host>:{name}, which names one host"
            ));
            Some(Generator {
                kind: "ssh_private_key",
                options: vec![("algorithm", json!("ed25519"))],
                tags: Vec::new(),
            })
        }
        Some(other) => {
            notes.push(format!(
                "the agenix-rekey generator {other} is not one of its built-ins, so no safix generator is declared for it"
            ));
            None
        }
        None => {
            notes.push(
                "the agenix-rekey generator is a script, which runs outside any sandbox; no safix generator is declared for it, and a script generator has to be written by hand"
                    .to_owned(),
            );
            None
        }
    };
    let mapped = mapped.map(|mapped| Generator {
        tags: generator.tags.clone(),
        ..mapped
    });
    (mapped, notes)
}

/// `delivery = "copy"`, the safix option a regular-file installation is
/// declared with.
const fn copy_delivery(nix: bool) -> &'static str {
    if nix {
        "delivery = \"copy\";"
    } else {
        "delivery = \"copy\""
    }
}

/// A generator's `tags`, as the safix option a tag-selected run reads them
/// from: `generator.tags` in Nix and `generate.tags` in `safix.toml`.
fn generator_tags(tags: &[String], quote: fn(&str) -> String, nix: bool) -> Option<String> {
    if tags.is_empty() {
        return None;
    }
    let listed: Vec<String> = tags.iter().map(|tag| quote(tag)).collect();
    Some(if nix {
        format!("tags = [ {} ];", listed.join(" "))
    } else {
        format!("tags = [{}]", listed.join(", "))
    })
}

/// Gather every secret, its keys and its placement, from the source tool's
/// configuration.
struct Gathered {
    items: Vec<Item>,
    claims: Vec<Claim>,
    notes: Vec<String>,
    /// For a refusal naming an unknown key: what else calls it.
    hints: BTreeMap<String, String>,
    source_identities: Vec<PathBuf>,
}

fn age_placement(secret: &AgeSecretView, default_dir: Option<&str>) -> Placement {
    let default_path = default_dir.map(|dir| format!("{dir}/{}", secret.name));
    Placement {
        path: (Some(&secret.path) != default_path.as_ref()).then(|| secret.path.clone()),
        mode: (secret.mode != "0400").then(|| secret.mode.clone()),
        owner: (!matches!(secret.owner.as_str(), "0" | "root")).then(|| secret.owner.clone()),
        group: (!matches!(secret.group.as_str(), "0" | "root")).then(|| secret.group.clone()),
        copy: !secret.symlink,
        ..Placement::default()
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "the secrets hosts declare and the rules no host uses fill one list from \
              one table, in that order"
)]
fn gather_agenix(request: &Request, hosts: &BTreeMap<String, HostView>) -> Result<Gathered> {
    let rules_path = request
        .rules
        .as_ref()
        .ok_or_else(|| refused("--from agenix reads the rules file; name it with --rules"))?;
    let rules_path = fs::canonicalize(rules_path).map_err(|_| {
        refused(format!(
            "cannot resolve the rules file {}",
            rules_path.display()
        ))
    })?;
    let rules = read_rules(&rules_path)?;
    let directory = rules_path
        .parent()
        .map_or_else(PathBuf::new, Path::to_owned);
    let mut by_file: BTreeMap<PathBuf, (String, &RuleView)> = BTreeMap::new();
    for (relative, rule) in &rules {
        let file = directory.join(relative);
        let file = fs::canonicalize(&file).map_err(|_| {
            refused(format!(
                "{relative}: the rules file names it, and it does not exist beside the rules file"
            ))
        })?;
        by_file.insert(file, (relative.clone(), rule));
    }
    let mut items = Vec::new();
    let mut used: BTreeSet<PathBuf> = BTreeSet::new();
    let mut notes = Vec::new();
    for (host, view) in hosts {
        let Some(agenix) = &view.agenix else {
            continue;
        };
        for (attribute, secret) in &agenix.secrets {
            if !secret.enable {
                continue;
            }
            let Some(file) = &secret.file else {
                continue;
            };
            let local = local_file(file, request.hosts.as_ref());
            let canonical = fs::canonicalize(&local).unwrap_or(local);
            let Some((relative, rule)) = by_file.get(&canonical) else {
                return Err(refused(format!(
                    "{host}: age.secrets.{attribute} reads {}, which the rules file does not name, so nothing says who it is encrypted to",
                    canonical.display()
                )));
            };
            used.insert(canonical.clone());
            let mut item_notes = Vec::new();
            if rule.armor {
                item_notes
                    .push("armor = true is not carried: safix writes binary raw age".to_owned());
            }
            let placement = age_placement(secret, agenix.secrets_dir.as_deref());
            items.push(Item {
                label: relative.clone(),
                name: attribute.clone(),
                source: canonical.clone(),
                format: Format::Age,
                key: String::new(),
                keys: rule.public_keys.clone(),
                placement,
                generator: None,
                hosts: BTreeSet::from([host.clone()]),
                intermediary: false,
                notes: item_notes,
            });
        }
    }
    for (file, (relative, rule)) in &by_file {
        if used.contains(file) {
            continue;
        }
        let mut item_notes = Vec::new();
        if rule.armor {
            item_notes.push("armor = true is not carried: safix writes binary raw age".to_owned());
        }
        items.push(Item {
            label: relative.clone(),
            name: file_name_stem(relative),
            source: file.clone(),
            format: Format::Age,
            key: String::new(),
            keys: rule.public_keys.clone(),
            placement: Placement::default(),
            generator: None,
            hosts: BTreeSet::new(),
            intermediary: false,
            notes: item_notes,
        });
    }
    if !hosts.is_empty() {
        notes.push(
            "agenix installs every secret before users are created; safix installs only an entry of the users phase that early, so a root-owned value a user's hashedPasswordFile reads needs neededFor = \"users\""
                .to_owned(),
        );
    }
    let mut source_identities = request.source_identities.clone();
    if source_identities.is_empty() {
        let home = std::env::var_os("HOME")
            .map(PathBuf::from)
            .unwrap_or_default();
        for name in ["id_ed25519", "id_rsa"] {
            let key = home.join(".ssh").join(name);
            if key.is_file() {
                source_identities.push(key);
            }
        }
    }
    Ok(Gathered {
        items,
        claims: Vec::new(),
        notes,
        hints: BTreeMap::new(),
        source_identities,
    })
}

#[expect(
    clippy::too_many_lines,
    reason = "each host adds to the same masters, extra keys and items, and an entry \
              is complete only after the last of them"
)]
fn gather_rekey(request: &Request, hosts: &BTreeMap<String, HostView>) -> Result<Gathered> {
    let mut items: BTreeMap<PathBuf, Item> = BTreeMap::new();
    let mut claims = Vec::new();
    let mut notes = Vec::new();
    let mut masters: Vec<String> = Vec::new();
    let mut extras: Vec<String> = Vec::new();
    let mut master_files: Vec<PathBuf> = Vec::new();
    let mut unnamed_masters: Vec<String> = Vec::new();
    for (host, view) in hosts {
        let Some(agenix) = &view.agenix else {
            continue;
        };
        let Some(rekey) = &agenix.rekey else {
            continue;
        };
        if rekey.host_pubkey.trim() == REKEY_DUMMY {
            return Err(refused(format!(
                "{host}: age.rekey.hostPubkey is agenix-rekey's placeholder, whose private half nobody holds; set the host's real key before migrating it"
            )));
        }
        claims.push(Claim {
            kind: Kind::Machine,
            name: host.clone(),
            keys: vec![rekey.host_pubkey.trim().to_owned()],
            origin: Origin::Host,
        });
        for master in &rekey.master_identities {
            let local = local_file(&master.identity, request.hosts.as_ref());
            if !master_files.contains(&local) {
                master_files.push(local.clone());
            }
            match master_pubkey(&MasterView {
                identity: local.display().to_string(),
                pubkey: master.pubkey.clone(),
            })? {
                Some(key) => {
                    if !masters.contains(&key) {
                        masters.push(key);
                    }
                }
                None => {
                    if !unnamed_masters.contains(&master.identity) {
                        unnamed_masters.push(master.identity.clone());
                    }
                }
            }
        }
        for given in &rekey.extra_encryption_pubkeys {
            let given = given.trim();
            let keys: Vec<String> = if given.starts_with('/') {
                let local = local_file(given, request.hosts.as_ref());
                fs::read_to_string(&local)
                    .map_err(|_| {
                        refused(format!(
                            "{host}: age.rekey.extraEncryptionPubkeys names the recipients file {}, which cannot be read",
                            local.display()
                        ))
                    })?
                    .lines()
                    .map(str::trim)
                    .filter(|line| !line.is_empty() && !line.starts_with('#'))
                    .map(str::to_owned)
                    .collect()
            } else {
                vec![given.to_owned()]
            };
            for key in keys {
                if !extras.contains(&key) {
                    extras.push(key);
                }
            }
        }
        let storage = match rekey.storage_mode.as_str() {
            "local" => format!(
                "{host}: storageMode = \"local\"; the per-host files in {} are derived from the master-encrypted sources, are not migrated, and are not deleted",
                rekey
                    .local_storage_dir
                    .as_deref()
                    .unwrap_or("localStorageDir")
            ),
            _ => format!(
                "{host}: storageMode = \"{}\"; the per-host files in {} and the store are derived, and are not migrated",
                rekey.storage_mode,
                rekey.cache_dir.as_deref().unwrap_or("cacheDir")
            ),
        };
        notes.push(storage);
        for (attribute, secret) in &agenix.secrets {
            if !secret.enable {
                continue;
            }
            let Some(file) = &secret.rekey_file else {
                continue;
            };
            let local = local_file(file, request.hosts.as_ref());
            let canonical = fs::canonicalize(&local).map_err(|_| {
                refused(format!(
                    "{host}: age.secrets.{attribute}.rekeyFile {} does not exist",
                    local.display()
                ))
            })?;
            let mut item_notes = Vec::new();
            let placement = age_placement(secret, agenix.secrets_dir.as_deref());
            let (generator, generator_notes) = secret
                .generator
                .as_ref()
                .map_or((None, Vec::new()), |generator| {
                    rekey_generator(generator, attribute)
                });
            item_notes.extend(generator_notes);
            let entry = items.entry(canonical.clone()).or_insert_with(|| Item {
                label: canonical
                    .file_name()
                    .map_or_else(String::new, |name| name.to_string_lossy().into_owned()),
                name: attribute.clone(),
                source: canonical.clone(),
                format: Format::Age,
                key: String::new(),
                keys: Vec::new(),
                placement: placement.clone(),
                generator: generator.clone(),
                hosts: BTreeSet::new(),
                intermediary: true,
                notes: Vec::new(),
            });
            if entry.name != *attribute {
                return Err(refused(format!(
                    "{}: hosts declare it as {} and as {attribute}; one value is one entry with one name",
                    entry.label, entry.name
                )));
            }
            if entry.placement != placement {
                return Err(refused(format!(
                    "{attribute}: {host} places it differently from {}; an entry has one path, mode, owner and group",
                    entry
                        .hosts
                        .iter()
                        .next()
                        .map_or("another host", String::as_str)
                )));
            }
            entry.intermediary &= secret.intermediary;
            if !secret.intermediary {
                entry.keys.push(rekey.host_pubkey.trim().to_owned());
                entry.hosts.insert(host.clone());
            } else if !entry
                .notes
                .iter()
                .any(|note| note.starts_with("intermediary"))
            {
                item_notes.push(format!(
                    "intermediary on {host}: the host is not granted it, as agenix-rekey does not rekey it for the host"
                ));
            }
            for note in item_notes {
                if !entry.notes.contains(&note) {
                    entry.notes.push(note);
                }
            }
        }
    }
    if !unnamed_masters.is_empty() {
        return Err(refused(format!(
            "the public key of the master identit{} {} cannot be read without unlocking it; give it as {{ identity; pubkey; }} in age.rekey.masterIdentities or name it in the subjects file",
            if unnamed_masters.len() == 1 {
                "y"
            } else {
                "ies"
            },
            unnamed_masters.join(", ")
        )));
    }
    if let Some(holder) = &request.holder {
        claims.push(Claim {
            kind: Kind::User,
            name: holder.clone(),
            keys: masters.clone(),
            origin: Origin::Holder,
        });
    }
    let mut item_list: Vec<Item> = items.into_values().collect();
    for item in &mut item_list {
        let mut keys = masters.clone();
        keys.extend(extras.iter().cloned());
        keys.append(&mut item.keys);
        item.keys = keys;
    }
    let mut source_identities = request.source_identities.clone();
    if source_identities.is_empty() {
        source_identities = master_files;
    }
    let mut gathered = Gathered {
        items: item_list,
        claims,
        notes,
        hints: BTreeMap::new(),
        source_identities,
    };
    for key in extras {
        gathered.hints.insert(
            comparable(&key),
            "one of age.rekey.extraEncryptionPubkeys".to_owned(),
        );
    }
    for key in masters {
        gathered.hints.insert(
            comparable(&key),
            "a master identity; name its holder with --holder".to_owned(),
        );
    }
    Ok(gathered)
}

/// `.sops.yaml`'s key anchors, `- &name key`, as hints for a refusal.
fn sops_anchors(path: &Path) -> Result<BTreeMap<String, String>> {
    let text =
        fs::read_to_string(path).map_err(|_| refused(format!("cannot read {}", path.display())))?;
    let mut anchors = BTreeMap::new();
    for line in text.lines() {
        let Some(rest) = line.trim_start().strip_prefix("- &") else {
            continue;
        };
        if let Some((name, key)) = rest.split_once(char::is_whitespace) {
            anchors.insert(
                comparable(key.trim()),
                format!("&{name} in {}", path.display()),
            );
        }
    }
    Ok(anchors)
}

fn sops_format(format: &str, label: &str) -> Result<Format> {
    Ok(match format {
        "yaml" => Format::Yaml,
        "json" => Format::Json,
        "dotenv" => Format::Dotenv,
        "ini" => Format::Ini,
        "binary" => Format::Binary,
        other => {
            return Err(refused(format!(
                "{label}: sops-nix format {other} is not one safix reads"
            )));
        }
    })
}

#[expect(
    clippy::too_many_lines,
    reason = "one secret's file, metadata, placement and agreement with other hosts \
              are judged in the order their refusals are reported"
)]
fn gather_sops(request: &Request, hosts: &BTreeMap<String, HostView>) -> Result<Gathered> {
    let mut items: BTreeMap<String, Item> = BTreeMap::new();
    for (host, view) in hosts {
        let Some(sops) = &view.sops else {
            continue;
        };
        for (attribute, secret) in &sops.secrets {
            let Some(file) = &secret.sops_file else {
                return Err(refused(format!(
                    "{host}: sops.secrets.{attribute} names no sopsFile and no sops.defaultSopsFile is set"
                )));
            };
            let local = local_file(file, request.hosts.as_ref());
            let canonical = fs::canonicalize(&local).map_err(|_| {
                refused(format!(
                    "{host}: sops.secrets.{attribute}.sopsFile {} does not exist",
                    local.display()
                ))
            })?;
            let format = sops_format(&secret.format, attribute)?;
            let key = if matches!(format, Format::Binary) {
                String::new()
            } else {
                secret.key.clone()
            };
            let file_name = canonical
                .file_name()
                .map_or_else(String::new, |name| name.to_string_lossy().into_owned());
            let label = if key.is_empty() {
                file_name
            } else {
                format!("{file_name}#{key}")
            };
            let identity = format!("{}#{key}", canonical.display());
            let text = fs::read_to_string(&canonical)
                .map_err(|_| refused(format!("cannot read {}", canonical.display())))?;
            let recipients = crate::sops::document::recipients_of(&text)?;
            if let Some(unsupported) = recipients.iter().find(|key| key.starts_with('<')) {
                return Err(refused(format!(
                    "{}: its sops metadata names {unsupported}, which a safix audience cannot express",
                    canonical.display()
                )));
            }
            let mut item_notes = Vec::new();
            let default_path = format!(
                "/run/{}/{}",
                if secret.needed_for_users {
                    "secrets-for-users"
                } else {
                    "secrets"
                },
                secret.name
            );
            if secret.uid != 0 || secret.gid != 0 {
                item_notes.push(format!(
                    "uid {} and gid {} are not carried; name the account and group instead",
                    secret.uid, secret.gid
                ));
            }
            let placement = Placement {
                path: (secret.path != default_path).then(|| secret.path.clone()),
                mode: (secret.mode != "0400").then(|| secret.mode.clone()),
                owner: secret.owner.clone().filter(|owner| owner != "root"),
                group: secret.group.clone().filter(|group| group != "root"),
                restart_units: secret.restart_units.clone(),
                reload_units: secret.reload_units.clone(),
                needed_for_users: secret.needed_for_users,
                copy: false,
            };
            let entry = items.entry(identity).or_insert_with(|| Item {
                label: label.clone(),
                name: attribute.clone(),
                source: canonical.clone(),
                format,
                key: key.clone(),
                keys: recipients.clone(),
                placement: placement.clone(),
                generator: None,
                hosts: BTreeSet::new(),
                intermediary: false,
                notes: Vec::new(),
            });
            if entry.name != *attribute {
                return Err(refused(format!(
                    "{label}: hosts declare it as {} and as {attribute}; one value is one entry with one name",
                    entry.name
                )));
            }
            if entry.placement != placement {
                return Err(refused(format!(
                    "{attribute}: {host} places it differently from {}; an entry has one path, mode, owner, group and set of units",
                    entry
                        .hosts
                        .iter()
                        .next()
                        .map_or("another host", String::as_str)
                )));
            }
            entry.hosts.insert(host.clone());
            for note in item_notes {
                if !entry.notes.contains(&note) {
                    entry.notes.push(note);
                }
            }
        }
    }
    let hints = match &request.sops_config {
        Some(path) => sops_anchors(path)?,
        None => BTreeMap::new(),
    };
    let mut source_identities = request.source_identities.clone();
    if source_identities.is_empty() {
        let configured = ciphertext::Identities::from_environment()?;
        source_identities.extend(configured.age_key_file);
    }
    Ok(Gathered {
        items: items.into_values().collect(),
        claims: Vec::new(),
        notes: Vec::new(),
        hints,
        source_identities,
    })
}

/// One entry, resolved to its holder and grants.
#[derive(Debug)]
struct Entry {
    item: Item,
    holder: usize,
    /// Users and machines granted it, as subject indices.
    grants: Vec<usize>,
    /// Groups granted it in place of their members.
    groups: Vec<String>,
    /// The audience's keys, as the declarations will encrypt to them.
    recipients: Vec<String>,
}

#[expect(
    clippy::too_many_lines,
    reason = "one entry's audience becomes its holder, then its grants, then its \
              groups, each taking from what the one before left"
)]
fn resolve_entries(
    items: Vec<Item>,
    subjects: &Subjects,
    request: &Request,
    hints: &BTreeMap<String, String>,
    report: &mut Vec<String>,
) -> Result<Vec<Entry>> {
    let mut unknown: BTreeMap<String, (String, Vec<String>)> = BTreeMap::new();
    for item in &items {
        for key in &item.keys {
            if subjects.subject(key).is_none() {
                unknown
                    .entry(comparable(key))
                    .or_insert_with(|| (key.clone(), Vec::new()))
                    .1
                    .push(item.label.clone());
            }
        }
    }
    if !unknown.is_empty() {
        let mut text = String::from(
            "these public keys are named by no subject, and safix does not guess whose a key is; name each in the subjects file:",
        );
        for (comparable_key, (key, labels)) in &unknown {
            let _ = write!(text, "\n  {key} (used by {})", labels.join(", "));
            if let Some(hint) = hints.get(comparable_key) {
                let _ = write!(text, "; {hint}");
            }
        }
        return Err(refused(text));
    }
    let holder_index = request
        .holder
        .as_ref()
        .map(|holder| {
            subjects
                .list
                .iter()
                .position(|subject| subject.kind == Kind::User && &subject.name == holder)
                .ok_or_else(|| refused(format!("--holder {holder} names no user of the subjects")))
        })
        .transpose()?;
    let mut entries = Vec::with_capacity(items.len());
    let mut no_person = Vec::new();
    for item in items {
        let mut audience: Vec<usize> = Vec::new();
        for key in &item.keys {
            if let Some(index) = subjects.subject(key)
                && !audience.contains(&index)
            {
                audience.push(index);
            }
        }
        audience.sort_by(|a, b| {
            let (a, b) = (subjects.list.get(*a), subjects.list.get(*b));
            a.map(|s| (s.kind, &s.name))
                .cmp(&b.map(|s| (s.kind, &s.name)))
        });
        let people: Vec<usize> = audience
            .iter()
            .copied()
            .filter(|index| {
                subjects
                    .list
                    .get(*index)
                    .is_some_and(|s| s.kind == Kind::User)
            })
            .collect();
        let holder = match (holder_index, people.as_slice()) {
            (Some(holder), _) if people.contains(&holder) => holder,
            (_, [only]) => *only,
            (_, [first, ..]) => {
                report.push(format!(
                    "{}: held by {}, the first of the people it is encrypted to; pass --holder to choose another",
                    item.name,
                    subjects.list.get(*first).map_or("", |s| s.name.as_str())
                ));
                *first
            }
            (Some(holder), []) => {
                report.push(format!(
                    "{}: no person could open it; --holder adds {} to its audience",
                    item.name,
                    subjects.list.get(holder).map_or("", |s| s.name.as_str())
                ));
                audience.push(holder);
                holder
            }
            (None, []) => {
                no_person.push(item.label.clone());
                continue;
            }
        };
        let mut grants: Vec<usize> = audience
            .iter()
            .copied()
            .filter(|index| *index != holder)
            .collect();
        let mut groups = Vec::new();
        let mut ordered: Vec<(&String, &Vec<String>)> = subjects.groups.iter().collect();
        ordered.sort_by(|a, b| b.1.len().cmp(&a.1.len()).then(a.0.cmp(b.0)));
        for (group, members) in ordered {
            let indices: Option<Vec<usize>> = members
                .iter()
                .map(|member| {
                    subjects
                        .list
                        .iter()
                        .position(|subject| &subject.name == member)
                })
                .collect();
            let Some(indices) = indices else {
                return Err(refused(format!(
                    "group {group} names a member that is no subject"
                )));
            };
            let covered = indices
                .iter()
                .all(|index| *index == holder || grants.contains(index));
            let granted = indices
                .iter()
                .filter(|index| grants.contains(index))
                .count();
            if covered && granted >= 2 {
                grants.retain(|index| !indices.contains(index));
                groups.push(group.clone());
            }
        }
        let mut recipients = Vec::new();
        for index in &audience {
            if let Some(subject) = subjects.list.get(*index) {
                recipients.extend(subject.keys.iter().cloned());
            }
        }
        let source_keys: BTreeSet<String> = item.keys.iter().map(|key| comparable(key)).collect();
        let widened: Vec<&String> = recipients
            .iter()
            .filter(|key| !source_keys.contains(&comparable(key)))
            .collect();
        if !widened.is_empty() {
            report.push(format!(
                "{}: also encrypted to {}, which the subjects file names as the same {}",
                item.name,
                widened
                    .iter()
                    .map(|key| key.as_str())
                    .collect::<Vec<_>>()
                    .join(", "),
                if widened.len() == 1 {
                    "subject's key"
                } else {
                    "subjects' keys"
                }
            ));
        }
        entries.push(Entry {
            item,
            holder,
            grants,
            groups,
            recipients,
        });
    }
    if !no_person.is_empty() {
        return Err(refused(format!(
            "no person can open {}, and every safix entry is held by one; pass --holder to name who holds {}",
            no_person.join(", "),
            if no_person.len() == 1 { "it" } else { "them" }
        )));
    }
    Ok(entries)
}

/// Apply renames, and refuse an entry name safix cannot declare or two
/// sources reaching one name.
fn name_items(items: &mut [Item], renames: &[(String, String)]) -> Result<()> {
    for (label, name) in renames {
        let mut matched = false;
        for item in items.iter_mut().filter(|item| &item.label == label) {
            item.name.clone_from(name);
            matched = true;
        }
        if !matched {
            return Err(refused(format!("--rename {label}={name} names no source")));
        }
    }
    let mut seen: BTreeMap<&str, &str> = BTreeMap::new();
    for item in items.iter() {
        if !safe_name(&item.name) {
            return Err(refused(format!(
                "{}: {} is not a name safix declares; pass --rename '{}=<name>' with lower-case letters, digits, '_' and '-'",
                item.label, item.name, item.label
            )));
        }
        if let Some(other) = seen.insert(&item.name, &item.label) {
            return Err(refused(format!(
                "{} and {} both become {}, and one name is one entry; pass --rename '{}=<name>' for one of them",
                other, item.label, item.name, item.label
            )));
        }
    }
    Ok(())
}

fn nix_quote(text: &str) -> String {
    serde_json::to_string(text)
        .unwrap_or_default()
        .replace("${", "\\${")
}

fn nix_attribute(name: &str) -> String {
    if name
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
        && name
            .chars()
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
    {
        name.to_owned()
    } else {
        nix_quote(name)
    }
}

fn nix_value(value: &Value) -> String {
    match value {
        Value::String(text) => nix_quote(text),
        other => other.to_string(),
    }
}

/// The anchor a person's further keys are declared under.
fn anchor(name: &str, position: usize) -> String {
    format!("{name}-{position}")
}

/// A person's primary recipient and recovery keys.
fn split_keys(subject: &Subject) -> (String, Vec<String>) {
    let primary = subject
        .keys
        .iter()
        .find(|key| !hardware(key))
        .cloned()
        .unwrap_or_default();
    let others = subject
        .keys
        .iter()
        .filter(|key| **key != primary)
        .cloned()
        .collect();
    (primary, others)
}

fn subjects_in_use<'s>(entries: &[Entry], subjects: &'s Subjects) -> Vec<&'s Subject> {
    let mut used: BTreeSet<usize> = BTreeSet::new();
    for entry in entries {
        used.insert(entry.holder);
        used.extend(entry.grants.iter().copied());
    }
    for entry in entries {
        for group in &entry.groups {
            for member in subjects.groups.get(group).into_iter().flatten() {
                if let Some(index) = subjects
                    .list
                    .iter()
                    .position(|subject| &subject.name == member)
                {
                    used.insert(index);
                }
            }
        }
    }
    used.into_iter()
        .filter_map(|index| subjects.list.get(index))
        .collect()
}

/// The age plugins the declared keys are recipients of, which safix encrypts
/// to only once they are declared, and whether decrypting with each needs a
/// person present: a machine's own key is used unattended, and a person's is
/// taken as needing them.
fn plugins_in_use(entries: &[Entry], subjects: &Subjects) -> BTreeMap<String, bool> {
    let mut plugins = BTreeMap::new();
    for subject in subjects_in_use(entries, subjects) {
        for key in &subject.keys {
            let Some(name) = crate::recipient::declared_type(key)
                .filter(|name| crate::recipient::undeclarable_plugin(name).is_none())
            else {
                continue;
            };
            let interactive = plugins.entry(name.to_owned()).or_insert(true);
            *interactive &= subject.kind != Kind::Machine;
        }
    }
    plugins
}

/// One entry's `private.<name>` declaration, its notes above it.
fn nix_entry(text: &mut String, item: &Item) {
    for note in &item.notes {
        let _ = writeln!(text, "    # {}: {note}", item.name);
    }
    let _ = writeln!(text, "    private.{} = {{", nix_attribute(&item.name));
    let _ = writeln!(text, "      format = {};", nix_quote(item.format.as_str()));
    let placement = &item.placement;
    if let Some(path) = &placement.path {
        let _ = writeln!(text, "      path = _: {};", nix_quote(path));
    }
    for (field, value) in [
        ("mode", &placement.mode),
        ("owner", &placement.owner),
        ("group", &placement.group),
    ] {
        if let Some(value) = value {
            let _ = writeln!(text, "      {field} = {};", nix_quote(value));
        }
    }
    for (field, units) in [
        ("restartUnits", &placement.restart_units),
        ("reloadUnits", &placement.reload_units),
    ] {
        if !units.is_empty() {
            let listed: Vec<String> = units.iter().map(|unit| nix_quote(unit)).collect();
            let _ = writeln!(text, "      {field} = [ {} ];", listed.join(" "));
        }
    }
    if placement.needed_for_users {
        let _ = writeln!(text, "      neededFor = \"users\";");
    }
    if placement.copy {
        let _ = writeln!(text, "      {}", copy_delivery(true));
    }
    if item.intermediary {
        let _ = writeln!(text, "      intermediary = true;");
    }
    if let Some(generator) = &item.generator {
        let _ = writeln!(text, "      generator = {{");
        let _ = writeln!(text, "        type = {};", nix_quote(generator.kind));
        for (option, value) in &generator.options {
            let _ = writeln!(text, "        options.{option} = {};", nix_value(value));
        }
        if let Some(tags) = generator_tags(&generator.tags, nix_quote, true) {
            let _ = writeln!(text, "        {tags}");
        }
        let _ = writeln!(text, "      }};");
    }
    let _ = writeln!(text, "    }};");
}

fn nix_declarations(tool: Tool, entries: &[Entry], subjects: &Subjects) -> String {
    let mut text = format!(
        "# Generated by `safix migrate plan --from {}`. Review it, then add it to the\n# modules your flake hands safix.lib.mkVault.\n{{\n",
        tool.as_str()
    );
    for (name, interactive) in plugins_in_use(entries, subjects) {
        let _ = writeln!(
            text,
            "  flake.safix.agePlugins.{}.interactive = {interactive};",
            nix_attribute(&name)
        );
    }
    for subject in subjects_in_use(entries, subjects) {
        match subject.kind {
            Kind::User => {
                let (primary, others) = split_keys(subject);
                let _ = writeln!(
                    text,
                    "  flake.safix.users.{} = {{",
                    nix_attribute(&subject.name)
                );
                let _ = writeln!(text, "    recipient = {};", nix_quote(&primary));
                for (position, key) in others.iter().enumerate() {
                    let _ = writeln!(
                        text,
                        "    recoveryRecipients.{}.key = {};",
                        nix_attribute(&anchor(&subject.name, position.saturating_add(2))),
                        nix_quote(key)
                    );
                }
                let holder_index = subjects.list.iter().position(|s| s.name == subject.name);
                let held: Vec<&Entry> = entries
                    .iter()
                    .filter(|entry| Some(entry.holder) == holder_index)
                    .collect();
                for entry in &held {
                    nix_entry(&mut text, &entry.item);
                }
                let mut grants: BTreeMap<String, Vec<&str>> = BTreeMap::new();
                for entry in &held {
                    for index in &entry.grants {
                        if let Some(grantee) = subjects.list.get(*index) {
                            grants
                                .entry(grantee.name.clone())
                                .or_default()
                                .push(&entry.item.name);
                        }
                    }
                    for group in &entry.groups {
                        grants
                            .entry(group.clone())
                            .or_default()
                            .push(&entry.item.name);
                    }
                }
                for (grantee, names) in grants {
                    let _ = writeln!(text, "    sharedWith.{} = {{", nix_attribute(&grantee));
                    for name in names {
                        let _ = writeln!(text, "      {} = {{ }};", nix_attribute(name));
                    }
                    let _ = writeln!(text, "    }};");
                }
                let _ = writeln!(text, "  }};");
            }
            Kind::Machine => {
                let _ = writeln!(
                    text,
                    "  flake.safix.machines.{}.recipient = {};",
                    nix_attribute(&subject.name),
                    nix_quote(subject.keys.first().map_or("", String::as_str))
                );
            }
        }
    }
    let used_groups: BTreeSet<&String> = entries.iter().flat_map(|entry| &entry.groups).collect();
    for group in used_groups {
        let members: Vec<String> = subjects
            .groups
            .get(group)
            .into_iter()
            .flatten()
            .map(|member| nix_quote(member))
            .collect();
        let _ = writeln!(
            text,
            "  flake.safix.groups.{}.members = [ {} ];",
            nix_attribute(group),
            members.join(" ")
        );
    }
    text.push_str("}\n");
    text
}

fn toml_quote(text: &str) -> String {
    toml_edit::Value::from(text).to_string().trim().to_owned()
}

fn toml_value(value: &Value) -> String {
    match value {
        Value::String(text) => toml_quote(text),
        other => other.to_string(),
    }
}

fn template_text(
    template: &SopsTemplate,
    sops: &SopsView,
    names: &BTreeMap<(String, String), String>,
    machine: &str,
    entries: &[Entry],
    subjects: &Subjects,
) -> std::result::Result<String, String> {
    let mut text = template
        .content
        .clone()
        .ok_or("no public template content was available")?;
    if text.contains("<safix:") {
        return Err("literal safix placeholder in source text".to_owned());
    }
    for (attribute, marker) in &sops.placeholders {
        if marker.is_empty() || !text.contains(marker) {
            continue;
        }
        let name = names
            .get(&(machine.to_owned(), attribute.clone()))
            .ok_or_else(|| format!("unmapped placeholder for {attribute}"))?;
        if !entries.iter().any(|entry| {
            entry.item.name == *name
                && !entry.item.placement.needed_for_users
                && entry.recipients.iter().any(|k| {
                    subjects.subject(k).is_some_and(|index| {
                        subjects
                            .list
                            .get(index)
                            .is_some_and(|s| s.kind == Kind::Machine && s.name == machine)
                    })
                })
        }) {
            return Err(format!("{name} is not installed for services on {machine}"));
        }
        text = text.replace(marker, &format!("<safix:{name}>"));
    }
    if text.contains("<SOPS:") {
        return Err("unmapped sops placeholder".to_owned());
    }
    Ok(text)
}

fn toml_templates(
    hosts: &BTreeMap<String, HostView>,
    names: &BTreeMap<(String, String), String>,
    entries: &[Entry],
    subjects: &Subjects,
    report: &mut Vec<String>,
) -> String {
    let mut output = String::new();
    let used = subjects_in_use(entries, subjects);
    for (host, view) in hosts {
        let Some(sops) = &view.sops else { continue };
        for (name, template) in &sops.templates {
            let content = if used
                .iter()
                .any(|s| s.name == *host && s.kind == Kind::Machine)
            {
                template_text(template, sops, names, host, entries, subjects)
            } else {
                Err("host is not a declared machine in these audiences".to_owned())
            };
            match content {
                Ok(content) => {
                    let _ = writeln!(output, "\n[machines.{host}.templates.{}]", toml_quote(name));
                    let _ = writeln!(output, "content = {}", toml_quote(&content));
                    for (field, value) in [
                        ("path", &template.path),
                        ("mode", &template.mode),
                        ("owner", &template.owner),
                        ("group", &template.group),
                    ] {
                        if let Some(value) = value {
                            let _ = writeln!(output, "{field} = {}", toml_quote(value));
                        }
                    }
                    for (field, id) in [("uid", template.uid), ("gid", template.gid)] {
                        if let Some(id) = id {
                            let _ = writeln!(output, "{field} = {id}");
                        }
                    }
                    for (field, units) in [
                        ("restart_units", &template.restart_units),
                        ("reload_units", &template.reload_units),
                    ] {
                        if !units.is_empty() {
                            let _ = writeln!(output, "{field} = {}", json!(units));
                        }
                    }
                }
                Err(reason) => {
                    let message = format!("{host}: template {name} omitted: {reason}");
                    let _ = writeln!(output, "# Partial: {}", message.replace(['\r', '\n'], " "));
                    report.push(message);
                }
            }
        }
    }
    output
}

/// The same declarations as a `safix.toml`, or why they cannot be one.
#[expect(
    clippy::too_many_lines,
    reason = "the text of one file, written from top to bottom"
)]
fn toml_declarations(
    tool: Tool,
    entries: &[Entry],
    subjects: &Subjects,
    project: &str,
    templates: &str,
) -> std::result::Result<String, String> {
    let mut text = format!(
        "# Generated by `safix migrate plan --from {}`. Review it, then make it the\n# repository's safix.toml or merge it into the one there.\n[project]\nname = {}\nrevision = \"1.0\"\n",
        tool.as_str(),
        toml_quote(project)
    );
    for (name, interactive) in plugins_in_use(entries, subjects) {
        let _ = write!(
            text,
            "\n[age_plugins.{}]\ninteractive = {interactive}\n",
            toml_quote(&name)
        );
    }
    for subject in subjects_in_use(entries, subjects) {
        if subject.kind == Kind::Machine {
            let key = subject
                .keys
                .first()
                .ok_or_else(|| format!("machine {} lacks its recipient", subject.name))?;
            let _ = write!(
                text,
                "\n[machines.{}]\nrecipient = {}\n",
                subject.name,
                toml_quote(key)
            );
            continue;
        }
        let (primary, others) = split_keys(subject);
        let _ = write!(
            text,
            "\n[users.{}]\nrecipient = {}\n",
            subject.name,
            toml_quote(&primary)
        );
        for (position, key) in others.iter().enumerate() {
            let _ = write!(
                text,
                "\n[users.{}.recovery_recipients.{}]\nkey = {}\n",
                subject.name,
                anchor(&subject.name, position.saturating_add(2)),
                toml_quote(key)
            );
        }
    }
    for group in entries
        .iter()
        .flat_map(|entry| &entry.groups)
        .collect::<BTreeSet<_>>()
    {
        let members = subjects
            .groups
            .get(group)
            .ok_or_else(|| format!("unknown group {group}"))?;
        let _ = write!(text, "\n[groups.{group}]\nmembers = {}\n", json!(members));
    }
    text.push_str("\n[profiles.default]\n");
    for entry in entries {
        for note in &entry.item.notes {
            let _ = writeln!(text, "# {}: {note}", entry.item.name);
        }
        let holder = subjects
            .list
            .get(entry.holder)
            .map_or("", |s| s.name.as_str());
        let mut fields = vec![
            format!("format = {}", toml_quote(entry.item.format.as_str())),
            format!("held_by = {}", toml_quote(holder)),
        ];
        let shared: Vec<String> = entry
            .grants
            .iter()
            .filter_map(|index| subjects.list.get(*index))
            .map(|subject| toml_quote(&subject.name))
            .chain(entry.groups.iter().map(|group| toml_quote(group)))
            .collect();
        if !shared.is_empty() {
            fields.push(format!("shared_with = [{}]", shared.join(", ")));
        }
        let placement = &entry.item.placement;
        for (field, value) in [
            ("path", &placement.path),
            ("mode", &placement.mode),
            ("owner", &placement.owner),
            ("group", &placement.group),
        ] {
            if let Some(value) = value {
                fields.push(format!("{field} = {}", toml_quote(value)));
            }
        }
        for (field, units) in [
            ("restart_units", &placement.restart_units),
            ("reload_units", &placement.reload_units),
        ] {
            if !units.is_empty() {
                let listed: Vec<String> = units.iter().map(|unit| toml_quote(unit)).collect();
                fields.push(format!("{field} = [{}]", listed.join(", ")));
            }
        }
        if placement.needed_for_users {
            fields.push("needed_for = \"users\"".to_owned());
        }
        if placement.copy {
            fields.push(copy_delivery(false).to_owned());
        }
        if entry.item.intermediary {
            fields.push("intermediary = true".to_owned());
        }
        if let Some(generator) = &entry.item.generator {
            fields.push(format!("type = {}", toml_quote(generator.kind)));
            let mut options: Vec<String> = generator
                .options
                .iter()
                .map(|(option, value)| format!("{option} = {}", toml_value(value)))
                .collect();
            options.extend(generator_tags(&generator.tags, toml_quote, false));
            fields.push(if options.is_empty() {
                "generate = true".to_owned()
            } else {
                format!("generate = {{ {} }}", options.join(", "))
            });
        }
        let _ = writeln!(text, "{} = {{ {} }}", entry.item.name, fields.join(", "));
    }
    text.push_str(templates);
    crate::declaration_file::parse(&text)
        .and_then(crate::declaration_file::Declarations::from_file)
        .and_then(|declared| crate::declaration_file::resolve(&declared))
        .map_err(|reason| format!("{}: {reason}", reason.code()))?;
    Ok(text)
}

/// A plan's identity object from identity files: an OpenSSH private key goes
/// to `ageSshKeyPaths`, anything else is the one `ageKeyFile`. Each is written
/// absolute, because a plan's relative paths resolve against the plan's own
/// directory and not the directory the plan was generated from.
fn identity_object(files: &[PathBuf], report: &mut Vec<String>, side: &str) -> Result<Value> {
    use std::io::Read as _;
    const OPENSSH: &[u8] = b"-----BEGIN OPENSSH PRIVATE KEY-----";
    let mut age_key_file: Option<PathBuf> = None;
    let mut ssh: Vec<PathBuf> = Vec::new();
    for file in files {
        let file = fs::canonicalize(file).map_err(|_| {
            refused(format!(
                "the {side} identity {} does not exist",
                file.display()
            ))
        })?;
        let mut head = [0_u8; OPENSSH.len()];
        let openssh = fs::File::open(&file)
            .and_then(|mut opened| opened.read_exact(&mut head))
            .is_ok()
            && head == *OPENSSH;
        if openssh {
            ssh.push(file);
        } else if age_key_file.is_none() {
            age_key_file = Some(file);
        } else {
            report.push(format!(
                "{side} identity {} is not used: a plan names one age identity file; combine them into one file to use both",
                file.display()
            ));
        }
    }
    let mut object = serde_json::Map::new();
    if let Some(file) = age_key_file {
        object.insert("ageKeyFile".into(), json!(file));
    }
    if !ssh.is_empty() {
        object.insert("ageSshKeyPaths".into(), json!(ssh));
    }
    Ok(Value::Object(object))
}

fn write_new(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write as _;
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|_| {
            refused(format!(
                "{} exists or cannot be created; plan generation replaces nothing",
                path.display()
            ))
        })?;
    file.write_all(bytes)
        .map_err(|_| refused(format!("cannot write {}", path.display())))
}

/// What was read, whose keys it names and who holds each entry.
fn summary(tool: Tool, entries: &[Entry], subjects: &Subjects) -> String {
    let mut text = format!(
        "safix: {} secret(s) read from the {} configuration.\n\nSubjects:\n",
        entries.len(),
        tool.as_str()
    );
    for subject in subjects_in_use(entries, subjects) {
        let _ = write!(
            text,
            "  {} {}: {} (named by {}",
            subject.kind.describe(),
            subject.name,
            subject.keys.join(", "),
            subject.origin.describe()
        );
        if !subject.aliases.is_empty() {
            let _ = write!(text, "; also named {}", subject.aliases.join(", "));
        }
        text.push_str(")\n");
    }
    text.push_str("\nEntries:\n");
    for entry in entries {
        let holder = subjects
            .list
            .get(entry.holder)
            .map_or("", |s| s.name.as_str());
        let mut granted: Vec<&str> = entry
            .grants
            .iter()
            .filter_map(|index| subjects.list.get(*index))
            .map(|subject| subject.name.as_str())
            .collect();
        granted.extend(entry.groups.iter().map(String::as_str));
        let _ = write!(
            text,
            "  {} <- {}: held by {holder}",
            entry.item.name, entry.item.label
        );
        if !granted.is_empty() {
            let _ = write!(text, ", shared with {}", granted.join(", "));
        }
        text.push('\n');
        for note in &entry.item.notes {
            let _ = writeln!(text, "    not carried or changed: {note}");
        }
    }
    text
}

/// Read the source tool's configuration and write `plan.json`,
/// `declarations.nix` and the corresponding `declarations.toml` into the request’s directory.
///
/// # Errors
///
/// [`crate::Error::MigrationRefused`] naming what could not be read or mapped:
/// an evaluation that fails, a key no subject names, a secret no person can
/// open, a name safix cannot declare, two sources reaching one name, hosts
/// that place one secret differently, an output that already exists.
#[expect(
    clippy::too_many_lines,
    reason = "one straight-line sequence in which nothing is written until every \
              refusal has had its chance"
)]
pub fn run(request: &Request, nix: &Nix, progress: &dyn Progress) -> Result<i32> {
    let out = fs::canonicalize(&request.out).map_err(|_| {
        refused(format!(
            "{} does not exist; create the directory the plan is written into",
            request.out.display()
        ))
    })?;
    let outputs = [
        out.join("plan.json"),
        out.join("declarations.nix"),
        out.join("declarations.toml"),
    ];
    for output in &outputs {
        if fs::symlink_metadata(output).is_ok() {
            return Err(refused(format!(
                "{} already exists; plan generation replaces nothing",
                output.display()
            )));
        }
    }
    let hosts = match &request.hosts {
        Some(hosts) => read_hosts(hosts, nix)?,
        None if request.tool == Tool::Agenix => BTreeMap::new(),
        None => {
            return Err(refused(format!(
                "--from {} reads the host configurations; name them with --hosts or --flake",
                request.tool.as_str()
            )));
        }
    };
    let mut gathered = match request.tool {
        Tool::Agenix => gather_agenix(request, &hosts)?,
        Tool::AgenixRekey => gather_rekey(request, &hosts)?,
        Tool::SopsNix => gather_sops(request, &hosts)?,
    };
    if gathered.items.is_empty() {
        return Err(refused(format!(
            "the {} configuration declares no secret to migrate",
            request.tool.as_str()
        )));
    }
    let mut claims = Vec::new();
    let mut groups = BTreeMap::new();
    if let Some(path) = &request.subjects {
        let (file_claims, file_groups) = read_subjects(path)?;
        claims.extend(file_claims);
        groups = file_groups;
    }
    claims.append(&mut gathered.claims);
    if request.tool == Tool::AgenixRekey {
        let mut extra_keys: Vec<String> = Vec::new();
        for item in &gathered.items {
            for key in &item.keys {
                if gathered
                    .hints
                    .get(&comparable(key))
                    .is_some_and(|hint| hint.starts_with("one of age.rekey.extraEncryptionPubkeys"))
                    && !claims.iter().any(|claim| {
                        claim
                            .keys
                            .iter()
                            .any(|held| comparable(held) == comparable(key))
                    })
                    && !extra_keys.contains(key)
                {
                    extra_keys.push(key.clone());
                }
            }
        }
        if let (Some(holder), false) = (&request.holder, extra_keys.is_empty()) {
            claims.push(Claim {
                kind: Kind::User,
                name: holder.clone(),
                keys: extra_keys,
                origin: Origin::Extra,
            });
        }
    }
    let mut subjects = Subjects::from_claims(&claims)?;
    subjects.groups = groups;
    for (group, members) in &subjects.groups {
        for member in members {
            if !subjects.list.iter().any(|subject| &subject.name == member) {
                return Err(refused(format!(
                    "group {group} names {member}, which is no subject"
                )));
            }
        }
    }
    let names: Vec<_> = if request.tool == Tool::SopsNix {
        gathered
            .items
            .iter()
            .map(|item| item.name.clone())
            .collect()
    } else {
        Vec::new()
    };
    name_items(&mut gathered.items, &request.renames)?;
    let renamed = names
        .into_iter()
        .zip(&gathered.items)
        .flat_map(|(old, item)| {
            item.hosts
                .iter()
                .map(move |host| ((host.clone(), old.clone()), item.name.clone()))
        })
        .collect();
    let mut report = Vec::new();
    let entries = resolve_entries(
        std::mem::take(&mut gathered.items),
        &subjects,
        request,
        &gathered.hints,
        &mut report,
    )?;

    let mut identities_report = Vec::new();
    if gathered.source_identities.is_empty() {
        return Err(refused(
            "no identity to decrypt the sources with: the tool's default is absent here, so name one with --source-identity",
        ));
    }
    let source = identity_object(
        &gathered.source_identities,
        &mut identities_report,
        "source",
    )?;
    let target = if request.target_identities.is_empty() {
        source.clone()
    } else {
        identity_object(&request.target_identities, &mut identities_report, "target")?
    };
    let plan = json!({
        "version": 1,
        "sourceIdentities": source,
        "targetIdentities": target,
        "entries": entries.iter().map(|entry| json!({
            "name": entry.item.name,
            "source": {
                "path": entry.item.source,
                "format": entry.item.format.as_str(),
                "key": entry.item.key,
            },
            "destination": {
                "user": subjects.list.get(entry.holder).map_or("", |s| s.name.as_str()),
            },
            "recipients": entry.recipients,
        })).collect::<Vec<_>>(),
        "receipt": "receipt.json",
        "deploymentTarget": "declared",
    });
    let mut plan_bytes = serde_json::to_vec_pretty(&plan)
        .map_err(|_| refused("cannot serialize the generated plan"))?;
    plan_bytes.push(b'\n');
    let nix_text = nix_declarations(request.tool, &entries, &subjects);
    let project = request
        .rules
        .as_deref()
        .or(match &request.hosts {
            Some(Hosts::File(file) | Hosts::Flake(file)) => Some(file.as_path()),
            None => None,
        })
        .and_then(|path| fs::canonicalize(path).ok())
        .map(|path| evaluation_root(&path))
        .and_then(|root| {
            root.file_name()
                .map(|name| name.to_string_lossy().into_owned())
        })
        .unwrap_or_else(|| "migrated".to_owned());
    let templates = if request.tool == Tool::SopsNix {
        toml_templates(&hosts, &renamed, &entries, &subjects, &mut report)
    } else {
        String::new()
    };
    let toml_text = toml_declarations(request.tool, &entries, &subjects, &project, &templates);

    let [plan_path, nix_path, toml_path] = &outputs;
    write_new(plan_path, &plan_bytes)?;
    write_new(nix_path, nix_text.as_bytes())?;
    if let Ok(toml_text) = &toml_text {
        write_new(toml_path, toml_text.as_bytes())?;
    }

    let mut text = summary(request.tool, &entries, &subjects);
    let notes: Vec<&String> = report
        .iter()
        .chain(&gathered.notes)
        .chain(&identities_report)
        .collect();
    if !notes.is_empty() {
        text.push_str("\nNotes:\n");
        for note in notes {
            let _ = writeln!(text, "  {note}");
        }
    }
    let _ = write!(
        text,
        "\nWrote {} and {}",
        plan_path.display(),
        nix_path.display()
    );
    match &toml_text {
        Ok(_) => {
            let _ = writeln!(text, ", and {}.", toml_path.display());
        }
        Err(reason) => {
            let _ = writeln!(text, "; no safix.toml form, because {reason}.");
        }
    }
    let _ = writeln!(
        text,
        "Put the declarations in place, run `safix fix` and commit, then run `safix migrate {}`.",
        plan_path.display()
    );
    progress.write(&text);
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn claim(kind: Kind, name: &str, keys: &[&str]) -> Claim {
        Claim {
            kind,
            name: name.to_owned(),
            keys: keys.iter().map(|key| (*key).to_owned()).collect(),
            origin: Origin::SubjectsFile,
        }
    }

    #[test]
    fn a_key_under_two_names_is_one_subject_named_by_the_first() {
        let subjects = Subjects::from_claims(&[
            claim(Kind::Machine, "web", &["ssh-ed25519 AAAAweb web@host"]),
            claim(
                Kind::Machine,
                "web-installer",
                &["ssh-ed25519 AAAAweb root@iso"],
            ),
        ])
        .expect("two names of one key resolve");
        assert_eq!(subjects.list.len(), 1);
        let subject = subjects.list.first().expect("one subject");
        assert_eq!(subject.name, "web");
        assert_eq!(subject.aliases, vec!["web-installer".to_owned()]);
        assert_eq!(
            subject.keys.len(),
            1,
            "the comment does not make a second key"
        );
    }

    #[test]
    fn a_key_claimed_by_a_person_and_a_machine_is_refused() {
        let refusal = Subjects::from_claims(&[
            claim(Kind::User, "alice", &["age1alice"]),
            claim(Kind::Machine, "web", &["age1alice"]),
        ]);
        assert!(
            matches!(&refusal, Err(crate::Error::MigrationRefused { reason }) if reason.contains("both a person and a machine")),
            "{:?}",
            refusal.as_ref().err()
        );
    }

    #[test]
    fn a_person_named_only_by_a_card_is_refused() {
        let refusal = Subjects::from_claims(&[claim(Kind::User, "alice", &["age1yubikey1qwerty"])]);
        assert!(
            matches!(&refusal, Err(crate::Error::MigrationRefused { reason }) if reason.contains("software key")),
            "{:?}",
            refusal.as_ref().err()
        );
    }

    /// agenix-rekey's `dhparams` asks openssl for a fresh prime of 4096 bits,
    /// and so does the type it maps to.
    #[test]
    fn dhparams_maps_to_the_type_that_generates_a_fresh_prime() {
        let (mapped, notes) = rekey_generator(
            &GeneratorView {
                script: Some("dhparams".to_owned()),
                dependencies: Vec::new(),
                tags: Vec::new(),
            },
            "dh",
        );
        let mapped = mapped.unwrap();
        assert_eq!(mapped.kind, "dhparams");
        assert_eq!(
            mapped.options,
            [("group", json!("generated")), ("bits", json!(4096))]
        );
        assert_eq!(notes, Vec::<String>::new());
    }
}
