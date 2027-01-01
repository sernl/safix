//! Bringing values from a plaintext source into custody, one entry at a time.
//!
//! A source is a dotenv file, a JSON object of strings, or a dotenv stream on
//! standard input. It is read once, whole and bounded, into memory that is
//! zeroed when it is dropped; what the run remembers of the file afterwards is
//! its device, its inode and the SHA-256 of its bytes, which is what the
//! deletion gate compares against before it removes anything.

pub mod dotenv;
pub mod json;

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs::OpenOptions;
use std::io::Read;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use zeroize::Zeroizing;

use crate::ciphertext::{self, Identities};
use crate::deliver::{self, Deliverable};
use crate::error::{Error, Result};
use crate::git::Git;
use crate::progress::Progress;
use crate::secret::Secret;
use crate::set;
use crate::workspace::{DeclarationSource, Workspace};

/// The largest source read, in bytes.
pub const LIMIT: u64 = 1 << 20;

/// One assignment, in the order the source holds it.
pub struct Assignment {
    /// The key, as written.
    pub key: String,
    /// The line the assignment starts on, counted from one, for a source with
    /// lines.
    pub line: Option<usize>,
    /// The value.
    pub value: Secret,
}

/// How a source is read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Format {
    /// `KEY=value` lines, read by [`dotenv::parse`].
    Dotenv,
    /// One JSON object of strings, read by [`json::parse`].
    Json,
}

impl Format {
    /// Every word `--format` takes.
    pub const NAMES: &'static [&'static str] = &["dotenv", "json"];

    /// The format a `--format` word names.
    #[must_use]
    pub fn named(word: &str) -> Option<Self> {
        match word {
            "dotenv" => Some(Self::Dotenv),
            "json" => Some(Self::Json),
            _ => None,
        }
    }
}

/// What the run knows about the file it read, for comparing before deletion.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fingerprint {
    device: u64,
    inode: u64,
    digest: [u8; 32],
}

/// A source, read.
pub struct Source {
    /// The file, or nothing for standard input.
    pub path: Option<PathBuf>,
    /// How it was read.
    pub format: Format,
    /// Its assignments, in source order.
    pub assignments: Vec<Assignment>,
    /// The file's identity and digest when it was read.
    pub fingerprint: Option<Fingerprint>,
}

impl Source {
    /// The name the run prints and commits for the source: the file name, or
    /// `standard input`.
    #[must_use]
    pub fn label(&self) -> String {
        self.path.as_deref().and_then(Path::file_name).map_or_else(
            || "standard input".to_owned(),
            |name| name.to_string_lossy().into_owned(),
        )
    }
}

/// Read a source named by an argument: a path, or `-` for standard input.
///
/// A path ending in `.json` is read as JSON and anything else as dotenv, unless
/// `format` says otherwise.
///
/// # Errors
///
/// [`Error::ImportSourceNotRegular`] for a symbolic link, anything that is not
/// a regular file, or a file over [`LIMIT`]; [`Error::FileUnreadable`] when it
/// cannot be opened or read; and every refusal of the reader.
pub fn open(argument: &str, format: Option<Format>) -> Result<Source> {
    if argument == "-" {
        let bytes = bounded(&mut std::io::stdin().lock(), "standard input")?;
        let format = format.unwrap_or(Format::Dotenv);
        return Ok(Source {
            path: None,
            format,
            assignments: read(&bytes, format)?,
            fingerprint: None,
        });
    }
    let path = PathBuf::from(argument);
    let format = format.unwrap_or_else(|| {
        if path
            .extension()
            .is_some_and(|extension| extension == "json")
        {
            Format::Json
        } else {
            Format::Dotenv
        }
    });
    let (bytes, fingerprint) = read_file(&path)?;
    Ok(Source {
        assignments: read(&bytes, format)?,
        path: Some(path),
        format,
        fingerprint: Some(fingerprint),
    })
}

/// The identity and digest of the file at `path` as it is now.
///
/// # Errors
///
/// As [`open`] for the file.
pub fn fingerprint(path: &Path) -> Result<Fingerprint> {
    read_file(path).map(|(_, fingerprint)| fingerprint)
}

fn read(bytes: &[u8], format: Format) -> Result<Vec<Assignment>> {
    match format {
        Format::Dotenv => dotenv::parse(bytes),
        Format::Json => json::parse(bytes),
    }
}

fn not_regular(path: &Path, reason: &'static str) -> Error {
    Error::ImportSourceNotRegular {
        path: path.display().to_string(),
        reason,
    }
}

fn read_file(path: &Path) -> Result<(Zeroizing<Vec<u8>>, Fingerprint)> {
    let link = std::fs::symlink_metadata(path).map_err(|cause| Error::FileUnreadable {
        path: path.display().to_string(),
        cause,
    })?;
    if link.file_type().is_symlink() {
        return Err(not_regular(
            path,
            "it is a symbolic link; name the file it points to",
        ));
    }
    let flags = rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK;
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(i32::from_ne_bytes(flags.bits().to_ne_bytes()))
        .open(path)
        .map_err(|cause| Error::FileUnreadable {
            path: path.display().to_string(),
            cause,
        })?;
    let metadata = file.metadata().map_err(|cause| Error::FileUnreadable {
        path: path.display().to_string(),
        cause,
    })?;
    if !metadata.is_file() {
        return Err(not_regular(path, "it is not a regular file"));
    }
    if metadata.len() > LIMIT {
        return Err(not_regular(path, "it is larger than 1 MiB"));
    }
    let bytes = bounded(&mut file, &path.display().to_string())?;
    let fingerprint = Fingerprint {
        device: metadata.dev(),
        inode: metadata.ino(),
        digest: crate::digest::sha256(&bytes),
    };
    Ok((bytes, fingerprint))
}

/// Read to end of stream into memory that is zeroed on drop and never
/// reallocated, refusing a stream longer than [`LIMIT`].
fn bounded(stream: &mut impl Read, name: &str) -> Result<Zeroizing<Vec<u8>>> {
    let capacity = usize::try_from(LIMIT.saturating_add(1)).unwrap_or(usize::MAX);
    let mut bytes = Zeroizing::new(Vec::with_capacity(capacity));
    stream
        .take(LIMIT.saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|cause| Error::FileUnreadable {
            path: name.to_owned(),
            cause,
        })?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > LIMIT {
        return Err(Error::ImportSourceNotRegular {
            path: name.to_owned(),
            reason: "it is larger than 1 MiB",
        });
    }
    Ok(bytes)
}

/// What the plan found for one key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// The entry holds no value, so this run writes the source's.
    Import,
    /// The entry already holds the source's bytes.
    HeldEqual,
    /// The entry holds other bytes, which this run leaves alone.
    HeldDifferent,
    /// The source assigns nothing, so there is nothing to write or to lose.
    Empty,
}

impl Outcome {
    /// How the plan line and the closing line name it.
    #[must_use]
    pub fn describe(self) -> &'static str {
        match self {
            Self::Import => "import",
            Self::HeldEqual => "already held",
            Self::HeldDifferent => "held with a different value, left alone",
            Self::Empty => "empty in the source, nothing to write",
        }
    }
}

/// One key of the source and where its value goes.
#[derive(Debug, Clone)]
pub struct Item {
    /// The key, as the source spells it.
    pub key: String,
    /// Its line, for a source with lines.
    pub line: Option<usize>,
    /// The entry delivered under that key.
    pub entry: String,
    /// The placement name the entry's value is stored under.
    pub placement: String,
    /// The repository-relative file holding it.
    pub file: String,
    /// The key inside that file, empty for a whole-file value.
    pub file_key: String,
    /// The file's ciphertext format.
    pub format: ciphertext::Format,
    /// What the plan found.
    pub outcome: Outcome,
    index: usize,
}

/// A source matched to the entries it fills, before anything is written.
pub struct Plan {
    /// The person importing, whose identity decrypts and whose entries fill.
    pub user: String,
    /// The source, read.
    pub source: Source,
    /// The selected keys, in source order.
    pub items: Vec<Item>,
    imported: Vec<usize>,
}

impl Plan {
    /// One line per key: the key, the entry, the file and key it lands in,
    /// and what the run does with it. Never a value.
    #[must_use]
    pub fn describe(&self) -> String {
        self.items.iter().fold(String::new(), |mut text, item| {
            let place = if item.file_key.is_empty() {
                item.file.clone()
            } else {
                format!("{} [{}]", item.file, item.file_key)
            };
            let _ = writeln!(
                text,
                "  {} -> {} in {place}: {}",
                item.key,
                item.entry,
                item.outcome.describe()
            );
            text
        })
    }

    /// The closing line: how many keys landed in each outcome.
    #[must_use]
    pub fn summary(&self) -> String {
        let count = |outcome: Outcome| {
            self.items
                .iter()
                .filter(|item| item.outcome == outcome)
                .count()
        };
        format!(
            "safix: {} imported, {} already held, {} held with a different value, {} empty\n",
            self.imported.len(),
            count(Outcome::HeldEqual),
            count(Outcome::HeldDifferent),
            count(Outcome::Empty),
        )
    }

    /// The entries the source fills, in source order.
    #[must_use]
    pub fn entries(&self) -> Vec<String> {
        self.items.iter().map(|item| item.entry.clone()).collect()
    }

    fn value(&self, item: &Item) -> Result<&Secret> {
        self.source
            .assignments
            .get(item.index)
            .map(|assignment| &assignment.value)
            .ok_or(Error::EmptyValue)
    }
}

/// Match every selected key of `source` to the entry `user` holds under that
/// variable, refuse what cannot be placed, judge the repository, and classify
/// each key by what its entry already holds. Writes nothing.
///
/// `only`, when not empty, narrows the run to the keys it names.
///
/// # Errors
///
/// [`Error::ImportKeyUnmappable`] for a key `run` would refuse to deliver,
/// [`Error::PublicNotEditable`], [`Error::ImportEntryDerived`],
/// [`Error::ImportUndeclared`] naming every undeclared key, and
/// [`Error::UnknownName`] for a key declared for somebody else; every refusal
/// of [`set::refuse_bad_repository_state`]; and a decryption failure while
/// comparing an entry that already holds a value.
pub fn plan(workspace: &Workspace, user: &str, source: Source, only: &[String]) -> Result<Plan> {
    workspace.refuse_unwalkable_storage()?;
    for key in only {
        if !source
            .assignments
            .iter()
            .any(|assignment| &assignment.key == key)
        {
            return Err(Error::ImportSourceUnparsable {
                line: None,
                key: Some(key.clone()),
                reason: "--only names a key the source does not hold".to_owned(),
            });
        }
    }
    let deliverable = deliver::deliverable(workspace, user)?;
    let by_variable: BTreeMap<&str, (&String, &Deliverable)> = deliverable
        .iter()
        .map(|(entry, delivered)| (delivered.variable.as_str(), (entry, delivered)))
        .collect();

    let mut items = Vec::new();
    let mut undeclared = Vec::new();
    for (index, assignment) in source.assignments.iter().enumerate() {
        if !only.is_empty() && !only.contains(&assignment.key) {
            continue;
        }
        if let Some(reason) = deliver::variable::refusal(&assignment.key) {
            return Err(Error::ImportKeyUnmappable {
                key: assignment.key.clone(),
                line: assignment.line,
                reason,
            });
        }
        let Some(&(entry, delivered)) = by_variable.get(assignment.key.as_str()) else {
            undeclared.push(assignment);
            continue;
        };
        let Some(placement) = &delivered.placement else {
            return Err(unplaced(entry, delivered, &assignment.key));
        };
        let resolved = workspace.resolve(user, placement)?;
        workspace.refuse_public_output(user, placement, resolved)?;
        items.push(Item {
            key: assignment.key.clone(),
            line: assignment.line,
            entry: entry.clone(),
            placement: placement.clone(),
            file: resolved.file.clone(),
            file_key: resolved.key.clone(),
            format: resolved.format,
            outcome: Outcome::Import,
            index,
        });
    }
    if !undeclared.is_empty() {
        return Err(refuse_undeclared(
            workspace,
            user,
            &source,
            &undeclared,
            &items,
            deliverable.keys().cloned().collect(),
        )?);
    }

    let touches: Vec<(&Path, &str)> = items
        .iter()
        .map(|item| (workspace.vault_root(), item.file.as_str()))
        .collect();
    set::refuse_bad_repository_state(workspace, &touches)?;

    let identities = Identities::from_environment()?;
    for item in &mut items {
        let Some(assignment) = source.assignments.get(item.index) else {
            continue;
        };
        item.outcome = if assignment.value.is_empty() {
            Outcome::Empty
        } else if set::holds_value(workspace, &item.file, &item.file_key)? {
            if held(workspace, item, &identities)?.equals(&assignment.value) {
                Outcome::HeldEqual
            } else {
                Outcome::HeldDifferent
            }
        } else {
            Outcome::Import
        };
    }
    Ok(Plan {
        user: user.to_owned(),
        source,
        items,
        imported: Vec::new(),
    })
}

/// The refusal for a key whose entry no file holds.
fn unplaced(entry: &str, delivered: &Deliverable, key: &str) -> Error {
    if delivered.unstored {
        Error::EntryNotStored {
            name: entry.to_owned(),
            read_by: None,
        }
    } else {
        Error::ImportEntryDerived {
            key: key.to_owned(),
            entry: entry.to_owned(),
        }
    }
}

/// Whether a key is spelled the way `safix.toml` derives a delivery variable
/// from: upper-case letters, digits and underscores, starting with a letter.
pub(crate) fn env_shaped(key: &str) -> bool {
    let mut characters = key.chars();
    characters
        .next()
        .is_some_and(|first| first.is_ascii_uppercase())
        && characters.all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
}

/// Declare, in the run's `safix.toml`, every key of the source that no entry
/// delivers and nobody holds, then regenerate `.sops.yaml` and commit both,
/// before any value is written.
///
/// The file is edited in place, so its comments and order survive and the
/// diff is the inserted lines. Returns the workspace re-read from the edited
/// file, or `None` when every key was already declared.
///
/// # Errors
///
/// [`Error::ImportDeclareNeedsFile`] unless the run's declarations are a
/// `safix.toml`; [`Error::ImportKeyUnmappable`] for a key `run` would refuse
/// or that is not upper-case; every refusal of the declaration file's reader
/// for the edited text; and the repository-state refusals of a commit.
pub fn declare(
    workspace: &Workspace,
    progress: &dyn Progress,
    user: &str,
    source: &Source,
    only: &[String],
) -> Result<Option<Workspace>> {
    crate::service_rotation::refuse_interrupted(&crate::merge::Repo::vault(workspace))?;
    let DeclarationSource::DeclarationFile { path } = workspace.declaration_source() else {
        return Err(Error::ImportDeclareNeedsFile);
    };
    let keys = keys_to_declare(workspace, user, source, only)?;
    if keys.is_empty() {
        return Ok(None);
    }

    let root = workspace.root();
    let relative = path
        .strip_prefix(root)
        .unwrap_or(path)
        .display()
        .to_string();
    set::refuse_bad_repository_state(
        workspace,
        &[(root, relative.as_str()), (root, ".sops.yaml")],
    )?;
    let holder = (workspace.placements()?.users().count() > 1).then_some(user);
    let text = std::fs::read_to_string(path).map_err(|cause| Error::FileUnreadable {
        path: path.display().to_string(),
        cause,
    })?;
    let mut document = crate::declaration_file::edit::document(&text)?;
    let description = format!("imported from {}", source.label());
    for key in &keys {
        crate::declaration_file::edit::insert_declaration(
            &mut document,
            workspace.profile(),
            key,
            &description,
            holder,
        )?;
    }
    crate::declaration_file::edit::write_checked(path, &document.to_string(), root)?;
    workspace
        .git()
        .stage(root, std::slice::from_ref(&relative))?;

    let mut fresh = Workspace::at(
        root.to_path_buf(),
        workspace.vault_root().to_path_buf(),
        workspace.git().clone(),
        workspace.nix().clone(),
        workspace.sops().clone(),
    )
    .with_source(workspace.declaration_source().clone())
    .with_profile(Some(workspace.profile().to_owned()));
    let mut paths = vec![relative, ".sops.yaml".to_owned()];
    if let Some(session) = &workspace.signed {
        fresh.signed = crate::signing::Session::open(&fresh, session.options)?;
        if let Err(error) = session.sign_edit(workspace, &fresh, &mut paths) {
            crate::declaration_file::edit::write_checked(path, &text, root)?;
            workspace.git().unstage(root, &paths)?;
            return Err(error);
        }
    }
    let staging = workspace.absolute(".sops.yaml.new")?;
    fresh.write_policy_to(&staging)?;
    let policy = workspace.absolute(".sops.yaml")?;
    std::fs::rename(&staging, &policy).map_err(|cause| Error::FileUnwritable {
        path: policy.display().to_string(),
        cause,
    })?;
    let identity = workspace.git().author_identity(root)?;
    crate::git::commit_written_files(
        workspace.git(),
        root,
        progress,
        &format!(
            "feat(safix): declare {} for {user} from {}",
            keys.join(", "),
            source.label()
        ),
        &paths,
        Some(&identity),
    )?;
    Ok(Some(fresh))
}

/// The keys of `source` that `declare` is to write: those `only` admits that
/// no entry of the profile delivers yet.
///
/// # Errors
///
/// [`Error::ImportKeyUnmappable`] for a key `run` would refuse or that is not
/// upper-case.
fn keys_to_declare(
    workspace: &Workspace,
    user: &str,
    source: &Source,
    only: &[String],
) -> Result<Vec<String>> {
    let delivered: Vec<String> = deliver::deliverable(workspace, user)?
        .into_values()
        .map(|delivered| delivered.variable)
        .collect();
    let anyone: Vec<&str> = workspace
        .contract()?
        .profiles
        .get(workspace.profile())
        .map(|entries| {
            entries
                .values()
                .map(|entry| entry.variable.as_str())
                .collect()
        })
        .unwrap_or_default();
    let mut keys = Vec::new();
    for assignment in &source.assignments {
        if (!only.is_empty() && !only.contains(&assignment.key))
            || delivered.contains(&assignment.key)
            || anyone.contains(&assignment.key.as_str())
        {
            continue;
        }
        let refusal = deliver::variable::refusal(&assignment.key).or_else(|| {
            (!env_shaped(&assignment.key)).then_some(
                "--declare writes the key as the entry's name, which delivers under that \
                name only when it is upper-case; declare it by hand with variable = \"<key>\"",
            )
        });
        if let Some(reason) = refusal {
            return Err(Error::ImportKeyUnmappable {
                key: assignment.key.clone(),
                line: assignment.line,
                reason,
            });
        }
        keys.push(assignment.key.clone());
    }
    Ok(keys)
}

/// The undeclared-key refusal, or the unknown-name one when a key is declared
/// for somebody other than the importing person.
fn refuse_undeclared(
    workspace: &Workspace,
    user: &str,
    source: &Source,
    undeclared: &[&Assignment],
    declared: &[Item],
    held: Vec<String>,
) -> Result<Error> {
    if let Some(entries) = workspace.contract()?.profiles.get(workspace.profile()) {
        for assignment in undeclared {
            if let Some((entry, _)) = entries
                .iter()
                .find(|(_, declared)| declared.variable == assignment.key)
            {
                return Ok(Error::UnknownName {
                    user: user.to_owned(),
                    name: entry.clone(),
                    held,
                    declarations: workspace.declared(),
                });
            }
        }
    }
    let keys = undeclared
        .iter()
        .map(|assignment| {
            assignment.line.map_or_else(
                || assignment.key.clone(),
                |line| format!("{} (line {line})", assignment.key),
            )
        })
        .collect();
    let argument = source
        .path
        .as_deref()
        .map_or_else(|| "-".to_owned(), |path| path.display().to_string());
    let mut remedy = String::new();
    if !declared.is_empty() {
        let only = declared.iter().fold(String::new(), |mut only, item| {
            let _ = write!(only, " --only {}", item.key);
            only
        });
        let _ = write!(
            remedy,
            "Import the declared keys alone:\n  safix import {argument}{only}\n\n"
        );
    }
    if matches!(
        workspace.declaration_source(),
        DeclarationSource::DeclarationFile { .. }
    ) {
        let _ = write!(
            remedy,
            "Or declare the others in safix.toml as part of the import:\n  \
            safix import {argument} --declare"
        );
    } else {
        let profile = workspace.profile();
        let toml = undeclared
            .iter()
            .fold(String::new(), |mut toml, assignment| {
                let _ = write!(toml, "\n    {} = {{ }}", assignment.key);
                toml
            });
        let nix = undeclared
            .iter()
            .fold(String::new(), |mut nix, assignment| {
                let _ = write!(
                    nix,
                    "\n    flake.safix.users.{user}.private.{} = {{ }};",
                    assignment.key.to_ascii_lowercase()
                );
                nix
            });
        let _ = write!(
            remedy,
            "Or declare them; safix does not edit nix declarations. In nix:{nix}\n\
            or, in a safix.toml the flake reads through flake.safix.declarationFile:\n    \
            [profiles.{profile}]{toml}"
        );
    }
    Ok(Error::ImportUndeclared { keys, remedy })
}

/// The entry's current value, decrypted from its file in the vault root.
fn held(workspace: &Workspace, item: &Item, identities: &Identities) -> Result<Secret> {
    ciphertext::read(
        &ciphertext::Source {
            path: workspace.vault_absolute(&item.file)?,
            format: item.format,
            key: item.file_key.clone(),
        },
        identities,
    )
}

/// A copy of a value, made through the type's own stream so no unzeroed copy
/// is left behind.
fn duplicate(value: &Secret) -> Result<Secret> {
    let mut bytes = Zeroizing::new(Vec::with_capacity(value.len()));
    value
        .write_to(&mut *bytes)
        .map_err(|cause| Error::SecretRead { cause })?;
    Secret::read_from(&mut bytes.as_slice())
}

/// Write every key the plan imports, each through `set`'s own path and in its
/// own commit, in source order.
///
/// Returns zero, or the status the encrypting tool or an interruption ended
/// the run with; every entry committed before that point stays committed, and
/// running the same import again reports those as already held.
///
/// # Errors
///
/// Every refusal [`set::run_committing`] raises.
pub fn write(workspace: &Workspace, progress: &dyn Progress, plan: &mut Plan) -> Result<i32> {
    let label = plan.source.label();
    let writes = plan
        .items
        .iter()
        .filter(|item| item.outcome == Outcome::Import)
        .map(|item| workspace.resolve(&plan.user, &item.placement))
        .collect::<Result<Vec<_>>>()?;
    workspace.prepare_writes(&writes)?;
    let mut imported = Vec::new();
    let mut status = 0;
    for (position, item) in plan.items.iter().enumerate() {
        if item.outcome != Outcome::Import {
            continue;
        }
        let mut given = set::Given(Some(duplicate(plan.value(item)?)?));
        status = set::run_committing(
            workspace,
            progress,
            &mut given,
            &plan.user,
            &item.placement,
            &format!(
                "chore(safix): import {} for {} from {label}",
                item.entry, plan.user
            ),
        )?;
        if status != 0 {
            break;
        }
        imported.push(position);
    }
    plan.imported = imported;
    Ok(status)
}

/// Asks the operator whether to delete the source.
pub trait Confirm {
    /// Whether to delete `file`, which held `keys` keys, all now in custody.
    /// Anything but yes is no.
    ///
    /// # Errors
    ///
    /// Whatever reading the answer failed with.
    fn delete(&mut self, file: &str, keys: usize) -> Result<bool>;
}

/// Delete the source once every key in it is in custody with the bytes it
/// holds, verified from the committed files, and the file is the one read.
///
/// `confirm` is `None` where there is no terminal to ask on; `--yes` is a
/// [`Confirm`] that answers yes.
///
/// # Errors
///
/// [`Error::ImportDeleteFromStream`], [`Error::ImportDeleteUnaccounted`],
/// [`Error::ImportVerificationFailed`], [`Error::RecipientDrift`],
/// [`Error::ImportSourceChanged`] and [`Error::ImportDeleteUnconfirmed`], in
/// that order, each leaving the source in place; [`Error::FileUnwritable`]
/// when the unlink fails.
pub fn delete_source(
    workspace: &Workspace,
    progress: &dyn Progress,
    plan: &Plan,
    confirm: Option<&mut dyn Confirm>,
) -> Result<()> {
    let Some(path) = &plan.source.path else {
        return Err(Error::ImportDeleteFromStream);
    };
    let file = path.display().to_string();

    let mut unaccounted = Vec::new();
    for (index, assignment) in plan.source.assignments.iter().enumerate() {
        let Some((position, item)) = plan
            .items
            .iter()
            .enumerate()
            .find(|(_, item)| item.index == index)
        else {
            unaccounted.push(format!("{}: not selected by --only", assignment.key));
            continue;
        };
        match item.outcome {
            Outcome::HeldDifferent => unaccounted.push(format!(
                "{}: {} holds a different value; replace it with safix set {} {}",
                item.key, item.entry, plan.user, item.entry
            )),
            Outcome::Import if !plan.imported.contains(&position) => {
                unaccounted.push(format!("{}: not written", item.key));
            }
            _ => {}
        }
    }
    if !unaccounted.is_empty() {
        return Err(Error::ImportDeleteUnaccounted {
            file,
            keys: unaccounted,
        });
    }

    let identities = Identities::from_environment()?;
    for item in &plan.items {
        if !matches!(item.outcome, Outcome::Import | Outcome::HeldEqual) {
            continue;
        }
        set::refuse_bad_repository_state(
            workspace,
            &[(workspace.vault_root(), item.file.as_str())],
        )?;
        let mismatch = || Error::ImportVerificationFailed {
            entry: item.entry.clone(),
            file: item.file.clone(),
            source_file: file.clone(),
        };
        let committed = held(workspace, item, &identities).map_err(|_| mismatch())?;
        if !committed.equals(plan.value(item)?) {
            return Err(mismatch());
        }
        if item.format != ciphertext::Format::Age {
            set::refuse_recipient_drift(
                workspace,
                &item.file,
                &workspace.vault_absolute(&item.file)?,
            )?;
        }
    }

    if fingerprint(path).ok() != plan.source.fingerprint {
        return Err(Error::ImportSourceChanged { file });
    }

    let keys = plan.source.assignments.len();
    let confirmed = match confirm {
        Some(confirm) => confirm.delete(&file, keys)?,
        None => false,
    };
    if !confirmed {
        return Err(Error::ImportDeleteUnconfirmed { file });
    }

    std::fs::remove_file(path).map_err(|cause| Error::FileUnwritable {
        path: file.clone(),
        cause,
    })?;
    if let Some(parent) = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
    {
        std::fs::File::open(parent)
            .and_then(|directory| directory.sync_all())
            .map_err(|cause| Error::FileUnwritable {
                path: parent.display().to_string(),
                cause,
            })?;
    }
    progress.write(&format!(
        "safix: deleted {file}. It was unlinked, not overwritten: copies in backups, in an \
        editor's history, and in the disk blocks it used are outside what this removed.\n"
    ));
    Ok(())
}

/// What git's history says about a source inside the working tree, or
/// `None` when it says nothing worth printing or the source lies outside.
///
/// For a source in any commit, the disclosure states that deleting the
/// working file removes nothing from history or from any clone, and names
/// replacing each value at its issuer and setting it again as the remedy.
#[must_use]
pub fn disclosure(
    root: &Path,
    git: &Git,
    path: &Path,
    user: &str,
    entries: &[String],
) -> Option<String> {
    let absolute = path.canonicalize().ok()?;
    let root = root.canonicalize().ok()?;
    let relative = absolute.strip_prefix(&root).ok()?;
    let history = git.history_of(&root, relative)?;
    let shown = relative.display();
    if history.commits > 0 {
        let remedies = entries.iter().fold(String::new(), |mut remedies, entry| {
            let _ = write!(
                remedies,
                "\n  - {entry}: replace it where it was issued, then safix set {user} {entry}"
            );
            remedies
        });
        return Some(format!(
            "safix: {shown} is in {} commit(s) of this repository's history. Deleting the \
            working file removes it from none of them, nor from any clone or fork: every value \
            it held there is disclosed to everyone who could read the repository. Rotation is \
            the remedy:{remedies}\n",
            history.commits
        ));
    }
    if history.tracked {
        return Some(format!(
            "safix: {shown} is staged in git; committing it would put every value it holds in \
            history.\n"
        ));
    }
    if !history.ignored {
        return Some(format!(
            "safix: {shown} is neither tracked nor ignored by git; a later git add would commit \
            every value it holds.\n"
        ));
    }
    None
}

#[cfg(test)]
mod source {
    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let directory =
            std::env::temp_dir().join(format!("safix-import-source-{}-{name}", std::process::id()));
        std::fs::create_dir_all(&directory).expect("scratch directory");
        directory
    }

    #[test]
    fn a_dotenv_file_reads_with_its_fingerprint() {
        let directory = scratch("dotenv");
        let path = directory.join(".env");
        std::fs::write(&path, "A=1\n").expect("write");
        let source = open(path.to_str().expect("utf-8"), None).expect("read");
        assert_eq!(source.format, Format::Dotenv);
        assert_eq!(source.assignments.len(), 1);
        assert_eq!(source.label(), ".env");
        assert_eq!(source.fingerprint, Some(fingerprint(&path).expect("again")));
        std::fs::write(&path, "A=2\n").expect("rewrite");
        assert_ne!(source.fingerprint, Some(fingerprint(&path).expect("again")));
        std::fs::remove_dir_all(directory).expect("cleanup");
    }

    #[test]
    fn a_json_suffix_selects_json_and_format_overrides_it() {
        let directory = scratch("json");
        let path = directory.join("secrets.json");
        std::fs::write(&path, r#"{"A": "1"}"#).expect("write");
        let source = open(path.to_str().expect("utf-8"), None).expect("read");
        assert_eq!(source.format, Format::Json);
        assert!(open(path.to_str().expect("utf-8"), Some(Format::Dotenv)).is_err());
        std::fs::remove_dir_all(directory).expect("cleanup");
    }

    #[test]
    fn links_directories_and_oversized_files_are_refused() {
        let directory = scratch("refused");
        let target = directory.join("target.env");
        std::fs::write(&target, "A=1\n").expect("write");
        let link = directory.join("link.env");
        std::os::unix::fs::symlink(&target, &link).expect("link");
        let big = directory.join("big.env");
        std::fs::write(&big, vec![b'#'; 1 << 21]).expect("write");
        for path in [&link, &directory, &big] {
            let refusal = open(path.to_str().expect("utf-8"), None)
                .err()
                .expect("refused");
            assert!(
                matches!(refusal, Error::ImportSourceNotRegular { .. }),
                "{refusal}"
            );
        }
        std::fs::remove_dir_all(directory).expect("cleanup");
    }
}

#[cfg(test)]
mod disclosure_history {
    use std::process::Command;

    use super::*;

    fn repository(name: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!(
            "safix-import-history-{}-{name}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("scratch directory");
        git(&root, &["init", "-q"]);
        root
    }

    fn git(root: &Path, arguments: &[&str]) {
        let status = Command::new("git")
            .arg("-C")
            .arg(root)
            .args([
                "-c",
                "user.name=t",
                "-c",
                "user.email=t@t",
                "-c",
                "commit.gpgsign=false",
            ])
            .args(arguments)
            .status()
            .expect("git runs");
        assert!(status.success(), "git {arguments:?}");
    }

    fn disclosed(root: &Path) -> Option<String> {
        disclosure(
            root,
            &Git::from_environment(),
            &root.join(".env"),
            "alice",
            &["api_key".to_owned()],
        )
    }

    #[test]
    fn a_committed_source_names_history_and_rotation() {
        let root = repository("committed");
        std::fs::write(root.join(".env"), "API_KEY=1\n").expect("write");
        git(&root, &["add", ".env"]);
        git(&root, &["commit", "-q", "-m", "leak"]);
        let text = disclosed(&root).expect("a disclosure");
        assert!(text.contains("in 1 commit(s)"), "{text}");
        assert!(text.contains("nor from any clone"), "{text}");
        assert!(text.contains("safix set alice api_key"), "{text}");
        std::fs::remove_dir_all(root).expect("cleanup");
    }

    #[test]
    fn an_untracked_unignored_source_is_noted_and_an_ignored_one_is_not() {
        let root = repository("untracked");
        std::fs::write(root.join(".env"), "API_KEY=1\n").expect("write");
        let text = disclosed(&root).expect("a note");
        assert!(text.contains("a later git add would commit"), "{text}");
        std::fs::write(root.join(".gitignore"), ".env\n").expect("write");
        assert_eq!(disclosed(&root), None);
        std::fs::remove_dir_all(root).expect("cleanup");
    }

    #[test]
    fn a_source_outside_the_tree_says_nothing() {
        let root = repository("outside");
        let elsewhere = repository("elsewhere");
        std::fs::write(elsewhere.join(".env"), "API_KEY=1\n").expect("write");
        assert_eq!(disclosed_at(&root, &elsewhere.join(".env")), None);
        std::fs::remove_dir_all(root).expect("cleanup");
        std::fs::remove_dir_all(elsewhere).expect("cleanup");
    }

    fn disclosed_at(root: &Path, path: &Path) -> Option<String> {
        disclosure(root, &Git::from_environment(), path, "alice", &[])
    }
}
