//! Migration into declared entries.
//!
//! Each value lands in the placement the repository's own declarations give
//! its name for one person, encrypted to the audience those declarations
//! derive, so the migrated value is governed from the moment it lands: `fix`
//! re-wraps it, `check` holds it to its audience, and nothing about it lives
//! outside the declarations.
//!
//! The order is the safety property:
//!
//! 1. every entry resolves to a placement, and the audience the declarations
//!    derive for its file is exactly the recipients the plan says the source
//!    was readable by, so a declaration that widens or narrows who reads a
//!    value is refused before anything is decrypted;
//! 2. the files are judged as `set` judges one, and the commit identity is
//!    resolved, before any source is read;
//! 3. every source is decrypted, and an entry already holding a value is
//!    compared with it: the same bytes are left alone, other bytes refuse;
//! 4. each file is written as a candidate beside itself, every value in it is
//!    read back under the plan's target identities and compared byte for byte
//!    with its source, and a SOPS candidate's recipients are held to the
//!    declared audience;
//! 5. only then are the candidates renamed into place, the stamps moved, the
//!    receipt published and everything committed in one commit; a failure in
//!    this step puts back every file it replaced, removes every file it
//!    created and unstages what it staged.
//!
//! No journal is written: until the commit nothing is published, and the
//! commit is one step. A process killed between the first rename and the
//! commit leaves the vault's files changed and uncommitted, which the next run
//! refuses by name; the committed state is the one before the run.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde::Serialize;

use super::{
    Destination, OutputNames, ReadPlan, about, identity, io_result, prepare_identities,
    prepare_source, refused, validate_recipients,
};
use crate::ciphertext::{self, Format, Identities, Source};
use crate::model::Placement;
use crate::secret::Secret;
use crate::set::{self, DataKey};
use crate::workspace::Workspace;
use crate::{Progress, Result, git, scratch, stamps};

const VERIFICATION: &str = "independent-target-decryption-byte-equal";

/// What the run did with one entry.
#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
enum Outcome {
    /// The source's value was written into the entry.
    Migrated,
    /// The entry already held the source's bytes, and was left alone.
    AlreadyHeld,
}

/// Where a declared entry's value lives, as the receipt records it.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Placed<'a> {
    user: &'a str,
    file: &'a str,
    key: &'a str,
    format: Format,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ReceiptEntry<'a> {
    name: &'a str,
    source: &'a Source,
    destination: Placed<'a>,
    recipients: &'a [String],
    outcome: Outcome,
    verification: &'static str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Receipt<'a> {
    version: u32,
    verification: &'static str,
    source_retained: bool,
    deployment_target: &'static str,
    source_identities: &'a Identities,
    target_identities: &'a Identities,
    entries: Vec<ReceiptEntry<'a>>,
}

/// One entry, resolved against the declarations.
struct Prepared<'w> {
    name: String,
    user: String,
    source: Source,
    recipients: Vec<String>,
    placement: &'w Placement,
}

/// A recipient as the comparison reads it: an SSH key by its type and key
/// alone, because its comment is a label that neither age nor sops wraps to.
fn comparable(recipient: &str) -> String {
    if ciphertext::is_ssh_recipient(recipient) {
        return recipient
            .split_ascii_whitespace()
            .take(2)
            .collect::<Vec<_>>()
            .join(" ");
    }
    recipient.to_owned()
}

/// Refuse a placement whose declared audience is not the recipients the plan
/// says the source was readable by.
fn refuse_audience_mismatch(
    workspace: &Workspace,
    placement: &Placement,
    recipients: &[String],
) -> Result<()> {
    let audience = workspace
        .audiences()?
        .for_file(&placement.file)
        .ok_or_else(|| crate::Error::NoAudienceForFile {
            file: placement.file.clone(),
        })?;
    let declared: std::collections::BTreeSet<String> = audience
        .recipients
        .iter()
        .map(|key| comparable(key))
        .collect();
    let planned: std::collections::BTreeSet<String> =
        recipients.iter().map(|key| comparable(key)).collect();
    if declared == planned {
        return Ok(());
    }
    let missing: Vec<&str> = planned.difference(&declared).map(String::as_str).collect();
    let extra: Vec<&str> = declared.difference(&planned).map(String::as_str).collect();
    Err(refused(format!(
        "the declarations encrypt {} to an audience other than the source's: {}{}; declare the audience the plan names, or change the plan's recipients knowingly, then run it again",
        placement.file,
        if missing.is_empty() {
            String::new()
        } else {
            format!("missing {}", missing.join(", "))
        },
        if extra.is_empty() {
            String::new()
        } else {
            format!(
                "{}extra {}",
                if missing.is_empty() { "" } else { "; " },
                extra.join(", ")
            )
        }
    )))
}

/// Resolve every entry of the plan, holding each to its declared audience.
fn resolve<'w>(
    read: &mut ReadPlan,
    workspace: &'w Workspace,
    output_names: &mut OutputNames,
) -> Result<Vec<Prepared<'w>>> {
    let entries = std::mem::take(&mut read.plan.entries);
    let mut prepared = Vec::with_capacity(entries.len());
    for entry in entries {
        let name = entry.name;
        let Destination::Declared(destination) = entry.destination else {
            return Err(about(&name)(refused(
                "a plan into declared entries names each destination by its user alone; the declarations place the value",
            )));
        };
        if entry.deployment.is_some() {
            return Err(about(&name)(refused(
                "the declarations carry an entry's deployment; a plan into declared entries names none",
            )));
        }
        let placement = workspace.resolve_in_profile(&destination.user, &name)?;
        workspace.refuse_public_output(&destination.user, &name, placement)?;
        validate_recipients(&entry.recipients, placement.format).map_err(about(&name))?;
        refuse_audience_mismatch(workspace, placement, &entry.recipients).map_err(about(&name))?;
        let source =
            prepare_source(entry.source, &read.base, output_names).map_err(about(&name))?;
        prepared.push(Prepared {
            name,
            user: destination.user,
            source,
            recipients: entry.recipients,
            placement,
        });
    }
    Ok(prepared)
}

/// What a step that changes the vault has to undo if the run does not commit.
struct Restore {
    /// Each changed path, with the hard link that keeps its previous content,
    /// or nothing for a path that did not exist.
    changed: Vec<(PathBuf, Option<PathBuf>)>,
    /// The receipt, once published.
    receipt: Option<PathBuf>,
    /// The paths staged in the vault's index, and the root that index is in.
    staged: Option<(PathBuf, Vec<String>)>,
    git: git::Git,
    committed: bool,
}

impl Restore {
    const fn new(git: git::Git) -> Self {
        Self {
            changed: Vec::new(),
            receipt: None,
            staged: None,
            git,
            committed: false,
        }
    }

    /// Keep `path`'s current content aside before something replaces it.
    fn keep(&mut self, path: &Path) -> Result<()> {
        if fs::symlink_metadata(path).is_err() {
            self.changed.push((path.to_owned(), None));
            return Ok(());
        }
        let mut name = path.as_os_str().to_owned();
        name.push(format!(".safix-migrate-previous.{}", std::process::id()));
        let previous = PathBuf::from(name);
        io_result(
            fs::hard_link(path, &previous),
            "cannot keep a vault file's previous content aside",
        )?;
        self.changed.push((path.to_owned(), Some(previous)));
        Ok(())
    }

    /// Drop every kept-aside copy: the run committed.
    fn commit(mut self) {
        self.committed = true;
        for (_, previous) in &self.changed {
            if let Some(previous) = previous {
                let _ = fs::remove_file(previous);
            }
        }
    }
}

impl Drop for Restore {
    fn drop(&mut self) {
        if self.committed {
            return;
        }
        if let Some((root, paths)) = &self.staged {
            let git = &self.git;
            let _ = git.unstage(root, paths);
        }
        for (path, previous) in self.changed.iter().rev() {
            match previous {
                Some(previous) => {
                    let _ = fs::rename(previous, path);
                }
                None => {
                    let _ = fs::remove_file(path);
                }
            }
        }
        if let Some(receipt) = &self.receipt {
            let _ = fs::remove_file(receipt);
        }
    }
}

/// Read one entry's value under the target identities.
fn read_as(
    workspace: &Workspace,
    placement: &Placement,
    identities: &Identities,
) -> Result<Secret> {
    ciphertext::read(
        &Source {
            path: workspace.vault_absolute(&placement.file)?,
            format: placement.format,
            key: placement.key.clone(),
        },
        identities,
    )
}

/// Write the values of one file into a candidate beside it, and verify every
/// one of them under the target identities. Returns the candidate.
fn write_file(
    workspace: &Workspace,
    relative: &str,
    written: &[(&Prepared<'_>, &Secret)],
    target: &Identities,
) -> Result<PathBuf> {
    let absolute = workspace.vault_absolute(relative)?;
    let candidate = set::candidate_path(&absolute);
    scratch::register_file(&candidate);
    let Some(&(first, _)) = written.first() else {
        return Ok(candidate);
    };
    if absolute.exists() {
        fs::copy(&absolute, &candidate).map_err(|cause| crate::Error::FileUnwritable {
            path: candidate.display().to_string(),
            cause,
        })?;
    } else {
        if let Some(directory) = absolute.parent()
            && !directory.is_dir()
        {
            scratch::register_dir(directory);
            fs::create_dir_all(directory).map_err(|cause| crate::Error::FileUnwritable {
                path: directory.display().to_string(),
                cause,
            })?;
        }
        if matches!(first.placement.format, Format::Yaml) && !first.placement.key.is_empty() {
            let config = workspace.stage_vault_rules()?;
            let _quiet = scratch::quiet();
            workspace.sops().create_empty_document(
                workspace.document_root(),
                relative,
                &first.placement.key,
                &candidate,
                config.as_deref(),
            )?;
        }
    }
    let mut data_key = DataKey::of(&absolute);
    for &(entry, value) in written {
        let _quiet = scratch::quiet();
        data_key = set::write_candidate_as(
            workspace,
            relative,
            &candidate,
            &entry.placement.key,
            value,
            data_key,
            target,
        )
        .map_err(|cause| {
            about(&entry.name)(refused(format!(
                "writing its candidate failed ({cause}); nothing was published, and the source is retained"
            )))
        })?;
    }
    if !matches!(first.placement.format, Format::Age) {
        set::refuse_recipient_drift(workspace, relative, &candidate)?;
    }
    for &(entry, value) in written {
        let back = ciphertext::read(
            &Source {
                path: candidate.clone(),
                format: entry.placement.format,
                key: entry.placement.key.clone(),
            },
            target,
        )
        .map_err(|_| {
            about(&entry.name)(refused(
                "independent target decryption failed; nothing was published, and the source is retained",
            ))
        })?;
        if !back.equals(value) {
            return Err(about(&entry.name)(refused(
                "migration byte verification failed; nothing was published, and the source is retained",
            )));
        }
    }
    Ok(candidate)
}

/// Publish the receipt beside where the plan names it, refusing to replace
/// anything.
fn publish_receipt(path: &Path, bytes: &[u8]) -> Result<()> {
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt as _;
    let mut file = io_result(
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o644)
            .open(path),
        "cannot publish the migration receipt without overwriting an existing path",
    )?;
    io_result(file.write_all(bytes), "cannot write the migration receipt")?;
    io_result(file.sync_all(), "cannot synchronize the migration receipt")
}

/// Execute a plan into declared entries.
#[expect(
    clippy::too_many_lines,
    reason = "one straight-line transaction — read, write candidates, rename, record, \
              commit — whose order is what makes a failure leave nothing behind"
)]
pub(super) fn run(
    mut read: ReadPlan,
    progress: &dyn Progress,
    workspace: &Workspace,
) -> Result<i32> {
    if read.plan.deployment_output.is_some() {
        return Err(refused(
            "a plan into declared entries publishes no declaration module, because the declarations are already in place; remove deploymentOutput",
        ));
    }
    if let Some(template) = read.plan.templates.first() {
        return Err(about(&template.name)(refused(
            "a template is declared beside the profile that renders it, under safix.templates, and is not migrated into an entry",
        )));
    }
    scratch::set_floor(workspace.vault_root());
    let _guard = scratch::Guard;
    workspace.refuse_unwalkable_storage()?;

    let mut output_names = OutputNames::new(std::collections::HashSet::new());
    output_names.protect(&read.requested_plan, &read.canonical_plan)?;
    let source_identities = prepare_identities(
        std::mem::take(&mut read.plan.source_identities),
        &read.base,
        &mut output_names,
    )?;
    let target_identities = prepare_identities(
        std::mem::take(&mut read.plan.target_identities),
        &read.base,
        &mut output_names,
    )?;
    let entries = resolve(&mut read, workspace, &mut output_names)?;
    let receipt_path = output_names.reserve(&read.base, &read.plan.receipt)?;

    let mut files: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
    for (index, entry) in entries.iter().enumerate() {
        files
            .entry(entry.placement.file.as_str())
            .or_default()
            .push(index);
    }
    let touches: Vec<(&Path, &str)> = files
        .keys()
        .map(|file| (workspace.vault_root(), *file))
        .collect();
    set::refuse_bad_repository_state(workspace, &touches)?;
    for path in files.keys() {
        workspace.prepare_write(path)?;
    }
    let author = workspace.git().author_identity(workspace.root())?;

    identity::unlock(&source_identities, &target_identities)?;
    progress.write("Reading every source; the sources will be retained.\n");
    let mut values = Vec::with_capacity(entries.len());
    let mut outcomes = Vec::with_capacity(entries.len());
    for entry in &entries {
        if let Some(status) = scratch::interrupted() {
            return Ok(status);
        }
        let value = ciphertext::read(&entry.source, &source_identities).map_err(|_| {
            about(&entry.name)(refused(
                "migration source decryption failed; nothing was published",
            ))
        })?;
        let outcome = if set::holds_value(workspace, &entry.placement.file, &entry.placement.key)? {
            let held = read_as(workspace, entry.placement, &target_identities).map_err(|_| {
                about(&entry.name)(refused(
                    "the entry already holds a value the target identities cannot open; nothing was published",
                ))
            })?;
            if !held.equals(&value) {
                return Err(about(&entry.name)(refused(
                    "the entry already holds a different value, which a migration does not replace; nothing was published, and the source is retained",
                )));
            }
            Outcome::AlreadyHeld
        } else {
            Outcome::Migrated
        };
        values.push(value);
        outcomes.push(outcome);
    }

    progress.write("Writing and verifying a candidate for each file before anything lands.\n");
    let mut candidates: Vec<(&str, PathBuf)> = Vec::new();
    for (file, indices) in &files {
        let written: Vec<(&Prepared<'_>, &Secret)> = indices
            .iter()
            .filter_map(|&index| {
                (outcomes.get(index) == Some(&Outcome::Migrated))
                    .then(|| entries.get(index).zip(values.get(index)))
                    .flatten()
            })
            .collect();
        if written.is_empty() {
            continue;
        }
        if let Some(status) = scratch::interrupted() {
            return Ok(status);
        }
        candidates.push((
            file,
            write_file(workspace, file, &written, &target_identities)?,
        ));
    }

    let receipt = Receipt {
        version: 1,
        verification: VERIFICATION,
        source_retained: true,
        deployment_target: "declared",
        source_identities: &source_identities,
        target_identities: &target_identities,
        entries: entries
            .iter()
            .zip(&outcomes)
            .map(|(entry, outcome)| ReceiptEntry {
                name: &entry.name,
                source: &entry.source,
                destination: Placed {
                    user: &entry.user,
                    file: &entry.placement.file,
                    key: &entry.placement.key,
                    format: entry.placement.format,
                },
                recipients: &entry.recipients,
                outcome: *outcome,
                verification: VERIFICATION,
            })
            .collect(),
    };
    let mut receipt_bytes = serde_json::to_vec_pretty(&receipt)
        .map_err(|_| refused("cannot serialize migration receipt metadata"))?;
    receipt_bytes.push(b'\n');

    if let Some(status) = scratch::interrupted() {
        return Ok(status);
    }
    // Held from the first rename to the commit, so an interruption is acted
    // on once the run has either committed or put everything back.
    let _quiet = scratch::quiet();
    let mut restore = Restore::new(workspace.git().clone());
    let mut written: Vec<String> = Vec::new();
    for (file, candidate) in &candidates {
        let absolute = workspace.vault_absolute(file)?;
        restore.keep(&absolute)?;
        io_result(
            fs::rename(candidate, &absolute),
            "cannot rename a verified candidate into place",
        )?;
        written.push((*file).to_owned());
    }
    let now = stamps::now();
    for (entry, outcome) in entries.iter().zip(&outcomes) {
        if *outcome != Outcome::Migrated {
            continue;
        }
        restore.keep(&workspace.vault_absolute(&entry.placement.stamp_record)?)?;
        stamps::touch(workspace, entry.placement, now)?;
        written.push(entry.placement.stamp_record.clone());
    }
    publish_receipt(&receipt_path, &receipt_bytes)?;
    restore.receipt = Some(receipt_path.clone());
    if !written.is_empty() {
        if workspace.signed.is_none() {
            restore.staged = Some((workspace.vault_root().to_owned(), written.clone()));
        }
        let migrated = outcomes
            .iter()
            .filter(|outcome| **outcome == Outcome::Migrated)
            .count();
        let message = format!(
            "chore(safix): migrate {migrated} entr{} from {}",
            if migrated == 1 { "y" } else { "ies" },
            read.canonical_plan
                .file_name()
                .map_or_else(String::new, |name| name.to_string_lossy().into_owned())
        );
        if let Some(session) = &workspace.signed {
            session.commit(
                workspace,
                progress,
                workspace.vault_message(&message),
                &written,
            )?;
        } else {
            git::commit_written_files(
                workspace.git(),
                workspace.vault_root(),
                progress,
                workspace.vault_message(&message),
                &written,
                Some(&author),
            )?;
        }
    }
    restore.commit();
    scratch::keep_dirs();
    if workspace.vault_root() != workspace.root() && !written.is_empty() {
        progress.write(&workspace.disclose_lock_bump());
    }
    progress.write(&format!(
        "Migration complete: {} entr{} written into their declared placements, {} already held; the receipt is {}, and every source was retained.\n",
        outcomes.iter().filter(|outcome| **outcome == Outcome::Migrated).count(),
        if outcomes.iter().filter(|outcome| **outcome == Outcome::Migrated).count() == 1 { "y" } else { "ies" },
        outcomes.iter().filter(|outcome| **outcome == Outcome::AlreadyHeld).count(),
        receipt_path.display()
    ));
    Ok(0)
}
