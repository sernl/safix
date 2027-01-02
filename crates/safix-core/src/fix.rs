//! Converging the recipient policy and the ciphertext onto the declarations.
//!
//! `fix` is the write half of [`check`](crate::check), and it is deliberately
//! not all of it. It regenerates the policy and re-wraps each governed file to
//! the audience that policy declares, drawing a new data key for a file the
//! re-wrap took a recipient out of; it does not mint a value, delete one, or
//! declare a name, because each of those is a decision rather than a
//! convergence.
//!
//! Signed projects commit the file and signature together after one review of
//! the access changes. Unsigned projects leave the changes for review in Git.
//!
//! # Why the fan-out is bounded by one on the interactive path
//!
//! `sops updatekeys` without `--yes` asks the operator to confirm each file's
//! new recipient set on the terminal. A confirmation cannot be fanned out — two
//! prompts competing for one standard input is not a faster confirmation, it is
//! an unanswerable one — so that path runs one file at a time with all three
//! streams inherited, which is also exactly what the retired shell runtime
//! did.
//!
//! With `--yes` there is no prompt, and the files are independent: each is one
//! document, re-wrapped from its own creation rule, and no two of them are the
//! same path. That path runs several at a time, bounded by a semaphore, with
//! each file's two output streams captured and replayed in the order the
//! declarations name the files — so the observable output does not depend on
//! which re-wrap finished first. The bound is [`CONCURRENCY_VARIABLE`], and
//! setting it to `1` returns the `--yes` path to inheriting the streams too.
//!
//! Two things are given up on the fanned-out path and are not given up on the
//! sequential one. sops writes through a logger that colours its output when it
//! sees a terminal and does not when it sees a pipe, so a captured re-wrap is
//! uncoloured where an inherited one is coloured. And a re-wrap that fails stops
//! the run, but the re-wraps already in flight beside it are allowed to finish,
//! where the sequential path never starts them. Both are why `1` is a supported
//! setting rather than a debugging aid.

use std::collections::BTreeMap;
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;

use tokio::sync::Semaphore;

use crate::age_audience;
use crate::ciphertext::SOPS_NO_IDENTITY_OPENS;
use crate::error::{Error, Result};
use crate::offer::{Attempt, Offered};
use crate::progress::{Progress, log, note};
use crate::relocation::{self, PlainLeaf, SecretDocument};
use crate::scratch;
use crate::secret::Secret;
use crate::set;
use crate::workspace::Workspace;

/// The environment variable bounding how many files are re-wrapped at once.
pub const CONCURRENCY_VARIABLE: &str = "SAFIX_FIX_CONCURRENCY";

/// How many are re-wrapped at once when the variable says nothing.
const DEFAULT_CONCURRENCY: usize = 4;

/// The paragraph printed before anything is re-wrapped.
///
/// It is here rather than in the command because it is the one thing `fix`
/// prints that is neither progress nor a refusal: it is the standing correction
/// to what re-wrapping is taken to mean, and an embedder that suppressed it
/// would be running the convergence without it.
const NOT_REVOCATION: &str = "\n\
    Re-wrapping aligns ciphertext with policy. It does not revoke: a person\n\
    removed from an audience has already read every value in the file, and\n\
    re-wrapping the data key does not unread it. A file that loses a recipient\n\
    here is also re-encrypted under a new data key, so a value written into it\n\
    afterwards is out of their reach. Revoking means minting a new value —\n\
    safix set <user> <name>, or safix rotate <user> <name>.\n\
    \n";

/// The note printed after `fix` relocates at least one document, output, or
/// record — the vault-first commit order, and the lock-bump cost disclosed
/// after an actual vault-root commit, neither of which `fix`
/// performs itself: it writes and removes files and prints this rather than
/// committing or disclosing.
const RELOCATION_NOTE: &str = "\n\
    Relocated content now sits at both roots, neither committed. Commit the\n\
    vault root first, then the declaration root with a trailer naming the\n\
    vault commit — Safix-Vault: <short-id> — and update the declaring\n\
    flake's lock entry for the vault afterward; nothing here commits.\n";

/// Regenerate the policy, then re-wrap every governed file to it.
///
/// Returns zero, or the status `sops` exited with when a re-wrap or a
/// relocation's write refused.
///
/// A vault-root preflight over every managed file runs first, before the
/// policy is regenerated or anything is re-wrapped, the vault-first ordering
/// applied here vault-only since `fix` writes nothing at the declaration
/// root that a commit governs.
///
/// With a vault declared, this also relocates every readable-layout
/// document, public output and definition record still at the declaration
/// root into its opaque vault destination,
/// through [`relocate`]. `rollback` runs the same move the other direction
/// and skips the re-wrap entirely, since the files it would touch have just
/// left the vault.
///
/// # Errors
///
/// [`Error::MidOperation`], [`Error::ConflictEntries`] or
/// [`Error::UncommittedChanges`] from the preflight;
/// [`Error::NixEvalFailed`] when the policy cannot be evaluated,
/// [`Error::FileUnwritable`] when it cannot be put in place,
/// [`Error::NixSchemaMismatch`] when the governed set is not the shape this
/// reads, [`Error::VaultRelocationUnclaimed`] when a document to relocate
/// holds a value no declaration claims, and
/// [`Error::VaultRelocationUnreadable`] when a relocated document's source key
/// will not decrypt.
pub fn run(
    workspace: &Workspace,
    progress: &dyn Progress,
    assume_yes: bool,
    rollback: bool,
    key_loss: &mut dyn FnMut() -> Result<bool>,
) -> Result<i32> {
    let before = heads(workspace)?;
    let status = converge(workspace, progress, assume_yes, rollback, key_loss)?;
    if status == 0 && workspace.signed.is_some() {
        report_commits(workspace, progress, &before)?;
    }
    Ok(status)
}

fn check_audiences(workspace: &Workspace, managed: &[String]) -> Result<()> {
    let audiences = workspace.audiences()?;
    for relative in managed {
        if crate::ciphertext::Format::from_path(Path::new(relative))?
            == crate::ciphertext::Format::Age
            && let Some(audience) = file_audience(audiences, relative)
        {
            crate::ciphertext::refuse_mixed_raw_age(relative, &audience.recipients)?;
        }
    }
    Ok(())
}

/// [`run`] without the closing report, for a caller that commits more after it.
pub(crate) fn converge(
    workspace: &Workspace,
    progress: &dyn Progress,
    assume_yes: bool,
    rollback: bool,
    key_loss: &mut dyn FnMut() -> Result<bool>,
) -> Result<i32> {
    scratch::set_floor(workspace.vault_root());
    scratch::set_floor(workspace.root());
    let _guard = scratch::Guard;

    workspace.refuse_unwalkable_storage()?;
    crate::service_rotation::refuse_interrupted(&crate::merge::Repo::vault(workspace))?;
    let managed = workspace.governed_files()?.managed.clone();
    let touches: Vec<(&Path, &str)> = managed
        .iter()
        .map(|file| (workspace.vault_root(), file.as_str()))
        .collect();
    crate::set::refuse_bad_repository_state(workspace, &touches)?;
    check_audiences(workspace, &managed)?;

    check_records(workspace, rollback)?;
    let moves = planned_moves(workspace, rollback)?;
    if let Some(session) = &workspace.signed {
        use crate::signing::{Losses, Write};
        let mut writes = Vec::new();
        for relative in &managed {
            if workspace.vault_exists(relative)? {
                writes.push(Write {
                    file: relative,
                    entry: None,
                });
            }
        }
        if !rollback {
            let placements = &workspace.placements()?.0;
            for moved in moves.fresh.iter().chain(&moves.merging) {
                writes.extend(
                    placements
                        .values()
                        .flat_map(std::collections::BTreeMap::values)
                        .filter(|p| {
                            p.file == moved.opaque_file
                                && moved.keys.iter().any(|(opaque, _)| *opaque == p.key)
                        })
                        .map(Write::from),
                );
            }
        }
        let losses = if assume_yes {
            Losses::Show
        } else {
            Losses::Ask
        };
        session.approve(workspace, &writes, losses)?;
    }
    // The answer just given covers what sops would ask about each file.
    let assume_yes = assume_yes || workspace.signed.is_some();
    let recorded = !rollback && crate::exposure::losses(workspace, None, progress, key_loss)?;
    if let Some(status) = scratch::interrupted() {
        return Ok(status);
    }

    if workspace.signed.is_none() {
        write_policy(workspace, progress)?;
    }

    let noted = match relocate(workspace, progress, rollback, &moves.fresh)? {
        RelocateOutcome::Interrupted(status) => return Ok(status),
        RelocateOutcome::Moved => workspace.signed.is_none(),
        RelocateOutcome::Nothing => false,
    };
    if noted {
        if workspace.resolved_without_nix() {
            progress.write("Commit changes in the vault first, then record its commit in the declaration repository if it is a submodule.\n");
        } else {
            progress.write(RELOCATION_NOTE);
        }
    }
    if !rollback {
        let status = rewrap(workspace, progress, &managed, assume_yes)?;
        if status != 0 {
            return Ok(status);
        }
        crate::service_rotation::rewrap(workspace, progress)?;
    }

    // After the re-wrap, because a value is written into a document only while
    // that is wrapped to its declared audience.
    if let Some(status) = carry(workspace, progress, rollback, &moves.merging, None)? {
        return Ok(status);
    }
    if let Some(session) = &workspace.signed {
        write_policy(workspace, progress)?;
        let ignored =
            workspace.vault_root() != workspace.root() && ensure_vault_gitignore(workspace)?;
        session.commit_with(
            workspace,
            progress,
            "chore(safix): update signed recipients",
            &[],
            if ignored { &[".gitignore"] } else { &[] },
            if recorded {
                &[".sops.yaml", crate::exposure::PATH]
            } else {
                &[".sops.yaml"]
            },
        )?;
        if workspace.vault_root() != workspace.root() {
            workspace.record_vault_commit(progress)?;
        }
    } else if !noted && !moves.merging.is_empty() {
        progress.write(RELOCATION_NOTE);
    }
    Ok(0)
}

/// Each repository a run can commit in, with the commit it is at.
fn heads(workspace: &Workspace) -> Result<Vec<(PathBuf, String)>> {
    if workspace.signed.is_none() {
        return Ok(Vec::new());
    }
    let mut roots = vec![workspace.vault_root()];
    if workspace.root() != workspace.vault_root() {
        roots.push(workspace.root());
    }
    roots
        .into_iter()
        .map(|root| Ok((root.to_owned(), workspace.git().head_oid(root)?)))
        .collect()
}

/// Say what a signed run committed and what it left for the operator.
fn report_commits(
    workspace: &Workspace,
    progress: &dyn Progress,
    before: &[(PathBuf, String)],
) -> Result<()> {
    let mut committed = false;
    for (index, (root, head)) in before.iter().enumerate() {
        if workspace.git().head_oid(root)? == *head {
            continue;
        }
        committed = true;
        let changes = match (before.len(), index) {
            (1, _) => "signed file or policy changes",
            (_, 0) => "signed file changes",
            _ => "policy or vault pointer changes",
        };
        log(
            progress,
            &format!(
                "safix: committed {changes} in {}. Review with: git -C {} log -p {}..",
                crate::signing::place(workspace, root),
                crate::workspace::portable_vault::quoted(&root.display().to_string()),
                workspace.git().short(root, head)?
            ),
        );
    }
    if !committed {
        log(
            progress,
            "safix: nothing changed, so nothing was committed.",
        );
    }
    for line in crate::signing::uncommitted(workspace)? {
        log(progress, &line);
    }
    Ok(())
}

/// Re-wrap every governed file to the policy just written, returning the status
/// `sops` exited with when it refused one.
fn rewrap(
    workspace: &Workspace,
    progress: &dyn Progress,
    managed: &[String],
    assume_yes: bool,
) -> Result<i32> {
    if workspace.signed.is_some() {
        progress.write(
            "Removed readers may have kept old values. Replace those values with \
             safix set <user> <name> or safix rotate <user> <name>.\n",
        );
    } else {
        progress.write(NOT_REVOCATION);
    }

    let mut sops_files = Vec::new();
    for relative in managed {
        if crate::ciphertext::Format::from_path(Path::new(relative))?
            == crate::ciphertext::Format::Age
        {
            rewrap_age(workspace, progress, relative, assume_yes)?;
        } else {
            sops_files.push(relative.clone());
        }
    }
    for relative in &sops_files {
        refuse_unsupported_tags(workspace, relative)?;
    }
    let permits = concurrency();
    let config = workspace.stage_vault_rules()?;

    if assume_yes && permits.get() > 1 {
        rewrap_together(workspace, progress, &sops_files, permits, config.as_deref())
    } else {
        rewrap_one_at_a_time(
            workspace,
            progress,
            &sops_files,
            assume_yes,
            config.as_deref(),
        )
    }
}

/// Refuse re-wrapping a SOPS file whose declared audience holds a tagged
/// recipient the sops found would write in the linking stanza form.
///
/// `sops updatekeys` reads its recipients from the policy rather than from
/// [`crate::ciphertext::write`], so the check that function makes is made here
/// too, before any file is touched.
fn refuse_unsupported_tags(workspace: &Workspace, relative: &str) -> Result<()> {
    let Some(audience) = file_audience(workspace.audiences()?, relative) else {
        return Ok(());
    };
    crate::ciphertext::refuse_unsupported_tags(
        crate::ciphertext::Format::from_path(Path::new(relative))?,
        &workspace.vault_absolute(relative)?,
        &audience.recipients,
    )
}

/// The audience a file is wrapped to: its own, or its directory's.
pub(crate) fn file_audience<'a>(
    audiences: &'a crate::model::Audiences,
    relative: &str,
) -> Option<&'a crate::model::Audience> {
    audiences.for_file(relative).or_else(|| {
        Path::new(relative)
            .parent()
            .and_then(Path::to_str)
            .and_then(|directory| audiences.covering_dir(directory))
    })
}

/// Re-wrap one raw age file to its declared audience, unless its audience
/// record says it already is.
///
/// The record is read before `--yes` is asked for, because a file this skips
/// replaces nothing and so needs no authorization. It is consulted only for a
/// file a placement names: a file governed through `extraGovernedFiles` alone
/// has no resolver-emitted record path, and is re-wrapped on every run as
/// before. See [`crate::age_audience`] for why both digests are compared.
fn rewrap_age(
    workspace: &Workspace,
    progress: &dyn Progress,
    relative: &str,
    assume_yes: bool,
) -> Result<()> {
    let path = workspace.vault_absolute(relative)?;
    if !path.exists() {
        return Ok(());
    }
    let audiences = workspace.audiences()?;
    let audience = file_audience(audiences, relative).ok_or_else(|| Error::NoAudienceForFile {
        file: relative.into(),
    })?;
    let declared = age_audience::audience_digest(&audience.recipients);
    let record = age_audience::record_for(workspace.placements()?, relative).map(str::to_owned);

    if let Some(record) = &record
        && already_wrapped(workspace, record, &path, &declared)?
    {
        log(
            progress,
            &format!("safix: {relative} is already wrapped to the declared audience; left alone."),
        );
        return Ok(());
    }
    if !assume_yes {
        return Err(Error::DocumentOperation {
            operation: "rewrap age",
            path: relative.into(),
            cause: "raw age shows its previous roster's SSH recipients by tag only and its other recipients not at all; pass --yes to replace its recipients with the declared audience".into(),
        });
    }
    let identities = crate::ciphertext::Identities::from_environment()?;
    let source = crate::ciphertext::Source {
        path: path.clone(),
        format: crate::ciphertext::Format::Age,
        key: String::new(),
    };
    let value = crate::ciphertext::read(&source, &identities)?;
    let candidate = set::candidate_path(&path);
    scratch::register_file(&candidate);
    let target = crate::ciphertext::Source {
        path: candidate.clone(),
        ..source
    };
    crate::ciphertext::write(&target, &value, &audience.recipients, &identities)?;
    if !value.equals(&crate::ciphertext::read(&target, &identities)?) {
        return Err(Error::DocumentOperation {
            operation: "rewrap age",
            path: relative.into(),
            cause: "candidate failed byte verification".into(),
        });
    }
    if scratch::interrupted().is_some() {
        return Err(Error::DocumentOperation {
            operation: "rewrap age",
            path: relative.into(),
            cause: "interrupted before publication".into(),
        });
    }
    let wrapped = std::fs::read(&candidate).map_err(|cause| Error::FileUnreadable {
        path: candidate.display().to_string(),
        cause,
    })?;
    std::fs::rename(&candidate, &path).map_err(|cause| Error::FileUnwritable {
        path: path.display().to_string(),
        cause,
    })?;
    if let Some(record) = &record {
        age_audience::write(workspace, record, &age_audience::line(&declared, &wrapped))?;
    }
    log(
        progress,
        &format!(
            "safix: re-encrypted {relative} to the declared audience; the roster it replaced could be shown only by its SSH recipients' tags"
        ),
    );
    Ok(())
}

fn check_records(workspace: &Workspace, rollback: bool) -> Result<()> {
    use crate::records::Sidecar;

    let placements = workspace.placements()?;
    for record in age_audience::records(placements) {
        Sidecar::Audience.read(workspace, record)?;
    }
    if workspace.vault_root() != workspace.root() {
        for (kind, leaves) in [
            (Sidecar::Definition, relocation::record_leaves(placements)),
            (Sidecar::Stamp, relocation::stamp_leaves(placements)),
            (Sidecar::Audience, relocation::audience_leaves(placements)),
        ] {
            for leaf in leaves {
                if let Some((source, dest)) = leaf_move(workspace, rollback, &leaf).map(owned) {
                    kind.check(&bytes_at(&source.path)?)?;
                    if dest.path.exists() {
                        kind.check(&bytes_at(&dest.path)?)?;
                    }
                }
            }
        }
    }
    Ok(())
}

/// Whether this record reads, names the declared audience and names the
/// file's current bytes.
fn already_wrapped(
    workspace: &Workspace,
    record: &str,
    path: &Path,
    declared: &str,
) -> Result<bool> {
    let Some(text) = crate::records::Sidecar::Audience.read(workspace, record)? else {
        return Ok(false);
    };
    let Some((audience, ciphertext)) = age_audience::recorded(&text) else {
        return Ok(false);
    };
    if audience != declared {
        return Ok(false);
    }
    let bytes = std::fs::read(path).map_err(|cause| Error::FileUnreadable {
        path: path.display().to_string(),
        cause,
    })?;
    Ok(ciphertext == age_audience::ciphertext_digest(&bytes))
}

/// Evaluate the policy into a file beside the one it replaces, then rename it
/// over it.
///
/// The destination is created before nix runs and is left behind when nix fails,
/// which is what the shell runtime's redirection does; naming it `.new` beside
/// the real one is what makes the replacement a rename rather than a truncation.
fn write_policy(workspace: &Workspace, progress: &dyn Progress) -> Result<()> {
    let root = workspace.root();
    let destination = workspace.absolute(".sops.yaml")?;
    let staging = workspace.absolute(".sops.yaml.new")?;

    workspace.write_policy_to(&staging)?;
    std::fs::rename(&staging, &destination).map_err(|cause| Error::FileUnwritable {
        path: destination.display().to_string(),
        cause,
    })?;

    log(
        progress,
        &format!("safix: wrote {}/.sops.yaml", root.display()),
    );
    Ok(())
}

/// What [`relocate`] did.
enum RelocateOutcome {
    /// Nothing was pending: every candidate's destination already existed,
    /// or no vault is declared.
    Nothing,
    /// At least one document, output, or record moved.
    Moved,
    /// A subprocess was interrupted mid-move; the caller exits with this.
    Interrupted(i32),
}

/// Move readable-layout content into a declared vault, or the reverse.
///
/// `pending` is the fresh half of what [`planned_moves`] found before anything
/// was written.
///
/// A no-op when no vault is declared: `vault_root` equals `root` then, and
/// [`relocation::secret_documents`]/`public_leaves`/`record_leaves`/
/// `stamp_leaves`/`audience_leaves` find nothing to group, since the
/// `logical_*` fields are `null` outside vault mode.
///
/// Forward (`rollback: false`, the default): for every document, output, or
/// record still present at the declaration root and absent from the vault,
/// decrypt it under the operator's own identity and re-encrypt it into its
/// opaque destination under the vault's disposable creation rules, then
/// remove the readable-layout source. `rollback: true` runs the same move in
/// the other direction, decrypting the vault's opaque form and re-encrypting
/// it into the readable layout at the declaration root under the committed
/// policy [`write_policy`] just regenerated.
///
/// A destination already present is merged into afterwards rather than
/// re-created, which is what lets an interrupted run resume: the candidate that would
/// have replaced it is registered with [`scratch`] before it exists, so a
/// signal mid-call leaves the destination absent and the source untouched,
/// and a re-run starts the same document over rather than half-finishing it
/// twice.
///
/// Also writes the vault's `.gitignore` entry for the scratch rules file
/// when it is missing, on every run with a vault declared, whether or not
/// anything else was relocated.
///
/// # Errors
///
/// [`Error::MidOperation`] when the declaration root is mid a git
/// operation, [`Error::VaultRelocationUnreadable`] when a source key will
/// not decrypt, and whatever [`crate::sops::Sops::create_empty_document`]
/// raises for a creation-rule refusal.
fn relocate(
    workspace: &Workspace,
    progress: &dyn Progress,
    rollback: bool,
    pending: &[SecretDocument],
) -> Result<RelocateOutcome> {
    if workspace.vault_root() == workspace.root() {
        return Ok(RelocateOutcome::Nothing);
    }
    if let Some(operation) = workspace.git().operation_in_progress(workspace.root())? {
        return Err(Error::MidOperation {
            state: operation.state,
            marker: operation.marker.display().to_string(),
        });
    }

    let placements = workspace.placements()?;

    let config = if rollback || pending.is_empty() {
        None
    } else {
        workspace.stage_vault_rules()?
    };

    if let Some(status) = carry(workspace, progress, rollback, pending, config.as_deref())? {
        return Ok(RelocateOutcome::Interrupted(status));
    }
    let mut moved = !pending.is_empty();

    for leaf in relocation::public_leaves(placements) {
        moved |= relocate_leaf(workspace, rollback, &leaf)?;
    }
    for leaf in relocation::record_leaves(placements) {
        moved |= relocate_leaf(workspace, rollback, &leaf)?;
    }
    for leaf in relocation::stamp_leaves(placements) {
        join_stamps(workspace, rollback, &leaf)?;
        moved |= relocate_leaf(workspace, rollback, &leaf)?;
    }
    for leaf in relocation::audience_leaves(placements) {
        moved |= relocate_leaf(workspace, rollback, &leaf)?;
    }

    if workspace.signed.is_none() {
        ensure_vault_gitignore(workspace)?;
    }

    Ok(if moved {
        RelocateOutcome::Moved
    } else {
        RelocateOutcome::Nothing
    })
}

/// The `(source root, source relative, destination root, destination
/// relative)` a document's relocation would touch, or `None` when there is
/// nothing to do: the source is absent.
fn document_move<'a>(
    workspace: &'a Workspace,
    rollback: bool,
    document: &'a SecretDocument,
) -> Option<(&'a Path, &'a str, &'a Path, &'a str)> {
    named_move(
        workspace,
        rollback,
        &document.opaque_file,
        &document.logical_file,
    )
}

/// The documents a move would carry, by whether the destination exists.
///
/// Each names only the keys to write there. One left with none has nothing its
/// destination lacks, and its source is removed.
#[derive(Default)]
struct Moves {
    fresh: Vec<SecretDocument>,
    merging: Vec<SecretDocument>,
}

/// What a move would carry, read before anything is written.
///
/// A name whose source holds no value is left out, read from the document's
/// structure so that it is told apart from one that does not decrypt. Only a
/// keyed YAML document holds more than one name; every other file holds its one
/// value by existing. Where the destination exists, a name it holds the same
/// value for is left out too.
///
/// # Errors
///
/// [`Error::VaultRelocationUnclaimed`] when a source holds a value under a key
/// no declaration claims: its other name is unknown, and the move removes the
/// file it is in. [`Error::VaultRelocationConflict`] when both sides hold a
/// value for one name and the two differ, and
/// [`Error::VaultRelocationUnreadable`] when one of the two does not decrypt.
fn planned_moves(workspace: &Workspace, rollback: bool) -> Result<Moves> {
    let mut moves = Moves::default();
    if workspace.vault_root() == workspace.root() {
        return Ok(moves);
    }
    let placements = workspace.placements()?;
    let mut unclaimed = Vec::new();
    let mut existing = Vec::new();
    for mut document in relocation::secret_documents(placements) {
        let Some((source, dest)) = document_move(workspace, rollback, &document).map(owned) else {
            continue;
        };
        let into_existing = dest.path.exists();
        if keyed(&source.path, &document)? {
            let mut held = keys_at(&source.path)?;
            document.keys.retain(|(opaque, logical)| {
                held.remove(if rollback { opaque } else { logical })
                    .is_some_and(|state| !(into_existing && state.empty))
            });
            unclaimed.extend(held.into_keys().map(|key| (source.relative.clone(), key)));
        }
        if into_existing {
            existing.push((document, source, dest));
        } else {
            moves.fresh.push(document);
        }
    }
    if !unclaimed.is_empty() {
        return Err(Error::VaultRelocationUnclaimed { unclaimed });
    }

    let mut differing = differing_leaves(workspace, rollback)?;
    for (mut document, source, dest) in existing {
        let there = if keyed(&dest.path, &document)? {
            Some(keys_at(&dest.path)?)
        } else {
            None
        };
        let mut lacking = Vec::new();
        for (opaque, logical) in document.keys {
            let (from, to) = if rollback {
                (&opaque, &logical)
            } else {
                (&logical, &opaque)
            };
            if there
                .as_ref()
                .is_some_and(|keys| keys.get(to).is_none_or(|state| state.empty))
            {
                lacking.push((opaque, logical));
            } else if !value_at(workspace, &source, from)?.equals(&value_at(workspace, &dest, to)?)
            {
                differing.push(format!("{} and {}", source.named(from), dest.named(to)));
            }
        }
        document.keys = lacking;
        moves.merging.push(document);
    }
    if differing.is_empty() {
        Ok(moves)
    } else {
        Err(Error::VaultRelocationConflict { differing })
    }
}

/// One end of a move.
struct End {
    relative: String,
    path: PathBuf,
}

impl End {
    fn named(&self, key: &str) -> String {
        if key.is_empty() {
            self.relative.clone()
        } else {
            format!("{} under '{key}'", self.relative)
        }
    }
}

/// Both ends of a move, source first.
fn owned(ends: (&Path, &str, &Path, &str)) -> (End, End) {
    let (source_root, source, dest_root, dest) = ends;
    let end = |root: &Path, relative: &str| End {
        relative: relative.to_owned(),
        path: root.join(relative),
    };
    (end(source_root, source), end(dest_root, dest))
}

/// Whether this document holds its values under keys readable without
/// decrypting it.
fn keyed(path: &Path, document: &SecretDocument) -> Result<bool> {
    Ok(
        crate::ciphertext::Format::from_path(path)? == crate::ciphertext::Format::Yaml
            && document.keys.iter().all(|(opaque, _)| !opaque.is_empty()),
    )
}

fn keys_at(
    path: &Path,
) -> Result<std::collections::BTreeMap<String, crate::sops::document::KeyState>> {
    let text = std::fs::read_to_string(path).map_err(|cause| Error::FileUnreadable {
        path: path.display().to_string(),
        cause,
    })?;
    crate::sops::document::keys_of(&text)
}

/// One value at one end of a move.
fn value_at(workspace: &Workspace, end: &End, key: &str) -> Result<Secret> {
    let unreadable = || Error::VaultRelocationUnreadable {
        file: end.relative.clone(),
        key: key.to_owned(),
    };
    let read = {
        let _quiet = scratch::quiet();
        workspace.sops().decrypt_key(&end.path, key)
    };
    match read {
        Err(error) if crate::offer::is_unopened(&error) => Err(unreadable()),
        Ok(decrypted) if decrypted.status != 0 => Err(unreadable()),
        read => Ok(read?.value),
    }
}

/// The public outputs and definition records present at both ends with other
/// bytes at each.
///
/// An audience record is not among them: it describes the ciphertext beside
/// it, so the destination's stands. Nor is a stamp record, whose two dates
/// [`join_stamps`] joins.
fn differing_leaves(workspace: &Workspace, rollback: bool) -> Result<Vec<String>> {
    let placements = workspace.placements()?;
    let mut differing = Vec::new();
    for leaf in relocation::public_leaves(placements)
        .into_iter()
        .chain(relocation::record_leaves(placements))
    {
        let Some((source, dest)) = leaf_move(workspace, rollback, &leaf).map(owned) else {
            continue;
        };
        if dest.path.exists() && bytes_at(&source.path)? != bytes_at(&dest.path)? {
            differing.push(format!("{} and {}", source.relative, dest.relative));
        }
    }
    Ok(differing)
}

fn bytes_at(path: &Path) -> Result<Vec<u8>> {
    std::fs::read(path).map_err(|cause| Error::FileUnreadable {
        path: path.display().to_string(),
        cause,
    })
}

/// Where both ends hold a stamp record, write the earlier creation and the
/// later update of the two at the destination.
fn join_stamps(workspace: &Workspace, rollback: bool, leaf: &PlainLeaf) -> Result<()> {
    let Some((source, dest)) = leaf_move(workspace, rollback, leaf).map(owned) else {
        return Ok(());
    };
    if !dest.path.exists() {
        return Ok(());
    }
    let read = |end: &End| {
        let bytes = bytes_at(&end.path)?;
        std::str::from_utf8(&bytes)
            .ok()
            .and_then(crate::stamps::parse)
            .ok_or_else(|| Error::StampRecordUnparsable {
                path: end.relative.clone(),
            })
    };
    let (here, there) = (read(&source)?, read(&dest)?);
    let joined = crate::stamps::line(crate::stamps::Stamps {
        created: here.created.min(there.created),
        updated: here.updated.max(there.updated),
    });
    let candidate = set::candidate_path(&dest.path);
    scratch::register_file(&candidate);
    std::fs::write(&candidate, joined)
        .and_then(|()| std::fs::rename(&candidate, &dest.path))
        .map_err(|cause| Error::FileUnwritable {
            path: dest.path.display().to_string(),
            cause,
        })
}

/// The same shape [`document_move`] returns, for one plaintext leaf.
fn leaf_move<'a>(
    workspace: &'a Workspace,
    rollback: bool,
    leaf: &'a PlainLeaf,
) -> Option<(&'a Path, &'a str, &'a Path, &'a str)> {
    named_move(workspace, rollback, &leaf.opaque, &leaf.logical)
}

/// Resolve one opaque/readable pair to the roots and relative paths a move
/// between them would touch, or `None` when the source is absent.
fn named_move<'a>(
    workspace: &'a Workspace,
    rollback: bool,
    opaque: &'a str,
    logical: &'a str,
) -> Option<(&'a Path, &'a str, &'a Path, &'a str)> {
    let readable = workspace
        .signed
        .as_ref()
        .map_or_else(|| workspace.root(), crate::signing::Session::readable_root);
    let (source_root, source_relative, dest_root, dest_relative) = if rollback {
        (workspace.document_root(), opaque, readable, logical)
    } else {
        (readable, logical, workspace.document_root(), opaque)
    };
    if !source_root.join(source_relative).exists() {
        return None;
    }
    Some((source_root, source_relative, dest_root, dest_relative))
}

/// Relocate each of these documents in turn, returning the status to exit with
/// when a signal arrived.
fn carry(
    workspace: &Workspace,
    progress: &dyn Progress,
    rollback: bool,
    documents: &[SecretDocument],
    config: Option<&Path>,
) -> Result<Option<i32>> {
    for document in documents {
        if let Some(status) = relocate_document(workspace, rollback, document, config)? {
            return Ok(Some(status));
        }
        note(
            progress,
            &format!(
                "relocated {} <-> {} ({} key{})",
                document.logical_file,
                document.opaque_file,
                document.keys.len(),
                if document.keys.len() == 1 { "" } else { "s" }
            ),
        );
    }
    Ok(None)
}

/// Relocate one ciphertext document: write each of its keys into a candidate
/// beside the destination, a copy of it where there is one, rename the
/// candidate into place, then remove the source.
///
/// A document with no key to carry only has its source removed. Returns the
/// status to exit with when a signal arrived, and `None` otherwise.
fn relocate_document(
    workspace: &Workspace,
    rollback: bool,
    document: &SecretDocument,
    config: Option<&Path>,
) -> Result<Option<i32>> {
    let Some((source, dest)) = document_move(workspace, rollback, document).map(owned) else {
        return Ok(None);
    };
    if let Some((opaque, logical)) = document.keys.first() {
        ensure_parent(&dest.path)?;
        let candidate = set::candidate_path(&dest.path);
        scratch::register_file(&candidate);
        let first = if rollback { logical } else { opaque };
        // A candidate created here is under a data key drawn here; a copy is
        // under one everybody the destination ever named may hold.
        let mut data_key = set::DataKey::of(&dest.path);
        if dest.path.exists() {
            std::fs::copy(&dest.path, &candidate).map_err(|cause| Error::FileUnwritable {
                path: candidate.display().to_string(),
                cause,
            })?;
        } else if keyed(&dest.path, document)? {
            let _quiet = scratch::quiet();
            workspace.sops().create_empty_document(
                if rollback {
                    workspace.root()
                } else {
                    workspace.document_root()
                },
                &dest.relative,
                first,
                &candidate,
                config,
            )?;
        }
        if let Some(status) = scratch::interrupted() {
            return Ok(Some(status));
        }

        for (opaque, logical) in &document.keys {
            let (from, to) = if rollback {
                (opaque, logical)
            } else {
                (logical, opaque)
            };
            let value = value_at(workspace, &source, from)?;
            if let Some(status) = scratch::interrupted() {
                return Ok(Some(status));
            }
            {
                let _quiet = scratch::quiet();
                data_key = set::write_candidate(
                    workspace,
                    &document.opaque_file,
                    &candidate,
                    to,
                    &value,
                    data_key,
                )?;
            }
            if let Some(status) = scratch::interrupted() {
                return Ok(Some(status));
            }
        }

        std::fs::rename(&candidate, &dest.path).map_err(|cause| Error::FileUnwritable {
            path: dest.path.display().to_string(),
            cause,
        })?;
        scratch::keep_dirs();
    }
    std::fs::remove_file(&source.path).map_err(|cause| Error::FileUnwritable {
        path: source.path.display().to_string(),
        cause,
    })?;
    Ok(None)
}

/// Relocate one plaintext leaf — a public output or a definition record — by
/// a staged copy, a rename, and removal of the source, or by the removal alone
/// where the destination exists; no sops is involved,
/// since both are already plaintext.
///
/// Returns whether anything moved, so [`relocate`] can tell whether to print
/// [`RELOCATION_NOTE`].
fn relocate_leaf(workspace: &Workspace, rollback: bool, leaf: &PlainLeaf) -> Result<bool> {
    let Some((source_root, source_relative, dest_root, dest_relative)) =
        leaf_move(workspace, rollback, leaf)
    else {
        return Ok(false);
    };
    let source_absolute = source_root.join(source_relative);
    let dest_absolute = dest_root.join(dest_relative);

    // The plan refused a pair that differs, and what else is at both ends says
    // the same or describes the destination.
    if dest_absolute.exists() {
        std::fs::remove_file(&source_absolute).map_err(|cause| Error::FileUnwritable {
            path: source_absolute.display().to_string(),
            cause,
        })?;
        return Ok(true);
    }
    ensure_parent(&dest_absolute)?;
    let candidate = set::candidate_path(&dest_absolute);
    scratch::register_file(&candidate);
    std::fs::copy(&source_absolute, &candidate).map_err(|cause| Error::FileUnwritable {
        path: candidate.display().to_string(),
        cause,
    })?;
    std::fs::rename(&candidate, &dest_absolute).map_err(|cause| Error::FileUnwritable {
        path: dest_absolute.display().to_string(),
        cause,
    })?;
    scratch::keep_dirs();
    std::fs::remove_file(&source_absolute).map_err(|cause| Error::FileUnwritable {
        path: source_absolute.display().to_string(),
        cause,
    })?;
    Ok(true)
}

/// Create `path`'s parent directory, registered for removal while still
/// empty, when it does not already exist.
fn ensure_parent(path: &Path) -> Result<()> {
    let Some(directory) = path.parent() else {
        return Ok(());
    };
    if directory.is_dir() {
        return Ok(());
    }
    scratch::register_dir(directory);
    std::fs::create_dir_all(directory).map_err(|cause| Error::FileUnwritable {
        path: directory.display().to_string(),
        cause,
    })
}

/// Append `.gitignore` coverage for the vault's scratch creation rules file
/// when it is missing — the migration's write half; the check-finding half is
/// `Finding::VaultGitignoreMissing`.
///
/// Returns whether it changed the file, which is not when the vault's
/// `.gitignore` already covers it.
fn ensure_vault_gitignore(workspace: &Workspace) -> Result<bool> {
    if workspace.vault_gitignore_covers_rules()? {
        return Ok(false);
    }
    let path = workspace.vault_absolute(".gitignore")?;
    let mut text = workspace
        .read_vault_relative(".gitignore")?
        .unwrap_or_default();
    if !text.is_empty() && !text.ends_with('\n') {
        text.push('\n');
    }
    text.push('/');
    text.push_str(crate::workspace::VAULT_RULES_FILE);
    text.push('\n');
    std::fs::write(&path, text).map_err(|cause| Error::FileUnwritable {
        path: path.display().to_string(),
        cause,
    })?;
    Ok(true)
}

/// What the environment asks for, or [`DEFAULT_CONCURRENCY`].
///
/// A value that is not a positive number is read as one rather than refused: the
/// setting bounds a fan-out and does not decide anything about custody, and a
/// run that refused to converge over a mistyped environment variable would be a
/// worse outcome than a run that converged serially.
fn concurrency() -> NonZeroUsize {
    std::env::var(CONCURRENCY_VARIABLE)
        .ok()
        .and_then(|value| value.trim().parse::<NonZeroUsize>().ok())
        .unwrap_or_else(|| NonZeroUsize::new(DEFAULT_CONCURRENCY).unwrap_or(NonZeroUsize::MIN))
}

/// The line announcing what is about to happen to one file, or why nothing is.
fn announce(workspace: &Workspace, relative: &str, present: bool) -> String {
    if present {
        format!("==> sops updatekeys {relative}")
    } else {
        let path = workspace.display_document(relative);
        format!("==> {relative} does not exist yet; create it with: sops {path}")
    }
}

/// The recipients a governed sops file names, read from its public metadata.
pub(crate) fn recipients(workspace: &Workspace, relative: &str) -> Result<Vec<String>> {
    let path = workspace.vault_absolute(relative)?;
    let text = std::fs::read_to_string(&path).map_err(|cause| Error::FileUnreadable {
        path: path.display().to_string(),
        cause,
    })?;
    crate::sops::document::recipients_of(&text)
}

/// Whether a file's re-wrap took out a recipient it named before, announcing
/// the new data key that follows when it did.
///
/// `updatekeys` re-wraps the data key it finds, and whoever left can still
/// unwrap that key from an earlier commit with their own identity, so a value
/// written into the file under it later, by safix or by hand, would be theirs
/// to read. Replacing it here, in the same diff as the re-wrap, is what keeps a
/// later value from them. It unreads nothing they have already read.
fn narrowed(
    workspace: &Workspace,
    progress: &dyn Progress,
    relative: &str,
    before: &[String],
) -> Result<bool> {
    let after = recipients(workspace, relative)?;
    let left = before.iter().filter(|key| !after.contains(key)).count();
    if left == 0 {
        return Ok(false);
    }
    log(
        progress,
        &format!(
            "==> sops rotate {relative}: {left} recipient(s) left it, so every value in it is re-encrypted under a new data key"
        ),
    );
    Ok(true)
}

/// Whether a sops run's status means another identity kind may still open the
/// file: it ended because none of the identities it was offered did, and a
/// later one of the `count` attempts offers others.
fn try_next_kind(code: Option<i32>, index: usize, count: usize) -> bool {
    code == Some(SOPS_NO_IDENTITY_OPENS) && index.saturating_add(1) < count
}

/// Say what every attempt offered, and where it was looked for, when none of
/// them opened `relative`.
fn none_opened(progress: &dyn Progress, relative: &str, code: i32, offered: Offered<'_>) {
    if code == SOPS_NO_IDENTITY_OPENS {
        log(
            progress,
            &format!("safix: {}{}", offered.sentence(relative), offered.detail()),
        );
    }
}

/// Run one sops operation on `relative` once per identity kind, in the run's
/// order, until a run ends other than with the status that means no offered
/// identity opened the file, and return that run's status.
///
/// The run holds the operator's own three streams, which an interactive
/// confirmation and a hardware key's touch prompt need, so a run that a later
/// kind supersedes has already shown its refusal; a line after it says the
/// next kind is offered.
fn each_kind_until_one_opens(
    workspace: &Workspace,
    progress: &dyn Progress,
    relative: &str,
    offered: Offered<'_>,
    command: impl Fn(&Attempt) -> Result<std::process::Command>,
) -> Result<i32> {
    let mut code = SOPS_NO_IDENTITY_OPENS;
    for (index, attempt) in offered.attempts.iter().enumerate() {
        let status = command(attempt)?
            .stdin(Stdio::inherit())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit())
            .status()
            .map_err(|cause| workspace.sops().unavailable(cause))?;
        code = status.code().unwrap_or(1);
        if !try_next_kind(Some(code), index, offered.attempts.len()) {
            break;
        }
        if let Some(tried) = crate::offer::describe(std::slice::from_ref(attempt)) {
            log(
                progress,
                &format!("safix: {tried} did not open {relative}; offering the next kind"),
            );
        }
    }
    none_opened(progress, relative, code, offered);
    Ok(code)
}

/// One file at a time, with sops holding the operator's terminal.
fn rewrap_one_at_a_time(
    workspace: &Workspace,
    progress: &dyn Progress,
    managed: &[String],
    assume_yes: bool,
    config: Option<&Path>,
) -> Result<i32> {
    let identities = crate::ciphertext::Identities::from_environment()?;
    let attempts = crate::offer::attempts(&identities, true)?;
    let offered = Offered::to_sops(&identities, &attempts);
    let sops = workspace.sops();
    for relative in managed {
        let present = workspace.vault_exists(relative)?;
        log(progress, &announce(workspace, relative, present));
        if !present {
            continue;
        }
        let before = recipients(workspace, relative)?;
        let code = each_kind_until_one_opens(workspace, progress, relative, offered, |attempt| {
            sops.update_keys_command(
                workspace.document_root(),
                relative,
                assume_yes,
                config,
                attempt,
            )
        })?;
        if code != 0 {
            return Ok(code);
        }
        if narrowed(workspace, progress, relative, &before)? {
            let code =
                each_kind_until_one_opens(workspace, progress, relative, offered, |attempt| {
                    sops.rotate_command(workspace.document_root(), relative, config, attempt)
                })?;
            if code != 0 {
                return Ok(code);
            }
        }
    }
    finish(workspace, progress);
    Ok(0)
}

/// Several at a time, bounded, with each file's output replayed in declaration
/// order.
///
/// The re-wraps are started in declaration order and awaited in declaration
/// order, and nothing is written until the file whose turn it is has finished.
/// That is what makes the output a function of the declarations rather than of
/// which re-wrap the scheduler happened to finish first. Each file's runs offer
/// one identity kind at a time, in the run's order, and only the run that
/// decided the file is replayed.
fn rewrap_together(
    workspace: &Workspace,
    progress: &dyn Progress,
    managed: &[String],
    permits: NonZeroUsize,
    config: Option<&Path>,
) -> Result<i32> {
    let sops = workspace.sops();
    let identities = crate::ciphertext::Identities::from_environment()?;
    let attempts = crate::offer::attempts(&identities, true)?;
    let offered = Offered::to_sops(&identities, &attempts);
    let mut present = Vec::new();
    let mut before = BTreeMap::new();
    for relative in managed {
        if workspace.vault_exists(relative)? {
            before.insert(relative.clone(), recipients(workspace, relative)?);
            present.push(relative.clone());
        }
    }

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(permits.get())
        .enable_all()
        .build()
        .map_err(|cause| sops.unavailable(cause))?;

    let produced = runtime.block_on(async {
        let semaphore = Arc::new(Semaphore::new(permits.get()));
        let mut running = Vec::with_capacity(present.len());
        for relative in present {
            let permit = Arc::clone(&semaphore);
            let mut commands = Vec::with_capacity(attempts.len());
            for attempt in &attempts {
                let mut command = tokio::process::Command::from(sops.update_keys_command(
                    workspace.document_root(),
                    &relative,
                    true,
                    config,
                    attempt,
                )?);
                command
                    .stdin(Stdio::null())
                    .stdout(Stdio::piped())
                    .stderr(Stdio::piped())
                    .kill_on_drop(true);
                commands.push(command);
            }
            running.push(tokio::spawn(async move {
                let held = permit.acquire_owned().await;
                let count = commands.len();
                let mut outcome = None;
                for (index, mut command) in commands.into_iter().enumerate() {
                    let output = command.output().await;
                    let next = output
                        .as_ref()
                        .is_ok_and(|output| try_next_kind(output.status.code(), index, count));
                    outcome = Some(output);
                    if !next {
                        break;
                    }
                }
                drop(held);
                (relative, outcome)
            }));
        }

        let mut outcomes = Vec::with_capacity(running.len());
        for handle in running {
            outcomes.push(handle.await);
        }
        Ok::<_, Error>(outcomes)
    })?;

    let mut by_file: BTreeMap<String, std::process::Output> = BTreeMap::new();
    for outcome in produced {
        let (relative, output) = outcome.map_err(|cause| Error::RewrapUnschedulable {
            cause: cause.to_string(),
        })?;
        let output = output.ok_or_else(|| Error::RewrapUnschedulable {
            cause: format!("no sops run was started for {relative}"),
        })?;
        by_file.insert(relative, output.map_err(|cause| sops.unavailable(cause))?);
    }

    for relative in managed {
        log(
            progress,
            &announce(workspace, relative, by_file.contains_key(relative)),
        );
        let Some(output) = by_file.get(relative) else {
            continue;
        };
        progress.write_output(&output.stdout);
        progress.write(&String::from_utf8_lossy(&output.stderr));
        let code = output.status.code().unwrap_or(1);
        if code != 0 {
            none_opened(progress, relative, code, offered);
            return Ok(code);
        }
        // One at a time and after the file's own re-wrap is replayed, so the
        // output stays a function of the declarations; a narrowing is rare
        // enough that this costs nothing a fan-out would win back.
        let rotate = match before.get(relative) {
            Some(before) => narrowed(workspace, progress, relative, before)?,
            None => false,
        };
        if rotate {
            let code = rotate_replaying(workspace, progress, relative, config, offered)?;
            if code != 0 {
                return Ok(code);
            }
        }
    }

    finish(workspace, progress);
    Ok(0)
}

/// Replace a narrowed file's data key with its output captured, offering one
/// identity kind at a time, and replay the run that decided it.
fn rotate_replaying(
    workspace: &Workspace,
    progress: &dyn Progress,
    relative: &str,
    config: Option<&Path>,
    offered: Offered<'_>,
) -> Result<i32> {
    let sops = workspace.sops();
    let mut code = SOPS_NO_IDENTITY_OPENS;
    for (index, attempt) in offered.attempts.iter().enumerate() {
        let output = sops
            .rotate_command(workspace.document_root(), relative, config, attempt)?
            .stdin(Stdio::null())
            .output()
            .map_err(|cause| sops.unavailable(cause))?;
        code = output.status.code().unwrap_or(1);
        if try_next_kind(Some(code), index, offered.attempts.len()) {
            continue;
        }
        progress.write_output(&output.stdout);
        progress.write(&String::from_utf8_lossy(&output.stderr));
        break;
    }
    if code != 0 {
        none_opened(progress, relative, code, offered);
    }
    Ok(code)
}

fn finish(workspace: &Workspace, progress: &dyn Progress) {
    if workspace.signed.is_some() {
        return;
    }
    log(
        progress,
        "safix: review the diff before committing it: git diff",
    );
}
