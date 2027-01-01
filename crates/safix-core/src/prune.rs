//! `safix prune`: remove the generated files no declaration names.
//!
//! `check` reports each as [`crate::check::Finding::GeneratedOrphan`]; this is
//! the one verb that removes them. It is explicit and confirmed because no
//! other verb deletes: `generate` never removes an output, `fix` neither
//! re-wraps nor removes a file nothing governs, and `sync` deletes nothing on
//! either side. What it removes is narrow by construction — files under the
//! public-output root and the generator-records root that no placement names
//! — so a ciphertext document is never among them; a stranded ciphertext stays
//! `check`'s report and the operator's `git rm`, because what it holds may
//! still be the only copy of a value.

use crate::generate::Interaction;
use crate::progress::{Progress, log, note};
use crate::workspace::Workspace;
use crate::{Error, Result};

/// List every orphaned generated file, ask once, remove them all, and commit
/// the removal as one commit. Returns how many files were removed.
///
/// The files that git tracks are committed; one git does not track is removed
/// from the working tree and named as such, because there is nothing to
/// commit for it.
///
/// # Errors
///
/// [`Error::PruneDeclined`] when the confirmation is declined, including an
/// end of input where no terminal answers it,
/// [`Error::FileUnwritable`] when a file cannot be removed, and whatever git
/// refuses.
pub fn run(
    workspace: &Workspace,
    progress: &dyn Progress,
    interaction: &mut dyn Interaction,
    assume_yes: bool,
) -> Result<usize> {
    crate::service_rotation::refuse_interrupted(&crate::merge::Repo::vault(workspace))?;
    let mut orphans = crate::check::orphaned_files(workspace)?;
    let mut separate = Vec::new();
    if let Some(session) = &workspace.signed {
        orphans.extend_from_slice(&session.orphans);
        let stale = crate::signing::plans::ancestors::obsolete(workspace.vault_root(), &orphans)?;
        orphans.extend(stale);
        if workspace.vault_root() != workspace.root() {
            separate = crate::signing::plans::ancestors::obsolete(workspace.root(), &[])?;
        }
        if !orphans.is_empty() || !separate.is_empty() {
            session.author(workspace)?;
        }
    }
    if orphans.iter().any(|file| file.ends_with(".safix-rotation")) {
        return Err(crate::service_rotation::fail(
            "Restore generate.service and finish or abandon its rotation before pruning the record.",
        ));
    }
    if orphans.is_empty() && separate.is_empty() {
        log(
            progress,
            "safix: no generated file is left without a declaration.",
        );
        return Ok(0);
    }

    let count = orphans.len().saturating_add(separate.len());
    let mut listing = if separate.is_empty() {
        format!(
            "\nsafix: {count} generated file(s) no declaration names, which this removes in one commit:\n\n"
        )
    } else {
        format!(
            "\nsafix: {count} unused generated files. In the declaration repository:\n\n    {}\n\nIn the vault:\n",
            separate.join("\n    ")
        )
    };
    for file in &orphans {
        listing.push_str("    ");
        listing.push_str(file);
        listing.push('\n');
    }
    listing.push_str(
        "\nEach is a public output, a record or a statement, and none holds a secret.\n\
        A ciphertext document is never among them.\n\n",
    );
    progress.write(&listing);

    if assume_yes {
        log(
            progress,
            &format!("safix: --yes given; removing all {count}."),
        );
    } else if !interaction.confirm(&format!("  remove all {count}? [y/N] "))? {
        return Err(Error::PruneDeclined);
    }

    remove(workspace, progress, workspace.vault_root(), &orphans)?;
    if !separate.is_empty() {
        remove(workspace, progress, workspace.root(), &separate)?;
    }
    Ok(count)
}

fn remove(
    workspace: &Workspace,
    progress: &dyn Progress,
    root: &std::path::Path,
    orphans: &[String],
) -> Result<()> {
    let git = workspace.git();
    let mut tracked = Vec::new();
    for file in orphans {
        let absolute = crate::workspace::beneath(root, file, root == workspace.vault_root())?;
        if git.committed_text(root, file).is_some() {
            tracked.push(file.clone());
        } else {
            note(
                progress,
                &format!("{file} is not tracked by git; removed, nothing to commit for it."),
            );
        }
        std::fs::remove_file(&absolute).map_err(|cause| Error::FileUnwritable {
            path: file.clone(),
            cause,
        })?;
    }
    if !tracked.is_empty() {
        let identity = git.author_identity(workspace.root())?;
        let message = format!(
            "chore(safix): prune {} generated file(s) no declaration names",
            tracked.len()
        );
        if root != workspace.vault_root() {
            return crate::git::commit_written_files(
                git,
                root,
                progress,
                &message,
                &tracked,
                Some(&identity),
            );
        }
        workspace.commit_vault_files(
            progress,
            if workspace.resolved_without_nix() {
                workspace.vault_message(&message)
            } else {
                &message
            },
            &tracked,
            &identity,
        )?;
        if workspace.resolved_without_nix() {
            workspace.record_vault_commit(progress)?;
        }
    }
    Ok(())
}
