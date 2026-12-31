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
    let mut orphans = crate::check::orphaned_files(workspace)?;
    if let Some(session) = &workspace.signed {
        orphans.extend_from_slice(&session.orphans);
        if !orphans.is_empty() {
            session.author(workspace)?;
        }
    }
    if orphans.is_empty() {
        log(
            progress,
            "safix: no generated file is left without a declaration.",
        );
        return Ok(0);
    }

    let count = orphans.len();
    let mut listing = format!(
        "\nsafix: {count} generated file(s) no declaration names, which this removes in one commit:\n\n"
    );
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

    let root = workspace.vault_root();
    let git = workspace.git();
    let mut tracked = Vec::new();
    for file in &orphans {
        let absolute = crate::workspace::beneath(root, file, true)?;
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
        crate::git::commit_written_files(
            git,
            root,
            progress,
            if workspace.resolved_without_nix() {
                workspace.vault_message(&message)
            } else {
                &message
            },
            &tracked,
            Some(&identity),
        )?;
        if workspace.resolved_without_nix() {
            workspace.record_vault_commit(progress)?;
        }
    }
    Ok(count)
}
