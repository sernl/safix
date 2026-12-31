//! A gitlink names a commit in the vault, not a blob in the outer repository.

use super::repository::Repo;
use super::{Result, fail};
use crate::Workspace;
use crate::workspace::portable_vault::quoted;
use std::process::Stdio;

fn verify_commit(vault: &Repo<'_>, target: &str, revision: &str) -> Result<()> {
    let kind = vault
        .git
        .command(vault.root)
        .env("GIT_NO_LAZY_FETCH", "1")
        .args(["cat-file", "-t", revision])
        .stdin(Stdio::null())
        .output()
        .map_err(|_| fail("Cannot inspect vault commits."))?;
    if !kind.status.success() {
        return Err(fail(format!(
            "Vault commit {revision} is unavailable. Run git -C {target} fetch origin {revision}, then retry safix merge."
        )));
    }
    if kind.stdout != b"commit\n" {
        return Err(fail("The conflicted vault pointer does not name a commit."));
    }
    Ok(())
}

fn pointer(workspace: &Workspace, path: &str) -> Result<Option<(String, String)>> {
    let outer = Repo {
        git: workspace.git(),
        root: workspace.root(),
    };
    let Some(link) = outer.conflicts()?.remove(path) else {
        return Ok(None);
    };
    let (true, Some(ours), Some(theirs)) = (link.gitlink, link.ours, link.theirs) else {
        return Err(fail(format!(
            "Resolve the deletion or type change of {path} in the declaration repository first."
        )));
    };
    Ok(Some((ours, theirs)))
}

pub(crate) fn check_pointer(workspace: &Workspace) -> Result<()> {
    let Some(path) = workspace.portable_vault() else {
        return Ok(());
    };
    let vault = Repo::vault(workspace);
    let active = vault.git.operation_in_progress(vault.root)?;
    let Some((ours, theirs)) = pointer(workspace, path)? else {
        if active.is_some_and(|op| op.state == "MERGE_HEAD") && vault.conflicts()?.is_empty() {
            return Err(fail(format!(
                "Unfinished vault merge. Review the staged changes, then run {}",
                next(workspace, "git merge --continue")?
            )));
        }
        return Ok(());
    };
    let target = quoted(path);
    let advice = if let Some(op) = active {
        if op.state == "MERGE_HEAD"
            && vault.git.head_oid(vault.root)? == ours
            && vault.text(&["rev-parse", "MERGE_HEAD"])? == theirs
            && vault.conflicts()?.is_empty()
        {
            next(workspace, "git merge --continue")?
        } else {
            format!(
                "Inspect git -C {target} status. Run safix merge for unresolved encrypted files."
            )
        }
    } else if vault.git.head_oid(vault.root)? == ours {
        "Run safix merge to merge both vault commits.".into()
    } else if [ours, theirs].iter().all(|rev| {
        vault
            .run(&["merge-base", "--is-ancestor", rev, "HEAD"])
            .is_ok()
    }) {
        format!(
            "Review the merged vault commit, then run {} and finish the outer Git operation.",
            record(path)
        )
    } else {
        format!(
            "Inspect git -C {target} status. The vault must incorporate both commits before you stage the pointer."
        )
    };
    Err(fail(format!("Unmerged vault pointer {path}. {advice}")))
}

pub(super) fn start(
    workspace: &Workspace,
    vault: &Repo<'_>,
) -> Result<(bool, Option<crate::signing::Author>)> {
    let Some(path) = workspace.portable_vault() else {
        return Ok((false, None));
    };
    let Some((ours, theirs)) = pointer(workspace, path)? else {
        return Ok((false, None));
    };
    let target = quoted(path);
    verify_commit(vault, &target, &ours)?;
    verify_commit(vault, &target, &theirs)?;
    crate::service_rotation::refuse_records(&vault.run(&[
        "ls-tree",
        "-rz",
        "--name-only",
        &theirs,
    ])?)?;
    if vault.git.head_oid(vault.root)? != ours {
        return Err(fail(format!(
            "The vault is not at the current side's commit {ours}. Review git -C {target} status before proceeding. If you already merged both vault commits, record the result with {}.",
            record(path)
        )));
    }
    if let Some(active) = vault.git.operation_in_progress(vault.root)? {
        if active.state != "MERGE_HEAD" || vault.text(&["rev-parse", "MERGE_HEAD"])? != theirs {
            return Err(fail(format!(
                "A different Git operation is in progress in {path}. Finish it first."
            )));
        }
        return Ok((true, None));
    }
    if !vault
        .run(&["status", "--porcelain", "--untracked-files=all"])?
        .is_empty()
    {
        return Err(fail(format!(
            "Start with a clean vault. Review git -C {target} status first."
        )));
    }
    // Textual success cannot establish that a combined ciphertext authenticates.
    let author = crate::signing::Merging::preflight_pointer(workspace, vault, &theirs)?;
    let status = vault
        .git
        .command(vault.root)
        .args([
            "-c",
            "merge.default=binary",
            "-c",
            "rerere.enabled=false",
            "merge",
            "--no-commit",
            "--no-ff",
            "--no-edit",
            "--no-autostash",
            "-m",
            "Merge vault revisions",
            &theirs,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map_err(|_| fail("Cannot start the vault merge."))?;
    if !matches!(status.code(), Some(0 | 1))
        || vault
            .git
            .operation_in_progress(vault.root)?
            .is_none_or(|op| op.state != "MERGE_HEAD")
        || vault.text(&["rev-parse", "MERGE_HEAD"])? != theirs
        || vault.git.head_oid(vault.root)? != ours
    {
        return Err(fail(format!(
            "Git could not prepare the vault merge. Inspect git -C {target} status and the vault's Git identity."
        )));
    }
    Ok((true, author))
}

fn record(path: &str) -> String {
    format!("git add -- {}", quoted(&format!(":(literal){path}")))
}

pub(super) fn next(workspace: &Workspace, command: &str) -> Result<String> {
    let Some(path) = workspace.portable_vault() else {
        return Ok(command.to_owned());
    };
    let mut next = command.replacen("git ", &format!("git -C {} ", quoted(path)), 1);
    if !workspace.unpinned_vault()? {
        use std::fmt::Write as _;
        let _ = write!(
            next,
            ". After the vault commit, run {} in the declaration repository and commit the pointer as part of your changes.",
            record(path)
        );
    }
    Ok(next)
}
