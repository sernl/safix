//! Only a gitlink in the declaration commit pins a nested repository.
use super::{Workspace, beneath, verify_vault_repository};
use crate::{Error, Result, git::Git, progress::Progress};
use std::path::{Path, PathBuf};

pub(crate) fn quoted(path: &str) -> String {
    format!("'{}'", path.replace('\'', "'\\''"))
}

pub(crate) fn checkout(git: &Git, root: &Path, relative: &str) -> Result<PathBuf> {
    let path = beneath(root, relative, false)?;
    let metadata = std::fs::symlink_metadata(path.join(".git"));
    if metadata.is_ok_and(|m| m.is_file() || m.is_dir()) {
        verify_vault_repository(git, &path)?;
        match git.head_oid(&path) {
            Ok(_) => return Ok(path),
            Err(Error::GitCommandFailed { .. }) => (),
            Err(error) => return Err(error),
        }
    }

    let target = quoted(relative);
    let remedy = if git.gitlink(root, relative)?.is_some() {
        format!("git submodule update --init -- {target}")
    } else {
        format!("git clone -- <vault-url> {target}")
    };
    Err(Error::VaultUnfetched {
        path: relative.to_owned(),
        remedy,
    })
}

impl Workspace {
    pub(crate) fn portable_vault(&self) -> Option<&str> {
        if self.resolved_without_nix() && self.vault_root != self.root {
            self.vault_root.strip_prefix(&self.root).ok()?.to_str()
        } else {
            None
        }
    }

    pub(crate) fn vault_commit_error(&self, error: Error) -> Error {
        if let Some(path) = self.portable_vault()
            && matches!(error, Error::GitCommandFailed { .. })
        {
            Error::VaultCommitFailed { path: quoted(path) }
        } else {
            error
        }
    }

    pub(crate) fn commit_vault_files(
        &self,
        progress: &dyn Progress,
        message: &str,
        paths: &[String],
        identity: &crate::git::Identity,
    ) -> Result<()> {
        if let Some(session) = &self.signed {
            return session
                .commit(self, progress, message, paths)
                .map_err(|error| self.vault_commit_error(error));
        }
        crate::git::commit_written_files(
            &self.git,
            &self.vault_root,
            progress,
            message,
            paths,
            Some(identity),
        )
        .map_err(|error| self.vault_commit_error(error))
    }

    /// Whether the declaration repository leaves the nested vault version unpinned.
    ///
    /// # Errors
    /// Refuses if git cannot read the declaration commit.
    pub fn unpinned_vault(&self) -> Result<bool> {
        let Some(path) = self.portable_vault() else {
            return Ok(false);
        };
        Ok(self.git.gitlink(&self.root, path)?.is_none())
    }

    pub(crate) fn changed_gitlink(&self) -> Result<Option<String>> {
        let Some(path) = self.portable_vault() else {
            return Ok(None);
        };
        let Some(recorded) = self.git.gitlink(&self.root, path)? else {
            return Ok(None);
        };
        Ok((recorded != self.git.head_oid(&self.vault_root)?).then(|| path.to_owned()))
    }

    pub(crate) fn record_vault_commit(&self, progress: &dyn Progress) -> Result<()> {
        if !self.resolved_without_nix() {
            progress.write(&self.disclose_lock_bump());
            return Ok(());
        }
        let Some(path) = self.portable_vault() else {
            return Ok(());
        };
        let head = self.git.head_oid(&self.vault_root)?;
        let fail = || Error::VaultRecordFailed {
            commit: head.clone(),
            path: quoted(&format!(":(literal){path}")),
        };
        let Some(recorded) = self.git.gitlink(&self.root, path).map_err(|_| fail())? else {
            return Ok(());
        };
        if recorded != head {
            self.git
                .commit_paths(
                    &self.root,
                    "chore(safix): record the vault commit",
                    &[format!(":(literal){path}")],
                    None,
                )
                .map_err(|_| fail())?;
            if self
                .git
                .gitlink(&self.root, path)
                .map_err(|_| fail())?
                .as_ref()
                != Some(&head)
            {
                return Err(fail());
            }
            progress.write("safix: recorded the vault commit in the declaration repository.\n");
        }
        Ok(())
    }
}
