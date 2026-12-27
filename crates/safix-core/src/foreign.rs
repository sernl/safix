//! Encrypted files safix does not govern, as the sync targets that converge
//! with one reach them.
//!
//! Such a file belongs to another project or another tool: its recipients, its
//! layout and every value but the mapped ones are somebody else's. What the
//! targets share is here: naming the file, refusing one safix governs, and
//! replacing it only by a verified candidate.
//!
//! A write never touches the file in place. The candidate is ciphertext in the
//! file's own directory, readable by its owner alone; it is renamed over the
//! file only once the caller has read it back, and only while the file still
//! holds the bytes the candidate was made from. An interrupted or refused run
//! leaves the file as it was. safix commits nothing for such a file: where it
//! sits in a repository, the change is the operator's to review and commit.

use std::fs::OpenOptions;
use std::io::Write as _;
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};

use crate::error::{Error, Result};
use crate::scratch;
use crate::workspace::{Workspace, storage_paths};

/// The file a declaration names, as an absolute path: `~/` under `HOME`, a
/// relative path under the repository root, and a link followed to the file it
/// names, so a write replaces that file rather than the link.
pub(crate) fn locate(workspace: &Workspace, declared: &str) -> PathBuf {
    let named = match declared.strip_prefix("~/") {
        Some(rest) => std::env::var_os("HOME")
            .filter(|home| !home.is_empty())
            .map_or_else(
                || PathBuf::from(declared),
                |home| PathBuf::from(home).join(rest),
            ),
        None => workspace.root().join(declared),
    };
    canonical(&named)
}

/// The path with links resolved as far as it exists.
pub(crate) fn canonical(path: &Path) -> PathBuf {
    if let Ok(resolved) = std::fs::canonicalize(path) {
        return resolved;
    }
    match (path.parent(), path.file_name()) {
        (Some(parent), Some(name)) if !parent.as_os_str().is_empty() => {
            canonical(parent).join(name)
        }
        _ => path.to_path_buf(),
    }
}

/// Refuse a file safix itself governs.
///
/// Its entries have a write path of their own, which commits, records and
/// checks the declared audience; a mapping writing the same file around that
/// path would leave a file whose records no longer describe it.
///
/// # Errors
///
/// [`Error::StoreUnusable`] for a file inside a storage root, a governed file,
/// or anything inside a declared vault, and whatever evaluating the
/// declarations refuses with.
pub(crate) fn refuse_governed(
    workspace: &Workspace,
    target: &'static str,
    declared: &str,
    path: &Path,
) -> Result<()> {
    let in_vault = workspace.vault_root() != workspace.root();
    let governed = storage_paths(
        in_vault,
        workspace.governed_files()?,
        workspace.placements()?,
    )
    .into_iter()
    .any(|(relative, vault)| {
        let base = if vault {
            workspace.vault_root()
        } else {
            workspace.root()
        };
        path.starts_with(canonical(&base.join(relative)))
    });
    if governed || (in_vault && path.starts_with(canonical(workspace.vault_root()))) {
        return Err(Error::StoreUnusable {
            target,
            place: declared.to_owned(),
            reason: String::from("safix governs this file itself"),
            remedy: String::from(
                "Declare an entry for the value instead; safix set writes it. This target is \
                 for files other tools own.",
            ),
        });
    }
    Ok(())
}

/// The bytes of a mapped file.
///
/// # Errors
///
/// [`Error::StoreUnusable`] when it is not there, is not a regular file or
/// cannot be read, with `create` saying how the operator makes one.
pub(crate) fn read(
    target: &'static str,
    declared: &str,
    path: &Path,
    create: &str,
) -> Result<Vec<u8>> {
    let unusable = |reason: String, remedy: String| Error::StoreUnusable {
        target,
        place: declared.to_owned(),
        reason,
        remedy,
    };
    match std::fs::metadata(path) {
        Ok(metadata) if metadata.is_file() => std::fs::read(path).map_err(|cause| {
            unusable(
                format!("it cannot be read: {cause}"),
                format!("Make {} readable by your own account.", path.display()),
            )
        }),
        Ok(_) => Err(unusable(
            String::from("it is not a regular file"),
            String::from("Name the encrypted file itself."),
        )),
        Err(cause) if cause.kind() == std::io::ErrorKind::NotFound => Err(unusable(
            format!("there is no file at {}", path.display()),
            create.to_owned(),
        )),
        Err(cause) => Err(unusable(
            format!("it cannot be read: {cause}"),
            format!("Make {} readable by your own account.", path.display()),
        )),
    }
}

/// A replacement for a mapped file, beside it and holding ciphertext, removed
/// again unless it is published.
pub(crate) struct Candidate {
    destination: PathBuf,
    path: PathBuf,
    /// The bytes the file held when this candidate was made from it.
    seen: Vec<u8>,
}

impl Candidate {
    /// A candidate beside `destination`, which held `seen`, holding `bytes`.
    ///
    /// # Errors
    ///
    /// [`Error::FileUnwritable`] when the directory takes no new file.
    pub(crate) fn beside(destination: &Path, seen: Vec<u8>, bytes: &[u8]) -> Result<Self> {
        let name = destination
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_default();
        let path = destination.with_file_name(format!(".{name}.safix-tmp.{}", std::process::id()));
        scratch::register_file(&path);
        let candidate = Self {
            destination: destination.to_path_buf(),
            path,
            seen,
        };
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&candidate.path)
            .and_then(|mut file| file.write_all(bytes))
            .map_err(|cause| candidate.unwritable(cause))?;
        Ok(candidate)
    }

    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    /// Rename the candidate over the file, with the file's own permissions.
    ///
    /// # Errors
    ///
    /// [`Error::StoreWriteRefused`] when the file changed since the candidate
    /// was made from it, and [`Error::FileUnwritable`] when the replacement
    /// does not reach the disk.
    pub(crate) fn publish(self, target: &'static str, address: &str) -> Result<()> {
        let mode = std::fs::metadata(&self.destination)
            .map_err(|cause| self.unwritable(cause))?
            .permissions()
            .mode();
        if std::fs::read(&self.destination).map_err(|cause| self.unwritable(cause))? != self.seen {
            return Err(Error::StoreWriteRefused {
                target,
                address: address.to_owned(),
                reason: String::from("the file changed while safix was preparing the write"),
                remedy: String::from("Run the command again; it reads the file afresh."),
            });
        }
        OpenOptions::new()
            .write(true)
            .open(&self.path)
            .and_then(|file| {
                file.set_permissions(std::fs::Permissions::from_mode(mode))?;
                file.sync_all()
            })
            .and_then(|()| std::fs::rename(&self.path, &self.destination))
            .map_err(|cause| self.unwritable(cause))
    }

    fn unwritable(&self, cause: std::io::Error) -> Error {
        Error::FileUnwritable {
            path: self.destination.display().to_string(),
            cause,
        }
    }
}

impl Drop for Candidate {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}
