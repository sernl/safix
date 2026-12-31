//! The repositories the provider endpoint may serve.
//!
//! A manifest secretspec reads names its own directory, and anybody can write
//! a `secretspec.toml` naming `safix://`. The endpoint therefore serves only a
//! repository whose root the user listed, in a file the repository cannot
//! write: `$XDG_CONFIG_HOME/safix/provider-roots`, else
//! `$HOME/.config/safix/provider-roots`, one canonical absolute root per line,
//! compared exactly.

use std::ffi::OsStr;
use std::io::Write;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use crate::{Error, Result};

/// Where the list is looked for, when a configuration directory is known.
#[must_use]
pub fn location() -> Option<PathBuf> {
    std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .or_else(|| home().map(|home| home.join(".config")))
        .map(|root| root.join("safix").join("provider-roots"))
}

fn home() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .filter(|home| home.is_absolute())
}

fn unsafe_file(path: &Path, problem: String) -> Error {
    Error::ProviderRootsUnsafe {
        path: path.display().to_string(),
        problem,
    }
}

/// Refuse a list someone other than the user could have written: the file
/// must be a regular file, not a symlink, owned by the effective user and not
/// group- or world-writable, and every directory above it up to the home
/// directory owned by the user or root and not group- or world-writable,
/// except a root-owned sticky directory such as `/tmp`, where nobody else can
/// replace an entry they do not own.
fn trusted(location: &Path, metadata: &std::fs::Metadata) -> Result<()> {
    let uid = rustix::process::geteuid().as_raw();
    if !metadata.file_type().is_file() {
        return Err(unsafe_file(location, "it is not a regular file".to_owned()));
    }
    if metadata.uid() != uid {
        return Err(unsafe_file(
            location,
            format!("it is owned by uid {}, not by you", metadata.uid()),
        ));
    }
    if metadata.mode() & 0o022 != 0 {
        return Err(unsafe_file(
            location,
            format!(
                "its mode is {:04o}, which lets someone else rewrite it",
                metadata.mode() & 0o7777
            ),
        ));
    }
    let home = home();
    for ancestor in location.ancestors().skip(1) {
        if ancestor.as_os_str().is_empty() || ancestor == Path::new("/") {
            break;
        }
        let metadata = std::fs::symlink_metadata(ancestor)
            .map_err(|cause| unsafe_file(ancestor, format!("it cannot be inspected: {cause}")))?;
        if !metadata.file_type().is_dir() {
            return Err(unsafe_file(ancestor, "it is not a directory".to_owned()));
        }
        if metadata.uid() != uid && metadata.uid() != 0 {
            return Err(unsafe_file(
                ancestor,
                format!(
                    "it is owned by uid {}, neither you nor root",
                    metadata.uid()
                ),
            ));
        }
        let sticky_root = metadata.uid() == 0 && metadata.mode() & 0o1000 != 0;
        if metadata.mode() & 0o022 != 0 && !sticky_root {
            return Err(unsafe_file(
                ancestor,
                format!(
                    "its mode is {:04o}, which lets someone else replace what is in it",
                    metadata.mode() & 0o7777
                ),
            ));
        }
        if home.as_deref() == Some(ancestor) {
            break;
        }
    }
    Ok(())
}

/// The roots listed at `location`; none when the file does not exist.
///
/// # Errors
///
/// [`Error::ProviderRootsUnsafe`] for a file that fails the ownership and
/// permission rule or cannot be read.
pub fn load_from(location: &Path) -> Result<Vec<PathBuf>> {
    let metadata = match std::fs::symlink_metadata(location) {
        Ok(metadata) => metadata,
        Err(cause) if cause.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(cause) => {
            return Err(unsafe_file(
                location,
                format!("it cannot be inspected: {cause}"),
            ));
        }
    };
    trusted(location, &metadata)?;
    let bytes = std::fs::read(location)
        .map_err(|cause| unsafe_file(location, format!("it cannot be read: {cause}")))?;
    Ok(bytes
        .split(|byte| *byte == b'\n')
        .filter(|line| line.first() == Some(&b'/'))
        .map(|line| PathBuf::from(OsStr::from_bytes(line)))
        .collect())
}

/// Whether `root`, a canonical repository root, is on the user's list.
///
/// # Errors
///
/// [`Error::ProviderRootsUnsafe`] as [`load_from`] refuses; no configuration
/// directory at all lists nothing.
pub fn allowed(root: &Path) -> Result<bool> {
    let Some(location) = location() else {
        return Ok(false);
    };
    Ok(allows(&load_from(&location)?, root))
}

/// Whether `roots` lists `root` itself: not a directory above it, not one
/// below it, not one sharing its prefix.
#[must_use]
pub fn allows(roots: &[PathBuf], root: &Path) -> bool {
    roots.iter().any(|listed| listed == root)
}

/// The canonical form of a directory to list.
fn canonical(directory: &Path) -> Result<PathBuf> {
    let root = std::fs::canonicalize(directory).map_err(|cause| Error::ProviderRootsUnsafe {
        path: directory.display().to_string(),
        problem: format!("it cannot be resolved: {cause}"),
    })?;
    if !root.is_dir() || root.as_os_str().as_bytes().contains(&b'\n') {
        return Err(Error::ProviderRootsUnsafe {
            path: directory.display().to_string(),
            problem: "it is not a directory a line of the list can name".to_owned(),
        });
    }
    Ok(root)
}

/// Rewrite the list at `location` to `roots`, atomically: a fresh file beside
/// it, synced, then renamed over it.
fn store(location: &Path, roots: &[PathBuf]) -> Result<()> {
    let failed =
        |cause: std::io::Error| unsafe_file(location, format!("it cannot be written: {cause}"));
    let parent = location
        .parent()
        .ok_or_else(|| unsafe_file(location, "it has no directory".to_owned()))?;
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(parent)
        .map_err(failed)?;
    let staged = parent.join(format!(".provider-roots.{}", std::process::id()));
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&staged)
        .map_err(failed)?;
    let written = roots
        .iter()
        .try_for_each(|root| {
            file.write_all(root.as_os_str().as_bytes())
                .and_then(|()| file.write_all(b"\n"))
        })
        .and_then(|()| file.sync_all())
        .and_then(|()| std::fs::rename(&staged, location));
    if let Err(cause) = written {
        let _ = std::fs::remove_file(&staged);
        return Err(failed(cause));
    }
    Ok(())
}

/// Add `directory`'s canonical form to the list at `location`; the root
/// listed, and whether the list changed.
///
/// # Errors
///
/// [`Error::ProviderRootsUnsafe`] for a directory that cannot be resolved or a
/// list that is unsafe or cannot be written.
pub fn allow_at(location: &Path, directory: &Path) -> Result<(PathBuf, bool)> {
    let root = canonical(directory)?;
    let mut roots = load_from(location)?;
    if roots.contains(&root) {
        return Ok((root, false));
    }
    roots.push(root.clone());
    store(location, &roots)?;
    Ok((root, true))
}

/// Remove `directory`'s canonical form, or the path as given when it no longer
/// resolves, from the list at `location`; the root, and whether the list
/// changed.
///
/// # Errors
///
/// [`Error::ProviderRootsUnsafe`] for a list that is unsafe or cannot be
/// written.
pub fn revoke_at(location: &Path, directory: &Path) -> Result<(PathBuf, bool)> {
    let root = canonical(directory).unwrap_or_else(|_| directory.to_path_buf());
    let mut roots = load_from(location)?;
    let before = roots.len();
    roots.retain(|listed| *listed != root);
    if roots.len() == before {
        return Ok((root, false));
    }
    store(location, &roots)?;
    Ok((root, true))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn scratch(name: &str) -> PathBuf {
        let directory = std::env::temp_dir().join(format!(
            "safix-provider-roots-{name}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&directory);
        std::fs::DirBuilder::new()
            .mode(0o700)
            .recursive(true)
            .create(&directory)
            .unwrap();
        std::fs::canonicalize(directory).unwrap()
    }

    // Drill: comparing by path prefix in `allows` (`root.starts_with(listed)`)
    // lets the directory inside the listed root through and turns this red.
    #[test]
    fn allowing_is_exact() {
        let directory = scratch("exact");
        let list = directory.join("provider-roots");
        let repository = directory.join("repo");
        let sibling = directory.join("repo-other");
        let inner = repository.join("inner");
        std::fs::create_dir_all(&inner).unwrap();
        std::fs::create_dir_all(&sibling).unwrap();
        let (root, changed) = allow_at(&list, &repository).unwrap();
        assert!(changed);
        let listed = load_from(&list).unwrap();
        assert_eq!(listed, vec![root.clone()]);
        let sibling = std::fs::canonicalize(&sibling).unwrap();
        let inner = std::fs::canonicalize(&inner).unwrap();
        assert!(allows(&listed, &root));
        assert!(!allows(&listed, &sibling));
        assert!(!allows(&listed, &inner));
        assert!(!allows(&listed, root.parent().unwrap()));
        assert!(!allow_at(&list, &repository).unwrap().1);
        assert!(revoke_at(&list, &repository).unwrap().1);
        assert_eq!(load_from(&list).unwrap(), Vec::<PathBuf>::new());
        std::fs::remove_dir_all(&directory).unwrap();
    }

    // Drill: dropping the `0o022` test on the file lets a group-writable list
    // load and turns this red.
    #[test]
    fn a_group_writable_file_is_unsafe() {
        let directory = scratch("group");
        let list = directory.join("provider-roots");
        std::fs::write(&list, "/somewhere\n").unwrap();
        std::fs::set_permissions(&list, std::fs::Permissions::from_mode(0o620)).unwrap();
        let refused = load_from(&list).unwrap_err();
        assert!(matches!(refused, Error::ProviderRootsUnsafe { .. }));
        std::fs::remove_dir_all(&directory).unwrap();
    }

    #[test]
    fn a_symlinked_list_is_unsafe() {
        let directory = scratch("symlink");
        let target = directory.join("target");
        std::fs::write(&target, "/somewhere\n").unwrap();
        let list = directory.join("provider-roots");
        std::os::unix::fs::symlink(&target, &list).unwrap();
        assert!(load_from(&list).is_err());
        std::fs::remove_dir_all(&directory).unwrap();
    }

    #[test]
    fn a_missing_list_allows_nothing() {
        let directory = scratch("missing");
        assert_eq!(
            load_from(&directory.join("provider-roots")).unwrap(),
            Vec::<PathBuf>::new()
        );
        std::fs::remove_dir_all(&directory).unwrap();
    }
}
