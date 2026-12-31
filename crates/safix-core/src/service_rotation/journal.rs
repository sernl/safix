//! Only the digests live outside Git. HEAD holds both credentials while
//! the service might accept either; it is also our rollback image.
use super::fail;
use crate::digest::sha256_hex;
use crate::merge::{Files, Repo};
use crate::progress::{Progress, Silent};
use crate::workspace::beneath;
use crate::{Error, Result, Workspace};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

#[derive(Debug)]
pub(crate) struct Guard {
    _lock: File,
    marker: PathBuf,
    pub(super) finished: Option<String>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Journal {
    branch: String,
    parent: String,
    outer: Option<String>,
    changes: BTreeMap<String, Change>,
    finished: Option<String>,
}

#[derive(Deserialize, Serialize)]
struct Change {
    before: Option<String>,
    after: Option<String>,
}

fn disk(_: io::Error) -> Error {
    fail(
        "Cannot save or sync rotation files. Check space and permissions, then retry in this checkout.",
    )
}
fn conflict() -> Error {
    fail(
        "A rotation path, branch or index has unrelated changes. Preserve your edits and restore the original checkout before retrying.",
    )
}
fn sync(dir: &Path) -> Result<()> {
    File::open(dir).and_then(|f| f.sync_all()).map_err(disk)
}
fn optional(path: &Path) -> Result<Option<Vec<u8>>> {
    match fs::read(path) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(disk(e)),
    }
}

fn install(path: &Path, bytes: Option<&[u8]>, tmp: &Path, root: &Path) -> Result<()> {
    let parent = path.parent().ok_or_else(conflict)?;
    if let Some(bytes) = bytes {
        fs::create_dir_all(parent).map_err(disk)?;
        let mut out = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(tmp)
            .map_err(disk)?;
        out.write_all(bytes)
            .and_then(|()| out.sync_all())
            .and_then(|()| fs::rename(tmp, path))
            .map_err(disk)?;
    } else if path.try_exists().map_err(disk)? {
        fs::remove_file(path).map_err(disk)?;
    }
    for dir in parent.ancestors() {
        if !dir.starts_with(root) {
            break;
        }
        if dir.is_dir() {
            sync(dir)?;
        }
    }
    Ok(())
}

fn committed(repo: &Repo<'_>, path: &str) -> Result<Option<Vec<u8>>> {
    let entry = repo.run(&["ls-tree", "-z", "HEAD", "--", path])?;
    if entry.is_empty() {
        return Ok(None);
    }
    if !entry.starts_with(b"100644 blob ") {
        return Err(conflict());
    }
    repo.run(&["cat-file", "blob", &format!("HEAD:{path}")])
        .map(Some)
}

fn digest(value: Option<&[u8]>) -> Option<String> {
    value.map(sha256_hex)
}

pub(super) fn require_committed(ws: &Workspace, path: &str) -> Result<()> {
    let repo = Repo::vault(ws);
    let bytes = committed(&repo, path)?;
    if bytes != optional(&ws.vault_absolute(path)?)? || bytes != repo.staged(path)? {
        return Err(conflict());
    }
    Ok(())
}

fn discard_temp(tmp: &Path) -> Result<()> {
    if tmp.try_exists().map_err(disk)? {
        fs::remove_file(tmp).map_err(disk)?;
    }
    Ok(())
}

pub(crate) fn acquire(ws: &Workspace) -> Result<Guard> {
    let repo = Repo::vault(ws);
    let git = PathBuf::from(repo.text(&["rev-parse", "--absolute-git-dir"])?);
    let lock = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .mode(0o600)
        .open(git.join("safix-rotation.lock"))
        .map_err(disk)?;
    lock.try_lock().map_err(|_| {
        fail("Another rotation owns the checkout. Wait for it to finish and retry.")
    })?;
    let mut guard = Guard {
        _lock: lock,
        marker: git.join("safix-rotation.json"),
        finished: None,
    };
    discard_temp(&guard.marker.with_extension("tmp"))?;
    if let Some(bytes) = optional(&guard.marker)? {
        let journal: Journal = serde_json::from_slice(&bytes).map_err(|_| conflict())?;
        if guard.finish(ws, &journal, &Silent, true)? {
            guard.finished = journal.finished;
        }
    }
    Ok(guard)
}

impl Guard {
    pub(super) fn publish(
        &self,
        ws: &Workspace,
        progress: &dyn Progress,
        files: &Files,
        finished: Option<String>,
    ) -> Result<()> {
        let repo = Repo::vault(ws);
        let mut changes = BTreeMap::new();
        for (path, value) in files {
            let before = committed(&repo, path)?;
            if before != optional(&beneath(repo.root, path, false)?)?
                || before != repo.staged(path)?
            {
                return Err(conflict());
            }
            if before != *value {
                changes.insert(
                    path.clone(),
                    Change {
                        before: digest(before.as_deref()),
                        after: digest(value.as_deref()),
                    },
                );
            }
        }
        if changes.is_empty() || ws.changed_gitlink()?.is_some() {
            return Err(conflict());
        }
        let journal = Journal {
            branch: repo.text(&["rev-parse", "--symbolic-full-name", "HEAD"])?,
            parent: repo.git.head_oid(repo.root)?,
            outer: ws
                .portable_vault()
                .map(|_| repo.git.head_oid(ws.root()))
                .transpose()?,
            changes,
            finished,
        };
        let tmp = self.marker.with_extension("tmp");
        let encoded = serde_json::to_vec(&journal).map_err(|_| conflict())?;
        install(
            &self.marker,
            Some(&encoded),
            &tmp,
            self.marker.parent().ok_or_else(conflict)?,
        )?;
        for path in journal.changes.keys() {
            install(
                &beneath(repo.root, path, false)?,
                files.get(path).ok_or_else(conflict)?.as_deref(),
                &tmp,
                repo.root,
            )?;
        }
        let identity = repo.git.author_identity(ws.root())?;
        let name = format!("user.name={}", identity.name);
        let email = format!("user.email={}", identity.email);
        let mut add = vec!["-c", "core.fsync=all", "add", "--"];
        add.extend(journal.changes.keys().map(String::as_str));
        repo.run(&add)?;
        for (path, change) in &journal.changes {
            if digest(repo.staged(path)?.as_deref()) != change.after {
                return Err(conflict());
            }
        }
        let mut commit = vec![
            "-c",
            "core.fsync=all",
            "-c",
            &name,
            "-c",
            &email,
            "commit",
            "-q",
            "-m",
            "chore(safix): advance service rotation",
            "--",
        ];
        commit.extend(journal.changes.keys().map(String::as_str));
        repo.run(&commit).map_err(|_| {
            fail("Git refused the rotation commit. Resolve the refusal and retry in this checkout.")
        })?;
        self.finish(ws, &journal, progress, false)?;
        Ok(())
    }

    fn finish(
        &self,
        ws: &Workspace,
        journal: &Journal,
        progress: &dyn Progress,
        recovering: bool,
    ) -> Result<bool> {
        let repo = Repo::vault(ws);
        let landed = repo.git.head_oid(repo.root)? != journal.parent;
        if repo.text(&["rev-parse", "--symbolic-full-name", "HEAD"])? != journal.branch
            || (landed && repo.text(&["rev-parse", "HEAD^"])? != journal.parent)
            || (!landed && !recovering)
        {
            return Err(conflict());
        }
        if let Some(parent) = &journal.outer
            && repo.git.head_oid(ws.root())? != *parent
        {
            let outer = Repo {
                git: repo.git,
                root: ws.root(),
            };
            if !landed
                || outer.text(&["rev-parse", "HEAD^"])? != *parent
                || ws.changed_gitlink()?.is_some()
            {
                return Err(conflict());
            }
        }
        let mut restore = Files::new();
        for (path, change) in &journal.changes {
            let head = committed(&repo, path)?;
            let target = if landed {
                &change.after
            } else {
                &change.before
            };
            let file = optional(&beneath(repo.root, path, false)?)?;
            let staged = repo.staged(path)?;
            if digest(head.as_deref()) != *target {
                return Err(conflict());
            }
            for bytes in [&file, &staged] {
                let found = digest(bytes.as_deref());
                if found != change.before && found != change.after {
                    return Err(conflict());
                }
            }
            if head != file || head != staged {
                restore.insert(path.clone(), head);
            }
        }
        if !restore.is_empty() {
            if !recovering {
                return Err(conflict());
            }
            let mut reset = vec!["-c", "core.fsync=all", "reset", "-q", "HEAD", "--"];
            reset.extend(restore.keys().map(String::as_str));
            repo.run(&reset)?;
            for (path, bytes) in restore {
                install(
                    &beneath(repo.root, &path, false)?,
                    bytes.as_deref(),
                    &self.marker.with_extension("tmp"),
                    repo.root,
                )?;
            }
        }
        if landed && ws.root() != repo.root {
            ws.record_vault_commit(progress)?;
        }
        fs::remove_file(&self.marker).map_err(disk)?;
        sync(self.marker.parent().ok_or_else(conflict)?)?;
        Ok(landed)
    }
}
