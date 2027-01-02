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
    outer: Option<String>,
    changes: BTreeMap<String, Change>,
    finished: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    removal: Option<Removal>,
}

#[derive(Deserialize, Serialize)]
struct Change {
    before: Option<String>,
    after: Option<String>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Removal {
    version: u8,
    declarations: BTreeMap<String, Change>,
}

fn disk(_: io::Error) -> Error {
    fail(
        "Cannot save or sync rotation files. Check space and permissions, then retry in this checkout.",
    )
}
fn conflict() -> Error {
    fail(
        "A rotation file or the vault pointer has unrelated changes. Preserve your edits and restore the named paths from Git before retrying.",
    )
}
fn changed(path: &str) -> Error {
    fail(format!(
        "Unrelated changes in {}. Preserve your edits and restore this rotation file and its index entry from Git before retrying.",
        crate::terminal::inline(path)
    ))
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
        return Err(fail(format!(
            "Review and commit {} with the other rotation files, then retry.",
            crate::terminal::inline(path)
        )));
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
        self.publish_files(ws, progress, files, finished, None)
    }

    pub(crate) fn publish_removal(
        &self,
        ws: &Workspace,
        progress: &dyn Progress,
        files: &Files,
        declarations: &Files,
    ) -> Result<()> {
        let result = self.publish_files(ws, progress, files, None, Some(declarations));
        if result.is_err()
            && let Some(bytes) = optional(&self.marker)?
        {
            let journal = serde_json::from_slice(&bytes).map_err(|_| conflict())?;
            self.finish(ws, &journal, progress, true)?;
        }
        result
    }

    fn publish_files(
        &self,
        ws: &Workspace,
        progress: &dyn Progress,
        files: &Files,
        finished: Option<String>,
        declarations: Option<&Files>,
    ) -> Result<()> {
        let repo = Repo::vault(ws);
        let changes = changes(&repo, files)?;
        let outer = Repo {
            git: ws.git(),
            root: ws.root(),
        };
        let removal = declarations
            .map(|files| {
                Ok::<_, Error>(Removal {
                    version: 1,
                    declarations: self::changes(&outer, files)?,
                })
            })
            .transpose()?;
        if (changes.is_empty() && removal.as_ref().is_none_or(|r| r.declarations.is_empty()))
            || ws.changed_gitlink()?.is_some()
        {
            return Err(conflict());
        }
        let journal = Journal {
            outer: ws
                .portable_vault()
                .map(|path| repo.git.gitlink(ws.root(), path))
                .transpose()?
                .flatten(),
            changes,
            finished,
            removal,
        };
        let tmp = self.marker.with_extension("tmp");
        let encoded = serde_json::to_vec(&journal).map_err(|_| conflict())?;
        install(
            &self.marker,
            Some(&encoded),
            &tmp,
            self.marker.parent().ok_or_else(conflict)?,
        )?;
        if let (Some(edit), Some(files)) = (&journal.removal, declarations) {
            for path in edit.declarations.keys() {
                let target = beneath(outer.root, path, false)?;
                install(
                    &target,
                    files.get(path).ok_or_else(conflict)?.as_deref(),
                    &target.with_added_extension("safix-new"),
                    outer.root,
                )?;
            }
        }
        for path in journal.changes.keys() {
            install(
                &beneath(repo.root, path, false)?,
                files.get(path).ok_or_else(conflict)?.as_deref(),
                &tmp,
                repo.root,
            )?;
        }
        if !journal.changes.is_empty() {
            let operation = if journal.removal.is_some() {
                Operation::Removal
            } else {
                Operation::Rotation
            };
            commit(ws, &repo, &journal.changes, None, operation)?;
        }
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
        let mut landed = None;
        let mut restore = Files::new();
        for (path, change) in &journal.changes {
            let head = committed(&repo, path)?;
            let observed = digest(head.as_deref());
            let after = observed == change.after;
            if (!after && observed != change.before)
                || landed.replace(after).is_some_and(|other| other != after)
                || (!after && !recovering)
            {
                return Err(changed(path));
            }
            let file = optional(&beneath(repo.root, path, false)?)?;
            let staged = repo.staged(path)?;
            for bytes in [&file, &staged] {
                let found = digest(bytes.as_deref());
                if found != change.before && found != change.after {
                    return Err(changed(path));
                }
            }
            if head != file || head != staged {
                restore.insert(path.clone(), head);
            }
        }
        let landed = landed.unwrap_or(!recovering);
        if let Some(edit) = &journal.removal {
            if edit.version != 1 {
                return Err(conflict());
            }
            self.finish_declarations(ws, edit, landed, journal.changes.is_empty())?;
        }
        if let Some(path) = ws.portable_vault() {
            let recorded = repo.git.gitlink(ws.root(), path)?;
            let head = repo.git.head_oid(repo.root)?;
            if recorded != journal.outer && !(landed && recorded.as_ref() == Some(&head)) {
                return Err(changed(path));
            }
            if let Some(before) = &journal.outer {
                let outer = Repo {
                    git: repo.git,
                    root: ws.root(),
                };
                let staged = outer.text(&["rev-parse", &format!(":{path}")])?;
                if staged != *before && !(landed && staged == head) {
                    return Err(changed(path));
                }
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
        if landed && ws.root() != repo.root && journal.removal.is_none() {
            ws.record_vault_commit(progress)?;
        }
        fs::remove_file(&self.marker).map_err(disk)?;
        sync(self.marker.parent().ok_or_else(conflict)?)?;
        Ok(landed)
    }

    fn finish_declarations(
        &self,
        ws: &Workspace,
        edit: &Removal,
        landed: bool,
        outer_only: bool,
    ) -> Result<()> {
        if edit.declarations.is_empty() {
            return Ok(());
        }
        let repo = Repo {
            git: ws.git(),
            root: ws.root(),
        };
        let mut published = None;
        let mut restore = Files::new();
        for (path, change) in &edit.declarations {
            let head = committed(&repo, path)?;
            let after = digest(head.as_deref()) == change.after;
            if (!after && digest(head.as_deref()) != change.before)
                || published.replace(after).is_some_and(|old| old != after)
            {
                return Err(changed(path));
            }
            let target = beneath(repo.root, path, false)?;
            let file = optional(&target)?;
            for bytes in [&file, &repo.staged(path)?] {
                let found = digest(bytes.as_deref());
                if found != change.before && found != change.after {
                    return Err(changed(path));
                }
            }
            if !landed && !after {
                restore.insert(path.clone(), head);
            } else if digest(file.as_deref()) != change.after {
                return Err(changed(path));
            }
        }
        if published == Some(true) {
            if !landed && !outer_only {
                return Err(conflict());
            }
        } else if landed {
            commit(
                ws,
                &repo,
                &edit.declarations,
                ws.changed_gitlink()?.as_deref(),
                Operation::Removal,
            )?;
        } else {
            let mut reset = vec!["reset", "-q", "HEAD", "--"];
            reset.extend(restore.keys().map(String::as_str));
            repo.run(&reset)?;
            for (path, bytes) in restore {
                let target = beneath(repo.root, &path, false)?;
                install(
                    &target,
                    bytes.as_deref(),
                    &self.marker.with_extension("tmp"),
                    repo.root,
                )?;
            }
        }
        Ok(())
    }
}

fn changes(repo: &Repo<'_>, files: &Files) -> Result<BTreeMap<String, Change>> {
    let mut changes = BTreeMap::new();
    for (path, value) in files {
        let before = committed(repo, path)?;
        if before != optional(&beneath(repo.root, path, false)?)? || before != repo.staged(path)? {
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
    Ok(changes)
}

#[derive(Clone, Copy)]
enum Operation {
    Rotation,
    Removal,
}

fn commit(
    ws: &Workspace,
    repo: &Repo<'_>,
    changes: &BTreeMap<String, Change>,
    link: Option<&str>,
    operation: Operation,
) -> Result<()> {
    let (message, name_of_change) = match operation {
        Operation::Removal => ("chore(safix): remove access", "removal"),
        Operation::Rotation => ("chore(safix): advance service rotation", "rotation"),
    };
    let identity = repo.git.author_identity(ws.root())?;
    let name = format!("user.name={}", identity.name);
    let email = format!("user.email={}", identity.email);
    let mut add = vec!["-c", "core.fsync=all", "add", "--"];
    add.extend(changes.keys().map(String::as_str));
    add.extend(link);
    repo.run(&add)?;
    for (path, change) in changes {
        if digest(repo.staged(path)?.as_deref()) != change.after {
            return Err(conflict());
        }
    }
    let mut args = vec![
        "-c",
        "core.fsync=all",
        "-c",
        &name,
        "-c",
        &email,
        "commit",
        "-q",
        "-m",
        message,
        "--",
    ];
    args.extend(changes.keys().map(String::as_str));
    args.extend(link);
    repo.run(&args).map_err(|_| {
        fail(format!(
            "Git refused the {name_of_change} commit. Resolve the refusal and retry in this checkout."
        ))
    })?;
    Ok(())
}
