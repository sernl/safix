//! The signal thread exits without unwinding the writer's stack. Keep its
//! rollback state reachable there too, but never hold the lock over a prompt.
use super::{invalid, signing};
use crate::git::{Git, commit_written_files};
use crate::merge::Repo;
use crate::progress::Progress;
use crate::{Error, Result, Workspace, scratch, set};
use std::collections::BTreeSet;
use std::fs;
use std::path::PathBuf;
use std::sync::{Mutex, MutexGuard, OnceLock, PoisonError};

static ACTIVE: Mutex<Option<Undo>> = Mutex::new(None);

fn active() -> MutexGuard<'static, Option<Undo>> {
    ACTIVE.lock().unwrap_or_else(PoisonError::into_inner)
}

fn disk(cause: std::io::Error) -> Error {
    Error::FileUnwritable {
        path: "safix add transaction".to_owned(),
        cause,
    }
}

struct Backup {
    path: PathBuf,
    contents: Option<(Vec<u8>, fs::Permissions)>,
    floor: PathBuf,
}

impl Backup {
    fn read(path: PathBuf) -> Result<Self> {
        let contents = match fs::read(&path) {
            Ok(bytes) => Some((bytes, path.metadata().map_err(disk)?.permissions())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(disk(e)),
        };
        let floor = path
            .ancestors()
            .skip(1)
            .find(|p| p.is_dir())
            .ok_or_else(|| invalid("cannot find the parent directory"))?
            .to_owned();
        Ok(Self {
            path,
            contents,
            floor,
        })
    }

    fn restore(self) -> Result<()> {
        if let Some((bytes, permissions)) = self.contents {
            if fs::read(&self.path).is_ok_and(|b| b == bytes) {
                return Ok(());
            }
            let tmp = self.path.with_added_extension("restore");
            let mut file = fs::File::create_new(&tmp).map_err(disk)?;
            let result = std::io::Write::write_all(&mut file, &bytes)
                .and_then(|()| file.set_permissions(permissions))
                .and_then(|()| fs::rename(&tmp, &self.path));
            if result.is_err() {
                let _ = fs::remove_file(tmp);
            }
            return result.map_err(disk);
        }
        match fs::remove_file(&self.path) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(disk(e)),
        }
        for dir in self.path.ancestors().skip(1) {
            if dir == self.floor || fs::remove_dir(dir).is_err() {
                break;
            }
        }
        Ok(())
    }
}

struct Undo {
    git: Git,
    root: PathBuf,
    vault: PathBuf,
    declarations: Vec<String>,
    documents: Vec<String>,
    files: Vec<Backup>,
    vault_commit: Option<(String, String)>,
}

impl Undo {
    fn restore(self) -> Result<()> {
        if let Some((old, new)) = self.vault_commit {
            Repo {
                git: &self.git,
                root: &self.vault,
            }
            .run(&["update-ref", "HEAD", &old, &new])?;
        }
        let mut outcome = Ok(());
        for file in self.files.into_iter().rev() {
            outcome = outcome.and(file.restore());
        }
        for (root, paths) in [
            (&self.vault, self.documents),
            (&self.root, self.declarations),
        ] {
            if !paths.is_empty() {
                outcome = outcome.and(self.git.unstage(root, &paths));
            }
        }
        outcome
    }
}

pub(super) fn rollback() -> Result<()> {
    let mut guard = active();
    if let Some(undo) = guard.take() {
        undo.restore()?;
    }
    Ok(())
}

/// Restore an interrupted add before the signal handler exits.
pub fn cancel() {
    if let Err(error) = rollback() {
        eprintln!("safix: could not undo add: {error}");
    }
}

pub(super) fn begin(ws: &Workspace, declarations: &[String]) -> Result<()> {
    let root = ws.root();
    let touches: Vec<_> = declarations.iter().map(|p| (root, p.as_str())).collect();
    set::refuse_bad_repository_state(ws, &touches)?;
    let mut files = Vec::new();
    for file in declarations {
        files.push(Backup::read(ws.absolute(file)?)?);
    }
    if ws.signed.is_some() {
        files.push(Backup::read(signing::local_path(ws)?)?);
    }
    let mut guard = active();
    if guard.is_some() || scratch::interrupted().is_some() {
        return Err(invalid(
            "another addition is running or this one was interrupted",
        ));
    }
    *guard = Some(Undo {
        git: ws.git().clone(),
        root: root.to_owned(),
        vault: ws.vault_root().to_owned(),
        declarations: declarations.to_vec(),
        documents: Vec::new(),
        files,
        vault_commit: None,
    });
    Ok(())
}

pub(super) fn changing<T>(write: impl FnOnce() -> Result<T>) -> Result<T> {
    let guard = active();
    if guard.is_none() || scratch::interrupted().is_some() {
        return Err(Error::NoValueRead);
    }
    write()
}

#[derive(Debug)]
pub(crate) struct Publication {
    pub(super) declarations: Vec<String>,
    pub(super) documents: BTreeSet<String>,
    pub(super) message: String,
    committed: OnceLock<()>,
    vault_commit: OnceLock<(String, String)>,
}

impl Publication {
    pub(super) fn new(declarations: Vec<String>, message: String) -> Self {
        Self {
            declarations,
            documents: BTreeSet::new(),
            message,
            committed: OnceLock::new(),
            vault_commit: OnceLock::new(),
        }
    }

    pub(crate) fn commit(
        &self,
        ws: &Workspace,
        progress: &dyn Progress,
        documents: &[String],
    ) -> Result<()> {
        let root = ws.root();
        let vault = ws.vault_root();
        let git = ws.git();
        let before = (root != vault && !documents.is_empty())
            .then(|| git.head_oid(vault))
            .transpose()?;
        let result = if let Some(session) = &ws.signed {
            let declarations: Vec<_> = self.declarations.iter().map(String::as_str).collect();
            session.commit_with(
                ws,
                progress,
                ws.vault_message(&self.message),
                documents,
                &[],
                &declarations,
            )
        } else {
            self.unsigned(ws, progress, documents)
        };
        if result.is_ok() {
            let _ = self.committed.set(());
        } else if let Some(old) = before {
            let new = git.head_oid(vault)?;
            if new != old {
                let _ = self.vault_commit.set((old, new));
            }
        }
        result
    }

    fn unsigned(&self, ws: &Workspace, progress: &dyn Progress, docs: &[String]) -> Result<()> {
        let git = ws.git();
        let identity = git.author_identity(ws.root())?;
        let mut paths = self.declarations.clone();
        if ws.root() == ws.vault_root() {
            paths.extend_from_slice(docs);
        } else if !docs.is_empty() {
            ws.commit_vault_files(progress, ws.vault_message(&self.message), docs, &identity)?;
            paths.extend(ws.changed_gitlink()?);
        }
        commit_written_files(
            git,
            ws.root(),
            progress,
            &self.message,
            &paths,
            Some(&identity),
        )
    }
}

pub(crate) struct Publishing<'a> {
    guard: MutexGuard<'static, Option<Undo>>,
    publication: &'a Publication,
}

impl Drop for Publishing<'_> {
    fn drop(&mut self) {
        if self.publication.committed.get().is_some() {
            *self.guard = None;
        } else if let Some(undo) = self.guard.as_mut() {
            undo.vault_commit = self.publication.vault_commit.get().cloned();
        }
    }
}

pub(crate) fn publishing(ws: &Workspace) -> Result<Option<Publishing<'_>>> {
    let Some(publication) = &ws.addition else {
        return Ok(None);
    };
    let mut guard = active();
    let undo = guard.as_mut().ok_or(Error::NoValueRead)?;
    if scratch::interrupted().is_some() {
        return Err(Error::NoValueRead);
    }
    let root = ws.vault_root();
    for path in &publication.documents {
        let abs = root.join(path);
        undo.files.push(Backup::read(abs)?);
        undo.documents.push(path.clone());
    }
    if let Some(link) = ws.portable_vault()
        && ws.git().gitlink(ws.root(), link)?.is_some()
    {
        undo.declarations.push(link.to_owned());
    }
    Ok(Some(Publishing { guard, publication }))
}
