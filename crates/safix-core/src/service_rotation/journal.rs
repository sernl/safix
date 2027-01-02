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
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

#[derive(Debug)]
pub(crate) struct Guard {
    _lock: File,
    marker: PathBuf,
    pub(super) finished: Option<String>,
    pub(crate) recovered: Option<(Edit, bool)>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Journal {
    #[serde(default)]
    version: u8,
    #[serde(default)]
    binding: String,
    outer: Option<String>,
    changes: BTreeMap<String, Change>,
    finished: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    edit: Option<Publication>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Change {
    before: Option<String>,
    after: Option<String>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Publication {
    action: Edit,
    vault_head: String,
    declarations: BTreeMap<String, Change>,
}

#[derive(Debug, Deserialize, Serialize, PartialEq, Eq)]
pub(crate) enum Edit {
    Add(String),
    Remove,
}

impl Edit {
    pub(crate) fn outcome(&self, landed: bool) -> &'static str {
        match (self, landed) {
            (Self::Remove, true) => "Completed the interrupted removal.",
            (Self::Remove, false) => "Took back the interrupted removal.",
            (Self::Add(_), true) => "Completed the interrupted addition.",
            (Self::Add(_), false) => "Took back the interrupted addition.",
        }
    }
}

fn invalid_journal() -> Error {
    fail(
        "The private recovery record is damaged or belongs to another checkout. Restore the original record and repeat the interrupted command there.",
    )
}

impl Journal {
    // The directory identity distinguishes two clones at the same revision.
    // Include the whole operation so a damaged marker cannot suspend trust updates.
    fn binding(&self, marker: &Path) -> Result<String> {
        let git = marker.parent().ok_or_else(invalid_journal)?;
        let meta = fs::symlink_metadata(git).map_err(|_| invalid_journal())?;
        if !meta.is_dir()
            || meta.uid() != rustix::process::geteuid().as_raw()
            || meta.mode() & 0o022 != 0
        {
            return Err(invalid_journal());
        }
        let bytes = serde_json::to_vec(&(
            meta.ino(),
            fs::canonicalize(git).map_err(|_| invalid_journal())?,
            self,
        ))
        .map_err(|_| invalid_journal())?;
        Ok(sha256_hex(&bytes))
    }

    fn read(marker: &Path) -> Result<Option<Self>> {
        let flags = rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK;
        let file = match File::options()
            .read(true)
            .custom_flags(i32::from_ne_bytes(flags.bits().to_ne_bytes()))
            .open(marker)
        {
            Ok(file) => file,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err(invalid_journal()),
        };
        let meta = file.metadata().map_err(|_| invalid_journal())?;
        if !meta.is_file()
            || meta.uid() != rustix::process::geteuid().as_raw()
            || meta.mode() & 0o077 != 0
        {
            return Err(invalid_journal());
        }
        let mut record: Self =
            serde_json::from_reader(io::BufReader::new(file)).map_err(|_| invalid_journal())?;
        let binding = std::mem::take(&mut record.binding);
        match record.version {
            0 if record.edit.is_none() && binding.is_empty() => (),
            1 if binding == record.binding(marker)? => (),
            _ => return Err(invalid_journal()),
        }
        Ok(Some(record))
    }
}

fn pending(repo: &Repo<'_>) -> Result<Option<Journal>> {
    let dir = repo.root.join(".git");
    let git = if dir.is_file() {
        PathBuf::from(repo.text(&["rev-parse", "--absolute-git-dir"])?)
    } else {
        dir
    };
    Journal::read(&git.join("safix-rotation.json"))
}

pub(crate) fn provisional(ws: &Workspace) -> Result<bool> {
    match pending(&Repo::vault(ws))? {
        None => Ok(false),
        Some(record) if record.version == 1 => Ok(true),
        Some(_) => Err(fail(
            "Resume the interrupted 0.10 service rotation in this checkout before reading signed files.",
        )),
    }
}

pub(crate) fn notice(repo: &Repo<'_>) -> Result<Option<&'static str>> {
    let Some(record) = pending(repo)? else {
        return Ok(None);
    };
    Ok(record.edit.map(|p| match p.action {
        Edit::Add(_) => {
            "Interrupted addition. Repeat safix add with the same arguments to recover."
        }
        Edit::Remove => {
            "Interrupted removal. Repeat safix removeuser with the same arguments to recover."
        }
    }))
}

pub(crate) fn edit_notice(ws: &Workspace) -> Result<Option<&'static str>> {
    notice(&Repo::vault(ws))
}

pub(crate) fn require_finished_edit(ws: &Workspace) -> Result<()> {
    if let Some(reason) = edit_notice(ws)? {
        return Err(fail(reason));
    }
    Ok(())
}

fn disk(_: io::Error) -> Error {
    fail("Cannot save or sync files. Check space and permissions, then retry in this checkout.")
}
fn conflict() -> Error {
    fail(
        "A file or the vault pointer has unrelated changes. Preserve your edits and restore the named paths from Git before retrying.",
    )
}
fn changed(path: &str) -> Error {
    fail(format!(
        "Unrelated changes in {}. Preserve your edits and restore this file and its index entry from Git before retrying.",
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
        match fs::metadata(path) {
            Ok(old) => out.set_permissions(old.permissions()).map_err(disk)?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(disk(e)),
        }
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
        recovered: None,
    };
    discard_temp(&guard.marker.with_extension("tmp"))?;
    if let Some(journal) = Journal::read(&guard.marker)? {
        let landed = guard.finish(ws, &journal, &Silent, true)?;
        guard.recovered = journal.edit.map(|p| (p.action, landed));
        if landed {
            guard.finished = journal.finished;
        }
    }
    Ok(guard)
}

impl Guard {
    pub(crate) fn require_published(&self) -> Result<()> {
        if self.marker.try_exists().map_err(disk)? {
            return Err(conflict());
        }
        Ok(())
    }

    pub(super) fn publish(
        &self,
        ws: &Workspace,
        progress: &dyn Progress,
        files: &Files,
        finished: Option<String>,
        message: Option<&str>,
    ) -> Result<()> {
        self.publish_files(ws, progress, files, finished, None, message)
    }

    pub(crate) fn publish_edit(
        &self,
        ws: &Workspace,
        progress: &dyn Progress,
        files: &Files,
        declarations: &Files,
        action: Edit,
    ) -> Result<()> {
        let result = self.publish_files(ws, progress, files, None, Some((declarations, action)), None);
        if result.is_err()
            && let Some(journal) = Journal::read(&self.marker)?
        {
            if let Some(edit) = &journal.edit
                && !edit.declarations.is_empty()
            {
                undo_vault_commit(ws, edit, &journal.changes)?;
            }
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
        edit: Option<(&Files, Edit)>,
        message: Option<&str>,
    ) -> Result<()> {
        let repo = Repo::vault(ws);
        let changes = changes(&repo, files)?;
        let outer = Repo {
            git: ws.git(),
            root: ws.root(),
        };
        let declarations = edit.as_ref().map(|(files, _)| *files);
        let edit = edit
            .map(|(files, action)| {
                Ok::<_, Error>(Publication {
                    action,
                    vault_head: repo.git.head_oid(repo.root)?,
                    declarations: self::changes(&outer, files)?,
                })
            })
            .transpose()?;
        if (changes.is_empty() && edit.as_ref().is_none_or(|r| r.declarations.is_empty()))
            || ws.changed_gitlink()?.is_some()
        {
            return Err(conflict());
        }
        let mut journal = Journal {
            version: 1,
            binding: String::new(),
            outer: ws
                .portable_vault()
                .map(|path| repo.git.gitlink(ws.root(), path))
                .transpose()?
                .flatten(),
            changes,
            finished,
            edit,
        };
        journal.binding = journal.binding(&self.marker)?;
        let tmp = self.marker.with_extension("tmp");
        let encoded = serde_json::to_vec(&journal).map_err(|_| conflict())?;
        install(
            &self.marker,
            Some(&encoded),
            &tmp,
            self.marker.parent().ok_or_else(conflict)?,
        )?;
        if let (Some(edit), Some(files)) = (&journal.edit, declarations) {
            let tmp = outer_temp(&outer)?;
            for path in edit.declarations.keys() {
                let target = beneath(outer.root, path, false)?;
                install(
                    &target,
                    files.get(path).ok_or_else(conflict)?.as_deref(),
                    &tmp,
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
            commit(
                ws,
                &repo,
                &journal.changes,
                None,
                journal.edit.as_ref(),
                message,
            )?;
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
        let mut landed = landed.unwrap_or(!recovering);
        if let Some(edit) = &journal.edit {
            landed = Self::finish_declarations(ws, edit, landed, journal.changes.is_empty())?;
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
        if landed && ws.root() != repo.root && journal.edit.is_none() {
            ws.record_vault_commit(progress)?;
        }
        // A signed reader holds this lock from its first version check through
        // the decision to save. A live signed rotation already holds it.
        let _lock = (recovering || journal.edit.is_some())
            .then(|| crate::signing::lock_trust(ws))
            .transpose()?;
        fs::remove_file(&self.marker).map_err(disk)?;
        sync(self.marker.parent().ok_or_else(conflict)?)?;
        Ok(landed)
    }

    fn finish_declarations(
        ws: &Workspace,
        edit: &Publication,
        landed: bool,
        outer_only: bool,
    ) -> Result<bool> {
        if edit.declarations.is_empty() {
            return Ok(landed);
        }
        let repo = Repo {
            git: ws.git(),
            root: ws.root(),
        };
        let tmp = outer_temp(&repo)?;
        discard_temp(&tmp)?;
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
                Some(edit),
                None,
            )?;
        } else {
            let mut reset = vec!["reset", "-q", "HEAD", "--"];
            reset.extend(restore.keys().map(String::as_str));
            repo.run(&reset)?;
            for (path, bytes) in restore {
                let target = beneath(repo.root, &path, false)?;
                install(&target, bytes.as_deref(), &tmp, repo.root)?;
            }
        }
        Ok(landed || published == Some(true))
    }
}

fn outer_temp(repo: &Repo<'_>) -> Result<PathBuf> {
    Ok(
        PathBuf::from(repo.text(&["rev-parse", "--absolute-git-dir"])?)
            .join("safix-declarations.tmp"),
    )
}

// A rejected outer commit must not leave a new vault tip. Move the ref only
// if it is still our one commit, then let the normal journal repair the files.
fn undo_vault_commit(
    ws: &Workspace,
    edit: &Publication,
    changes: &BTreeMap<String, Change>,
) -> Result<()> {
    let repo = Repo::vault(ws);
    let head = repo.git.head_oid(repo.root)?;
    if head == edit.vault_head || changes.is_empty() {
        return Ok(());
    }
    let outer = Repo {
        git: ws.git(),
        root: ws.root(),
    };
    for (path, change) in &edit.declarations {
        if digest(committed(&outer, path)?.as_deref()) != change.before {
            return Err(changed(path));
        }
    }
    if repo.text(&["rev-parse", "HEAD^"])? != edit.vault_head {
        return Err(conflict());
    }
    let diff = repo.text(&["diff", "--name-only", "-z", "HEAD^", "HEAD"])?;
    if !diff
        .split_terminator('\0')
        .eq(changes.keys().map(String::as_str))
    {
        return Err(conflict());
    }
    for (path, change) in changes {
        if digest(committed(&repo, path)?.as_deref()) != change.after {
            return Err(changed(path));
        }
    }
    if let Some(path) = ws.portable_vault()
        && let Some(before) = repo.git.gitlink(ws.root(), path)?
    {
        let staged = outer.text(&["rev-parse", &format!(":{path}")])?;
        if staged == head {
            outer.run(&["reset", "-q", "HEAD", "--", path])?;
        } else if staged != before {
            return Err(changed(path));
        }
    }
    repo.run(&["update-ref", "HEAD", &edit.vault_head, &head])?;
    Ok(())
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

fn commit(
    ws: &Workspace,
    repo: &Repo<'_>,
    changes: &BTreeMap<String, Change>,
    link: Option<&str>,
    edit: Option<&Publication>,
    rotation_message: Option<&str>,
) -> Result<()> {
    let (message, name_of_change) = match edit.map(|e| &e.action) {
        Some(Edit::Remove) => ("chore(safix): remove access", "removal"),
        Some(Edit::Add(_)) => ("feat(safix): add secret", "addition"),
        None => (
            rotation_message.unwrap_or("chore(safix): advance service rotation"),
            "rotation",
        ),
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
