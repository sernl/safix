//! Only authenticated bytes enter the working directory used by readers and writers.
use super::{
    BTreeMap, BTreeSet, Path, Result, Roster, Statement, Version, Workspace, fail, read,
    sha256_hex, statement_path, trust,
};
use crate::workspace::beneath;
use std::fs;

#[derive(Debug, Default)]
pub(super) struct Document {
    pub directory: String,
    pub paths: BTreeSet<String>,
    pub entries: BTreeSet<String>,
    /// The members that hold neither a value nor a public output.
    pub records: BTreeSet<String>,
    /// Records of entries that are leaving for a file not yet written.
    pub leaving: BTreeSet<String>,
    pub statement: Option<Vec<u8>>,
    pub loaded: bool,
    /// Only `--allow-older` admitted this version, so a write from it must
    /// replace every version known, not just this one.
    pub admitted: bool,
    pub approved: bool,
}
pub(super) type Inventory = BTreeMap<String, Document>;

/// Which document declares each member, and each document's logical directory.
pub(super) struct Layout {
    pub members: BTreeMap<String, String>,
    pub directories: BTreeMap<String, String>,
}

impl Layout {
    pub fn of(files: &Inventory) -> Result<Self> {
        let mut layout = Self {
            members: BTreeMap::new(),
            directories: BTreeMap::new(),
        };
        for (file, doc) in files {
            layout
                .directories
                .insert(file.clone(), doc.directory.clone());
            for path in &doc.paths {
                if layout.members.insert(path.clone(), file.clone()).is_some() {
                    return Err(fail(format!(
                        "More than one statement covers {path}. Check the declarations."
                    )));
                }
            }
        }
        Ok(layout)
    }

    /// Whether a signed statement for another file covers exactly this record.
    ///
    /// An entry keeps its records when its audience moves it to another file,
    /// so until the first write there the old file's statement vouches for
    /// them.
    fn vouched_elsewhere(
        &self,
        root: &Path,
        roster: &Roster,
        member: &str,
        bytes: &[u8],
    ) -> Result<bool> {
        for at in crate::check::files_under(root, ".safix/statements")? {
            let Some(file) = at
                .strip_prefix(".safix/statements/")
                .and_then(|p| p.strip_suffix(".sig"))
            else {
                continue;
            };
            let Some(statement) = read(root, &at)? else {
                continue;
            };
            let Ok(record) = Statement::parse(&statement) else {
                continue;
            };
            // Only an unrestricted signer passes for a directory that no
            // declaration names any more in an opaque vault.
            let directory = match self.directories.get(file) {
                Some(directory) => directory.clone(),
                None => directory(file)?,
            };
            if record.files.contains_key(member)
                && record.verify_bytes(member, Some(bytes)).is_ok()
                && Statement::verify(
                    &statement,
                    &roster.repository,
                    &roster.signers,
                    file,
                    &directory,
                )
                .is_ok()
            {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

fn directory(file: &str) -> Result<String> {
    Path::new(file)
        .parent()
        .and_then(Path::to_str)
        .map(str::to_owned)
        .ok_or_else(super::malformed)
}

pub(super) fn inventory(ws: &Workspace) -> Result<Inventory> {
    let mut files = Inventory::new();
    for (user, entries) in &ws.placements()?.0 {
        for (name, placement) in entries {
            let file = &placement.file;
            let logical = placement.logical_file.as_ref().unwrap_or(file);
            let doc = files.entry(file.clone()).or_default();
            if placement.statement.as_deref() != Some(&statement_path(file))
                || (!doc.paths.is_empty() && doc.directory != directory(logical)?)
            {
                return Err(fail(format!(
                    "Inconsistent statement placement for {file}. Check the declaration resolver."
                )));
            }
            doc.directory = directory(logical)?;
            doc.entries.insert(format!("{user}/{name}"));
            doc.records.extend(
                [
                    Some(&placement.definition_record),
                    Some(&placement.stamp_record),
                    placement.audience_record.as_ref(),
                ]
                .into_iter()
                .flatten()
                .filter(|p| !p.is_empty())
                .cloned(),
            );
            doc.paths.extend(
                [Some(file), placement.public.as_ref()]
                    .into_iter()
                    .flatten()
                    .filter(|p| !p.is_empty())
                    .chain(&doc.records)
                    .cloned(),
            );
        }
    }
    for path in &ws.governed_files()?.managed {
        if !files.contains_key(path) {
            files.insert(
                path.clone(),
                Document {
                    directory: directory(path)?,
                    paths: BTreeSet::from([path.clone()]),
                    ..Document::default()
                },
            );
        }
    }
    Ok(files)
}

pub(super) fn readable(ws: &Workspace) -> Result<Inventory> {
    let mut files = Inventory::new();
    for (user, entries) in &ws.placements()?.0 {
        for (name, p) in entries {
            let Some(file) = &p.logical_file else {
                continue;
            };
            let doc = files.entry(file.clone()).or_default();
            doc.directory = directory(file)?;
            doc.entries.insert(format!("{user}/{name}"));
            doc.records.extend(
                [
                    p.logical_record.as_ref(),
                    p.logical_stamp.as_ref(),
                    p.logical_audience.as_ref(),
                ]
                .into_iter()
                .flatten()
                .filter(|p| !p.is_empty())
                .cloned(),
            );
            doc.paths.extend(
                [Some(file), p.logical_public.as_ref()]
                    .into_iter()
                    .flatten()
                    .filter(|p| !p.is_empty())
                    .chain(&doc.records)
                    .cloned(),
            );
        }
    }
    Ok(files)
}

pub(super) fn put(root: &Path, path: &str, bytes: &[u8]) -> Result<()> {
    if !super::relative(path) {
        return Err(super::malformed());
    }
    let dest = beneath(root, path, false)?;
    let parent = dest.parent().ok_or_else(super::malformed)?;
    let tmp = parent.join(format!(".safix-{}", super::repository_id()?));
    fs::create_dir_all(parent)
        .and_then(|()| fs::write(&tmp, bytes))
        .and_then(|()| fs::rename(&tmp, &dest))
        .map_err(|cause| crate::Error::FileUnwritable {
            path: path.to_owned(),
            cause,
        })
}

pub(super) fn remove(root: &Path, path: &str) -> Result<()> {
    if !super::relative(path) {
        return Err(super::malformed());
    }
    let target = beneath(root, path, false)?;
    if let Err(cause) = fs::remove_file(target)
        && cause.kind() != std::io::ErrorKind::NotFound
    {
        return Err(crate::Error::FileUnwritable {
            path: path.to_owned(),
            cause,
        });
    }
    Ok(())
}

impl Document {
    pub fn signed(
        &self,
        root: &Path,
        path: &str,
        roster: &Roster,
        author: &super::Author,
        parents: &[Version],
    ) -> Result<Option<Vec<u8>>> {
        let mut next = Statement::after(&roster.repository, path, author, parents)?;
        for member in self.paths.iter().chain(&self.leaving) {
            next.cover(member, read(root, member)?.as_deref());
        }
        if !next.files.values().any(Option::is_some) {
            return Ok(None);
        }
        next.sign(author, &roster.signers, &self.directory)
            .map(Some)
    }

    pub fn load(
        &mut self,
        root: &Path,
        path: &str,
        roster: &Roster,
        store: &Path,
        trust: &mut trust::Trust,
        layout: &Layout,
    ) -> Result<()> {
        let statement = read(root, &statement_path(path))?;
        let Some(bytes) = statement else {
            for member in &self.paths {
                if let Some(value) = read(root, member)? {
                    if self.records.contains(member)
                        && layout.vouched_elsewhere(root, roster, member, &value)?
                    {
                        put(store, member, &value)?;
                        continue;
                    }
                    return Err(fail(format!(
                        "Missing statement for {path} ({member}). Restore it, run safix merge for a conflict, or review with safix sign {path}."
                    )));
                }
            }
            return Ok(());
        };
        let digest = sha256_hex(&bytes);
        let record = if trust.verified.contains(&digest) {
            let record = Statement::parse(&bytes)?;
            if record.path != path || record.repository != roster.repository {
                return Err(fail(format!(
                    "Restore the statement for {path}; this one belongs to another file."
                )));
            }
            super::permitted(&roster.signers, &record.signer, Some(&self.directory))?;
            Ok(record)
        } else {
            Statement::verify(
                &bytes,
                &roster.repository,
                &roster.signers,
                path,
                &self.directory,
            )
        }
        .map_err(|error| {
            fail(format!(
                "{path}: {error} Use safix merge for a conflict or safix sign {path} after review."
            ))
        })?;
        trust.verified.insert(digest);
        // A member no longer declared stays covered until the next write. One
        // that moved to another document is that document's, which may not be
        // written yet.
        for member in record.files.keys() {
            let owner = layout.members.get(member);
            if owner.is_some_and(|owner| owner == path) {
                continue;
            }
            let Some(value) = read(root, member)? else {
                continue;
            };
            match owner {
                None => record.verify_bytes(member, Some(&value))?,
                Some(owner) => {
                    if record.verify_bytes(member, Some(&value)).is_ok()
                        && read(root, &statement_path(owner))?.is_none()
                    {
                        put(store, member, &value)?;
                        self.leaving.insert(member.clone());
                    }
                }
            }
        }
        for member in &self.paths {
            let value = read(root, member)?;
            if let Some(value) = &value
                && !record.files.contains_key(member)
                && self.records.contains(member)
                && layout.vouched_elsewhere(root, roster, member, value)?
            {
                put(store, member, value)?;
                continue;
            }
            record.verify_bytes(member, value.as_deref())?;
            if let Some(value) = value {
                put(store, member, &value)?;
            }
        }
        self.statement = Some(bytes);
        Ok(())
    }

    pub fn diff(&self, root: &Path) -> Result<BTreeSet<String>> {
        let old = self
            .statement
            .as_deref()
            .map(Statement::parse)
            .transpose()?;
        let mut changed = BTreeSet::new();
        for member in &self.paths {
            let before = old
                .as_ref()
                .and_then(|r| r.files.get(member))
                .and_then(Option::as_deref);
            let after = read(root, member)?.as_deref().map(sha256_hex);
            if before != after.as_deref() {
                changed.insert(member.clone());
            }
        }
        Ok(changed)
    }
}
