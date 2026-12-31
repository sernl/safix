//! Only authenticated bytes enter the working directory used by readers and writers.
use super::{
    BTreeMap, BTreeSet, Path, Result, Roster, Statement, Workspace, fail, read, sha256_hex,
    statement_path, trust,
};
use crate::workspace::beneath;
use std::fs;

#[derive(Debug, Default)]
pub(super) struct Document {
    pub directory: String,
    pub paths: BTreeSet<String>,
    pub entries: BTreeSet<String>,
    pub owners: BTreeSet<String>,
    pub statement: Option<Vec<u8>>,
}
pub(super) type Inventory = BTreeMap<String, Document>;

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
            doc.owners.insert(placement.owner.clone());
            doc.paths.extend(
                [
                    Some(file),
                    placement.public.as_ref(),
                    Some(&placement.definition_record),
                    Some(&placement.stamp_record),
                    placement.audience_record.as_ref(),
                ]
                .into_iter()
                .flatten()
                .filter(|p| !p.is_empty())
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
            doc.owners.insert(p.owner.clone());
            doc.entries.insert(format!("{user}/{name}"));
            doc.paths.extend(
                [
                    Some(file),
                    p.logical_public.as_ref(),
                    p.logical_record.as_ref(),
                    p.logical_stamp.as_ref(),
                    p.logical_audience.as_ref(),
                ]
                .into_iter()
                .flatten()
                .filter(|p| !p.is_empty())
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
        parents: &[&[u8]],
    ) -> Result<Option<Vec<u8>>> {
        let mut next = Statement::new(&roster.repository, path, author, parents)?;
        for member in &self.paths {
            next.cover(member, read(root, member)?.as_deref());
        }
        if !next.files.values().any(Option::is_some) {
            return Ok(None);
        }
        next.sign(author, &roster.signers, &self.directory)
            .map(Some)
    }

    pub fn load(&mut self, root: &Path, path: &str, roster: &Roster, store: &Path) -> Result<u64> {
        let statement = read(root, &statement_path(path))?;
        let Some(bytes) = statement else {
            for member in &self.paths {
                if read(root, member)?.is_some() {
                    return Err(fail(format!(
                        "Missing statement for {path} ({member}). Restore it, run safix merge for a conflict, or review with safix sign {path}."
                    )));
                }
            }
            return Ok(0);
        };
        let record = Statement::verify(
            &bytes,
            &roster.repository,
            &roster.signers,
            path,
            &self.directory,
        )
        .map_err(|error| {
            fail(format!(
                "{path}: {error} Use safix merge for a conflict or safix sign {path} after review."
            ))
        })?;
        record.verify_members(self.paths.iter().map(String::as_str))?;
        for member in &self.paths {
            let value = read(root, member)?;
            record.verify_bytes(member, value.as_deref())?;
            if let Some(value) = value {
                put(store, member, &value)?;
            }
        }
        self.statement = Some(bytes);
        Ok(record.serial)
    }

    pub fn history(&self, ws: &Workspace, root: &Path, path: &str, roster: &Roster) -> Result<u64> {
        let statement = statement_path(path);
        let mut highest = 0;
        let raw = trust::git(
            ws,
            root,
            &[
                "log",
                "--full-history",
                "-m",
                "--raw",
                "--no-abbrev",
                "--no-renames",
                "--format=",
                "HEAD",
                "--",
                &statement,
            ],
        )?;
        let mut seen = BTreeSet::new();
        for line in raw.split(|b| *b == b'\n').filter(|l| l.starts_with(b":")) {
            let Some(hash) = line.split(|b| *b == b' ').nth(3) else {
                return Err(super::malformed());
            };
            if hash.iter().all(|b| *b == b'0') || !seen.insert(hash) {
                continue;
            }
            let blob = trust::git(
                ws,
                root,
                &[
                    "cat-file",
                    "blob",
                    std::str::from_utf8(hash).map_err(|_| super::malformed())?,
                ],
            )?;
            if let Ok(entry) = Statement::parse(&blob)
                && entry.serial > highest
                && entry.repository == roster.repository
                && entry.path == path
                && Statement::verify(
                    &blob,
                    &roster.repository,
                    &roster.signers,
                    path,
                    &self.directory,
                )
                .is_ok()
            {
                highest = entry.serial;
            }
        }
        Ok(highest)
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
