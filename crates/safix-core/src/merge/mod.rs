//! Three-way resolution of encrypted Git stages and their companion records.

mod document;
mod driver;
mod repository;
mod rotation;
mod vault;

pub(crate) use vault::check_pointer;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use crate::ciphertext::{Format, Identities};
use crate::git::Git;
use crate::model::{Placement, Placements};
use crate::progress::{Progress, note};
use crate::secret::Secret;
use crate::signing::Merging;
use crate::workspace::{DeclarationSource, beneath, declaration_source};
use crate::{Error, Result, Workspace, age_audience, stamps};
pub(crate) use document::{Entries, Layout};
pub use driver::{drive, setup};
pub(crate) use repository::{Index, Operation, Repo, index};
use repository::{Scratch, Stages};

fn fail(reason: impl Into<String>) -> Error {
    Error::Merge {
        reason: reason.into(),
    }
}

/// Which Git index stage to take, independent of branch names.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Side {
    /// Stage two, the current checkout.
    Ours,
    /// Stage three, the other change.
    Theirs,
}

/// Public labels and an explicit, terminal-only way to inspect a choice.
pub struct Conflict<'a> {
    /// Entry names that must move together.
    pub names: &'a [&'a str],
    /// Current commit and timestamp.
    pub ours: String,
    /// Incoming commit and timestamp.
    pub theirs: String,
    values: &'a Versions,
}

impl Conflict<'_> {
    /// Reveal the disputed value only on explicit request.
    ///
    /// # Errors
    /// Returns the terminal's write error.
    pub fn reveal(&self, side: Side, out: &mut impl Write) -> io::Result<()> {
        match self.values.side(side) {
            None => out.write_all(b"(deleted)"),
            Some(value) => {
                for byte in value.expose() {
                    for escaped in std::ascii::escape_default(*byte) {
                        out.write_all(&[escaped])?;
                    }
                }
                Ok(())
            }
        }
    }
}

/// Explicit answers; a blanket answer applies only to disputed values.
#[derive(Default)]
pub struct Choices {
    /// Per-entry answers.
    pub entries: BTreeMap<String, Side>,
    /// A blanket answer, mutually exclusive with individual ones.
    pub all: Option<Side>,
}

struct Answers<'a> {
    choices: &'a Choices,
    used: BTreeSet<&'a str>,
    unresolved: Vec<String>,
}

impl Answers<'_> {
    fn named(&mut self, name: &str, qualified: &str, answer: &mut Option<Side>) -> Result<()> {
        for key in [name, qualified] {
            let Some((key, &side)) = self.choices.entries.get_key_value(key) else {
                continue;
            };
            if !self.used.insert(key) {
                return Err(fail(format!(
                    "Ambiguous entry {name}. Choose by user/entry or use the terminal."
                )));
            }
            if answer.replace(side).is_some_and(|old| old != side) {
                return Err(fail("Choose one side for all outputs of a generator."));
            }
        }
        Ok(())
    }

    fn finish(self) -> Result<()> {
        if !self.unresolved.is_empty() {
            return Err(fail(format!(
                "Unresolved entries: {}. Use safix merge --ours <entry> or --theirs <entry>.",
                self.unresolved.join(", ")
            )));
        }
        if let Some(name) = self
            .choices
            .entries
            .keys()
            .find(|name| !self.used.contains(name.as_str()))
        {
            return Err(fail(format!("No conflicted entry named {name}.")));
        }
        Ok(())
    }
}

#[derive(Default)]
struct Versions {
    base: Option<Secret>,
    ours: Option<Secret>,
    theirs: Option<Secret>,
}

fn equal(a: Option<&Secret>, b: Option<&Secret>) -> bool {
    match (a, b) {
        (Some(a), Some(b)) => a.equals(b),
        (None, None) => true,
        _ => false,
    }
}

impl Versions {
    fn side(&self, side: Side) -> Option<&Secret> {
        match side {
            Side::Ours => self.ours.as_ref(),
            Side::Theirs => self.theirs.as_ref(),
        }
    }

    fn take(&mut self, side: Side) -> Option<Secret> {
        match side {
            Side::Ours => self.ours.take(),
            Side::Theirs => self.theirs.take(),
        }
    }

    fn agrees(&self, side: Side) -> bool {
        let selected = self.side(side);
        let other = self.side(if side == Side::Ours {
            Side::Theirs
        } else {
            Side::Ours
        });
        equal(selected, other) || equal(other, self.base.as_ref())
    }
}

type Documents = BTreeMap<String, BTreeMap<String, Versions>>;
pub(crate) type Files = BTreeMap<String, Option<Vec<u8>>>;

pub(crate) fn layouts(placements: &Placements) -> Result<BTreeMap<String, Layout>> {
    let mut layouts = BTreeMap::new();
    for p in placements
        .0
        .values()
        .flat_map(BTreeMap::values)
        .filter(|p| p.public.is_none())
    {
        let layout = layouts.entry(p.file.clone()).or_insert_with(|| Layout {
            format: p.format,
            keys: BTreeSet::new(),
        });
        if layout.format != p.format {
            return Err(fail(
                "Conflicting storage formats. Resolve declarations first.",
            ));
        }
        layout.keys.insert(p.key.clone());
    }
    Ok(layouts)
}

fn compare(
    layout: &Layout,
    paths: [Option<&Path>; 3],
    ids: &Identities,
    audience: &[String],
) -> Result<BTreeMap<String, Versions>> {
    let [base, ours, theirs] = paths;
    if layout.format != Format::Age {
        let previous = base
            .map(document::recipients)
            .transpose()?
            .unwrap_or_default();
        for side in [ours, theirs].into_iter().flatten() {
            let retained = document::recipients(side)?;
            if previous
                .iter()
                .any(|r| audience.contains(r) && !retained.contains(r))
            {
                return Err(fail(
                    "A declared recipient was removed on one side. Resolve the declarations first.",
                ));
            }
        }
    }
    let open = |path: Option<&Path>| {
        path.map_or_else(|| Ok(Entries::new()), |path| layout.open(path, ids))
    };
    let mut versions: BTreeMap<_, _> = layout
        .keys
        .iter()
        .map(|key| (key.clone(), Versions::default()))
        .collect();
    for (key, value) in open(base)? {
        versions.entry(key).or_default().base = Some(value);
    }
    for (key, value) in open(ours)? {
        versions.entry(key).or_default().ours = Some(value);
    }
    for (key, value) in open(theirs)? {
        versions.entry(key).or_default().theirs = Some(value);
    }
    Ok(versions)
}

fn load(
    repo: &Repo<'_>,
    scratch: &Scratch,
    stages: &Stages,
    serial: usize,
    signed: Option<&Merging>,
    path: &str,
) -> Result<[Option<PathBuf>; 3]> {
    if let Some(inputs) = signed {
        let [base, ours, theirs] = inputs.versions(path)?;
        let copy = |data: Option<&[u8]>, n| {
            data.map(|b| scratch.file(&format!("{serial}-{n}"), b))
                .transpose()
        };
        return Ok([copy(base, 1)?, copy(ours, 2)?, copy(theirs, 3)?]);
    }
    let blob = |id: &Option<String>, n: u8| -> Result<Option<PathBuf>> {
        repo.stage_blob(stages, id.as_deref())?
            .map(|bytes| scratch.file(&format!("{serial}-{n}"), &bytes))
            .transpose()
    };
    Ok([
        blob(&stages.base, 1)?,
        blob(&stages.ours, 2)?,
        blob(&stages.theirs, 3)?,
    ])
}

struct Entry<'a> {
    name: &'a str,
    qualified: String,
    placement: &'a Placement,
}

impl Entry<'_> {
    fn version<'a>(&self, docs: &'a Documents) -> Option<&'a Versions> {
        let p = self.placement;
        if p.public.is_some() {
            return None;
        }
        docs.get(&p.file)?.get(&p.key)
    }
}

fn groups(placements: &Placements) -> BTreeMap<(&str, &str), Vec<Entry<'_>>> {
    let mut groups = BTreeMap::new();
    let mut seen = BTreeSet::new();
    for (user, held) in &placements.0 {
        for (name, p) in held {
            if !seen.insert((p.stored_file(), &p.key)) {
                continue;
            }
            let owner = placements.minted_by(user, name).unwrap_or(&p.owner);
            let producer = placements
                .producer_of(owner, name)
                .map_or(name.as_str(), |(n, _)| n);
            groups
                .entry((owner, producer))
                .or_insert_with(Vec::new)
                .push(Entry {
                    name,
                    qualified: format!("{owner}/{name}"),
                    placement: p,
                });
        }
    }
    groups
}

struct Resolution<'a> {
    repo: Repo<'a>,
    index: Index,
    operation: Operation,
    docs: Documents,
    scratch: &'a Scratch,
    ids: &'a Identities,
    layouts: &'a BTreeMap<String, Layout>,
    opened: BTreeMap<(String, u8), Entries>,
    signed: Option<Merging>,
}

impl Resolution<'_> {
    fn record(&self, path: &str, side: Side) -> Result<Option<Vec<u8>>> {
        if let Some(inputs) = &self.signed {
            return Ok(inputs.side(path, side)?.map(<[u8]>::to_vec));
        }
        self.repo.record(&self.index, path, side, &self.operation)
    }
    fn staged(&self, path: &str) -> Result<Option<Vec<u8>>> {
        if let Some(inputs) = &self.signed {
            return Ok(inputs.staged(path)?.map(<[u8]>::to_vec));
        }
        self.repo.staged(path)
    }
    fn label(&self, side: Side, stamp: &str) -> Result<String> {
        let rev = match side {
            Side::Ours => "HEAD",
            Side::Theirs => self.operation.incoming.as_str(),
        };
        let commit = self.repo.text(&["rev-parse", "--verify", "--short", rev])?;
        let record = if stamp.is_empty() {
            None
        } else {
            self.record(stamp, side)?
        };
        let when = record
            .as_deref()
            .and_then(|v| std::str::from_utf8(v).ok())
            .and_then(stamps::parse)
            .map_or_else(
                || "no timestamp".to_owned(),
                |s| format!("updated {} (Unix seconds)", s.updated),
            );
        Ok(format!("{rev} {commit}, {when}"))
    }

    fn review_age(
        &self,
        record: &str,
        sides: &[Option<PathBuf>; 3],
        recipients: &[String],
        progress: &dyn Progress,
    ) -> Result<(bool, bool)> {
        let digest = age_audience::audience_digest(recipients);
        let mut existed = false;
        let mut changed = false;
        let [_, ours, theirs] = sides;
        for (label, side, path) in [("ours", Side::Ours, ours), ("theirs", Side::Theirs, theirs)] {
            let bytes = self.record(record, side)?;
            existed |= bytes.is_some();
            if let Some(bytes) = &bytes {
                crate::records::Sidecar::Audience.check(bytes)?;
            }
            let recorded = bytes
                .as_deref()
                .and_then(|b| std::str::from_utf8(b).ok())
                .and_then(age_audience::recorded);
            let mut status = "no usable record";
            if let (Some((audience, ciphertext)), Some(path)) = (recorded, path) {
                let data = fs::read(path).map_err(|_| fail("Cannot read raw age ciphertext."))?;
                if ciphertext == age_audience::ciphertext_digest(&data) {
                    status = if audience == digest {
                        "same audience"
                    } else {
                        "a different audience"
                    };
                }
            }
            if self.signed.is_some() && path.is_some() {
                if status == "no usable record" {
                    return Err(fail(format!(
                        "Restore the signed age audience {record} before merging."
                    )));
                }
                changed |= status == "a different audience";
            }
            note(progress, &format!("{record} ({label}): {status}."));
        }
        note(
            progress,
            &format!("Declared raw age recipients: {}", recipients.join(", ")),
        );
        Ok((existed, changed))
    }

    fn choose(
        &self,
        group: &[Entry<'_>],
        answers: &mut Answers<'_>,
        ask: &mut impl FnMut(&Conflict<'_>) -> Option<Side>,
    ) -> Result<Option<Side>> {
        let mut explicit = None;
        let mut versions = group.iter().filter_map(|e| e.version(&self.docs));
        for e in group {
            answers.named(e.name, &e.qualified, &mut explicit)?;
        }
        if explicit.is_some() {
            return Ok(explicit);
        }
        for side in [Side::Ours, Side::Theirs] {
            if versions.clone().all(|values| values.agrees(side)) {
                return Ok(Some(side));
            }
        }
        if answers.choices.all.is_some() {
            return Ok(answers.choices.all);
        }
        let Some(values) = versions
            .find(|v| !v.agrees(Side::Ours))
            .or_else(|| group.iter().find_map(|e| e.version(&self.docs)))
        else {
            return Err(fail("Cannot associate a record with a value."));
        };
        let stamp = &group
            .iter()
            .find(|e| {
                e.version(&self.docs)
                    .is_some_and(|v| std::ptr::eq(v, values))
            })
            .ok_or_else(|| fail("Cannot identify timestamp."))?
            .placement
            .stamp_record;
        let names: Vec<_> = group.iter().map(|e| e.qualified.as_str()).collect();
        Ok(ask(&Conflict {
            names: &names,
            ours: self.label(Side::Ours, stamp)?,
            theirs: self.label(Side::Theirs, stamp)?,
            values,
        }))
    }

    fn companion(&self, path: &str, side: Side, present: bool, files: &mut Files) -> Result<()> {
        let record = if present {
            self.record(path, side)?
        } else {
            None
        };
        if !self.index.contains_key(path) {
            let staged = self.staged(path)?;
            if staged == record {
                return Ok(());
            }
            self.repo.require_unchanged(path, staged.as_deref())?;
        }
        files.insert(path.to_owned(), record);
        Ok(())
    }

    fn read_entries(&mut self, path: &str, stage: u8, bytes: Option<&[u8]>) -> Result<()> {
        let key = (path.to_owned(), stage);
        let serial = self.opened.len();
        if let std::collections::btree_map::Entry::Vacant(slot) = self.opened.entry(key) {
            let entries = if let Some(data) = bytes {
                let file = self.scratch.file(&format!("record-{serial}"), data)?;
                self.layouts
                    .get(path)
                    .ok_or_else(declarations)?
                    .open(&file, self.ids)?
            } else {
                Entries::new()
            };
            slot.insert(entries);
        }
        Ok(())
    }

    fn compatible(&mut self, group: &[Entry<'_>], side: Side) -> Result<bool> {
        for entry in group {
            let p = entry.placement;
            if p.public.is_some() || self.docs.contains_key(&p.file) {
                continue;
            }
            let staged = self.staged(&p.file)?;
            let other = self.record(&p.file, side)?;
            if staged == other {
                continue;
            }
            let stage = if side == Side::Ours { 2 } else { 3 };
            self.read_entries(&p.file, 0, staged.as_deref())?;
            self.read_entries(&p.file, stage, other.as_deref())?;
            let value = |n| {
                self.opened
                    .get(&(p.file.clone(), n))
                    .and_then(|e| e.get(&p.key))
            };
            if !equal(value(0), value(stage)) {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn undeclared(
        &mut self,
        answers: &mut Answers<'_>,
        ask: &mut impl FnMut(&Conflict<'_>) -> Option<Side>,
        documents: &mut BTreeMap<String, Entries>,
    ) -> Result<()> {
        for (path, entries) in std::mem::take(&mut self.docs) {
            let layout = self.layouts.get(&path).ok_or_else(declarations)?;
            for (key, mut values) in entries {
                if layout.keys.contains(&key) {
                    continue;
                }
                let qualified = format!("{path}/{key}");
                let mut selected = None;
                answers.named(&key, &qualified, &mut selected)?;
                let label = format!("{qualified} (no longer declared)");
                let side = selected
                    .or_else(|| {
                        [Side::Ours, Side::Theirs]
                            .into_iter()
                            .find(|s| values.agrees(*s))
                    })
                    .or(answers.choices.all);
                let side = match side {
                    Some(side) => Some(side),
                    None => ask(&Conflict {
                        names: &[&label],
                        ours: self.label(Side::Ours, "")?,
                        theirs: self.label(Side::Theirs, "")?,
                        values: &values,
                    }),
                };
                let Some(side) = side else {
                    answers.unresolved.push(label);
                    continue;
                };
                if let Some(value) = values.take(side) {
                    documents
                        .entry(path.clone())
                        .or_default()
                        .insert(key, value);
                }
            }
        }
        Ok(())
    }

    fn seal(
        &self,
        workspace: &Workspace,
        documents: BTreeMap<String, Entries>,
        age_records: &BTreeSet<&str>,
        files: &mut Files,
    ) -> Result<()> {
        for (n, (path, entries)) in documents.into_iter().enumerate() {
            let layout = self.layouts.get(&path).ok_or_else(declarations)?;
            let recipients = audience(workspace, &path)?;
            let candidate = self.scratch.0.join(format!("sealed-{n}"));
            let bytes = if entries.is_empty() {
                None
            } else {
                layout.seal(&candidate, &entries, recipients, self.ids)?;
                Some(fs::read(candidate).map_err(|_| fail("Cannot read verified document."))?)
            };
            if layout.format == Format::Age
                && let Some(record) = age_audience::record_for(workspace.placements()?, &path)
                && (self.signed.is_some() || age_records.contains(record))
            {
                files.insert(
                    record.to_owned(),
                    bytes.as_deref().map(|data| {
                        age_audience::line(&age_audience::audience_digest(recipients), data)
                            .into_bytes()
                    }),
                );
            }
            files.insert(path, bytes);
        }
        Ok(())
    }

    fn resolve(
        &mut self,
        ws: &Workspace,
        placements: &Placements,
        choices: &Choices,
        ask: &mut impl FnMut(&Conflict<'_>) -> Option<Side>,
    ) -> Result<(BTreeMap<String, Entries>, Files)> {
        let mut documents = BTreeMap::new();
        let mut files = Files::new();
        let mut answers = Answers {
            choices,
            used: BTreeSet::new(),
            unresolved: Vec::new(),
        };
        for group in groups(placements).into_values() {
            let rotation = self.rotation(ws, &group, &mut answers)?;
            if rotation.is_none()
                && !group.iter().any(|e| {
                    e.version(&self.docs).is_some()
                        || self.index.contains_key(e.placement.stored_file())
                        || self.index.contains_key(&e.placement.stamp_record)
                        || self.index.contains_key(&e.placement.definition_record)
                })
            {
                continue;
            }
            for entry in &group {
                use crate::records::Sidecar;
                let p = entry.placement;
                for (kind, path) in [
                    (Sidecar::Stamp, &p.stamp_record),
                    (Sidecar::Definition, &p.definition_record),
                ] {
                    for side in [Side::Ours, Side::Theirs] {
                        if let Some(bytes) = self.record(path, side)? {
                            kind.check(&bytes)?;
                        }
                    }
                }
            }
            let selected = if rotation.is_some() {
                rotation
            } else if group.iter().any(|e| e.version(&self.docs).is_some()) {
                self.choose(&group, &mut answers, ask)?
            } else if self.compatible(&group, Side::Ours)? {
                Some(Side::Ours)
            } else {
                Some(Side::Theirs)
            };
            let Some(side) = selected else {
                answers
                    .unresolved
                    .extend(group.iter().map(|e| e.qualified.clone()));
                continue;
            };
            if !self.compatible(&group, side)? {
                return Err(fail(
                    "Cannot match the staged generator outputs to one side. Resolve the group together.",
                ));
            }
            let changed = group
                .iter()
                .filter_map(|e| e.version(&self.docs))
                .any(|v| !equal(v.ours.as_ref(), v.theirs.as_ref()));
            for entry in group {
                let p = entry.placement;
                let mut present = true;
                if p.public.is_none()
                    && let Some(doc) = self.docs.get_mut(&p.file)
                {
                    let entries = documents.entry(p.file.clone()).or_insert_with(Entries::new);
                    if let Some(value) = doc.get_mut(&p.key).and_then(|v| v.take(side)) {
                        entries.insert(p.key.clone(), value);
                    } else {
                        present = false;
                    }
                }
                if rotation.is_some() {
                    self.companion(&crate::service_rotation::path(p), side, present, &mut files)?;
                }
                for path in [&p.stamp_record, &p.definition_record]
                    .into_iter()
                    .chain(&p.public)
                {
                    if rotation.is_some() || changed || self.index.contains_key(path) {
                        self.companion(path, side, present, &mut files)?;
                    }
                }
            }
        }
        self.undeclared(&mut answers, ask, &mut documents)?;
        answers.finish()?;
        Ok((documents, files))
    }
}

fn audience<'a>(workspace: &'a Workspace, path: &str) -> Result<&'a [String]> {
    workspace
        .audiences()?
        .for_file(path)
        .map(|a| a.recipients.as_slice())
        .ok_or_else(|| Error::NoAudienceForFile {
            file: path.to_owned(),
        })
}

fn publish(repo: &Repo<'_>, scratch: &Scratch, files: Files) -> Result<()> {
    let mut prepared = Vec::new();
    for (n, (relative, bytes)) in files.iter().enumerate() {
        let path = beneath(repo.root, relative, false)?;
        if bytes.is_some()
            && let Some(parent) = path.parent()
        {
            fs::create_dir_all(parent)
                .map_err(|_| fail(format!("Cannot create {}.", parent.display())))?;
        }
        let candidate = bytes
            .as_deref()
            .map(|b| scratch.file(&format!("final-{n}"), b))
            .transpose()?;
        prepared.push((relative, path, candidate));
    }
    let _quiet = crate::scratch::quiet();
    if crate::scratch::interrupted().is_some() {
        return Err(fail("Interrupted before publishing the merge."));
    }
    for (_, path, candidate) in &prepared {
        if let Some(candidate) = candidate {
            fs::rename(candidate, path)
                .map_err(|_| fail(format!("Cannot replace {}.", path.display())))?;
        } else if path
            .try_exists()
            .map_err(|_| fail("Cannot inspect deletion."))?
        {
            fs::remove_file(path).map_err(|_| fail("Cannot remove deleted entry."))?;
        }
    }
    if !prepared.is_empty() {
        let mut args = vec!["add", "--"];
        args.extend(prepared.iter().map(|(relative, _, _)| relative.as_str()));
        repo.run(&args)?;
        for (relative, expected) in files {
            if repo.staged(&relative)? != expected {
                return Err(fail(format!(
                    "Git changed {relative} while staging it. Check attributes and filters before continuing."
                )));
            }
        }
    }
    Ok(())
}

fn declarations() -> Error {
    fail("Resolve and stage the safix.toml or Nix declarations first, then run safix merge.")
}

/// Check declarations before workspace discovery can evaluate them.
///
/// # Errors
/// Refuses unresolved declarations or an inaccessible index.
pub fn preflight(nix: &crate::nix::Nix) -> Result<()> {
    let git = Git::from_environment();
    let root = git.repository_root()?;
    let repo = Repo {
        git: &git,
        root: &root,
    };
    let index = repo.conflicts()?;
    if index.is_empty() {
        return Ok(());
    }
    let reject = |name: &str| {
        fail(format!(
            "Conflicted: {name}. Resolve and stage the declarations first, then run safix merge."
        ))
    };
    let check = |name: &str| {
        if index.contains_key(name) {
            Err(reject(name))
        } else {
            Ok(())
        }
    };
    if nix.entry().is_none() {
        check(crate::declaration_file::FILE_NAME)?;
    }
    if let DeclarationSource::DeclarationFile { path } =
        declaration_source(nix, &root).map_err(|_| declarations())?
    {
        crate::declaration_file::read_files(&path, &root, &check).map_err(|e| match e {
            Error::Merge { .. } => e,
            _ => declarations(),
        })?;
        return Ok(());
    }
    let blocked: Vec<_> = index
        .keys()
        .filter(|p| {
            let path = Path::new(p);
            path.ends_with("flake.lock")
                || path.extension().is_some_and(|ext| {
                    ext.eq_ignore_ascii_case("nix") || ext.eq_ignore_ascii_case("toml")
                })
        })
        .map(String::as_str)
        .collect();
    if blocked.is_empty() {
        Ok(())
    } else {
        Err(reject(&blocked.join(", ")))
    }
}

fn review_recipients(
    workspace: &Workspace,
    path: &str,
    ours: Option<&Path>,
    audience: &[String],
    progress: &dyn Progress,
) -> Result<bool> {
    let current = ours
        .map(document::recipients)
        .transpose()?
        .unwrap_or_default();
    let mut additions = false;
    for key in audience.iter().filter(|key| !current.contains(key)) {
        let holders = workspace
            .recipients()
            .map_err(|_| declarations())?
            .holders_of(std::slice::from_ref(key));
        let names = if holders.named.is_empty() {
            "no named subject".to_owned()
        } else {
            holders.named.join(", ")
        };
        note(progress, &format!("{path}: new recipient {names}: {key}"));
        additions = true;
    }
    Ok(additions)
}

fn merge_outer_rules(workspace: &Workspace) -> Result<bool> {
    if workspace.root() == workspace.vault_root() {
        return Ok(false);
    }
    let root = Repo {
        git: workspace.git(),
        root: workspace.root(),
    };
    let rules = Merging::outer(workspace, &root)?;
    if rules.is_empty() {
        return Ok(false);
    }
    publish(&root, &Scratch::new(root.root)?, rules)?;
    Ok(true)
}

/// Resolve governed conflicts and return the Git command to run next.
///
/// # Errors
/// Refuses ambiguous choices, unreadable stages and unverifiable writes.
pub fn run(
    nix: crate::nix::Nix,
    prompt: &mut dyn crate::generate::Interaction,
    choices: &Choices,
    progress: &dyn Progress,
    mut ask: impl FnMut(&Conflict<'_>) -> Option<Side>,
    confirm: impl FnOnce() -> bool,
) -> Result<(PathBuf, String)> {
    let workspace = &Workspace::discover_roots(nix).map_err(|_| declarations())?;
    let placements = workspace.placements().map_err(|_| declarations())?;
    workspace.audiences().map_err(|_| declarations())?;
    let layouts = layouts(placements)?;
    let repo = Repo::vault(workspace);
    crate::service_rotation::refuse_interrupted(&repo)?;
    let outer_rules = merge_outer_rules(workspace)?;
    let (merging_pointer, author) = vault::start(workspace, &repo)?;
    let index = repo.conflicts()?;
    let operation = repo.operation(&index)?;
    let signed = Merging::open(
        workspace, &index, &repo, &operation, progress, prompt, author,
    )?;
    let scratch = Scratch::new(repo.root)?;
    let ids = Identities::from_environment()?;
    let mut resolution = Resolution {
        repo,
        index,
        operation,
        docs: Documents::new(),
        scratch: &scratch,
        ids: &ids,
        layouts: &layouts,
        opened: BTreeMap::new(),
        signed,
    };
    let mut current = BTreeMap::new();
    let mut age_records = BTreeSet::new();
    let mut additions = false;
    for (n, (path, layout)) in layouts.iter().enumerate() {
        if let Some(stages) = resolution.index.get(path) {
            let paths = load(
                &resolution.repo,
                &scratch,
                stages,
                n,
                resolution.signed.as_ref(),
                path,
            )?;
            if layout.format == Format::Age {
                let record = age_audience::record_for(placements, path).ok_or_else(declarations)?;
                let (existed, changed) =
                    resolution.review_age(record, &paths, audience(workspace, path)?, progress)?;
                additions |= changed;
                if existed {
                    age_records.insert(record);
                }
            }
            let values = compare(
                layout,
                paths.each_ref().map(Option::as_deref),
                &ids,
                audience(workspace, path)?,
            )?;
            if layout.format != Format::Age {
                let [_, ours, theirs] = paths;
                current.insert(path, (ours, theirs));
            }
            resolution.docs.insert(path.clone(), values);
        }
    }
    let (documents, mut files) = resolution.resolve(workspace, placements, choices, &mut ask)?;
    for (path, (ours, theirs)) in current {
        if documents.get(path).is_some_and(|d| !d.is_empty()) {
            additions |= review_recipients(
                workspace,
                path,
                ours.as_deref(),
                audience(workspace, path)?,
                progress,
            )?;
            if resolution.signed.is_some() && theirs.is_some() {
                additions |= review_recipients(
                    workspace,
                    path,
                    theirs.as_deref(),
                    audience(workspace, path)?,
                    progress,
                )?;
            }
        }
    }
    if additions && !confirm() {
        return Err(fail(
            "Review new recipients first. Use --accept-recipients only if you approve the listed access.",
        ));
    }
    resolution.seal(workspace, documents, &age_records, &mut files)?;
    if let Some(verified) = resolution.signed.take() {
        verified.finish(&mut files, &resolution.index)?;
    }
    publish_with_policy(
        workspace,
        &resolution,
        files,
        merging_pointer || outer_rules,
    )?;
    let next = vault::next(workspace, resolution.operation.next)?;
    Ok((workspace.vault_root().to_owned(), next))
}

fn publish_with_policy(
    workspace: &Workspace,
    resolution: &Resolution<'_>,
    mut files: Files,
    merging_pointer: bool,
) -> Result<()> {
    let root = Repo {
        git: workspace.git(),
        root: workspace.root(),
    };
    let policy = ".sops.yaml";
    let policy_conflict = if root.root == resolution.repo.root {
        resolution.index.contains_key(policy)
    } else {
        root.conflicts()?.contains_key(policy)
    };
    if policy_conflict {
        let policy_bytes = Some(
            workspace
                .policy_text()
                .map_err(|_| declarations())?
                .into_bytes(),
        );
        if root.root == resolution.repo.root {
            files.insert(policy.into(), policy_bytes);
        } else {
            publish(
                &root,
                &Scratch::new(root.root)?,
                Files::from([(policy.into(), policy_bytes)]),
            )?;
        }
    }
    if files.is_empty() && !policy_conflict && !merging_pointer {
        return Err(fail(
            "No unmerged governed files. Inspect git status; a text merge cannot be authenticated without decryption.",
        ));
    }
    publish(&resolution.repo, resolution.scratch, files)
}
