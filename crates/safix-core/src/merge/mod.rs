//! Three-way resolution of encrypted Git stages and their companion records.

mod document;
mod driver;
mod repository;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use crate::ciphertext::{Format, Identities};
use crate::git::Git;
use crate::model::{Placement, Placements};
use crate::progress::{Progress, note};
use crate::secret::Secret;
use crate::workspace::beneath;
use crate::{Error, Result, Workspace, age_audience, stamps};
use document::{Entries, Layout};
pub use driver::{drive, setup};
pub(crate) use repository::{Index, index};
use repository::{Operation, Repo, Scratch, Stages};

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
type Files = BTreeMap<String, Option<Vec<u8>>>;

fn layouts(placements: &Placements) -> Result<BTreeMap<String, Layout>> {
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
    let mut base = open(base)?;
    let mut ours = open(ours)?;
    let mut theirs = open(theirs)?;
    Ok(layout
        .keys
        .iter()
        .map(|key| {
            (
                key.clone(),
                Versions {
                    base: base.remove(key),
                    ours: ours.remove(key),
                    theirs: theirs.remove(key),
                },
            )
        })
        .collect())
}

fn load(
    repo: &Repo<'_>,
    scratch: &Scratch,
    stages: &Stages,
    serial: usize,
) -> Result<[Option<PathBuf>; 3]> {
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
                .push(Entry { name, placement: p });
        }
    }
    groups
}

struct Resolution<'a> {
    repo: Repo<'a>,
    index: Index,
    operation: Operation,
    docs: Documents,
}

impl Resolution<'_> {
    fn label(&self, side: Side, stamp: &str) -> Result<String> {
        let rev = match side {
            Side::Ours => "HEAD",
            Side::Theirs => self.operation.incoming.as_str(),
        };
        let commit = self.repo.text(&["rev-parse", "--verify", "--short", rev])?;
        let record = self
            .repo
            .record(&self.index, stamp, side, &self.operation)?;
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
    ) -> Result<bool> {
        let digest = age_audience::audience_digest(recipients);
        let mut existed = false;
        let [_, ours, theirs] = sides;
        for (label, side, path) in [("ours", Side::Ours, ours), ("theirs", Side::Theirs, theirs)] {
            let bytes = self
                .repo
                .record(&self.index, record, side, &self.operation)?;
            existed |= bytes.is_some();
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
            note(progress, &format!("{record} ({label}): {status}."));
        }
        note(
            progress,
            &format!("Declared raw age recipients: {}", recipients.join(", ")),
        );
        Ok(existed)
    }

    fn choose(
        &self,
        group: &[Entry<'_>],
        choices: &Choices,
        ask: &mut impl FnMut(&Conflict<'_>) -> Option<Side>,
    ) -> Result<Option<Side>> {
        let mut explicit = choices.all;
        let mut versions = group.iter().filter_map(|e| e.version(&self.docs));
        for e in group {
            if let Some(&side) = choices.entries.get(e.name)
                && explicit.replace(side).is_some_and(|other| other != side)
            {
                return Err(fail("Choose one side for all outputs of a generator."));
            }
        }
        for side in [Side::Ours, Side::Theirs] {
            if versions.clone().all(|values| values.agrees(side)) {
                return Ok(Some(side));
            }
        }
        if explicit.is_some() {
            return Ok(explicit);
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
        let names: Vec<_> = group.iter().map(|e| e.name).collect();
        Ok(ask(&Conflict {
            names: &names,
            ours: self.label(Side::Ours, stamp)?,
            theirs: self.label(Side::Theirs, stamp)?,
            values,
        }))
    }

    fn companion(&self, path: &str, side: Side, present: bool, files: &mut Files) -> Result<()> {
        let record = if present {
            self.repo.record(&self.index, path, side, &self.operation)?
        } else {
            None
        };
        if !self.index.contains_key(path) {
            let staged = self.repo.staged(path)?;
            if staged == record {
                return Ok(());
            }
            self.repo.require_unchanged(path, staged.as_deref())?;
        }
        files.insert(path.to_owned(), record);
        Ok(())
    }

    fn compatible(&self, group: &[Entry<'_>], side: Side) -> Result<bool> {
        for entry in group {
            let p = entry.placement;
            if p.public.is_none()
                && !self.docs.contains_key(&p.file)
                && self.repo.staged(&p.file)?
                    != self
                        .repo
                        .record(&self.index, &p.file, side, &self.operation)?
            {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn resolve(
        &mut self,
        placements: &Placements,
        choices: &Choices,
        ask: &mut impl FnMut(&Conflict<'_>) -> Option<Side>,
    ) -> Result<(BTreeMap<String, Entries>, Files)> {
        let mut documents = BTreeMap::new();
        let mut files = Files::new();
        let mut unresolved = Vec::new();
        let mut answered = BTreeSet::new();
        for group in groups(placements).into_values() {
            if !group.iter().any(|e| {
                e.version(&self.docs).is_some()
                    || self.index.contains_key(e.placement.stored_file())
                    || self.index.contains_key(&e.placement.stamp_record)
                    || self.index.contains_key(&e.placement.definition_record)
            }) {
                continue;
            }
            for e in &group {
                if choices.entries.contains_key(e.name) && !answered.insert(e.name) {
                    return Err(fail(format!(
                        "Ambiguous entry {}. Use a blanket choice or the terminal.",
                        e.name
                    )));
                }
            }
            let selected = if group.iter().any(|e| e.version(&self.docs).is_some()) {
                self.choose(&group, choices, ask)?
            } else if self.compatible(&group, Side::Ours)? {
                Some(Side::Ours)
            } else {
                Some(Side::Theirs)
            };
            let Some(side) = selected else {
                unresolved.extend(group.iter().map(|e| e.name));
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
                for path in [&p.stamp_record, &p.definition_record]
                    .into_iter()
                    .chain(&p.public)
                {
                    if changed || self.index.contains_key(path) {
                        self.companion(path, side, present, &mut files)?;
                    }
                }
            }
        }
        if !unresolved.is_empty() {
            return Err(fail(format!(
                "Unresolved entries: {}. Use safix merge --ours <entry> or --theirs <entry>.",
                unresolved.join(", ")
            )));
        }
        if let Some(name) = choices
            .entries
            .keys()
            .find(|name| !answered.contains(name.as_str()))
        {
            return Err(fail(format!("No conflicted entry named {name}.")));
        }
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
pub fn preflight() -> Result<()> {
    let git = Git::from_environment();
    let root = git.repository_root()?;
    let repo = Repo {
        git: &git,
        root: &root,
    };
    if repo.conflicts()?.keys().any(|p| {
        let path = Path::new(p);
        path.ends_with("flake.lock")
            || path.extension().is_some_and(|ext| {
                ext.eq_ignore_ascii_case("nix") || ext.eq_ignore_ascii_case("toml")
            })
    }) {
        return Err(declarations());
    }
    Ok(())
}

/// Resolve governed conflicts and return the Git command to run next.
///
/// # Errors
/// Refuses ambiguous choices, unreadable stages and unverifiable writes.
pub fn run(
    workspace: &Workspace,
    choices: &Choices,
    progress: &dyn Progress,
    mut ask: impl FnMut(&Conflict<'_>) -> Option<Side>,
) -> Result<&'static str> {
    let placements = workspace.placements().map_err(|_| declarations())?;
    workspace.audiences().map_err(|_| declarations())?;
    let layouts = layouts(placements)?;
    let repo = Repo::vault(workspace);
    let index = repo.conflicts()?;
    let operation = repo.operation(&index)?;
    let scratch = Scratch::new(repo.root)?;
    let mut resolution = Resolution {
        repo,
        index,
        operation,
        docs: Documents::new(),
    };
    let ids = Identities::from_environment()?;
    let mut age_records = BTreeSet::new();
    for (n, (path, layout)) in layouts.iter().enumerate() {
        if let Some(stages) = resolution.index.get(path) {
            let paths = load(&resolution.repo, &scratch, stages, n)?;
            if layout.format == Format::Age {
                let record = age_audience::record_for(placements, path).ok_or_else(declarations)?;
                if resolution.review_age(record, &paths, audience(workspace, path)?, progress)? {
                    age_records.insert(record);
                }
            }
            let values = compare(
                layout,
                paths.each_ref().map(Option::as_deref),
                &ids,
                audience(workspace, path)?,
            )?;
            resolution.docs.insert(path.clone(), values);
        }
    }
    let (documents, mut files) = resolution.resolve(placements, choices, &mut ask)?;
    for (n, (path, entries)) in documents.into_iter().enumerate() {
        let layout = layouts.get(&path).ok_or_else(declarations)?;
        let recipients = audience(workspace, &path)?;
        let candidate = scratch.0.join(format!("sealed-{n}"));
        let bytes = if entries.is_empty() {
            None
        } else {
            layout.seal(&candidate, &entries, recipients, &ids)?;
            Some(fs::read(candidate).map_err(|_| fail("Cannot read verified document."))?)
        };
        if layout.format == Format::Age
            && let Some(record) = age_audience::record_for(placements, &path)
            && age_records.contains(record)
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
    if files.is_empty() && !policy_conflict {
        return Err(fail(
            "No unmerged governed files. Inspect git status; a text merge cannot be authenticated without decryption.",
        ));
    }
    publish(&resolution.repo, &scratch, files)?;
    Ok(resolution.operation.next)
}
