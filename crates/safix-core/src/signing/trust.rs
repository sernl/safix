//! The only mutable trust anchor is in the clone's Git directory.

use super::{
    BTreeMap, BTreeSet, Deserialize, Result, Roster, Serialize, Signers, Statement, Workspace,
    fail,
    history::{Lineage, Node, Scene, Version},
    read, sha256_hex,
};
use crate::terminal::say;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Stdio;

pub(crate) const CURRENT: &str = ".safix/roster";
const LOCAL: &str = "safix-trust";

pub(crate) fn archive(digest: &str) -> String {
    format!(".safix/rosters/{digest}")
}

pub(super) fn git(ws: &Workspace, root: &Path, args: &[&str]) -> Result<Vec<u8>> {
    let output = ws
        .git()
        .command(root)
        .args(["--literal-pathspecs", "--no-replace-objects"])
        .args(args)
        .stdin(Stdio::null())
        .output()
        .map_err(|_| fail("Cannot run git. Check the Git installation."))?;
    if !output.status.success() {
        return Err(fail(
            "Could not read Git history. Check that the clone has a HEAD and complete objects.",
        ));
    }
    Ok(output.stdout)
}

fn text(ws: &Workspace, root: &Path, args: &[&str]) -> Result<String> {
    String::from_utf8(git(ws, root, args)?)
        .map(|s| s.trim_end_matches('\n').to_owned())
        .map_err(|_| fail("Git returned a non-UTF-8 branch or path. Rename it before signing."))
}
pub(crate) fn local_path(ws: &Workspace) -> Result<PathBuf> {
    Ok(directory(ws)?.join(LOCAL))
}

fn directory(ws: &Workspace) -> Result<PathBuf> {
    let dir = ws.root().join(".git");
    if dir.is_dir() {
        return Ok(dir);
    }
    Ok(PathBuf::from(text(
        ws,
        ws.root(),
        &["rev-parse", "--path-format=absolute", "--git-common-dir"],
    )?))
}

// The record is replaced by rename, so lock a stable neighbour, not its inode.
pub(super) fn lock(ws: &Workspace) -> Result<fs::File> {
    let file = fs::File::options()
        .create(true)
        .truncate(false)
        .write(true)
        .open(directory(ws)?.join("safix-trust.lock"))
        .map_err(|_| fail("Cannot open the trust lock. Check Git directory permissions."))?;
    file.lock()
        .map_err(|_| fail("Cannot lock the clone's trust record. Check the Git directory."))?;
    Ok(file)
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Trust {
    pub repository: String,
    pub roster: String,
    pub serial: u64,
    pub branches: BTreeMap<String, BTreeMap<String, Version>>,
    #[serde(default)]
    pub placed: BTreeMap<String, BTreeMap<String, Place>>,
    pub trusted: Option<Roster>,
    pub declaration_commit: Option<String>,
    #[serde(default)]
    tips: BTreeMap<String, String>,
    #[serde(default)]
    lineage: BTreeSet<String>,
    #[serde(default)]
    active: String,
    #[serde(default)]
    pub verified: BTreeSet<String>,
    #[serde(default)]
    pub checked: BTreeMap<String, String>,
}

impl Trust {
    pub fn load(ws: &Workspace) -> Result<Option<Self>> {
        read(&directory(ws)?, LOCAL)?
            .map(|data| {
                serde_json::from_slice(&data).map_err(|_| {
                    fail("The clone's trust record cannot be read. If a newer release wrote it, upgrade safix. Compare fingerprints with safix trust before replacing it.")
                })
            })
            .transpose()
    }
    pub fn forget(ws: &Workspace) -> Result<()> {
        fs::remove_file(directory(ws)?.join(LOCAL)).map_err(|_| {
            fail("Cannot remove the trust record. Check the Git directory and its permissions.")
        })
    }
    pub fn save(&self, ws: &Workspace) -> Result<()> {
        let dir = directory(ws)?;
        let tmp = dir.join(format!("safix-trust-{}", super::repository_id()?));
        fs::write(&tmp, super::canonical(self)?)
            .and_then(|()| fs::rename(&tmp, dir.join(LOCAL)))
            .map_err(|_| fail("Cannot save the trust record. Check Git directory permissions."))
    }
    pub fn accept(
        &mut self,
        ws: &Workspace,
        bytes: &[u8],
        pins: Option<&str>,
        allow: bool,
    ) -> Result<Roster> {
        let (roster, older) = self.revalidate(ws, bytes, pins, allow)?;
        if let Some(name) = older {
            say!(
                "safix: --allow-older: roster {} on {name} may restore removed signers or readers.",
                roster.serial
            );
        }
        Ok(roster)
    }

    /// Recheck under the trust lock for each file. Only opening the session
    /// announces an older roster, not every file read under that same roster.
    pub fn revalidate(
        &mut self,
        ws: &Workspace,
        bytes: &[u8],
        pins: Option<&str>,
        allow: bool,
    ) -> Result<(Roster, Option<String>)> {
        let name = branch(ws, ws.root())?;
        let digest = sha256_hex(bytes);
        if pins.is_none()
            && self.roster == digest
            && self.tips.get(&name) == Some(&digest)
            && self.active == digest
        {
            return Ok((Roster::parse(bytes)?, None));
        }
        let chain = Chain::load(ws, bytes, pins)?;
        let tip = chain.tip;
        let prior = self.tips.get(&name);
        if let Some(newest) = &self.trusted {
            if newest.repository != tip.repository {
                return Err(fail(
                    "This roster names another repository. Compare fingerprints with safix trust.",
                ));
            }
            if !chain.records.contains_key(&self.roster) {
                self.check_fork(&chain.records, newest)?;
            }
            if prior.is_some_and(|hash| !chain.records.contains_key(hash))
                || (prior.is_none()
                    && (tip.serial < self.serial || self.restores(&chain.records, &tip, newest)))
            {
                if !allow || !self.lineage.contains(&digest) {
                    return Err(fail(format!(
                        "Untrusted or older roster on {name}. Restore this branch's roster or use --allow-older for a known ancestor."
                    )));
                }
                self.activate(&digest);
                return Ok((tip, Some(name)));
            }
        }
        self.activate(&digest);
        self.tips.insert(name, digest.clone());
        // A parallel roster with a higher number is not a newer one: it
        // may still list a signer the trusted roster removed.
        if self.trusted.is_none() || chain.records.contains_key(&self.roster) {
            self.repository.clone_from(&tip.repository);
            self.serial = tip.serial;
            self.trusted = Some(tip.clone());
            self.roster = digest;
            self.lineage = chain.records.into_keys().collect();
        }
        Ok((tip, None))
    }

    /// What was verified under one roster says nothing under another.
    pub fn activate(&mut self, roster: &str) {
        if self.active != roster {
            self.verified.clear();
            self.checked.clear();
            roster.clone_into(&mut self.active);
        }
    }

    /// A parallel branch may add readers, but it must not restore one the
    /// trusted roster removed from their shared history.
    fn restores(&self, records: &BTreeMap<String, Roster>, tip: &Roster, newest: &Roster) -> bool {
        if records.contains_key(&self.roster) {
            return false;
        }
        records.iter().any(|(hash, shared)| {
            self.lineage.contains(hash)
                && (tip.signers.iter().any(|(name, signer)| {
                    newest.signers.get(name) != Some(signer)
                        && shared.signers.get(name) == Some(signer)
                }) || tip.recipients.iter().any(|(name, keys)| {
                    shared.recipients.get(name).is_some_and(|before| {
                        keys.intersection(before).any(|key| {
                            !newest
                                .recipients
                                .get(name)
                                .is_some_and(|now| now.contains(key))
                        })
                    })
                }))
        })
    }

    fn check_fork(&self, records: &BTreeMap<String, Roster>, newest: &Roster) -> Result<()> {
        if !records.keys().any(|hash| self.lineage.contains(hash)) {
            return Err(fail(
                "No shared trusted roster. Restore the roster history or compare fingerprints with safix trust.",
            ));
        }
        for (hash, record) in records {
            if self.lineage.contains(hash) {
                continue;
            }
            for parent in &record.parents {
                let prior = records.get(parent).ok_or_else(super::malformed)?;
                if super::permitted(&newest.signers, &record.signer, None)?
                    != super::permitted(&prior.signers, &record.signer, None)?
                {
                    return Err(fail(
                        "A parallel roster was signed by a replaced key. Merge from the trusted branch.",
                    ));
                }
            }
        }
        Ok(())
    }
    /// Judge the version in front of a command, and remember it.
    ///
    /// Returns whether `--allow-older` was what admitted it; nothing is then
    /// remembered, so the next run asks again.
    pub fn observe(
        &mut self,
        scene: Scene<'_>,
        lineage: &Lineage,
        line: &Line,
        subject: Subject<'_>,
        allow: bool,
    ) -> Result<bool> {
        let path = subject.path;
        let current = subject
            .bytes
            .map(|bytes| {
                lineage.read(bytes).map(|node| {
                    let digest = sha256_hex(bytes);
                    (
                        Version {
                            serial: node.serial,
                            digest,
                        },
                        node,
                    )
                })
            })
            .transpose()?;
        let known = self.known(line, path).cloned();
        let id = format!("{}\0{}\0{path}", line.key, subject.directory);
        let settled = self.checked.get(&id).is_some_and(|h| h == lineage.head())
            && known.as_ref() == current.as_ref().map(|(now, _)| now);
        let mut refusal = if settled {
            None
        } else {
            self.passed_over(scene, lineage, line, subject, current.as_ref())?
        };
        if refusal.is_none() && line.key.is_empty() {
            refusal = self.superseded(scene, lineage, path, current.as_ref())?;
        }
        if refusal.is_none()
            && let Some(entries) = subject.entries
        {
            refusal = self.moved_back(line, path, entries, current.as_ref().map(|(now, _)| now));
        }
        if let Some(message) = refusal {
            if !allow {
                return Err(fail(format!(
                    "{path}: {message} For one deliberate use as it is, put --allow-older right after safix."
                )));
            }
            say!("safix: --allow-older: {path}: {message}");
            return Ok(true);
        }
        let Some((now, node)) = current else {
            self.checked.insert(id, lineage.head().to_owned());
            return Ok(false);
        };
        if known.is_none() && !line.key.is_empty() {
            self.note_other_branches(scene, lineage, line, &now, &node)?;
        }
        self.remember(line, path, now, subject.entries);
        self.checked.insert(id, lineage.head().to_owned());
        Ok(false)
    }

    pub fn known(&self, line: &Line, path: &str) -> Option<&Version> {
        self.branches.get(&line.key)?.get(path)
    }

    fn passed_over(
        &self,
        scene: Scene<'_>,
        lineage: &Lineage,
        line: &Line,
        subject: Subject<'_>,
        current: Option<&(Version, Node)>,
    ) -> Result<Option<String>> {
        let path = subject.path;
        let now = current.map(|(now, node)| (now, node));
        let mut other = lineage.passed_over(scene, path, subject.directory, now)?;
        if other.is_none()
            && let Some(known) = self.known(line, path)
            && match current {
                None => true,
                Some((now, node)) => {
                    now != known && lineage.builds_on(scene, node, known)? != Some(true)
                }
            }
        {
            other = Some(known.clone());
        }
        let Some(other) = other else { return Ok(None) };
        let Some((now, _)) = current else {
            return Ok(Some(format!(
                "this file is gone, but a newer version was seen on {line} (serial {}). Restore it with its statement.",
                other.serial
            )));
        };
        if other.serial > now.serial {
            return Ok(Some(format!(
                "a newer version was seen on {line} (serial {}, found {}). Restore it, or review this one with safix sign {path}.",
                other.serial, now.serial
            )));
        }
        Ok(Some(format!(
            "this version (serial {}) does not build on one seen on {line} (serial {}). If two branches changed the file, restore this branch's version, then combine them with git merge and safix merge. If the versions between them are on a branch this clone lacks, fetch it. Otherwise review this one with safix sign {path}.",
            now.serial, other.serial
        )))
    }

    /// A detached checkout has no branch to remember for, so a version that a
    /// remembered one replaced needs a local branch at exactly this commit.
    fn superseded(
        &self,
        scene: Scene<'_>,
        lineage: &Lineage,
        path: &str,
        current: Option<&(Version, Node)>,
    ) -> Result<Option<String>> {
        let Some((now, _)) = current else {
            return Ok(None);
        };
        let Some((branch, newer)) = self.superseding(scene, lineage, path, now)? else {
            return Ok(None);
        };
        let root = governing(scene.ws, scene.root)?;
        for (name, files) in &self.branches {
            if !name.is_empty() && files.get(path) == Some(now) && at_tip(scene.ws, root, name)? {
                return Ok(None);
            }
        }
        Ok(Some(format!(
            "a newer version was seen on {branch} (serial {}, found {}). Switch to the branch you mean, or review this version with safix sign {path}.",
            newer.serial, now.serial
        )))
    }

    /// A remembered version that replaced `now`, or that may have where this
    /// clone lacks the statements to tell.
    pub fn superseding(
        &self,
        scene: Scene<'_>,
        lineage: &Lineage,
        path: &str,
        now: &Version,
    ) -> Result<Option<(Line, Version)>> {
        for (name, files) in &self.branches {
            if let Some(other) = files.get(path)
                && other != now
                && lineage.precedes(scene, path, now, other)? != Some(false)
            {
                return Ok(Some((Line { key: name.clone() }, other.clone())));
            }
        }
        Ok(None)
    }

    /// An entry that left this file must not return to the version it left.
    pub fn moved_back(
        &self,
        line: &Line,
        path: &str,
        entries: &BTreeSet<String>,
        now: Option<&Version>,
    ) -> Option<String> {
        let now = now?;
        let places = self.placed.get(&line.key)?;
        let (entry, place) = entries.iter().find_map(|entry| {
            let place = places.get(entry)?;
            (place.left.get(path) == Some(&now.digest)).then_some((entry, place))
        })?;
        Some(format!(
            "{entry} moved to {}, and this is the retired version it left behind. Restore the declaration, or review the move back with safix sign {path}.",
            place.file
        ))
    }

    fn note_other_branches(
        &self,
        scene: Scene<'_>,
        lineage: &Lineage,
        line: &Line,
        now: &Version,
        node: &Node,
    ) -> Result<()> {
        let path = &node.path;
        let mut separate = false;
        for other in self.branches.values().filter_map(|b| b.get(path)) {
            if other == now {
                continue;
            }
            if other.serial > now.serial {
                say!("safix: {path} on {line} is older than a version seen on another branch.");
                return Ok(());
            }
            separate |= lineage.builds_on(scene, node, other)? != Some(true);
        }
        if separate {
            say!(
                "safix: {path} on {line} does not include a version seen on another branch. Merging the two needs safix merge."
            );
        }
        Ok(())
    }

    pub fn remember(
        &mut self,
        line: &Line,
        path: &str,
        now: Version,
        entries: Option<&BTreeSet<String>>,
    ) {
        if let Some(entries) = entries {
            let seen = self.branches.get(&line.key);
            let places = self.placed.entry(line.key.clone()).or_default();
            for (entry, place) in &mut *places {
                if !entries.contains(entry)
                    && let Some(left) = place.left.get_mut(path)
                {
                    left.clone_from(&now.digest);
                }
            }
            for entry in entries {
                let place = places.entry(entry.clone()).or_default();
                if place.file == path {
                    continue;
                }
                let from = std::mem::replace(&mut place.file, path.to_owned());
                if let Some(version) = seen.and_then(|s| s.get(&from)) {
                    place.left.insert(from, version.digest.clone());
                }
                place.left.remove(path);
            }
        }
        self.branches
            .entry(line.key.clone())
            .or_default()
            .insert(path.to_owned(), now);
    }
}

/// One signed record in front of a command, already authenticated.
#[derive(Clone, Copy)]
pub(super) struct Subject<'a> {
    /// What it covers, which is what it is remembered under.
    pub path: &'a str,
    /// The logical directory its signer must be allowed.
    pub directory: &'a str,
    /// The signed record, or `None` when the file and its record are gone.
    pub bytes: Option<&'a [u8]>,
    /// The entries a secret file holds, to notice one that moves.
    pub entries: Option<&'a BTreeSet<String>>,
}

/// Where a clone last saw an entry, and the versions of the files it left.
#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Place {
    file: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    left: BTreeMap<String, String>,
}

/// The branch a checkout's files are remembered under, empty when detached.
#[derive(Clone, Debug)]
pub(super) struct Line {
    pub key: String,
}

impl std::fmt::Display for Line {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.key.is_empty() {
            f.write_str("a detached checkout")
        } else {
            f.write_str(&self.key)
        }
    }
}

/// The checkout whose branch says which line of work `root` belongs to.
///
/// A submodule is detached by design and follows the repository that pins it.
fn governing<'a>(ws: &'a Workspace, root: &'a Path) -> Result<&'a Path> {
    if root != ws.root()
        && let Some(path) = root.strip_prefix(ws.root()).ok().and_then(Path::to_str)
        && ws.git().gitlink(ws.root(), path)?.is_some()
    {
        return Ok(ws.root());
    }
    Ok(root)
}

pub(super) fn line(ws: &Workspace, root: &Path) -> Result<Line> {
    Ok(Line {
        key: text(ws, governing(ws, root)?, &["branch", "--show-current"])?,
    })
}

fn at_tip(ws: &Workspace, root: &Path, branch: &str) -> Result<bool> {
    let name = format!("refs/heads/{branch}");
    Ok(text(
        ws,
        root,
        &[
            "for-each-ref",
            "--points-at=HEAD",
            "--format=%(refname)",
            &name,
        ],
    )?
    .lines()
    .any(|found| found == name))
}

/// The statement in `bytes`, if a signer of this roster or of one before it
/// made it.
///
/// A removed signer's statement orders versions. It never authorizes a read or
/// an automatic write.
pub(super) fn vouched(
    ws: &Workspace,
    roster: &Roster,
    file: &str,
    directory: &str,
    bytes: &[u8],
) -> Result<Option<Statement>> {
    let verify =
        |keys: &Signers| Statement::verify(bytes, &roster.repository, keys, file, directory).ok();
    if let Some(record) = verify(&roster.signers) {
        return Ok(Some(record));
    }
    if Statement::parse(bytes).is_ok_and(|r| r.repository != roster.repository || r.path != file) {
        return Ok(None);
    }
    let mut ancestors = roster.parents.clone();
    let mut seen = BTreeSet::new();
    while let Some(hash) = ancestors.pop_first() {
        if !seen.insert(hash.clone()) {
            continue;
        }
        let archived = read(ws.root(), &archive(&hash))?.ok_or_else(super::malformed)?;
        if sha256_hex(&archived) != hash {
            return Err(super::malformed());
        }
        let previous = Roster::parse(&archived)?;
        if let Some(record) = verify(&previous.signers) {
            return Ok(Some(record));
        }
        ancestors.extend(previous.parents);
    }
    Ok(None)
}

/// Where `head` left the branch it will be merged into, or `None` when it did
/// not or this clone cannot say.
pub(super) fn fork(ws: &Workspace, root: &Path, head: &str) -> Option<String> {
    const SHARED: [&str; 5] = [
        "refs/remotes/origin/HEAD",
        "refs/remotes/origin/main",
        "refs/remotes/origin/master",
        "refs/heads/main",
        "refs/heads/master",
    ];
    let mut args = vec!["for-each-ref", "--format=%(refname)"];
    args.extend(SHARED);
    let present = text(ws, root, &args).ok()?;
    let shared = SHARED
        .iter()
        .find(|name| present.lines().any(|line| line == **name))?;
    let base = text(ws, root, &["merge-base", head, shared]).ok()?;
    (base != head).then_some(base)
}

pub(super) fn head(ws: &Workspace, root: &Path) -> Result<String> {
    text(ws, root, &["rev-parse", "--verify", "HEAD"])
}

/// The branch a roster is remembered under. A detached checkout shares the
/// default branch's, so that it is held to the newest roster seen there.
pub(super) fn branch(ws: &Workspace, root: &Path) -> Result<String> {
    let name = text(ws, root, &["branch", "--show-current"])?;
    if !name.is_empty() {
        return Ok(name);
    }
    let default = text(
        ws,
        root,
        &[
            "for-each-ref",
            "--format=%(symref)",
            "refs/remotes/origin/HEAD",
        ],
    )?;
    Ok(default
        .strip_prefix("refs/remotes/origin/")
        .unwrap_or("main")
        .to_owned())
}

fn shallow_notice(ws: &Workspace, root: &Path) {
    static NAMED: std::sync::Mutex<BTreeSet<PathBuf>> = std::sync::Mutex::new(BTreeSet::new());
    if !NAMED
        .lock()
        .is_ok_and(|mut named| named.insert(root.to_owned()))
    {
        return;
    }
    say!(
        "safix: {} is a shallow clone. Missing versions and statements whose parents cannot be found do not count in the history check. Run git -C {} fetch --unshallow for the complete check.",
        place(ws, root),
        root.display()
    );
}

/// How a message names one of the two repositories.
pub(crate) fn place(ws: &Workspace, root: &Path) -> String {
    if ws.root() == ws.vault_root() {
        String::from("this repository")
    } else if root == ws.root() {
        String::from("the declaration repository")
    } else {
        String::from("the vault")
    }
}

pub(super) fn warn_if_shallow(ws: &Workspace, root: &Path) -> Result<()> {
    let shallow = text(ws, root, &["rev-parse", "--is-shallow-repository"])? == "true";
    if shallow {
        shallow_notice(ws, root);
    }
    Ok(())
}

/// One commit as a review shows it.
pub(super) struct Commit {
    pub hash: String,
    pub date: String,
    pub author: String,
    pub subject: String,
}

/// The commits that changed a file or a companion, newest first.
pub(super) fn history(
    ws: &Workspace,
    root: &Path,
    statement: &str,
    paths: &BTreeSet<String>,
) -> Result<Vec<Commit>> {
    let mut args = vec![
        "log",
        "--full-history",
        "--format=%H%x00%cs%x00%an%x00%s",
        "HEAD",
        "--",
        statement,
    ];
    args.extend(paths.iter().map(String::as_str));
    let output = git(ws, root, &args)?;
    Ok(String::from_utf8_lossy(&output)
        .lines()
        .filter_map(|line| {
            let mut fields = line.split('\0').map(crate::terminal::inline);
            Some(Commit {
                hash: fields.next()?,
                date: fields.next()?,
                author: fields.next()?,
                subject: fields.next()?,
            })
        })
        .collect())
}

/// The tracked changes a command left for the operator, one line for each
/// repository that has any. A submodule's own changes are its own line.
pub(crate) fn uncommitted(ws: &Workspace) -> Result<Vec<String>> {
    let mut lines = Vec::new();
    for root in BTreeSet::from([ws.root(), ws.vault_root()]) {
        let status = git(
            ws,
            root,
            &[
                "status",
                "--porcelain",
                "--untracked-files=no",
                "--ignore-submodules=dirty",
            ],
        )?;
        let paths: Vec<_> = String::from_utf8_lossy(&status)
            .lines()
            .filter_map(|line| line.get(3..).map(str::to_owned))
            .collect();
        if !paths.is_empty() {
            lines.push(format!(
                "safix: still uncommitted in {}: {}. Review and commit it yourself.",
                place(ws, root),
                paths.join(", ")
            ));
        }
    }
    Ok(lines)
}

/// Whether a path differs from HEAD, untracked included.
pub(super) fn changed(ws: &Workspace, root: &Path, path: &str) -> Result<bool> {
    Ok(!git(
        ws,
        root,
        &["status", "--porcelain", "--untracked-files=all", "--", path],
    )?
    .is_empty())
}

/// What git status says of a file and its companions, one line for each.
pub(super) fn changes(
    ws: &Workspace,
    root: &Path,
    file: &str,
    paths: &BTreeSet<String>,
) -> Result<Vec<String>> {
    let statement = super::statement_path(file);
    let mut args = vec![
        "status",
        "--porcelain",
        "--untracked-files=all",
        "--",
        &statement,
    ];
    args.extend(paths.iter().map(String::as_str));
    let output = git(ws, root, &args)?;
    Ok(String::from_utf8_lossy(&output)
        .lines()
        .map(str::to_owned)
        .collect())
}

pub(super) fn ci() -> Result<Option<String>> {
    let Some(value) = std::env::var_os("SAFIX_TRUSTED_ROSTER") else {
        return Ok(None);
    };
    let digest = value.into_string().ok().filter(|value| super::digest(value)).ok_or_else(|| {
        fail("Set SAFIX_TRUSTED_ROSTER to the roster digest printed by safix trust --show in a clone you trust.")
    })?;
    Ok(Some(digest))
}

pub(super) fn current(ws: &Workspace) -> Result<Vec<u8>> {
    read(ws.root(), CURRENT)?.ok_or_else(|| {
        fail("Missing .safix/roster. Restore it or start signing with safix sign --adopt.")
    })
}

pub(crate) struct Chain {
    pub(crate) tip: Roster,
    pub(crate) records: BTreeMap<String, Roster>,
}

impl Chain {
    pub(super) fn load(ws: &Workspace, bytes: &[u8], pins: Option<&str>) -> Result<Self> {
        Self::verify(bytes, pins, |hash| {
            read(ws.root(), &archive(hash))?.ok_or_else(|| {
                fail("A previous roster is missing. Restore .safix/rosters from history.")
            })
        })
    }

    pub(crate) fn verify(
        bytes: &[u8],
        pins: Option<&str>,
        mut fetch: impl FnMut(&str) -> Result<Vec<u8>>,
    ) -> Result<Self> {
        let tip = Roster::parse(bytes)?;
        let mut archive = BTreeMap::new();
        let mut pending = vec![(sha256_hex(bytes), tip.clone())];
        let mut chain = BTreeMap::new();
        while let Some((hash, record)) = pending.pop() {
            if chain.contains_key(&hash) {
                continue;
            }
            for parent in &record.parents {
                if !archive.contains_key(parent) {
                    archive.insert(parent.clone(), fetch(parent)?);
                }
                let data = archive.get(parent).ok_or_else(super::malformed)?;
                let previous = Roster::parse(data)?;
                if sha256_hex(data) != *parent
                    || previous.repository != tip.repository
                    || previous.serial >= record.serial
                {
                    return Err(super::malformed());
                }
                pending.push((parent.clone(), previous));
            }
            chain.insert(hash, record);
        }
        for (hash, record) in &chain {
            let raw = archive.get(hash).map_or(bytes, Vec::as_slice);
            let mut highest = 0;
            // Without this, the first signer of a forged chain can hand over
            // to the genuine public keys and pass for them.
            Roster::verify(raw, &record.signers).map_err(|_| {
                fail("A roster was not signed by an unrestricted signer it lists itself. Do not trust it; compare this repository with a colleague's clone.")
            })?;
            for parent in &record.parents {
                let previous = chain.get(parent).ok_or_else(super::malformed)?;
                highest = highest.max(previous.serial);
                Roster::verify(raw, &previous.signers)?;
            }
            if highest.checked_add(1) != Some(record.serial) {
                return Err(super::malformed());
            }
        }
        if pins.is_some_and(|expected| !chain.contains_key(expected)) {
            return Err(fail(
                "This roster neither matches nor descends from SAFIX_TRUSTED_ROSTER. Compare it with safix trust --show in a trusted clone.",
            ));
        }
        Ok(Self {
            tip,
            records: chain,
        })
    }
}
