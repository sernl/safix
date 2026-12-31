//! Walk the statement tree once per command, without asking Git to follow renames.
use super::{
    BTreeMap, BTreeSet, Deserialize, Path, Result, Roster, Serialize, Statement, Workspace, fail,
    sha256_hex, trust,
};
use std::io::{BufReader, Read as _, Write as _};
use std::process::Stdio;
use std::sync::OnceLock;

/// One signed version, named by the digest its successors carry.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub(super) struct Version {
    pub serial: u64,
    pub digest: String,
}

impl Version {
    pub fn of(record: &Statement, bytes: &[u8]) -> Self {
        Self {
            serial: record.serial,
            digest: sha256_hex(bytes),
        }
    }
}

/// The place of a signed record among its versions.
#[derive(Clone, Debug)]
pub(super) struct Node {
    /// What the record covers, which all its versions share.
    pub path: String,
    pub serial: u64,
    pub parents: BTreeSet<String>,
}

/// A family of signed records kept in Git, each naming its parents by digest.
#[derive(Clone, Copy)]
pub(super) struct Kind {
    /// The file or directory, relative to the repository, that holds them.
    pub tree: &'static str,
    /// Read a record's place without authenticating it.
    pub read: fn(&[u8]) -> Option<Node>,
    /// Whether a signer of this roster or an earlier one made the record.
    pub vouched: fn(Scene<'_>, path: &str, directory: &str, bytes: &[u8]) -> Result<bool>,
}

pub(super) const STATEMENTS: Kind = Kind {
    tree: ".safix/statements",
    read: |bytes| {
        Statement::parse(bytes).ok().map(|record| Node {
            path: record.path,
            serial: record.serial,
            parents: record.parents,
        })
    },
    vouched: |scene, path, directory, bytes| {
        trust::vouched(scene.ws, scene.roster, path, directory, bytes).map(|r| r.is_some())
    },
};

pub(super) struct Past {
    pub node: Node,
    pub bytes: Vec<u8>,
}

/// Records by path and digest. Read, not authenticated: a digest named by a
/// verified successor vouches for its content, and nothing else here does.
#[derive(Default)]
pub(super) struct History(BTreeMap<String, BTreeMap<String, Past>>);

fn incomplete() -> crate::Error {
    fail("Cannot read statement history. Fetch the complete Git objects and retry.")
}

impl History {
    fn load(ws: &Workspace, root: &Path, kind: Kind, revisions: &[&str]) -> Result<Self> {
        let mut args = vec![
            "log",
            "--full-history",
            "-m",
            "--raw",
            "-z",
            "--no-abbrev",
            "--no-renames",
            "--format=",
        ];
        args.extend(revisions);
        args.extend(["--", kind.tree]);
        let raw = trust::git(ws, root, &args)?;
        let mut objects = BTreeSet::<&str>::new();
        let mut fields = raw.split(|b| *b == 0);
        while let Some(header) = fields.next() {
            if header.is_empty() {
                continue;
            }
            fields.next().ok_or_else(incomplete)?;
            let id = header.split(|b| *b == b' ').nth(3).ok_or_else(incomplete)?;
            if !id.iter().all(|b| *b == b'0') {
                objects.insert(std::str::from_utf8(id).map_err(|_| incomplete())?);
            }
        }
        if objects.is_empty() {
            return Ok(Self::default());
        }
        let mut child = ws
            .git()
            .command(root)
            .args(["--no-replace-objects", "cat-file", "--batch"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .map_err(|_| incomplete())?;
        let mut input = child.stdin.take().ok_or_else(incomplete)?;
        let output = child.stdout.take().ok_or_else(incomplete)?;
        let records = std::thread::scope(|scope| {
            let batch = &objects;
            let writer = scope.spawn(move || {
                for hash in batch {
                    writeln!(input, "{hash}").map_err(|_| incomplete())?;
                }
                Ok::<_, crate::Error>(())
            });
            let result = Self::receive(BufReader::new(output), kind, batch);
            writer.join().map_err(|_| incomplete())??;
            result
        });
        if !child.wait().map_err(|_| incomplete())?.success() {
            return Err(incomplete());
        }
        records
    }

    fn receive(
        mut stream: impl std::io::BufRead,
        kind: Kind,
        objects: &BTreeSet<&str>,
    ) -> Result<Self> {
        let mut history = Self::default();
        let mut header = String::new();
        for id in objects {
            header.clear();
            stream.read_line(&mut header).map_err(|_| incomplete())?;
            let mut words = header.split_ascii_whitespace();
            if words.next() != Some(id) || words.next() != Some("blob") {
                return Err(incomplete());
            }
            let size = words
                .next()
                .and_then(|s| s.parse::<u64>().ok())
                .ok_or_else(incomplete)?;
            let mut bytes = Vec::new();
            if stream
                .by_ref()
                .take(size)
                .read_to_end(&mut bytes)
                .map_err(|_| incomplete())? as u64
                != size
            {
                return Err(incomplete());
            }
            let mut lf = [0];
            stream.read_exact(&mut lf).map_err(|_| incomplete())?;
            if &lf != b"\n" {
                return Err(incomplete());
            }
            if let Some(node) = (kind.read)(&bytes) {
                history
                    .0
                    .entry(node.path.clone())
                    .or_default()
                    .insert(sha256_hex(&bytes), Past { node, bytes });
            }
        }
        Ok(history)
    }

    pub fn paths(&self) -> impl Iterator<Item = &String> {
        self.0.keys()
    }

    pub fn of(&self, path: &str) -> impl Iterator<Item = (&String, &Past)> {
        self.0.get(path).into_iter().flatten()
    }

    pub fn get(&self, path: &str, digest: &str) -> Option<&Past> {
        self.0.get(path)?.get(digest)
    }

    /// Whether `newer` descends from `older`, or `None` when a record on the
    /// way is missing.
    fn reaches(&self, newer: &Node, older: &Version) -> Option<bool> {
        let mut gap = false;
        let mut seen = BTreeSet::new();
        let mut pending = vec![newer];
        while let Some(node) = pending.pop() {
            for digest in &node.parents {
                if *digest == older.digest {
                    return Some(true);
                }
                // A parent's serial is lower than its child's, so past this
                // point nothing can still lead to `older`.
                if node.serial <= older.serial.saturating_add(1) || !seen.insert(digest) {
                    continue;
                }
                match self.get(&newer.path, digest) {
                    Some(past) => pending.push(&past.node),
                    None => gap = true,
                }
            }
        }
        (!gap).then_some(false)
    }
}

/// What one checkout can prove about the order of a file's versions.
///
/// Versions reachable from `head` are what a file must build on. Statements on
/// any other local ref only supply links between versions, which their digests
/// authenticate, so where they were found does not matter.
pub(super) struct Lineage {
    kind: Kind,
    head: String,
    reachable: OnceLock<History>,
    elsewhere: OnceLock<History>,
}

/// Where and under whose authority a [`Lineage`] is read.
#[derive(Clone, Copy)]
pub(super) struct Scene<'a> {
    pub ws: &'a Workspace,
    pub root: &'a Path,
    pub roster: &'a Roster,
}

impl Lineage {
    pub fn at(kind: Kind, head: String) -> Self {
        Self {
            kind,
            head,
            reachable: OnceLock::new(),
            elsewhere: OnceLock::new(),
        }
    }

    pub fn head(&self) -> &str {
        &self.head
    }

    pub fn read(&self, bytes: &[u8]) -> Result<Node> {
        (self.kind.read)(bytes).ok_or_else(super::malformed)
    }

    pub fn reachable(&self, scene: Scene<'_>) -> Result<&History> {
        if self.reachable.get().is_none() {
            let _ = self.reachable.set(History::load(
                scene.ws,
                scene.root,
                self.kind,
                &[&self.head],
            )?);
        }
        self.reachable.get().ok_or_else(super::malformed)
    }

    pub fn elsewhere(&self, scene: Scene<'_>) -> Result<&History> {
        if self.elsewhere.get().is_none() {
            let _ = self.elsewhere.set(History::load(
                scene.ws,
                scene.root,
                self.kind,
                &["--all", "--reflog", &self.head],
            )?);
        }
        self.elsewhere.get().ok_or_else(super::malformed)
    }

    /// Whether `newer` builds on `older`, or `None` when this clone lacks the
    /// records between them.
    pub fn builds_on(
        &self,
        scene: Scene<'_>,
        newer: &Node,
        older: &Version,
    ) -> Result<Option<bool>> {
        if let known @ Some(_) = self.reachable(scene)?.reaches(newer, older) {
            return Ok(known);
        }
        Ok(self.elsewhere(scene)?.reaches(newer, older))
    }

    /// The same question where only the newer version's name is known.
    pub fn precedes(
        &self,
        scene: Scene<'_>,
        path: &str,
        older: &Version,
        newer: &Version,
    ) -> Result<Option<bool>> {
        if older.serial >= newer.serial {
            return Ok(Some(false));
        }
        let past = match self.reachable(scene)?.get(path, &newer.digest) {
            Some(past) => Some(past),
            None => self.elsewhere(scene)?.get(path, &newer.digest),
        };
        past.map_or(Ok(None), |past| self.builds_on(scene, &past.node, older))
    }

    /// A missing or fabricated parent must not let a historical signer claim
    /// an arbitrary serial and prevent the next write. Verify the ancestry
    /// iteratively: the repository, not the stack, bounds its depth.
    pub fn ordered(&self, scene: Scene<'_>, node: &Node) -> Result<bool> {
        let reachable = self.reachable(scene)?;
        let mut pending = vec![node];
        let mut seen = BTreeSet::new();
        while let Some(child) = pending.pop() {
            let mut highest = 0;
            for digest in &child.parents {
                let parent = if let Some(past) = reachable.get(&child.path, digest) {
                    past
                } else {
                    let Some(past) = self.elsewhere(scene)?.get(&child.path, digest) else {
                        return Ok(false);
                    };
                    past
                };
                highest = highest.max(parent.node.serial);
                if seen.insert(digest) {
                    pending.push(&parent.node);
                }
            }
            if highest.checked_add(1) != Some(child.serial) {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// The highest version reachable from `head` that `current` neither is nor
    /// builds on. Only a candidate for refusal costs a signature check.
    pub fn passed_over(
        &self,
        scene: Scene<'_>,
        path: &str,
        directory: &str,
        current: Option<(&Version, &Node)>,
    ) -> Result<Option<Version>> {
        let mut found: Option<Version> = None;
        for (digest, past) in self.reachable(scene)?.of(path) {
            let version = Version {
                serial: past.node.serial,
                digest: digest.clone(),
            };
            if found.as_ref().is_some_and(|f| f.serial >= version.serial) {
                continue;
            }
            if let Some((now, node)) = current
                && (now.digest == *digest || self.builds_on(scene, node, &version)? == Some(true))
            {
                continue;
            }
            if self.ordered(scene, &past.node)?
                && (self.kind.vouched)(scene, path, directory, &past.bytes)?
            {
                found = Some(version);
            }
        }
        Ok(found)
    }

    /// The versions a new statement replaces: every verified one reachable
    /// from `head` and every one in `known`, less those another builds on.
    pub fn tips(
        &self,
        scene: Scene<'_>,
        path: &str,
        directory: &str,
        known: Vec<Version>,
    ) -> Result<Vec<Version>> {
        let mut candidates: Vec<_> = known.into_iter().map(|v| (v, None)).collect();
        for (digest, past) in self.reachable(scene)?.of(path) {
            candidates.push((
                Version {
                    serial: past.node.serial,
                    digest: digest.clone(),
                },
                Some(past),
            ));
        }
        candidates.sort_by_key(|(version, _)| std::cmp::Reverse(version.serial));
        let mut tips: Vec<Version> = Vec::new();
        'next: for (version, past) in candidates {
            for tip in &tips {
                if tip.digest == version.digest
                    || self.precedes(scene, path, &version, tip)? == Some(true)
                {
                    continue 'next;
                }
            }
            if let Some(past) = past
                && (!self.ordered(scene, &past.node)?
                    || !(self.kind.vouched)(scene, path, directory, &past.bytes)?)
            {
                continue;
            }
            tips.push(version);
        }
        Ok(tips)
    }
}
