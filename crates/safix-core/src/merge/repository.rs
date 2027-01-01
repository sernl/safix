//! Git paths are literal; stage blobs, never marker text, supply values.

use std::collections::BTreeMap;
use std::fs;
use std::io::Write as _;
use std::os::unix::fs::DirBuilderExt as _;
use std::path::{Path, PathBuf};
use std::process::Stdio;

use super::{Result, Side, fail};
use crate::git::Git;
use crate::{Workspace, scratch};

#[derive(Debug, Default)]
pub(crate) struct Stages {
    pub base: Option<String>,
    pub ours: Option<String>,
    pub theirs: Option<String>,
    regular: bool,
    pub(super) gitlink: bool,
}

pub(crate) type Index = BTreeMap<String, Stages>;

pub(crate) struct Repo<'a> {
    pub git: &'a Git,
    pub root: &'a Path,
}

pub(crate) fn index(workspace: &Workspace) -> Result<Index> {
    Repo::vault(workspace).conflicts()
}

impl<'a> Repo<'a> {
    pub fn vault(workspace: &'a Workspace) -> Self {
        Self {
            git: workspace.git(),
            root: workspace.vault_root(),
        }
    }

    pub fn run(&self, args: &[&str]) -> Result<Vec<u8>> {
        let output = self
            .git
            .command(self.root)
            .arg("--literal-pathspecs")
            .args(args)
            .stdin(Stdio::null())
            .output()
            .map_err(|_| fail("Cannot start Git."))?;
        if !output.status.success() {
            return Err(fail(format!(
                "Git refused {} in {}.",
                args.first().copied().unwrap_or(""),
                self.root.display()
            )));
        }
        Ok(output.stdout)
    }

    pub fn text(&self, args: &[&str]) -> Result<String> {
        String::from_utf8(self.run(args)?)
            .map(|text| text.trim_end_matches('\n').to_owned())
            .map_err(|_| fail("Git returned non-UTF-8 data."))
    }

    pub fn conflicts(&self) -> Result<Index> {
        let mut index = Index::new();
        for row in self
            .run(&["ls-files", "-u", "-z"])?
            .split(|b| *b == 0)
            .filter(|r| !r.is_empty())
        {
            let Ok(row) = std::str::from_utf8(row) else {
                continue;
            };
            let malformed = || fail("Invalid Git stage record.");
            let (head, path) = row.split_once('\t').ok_or_else(malformed)?;
            let mut fields = head.split(' ');
            let mode = fields.next().ok_or_else(malformed)?;
            let hash = fields.next().ok_or_else(malformed)?;
            let stage = index.entry(path.to_owned()).or_insert_with(|| Stages {
                regular: true,
                gitlink: true,
                ..Stages::default()
            });
            stage.regular &= matches!(mode, "100644" | "100755");
            stage.gitlink &= mode == "160000";
            let slot = match fields.next() {
                Some("1") => &mut stage.base,
                Some("2") => &mut stage.ours,
                Some("3") => &mut stage.theirs,
                _ => return Err(malformed()),
            };
            *slot = Some(hash.to_owned());
        }
        Ok(index)
    }

    pub fn stage_blob(&self, stages: &Stages, oid: Option<&str>) -> Result<Option<Vec<u8>>> {
        if !stages.regular {
            return Err(fail("Only regular file conflicts can be merged."));
        }
        oid.map(|id| self.run(&["cat-file", "blob", id]))
            .transpose()
    }

    pub fn record(
        &self,
        index: &Index,
        path: &str,
        side: Side,
        operation: &Operation,
    ) -> Result<Option<Vec<u8>>> {
        if let Some(stages) = index.get(path) {
            let oid = match side {
                Side::Ours => &stages.ours,
                Side::Theirs => &stages.theirs,
            };
            return self.stage_blob(stages, oid.as_deref());
        }
        let rev = match side {
            Side::Ours => "HEAD",
            Side::Theirs => operation.incoming.as_str(),
        };
        self.at(rev, path)
    }

    pub(crate) fn at(&self, rev: &str, path: &str) -> Result<Option<Vec<u8>>> {
        let entry = self.run(&["ls-tree", "-z", rev, "--", path])?;
        if entry.is_empty() {
            return Ok(None);
        }
        if !entry.starts_with(b"100644 blob ") && !entry.starts_with(b"100755 blob ") {
            return Err(fail("A companion must be a regular file."));
        }
        self.run(&["cat-file", "blob", &format!("{rev}:{path}")])
            .map(Some)
    }

    pub fn staged(&self, path: &str) -> Result<Option<Vec<u8>>> {
        let entry = self.run(&["ls-files", "-s", "-z", "--", path])?;
        if entry.is_empty() {
            return Ok(None);
        }
        if !entry.starts_with(b"100644 ") && !entry.starts_with(b"100755 ") {
            return Err(fail("Expected a regular file in the index."));
        }
        self.run(&["cat-file", "blob", &format!(":0:{path}")])
            .map(Some)
    }

    pub fn require_unchanged(&self, path: &str, staged: Option<&[u8]>) -> Result<()> {
        let file = crate::workspace::beneath(self.root, path, false)?;
        match fs::read(file) {
            Ok(bytes) if Some(bytes.as_slice()) == staged => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && staged.is_none() => Ok(()),
            _ => Err(fail(format!(
                "Unstaged changes to {path}. Preserve them before merging."
            ))),
        }
    }

    fn matching_stash(&self, index: &Index) -> Result<String> {
        let stashes = self.text(&["stash", "list", "--format=%H"])?;
        for stash in stashes.lines() {
            let mut matches = true;
            for (path, versions) in index {
                let listing = self.text(&["ls-tree", "-z", stash, "--", path])?;
                let blob = listing.split_ascii_whitespace().nth(2);
                if blob != versions.theirs.as_deref() {
                    matches = false;
                    break;
                }
            }
            if matches {
                return Ok(stash.to_owned());
            }
        }
        Err(fail(
            "No stash matches the incoming index stages. Inspect git status before resolving.",
        ))
    }

    pub fn operation(&self, index: &Index) -> Result<Operation> {
        let marker = self.git.operation_in_progress(self.root)?;
        let (incoming, next) = match marker.as_ref().map(|m| m.state) {
            Some("rebase-merge" | "rebase-apply") => ("REBASE_HEAD", "git rebase --continue"),
            Some("MERGE_HEAD") => ("MERGE_HEAD", "git merge --continue"),
            Some("CHERRY_PICK_HEAD") => ("CHERRY_PICK_HEAD", "git cherry-pick --continue"),
            Some("REVERT_HEAD") => ("REVERT_HEAD^", "git revert --continue"),
            _ if index.is_empty() => ("HEAD", "git status"),
            _ => {
                return Ok(Operation {
                    incoming: self.matching_stash(index)?,
                    next: "git status",
                });
            }
        };
        Ok(Operation {
            incoming: incoming.to_owned(),
            next,
        })
    }
}

pub(crate) struct Operation {
    pub incoming: String,
    pub next: &'static str,
}

pub(super) struct Scratch(pub PathBuf);

impl Scratch {
    pub(super) fn writing() -> Result<scratch::Quiet> {
        scratch::writing().ok_or_else(|| fail("Interrupted before writing merge candidates."))
    }

    pub fn new(root: &Path) -> Result<Self> {
        let path = root.join(format!(".safix-merge-{}", std::process::id()));
        let _quiet = Self::writing()?;
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .map_err(|_| fail("Cannot create private ciphertext directory."))?;
        scratch::register_tree(&path);
        Ok(Self(path))
    }

    pub fn file(&self, name: &str, bytes: &[u8]) -> Result<PathBuf> {
        let path = self.0.join(name);
        let error = || fail("Cannot write and verify merge candidate.");
        let _quiet = Self::writing()?;
        fs::File::create_new(&path)
            .and_then(|mut f| f.write_all(bytes))
            .map_err(|_| error())?;
        if fs::read(&path).map_err(|_| error())? != bytes {
            return Err(error());
        }
        Ok(path)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _quiet = scratch::quiet();
        scratch::sweep_tree(&self.0);
    }
}
