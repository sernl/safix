use super::{
    PATH, Record, Result, Roster, Snapshot, Trust, Workspace, decode, fail, malformed, read,
    sha256_hex, trust,
};
use crate::signing::history::{Kind, Lineage, Node, Scene, Version};
use std::collections::BTreeSet;

const RULES: Kind = Kind {
    tree: PATH,
    read: |bytes| {
        let (record, _, _) = decode::<Record>(bytes).ok()?;
        Some(Node {
            path: PATH.to_owned(),
            serial: record.serial,
            parents: record.parents,
        })
    },
    vouched: |scene, _, _, bytes| Ok(previous(scene, bytes)?.is_some()),
};

// Retired keys still establish the order of earlier approvals, never authority to run a rule.
fn previous(scene: Scene<'_>, bytes: &[u8]) -> Result<Option<Record>> {
    if let Ok(record) = Record::verify(bytes, scene.roster) {
        return Ok(Some(record));
    }
    let mut ancestors = scene.roster.parents.clone();
    let mut seen = BTreeSet::new();
    while let Some(hash) = ancestors.pop_first() {
        if !seen.insert(hash.clone()) {
            continue;
        }
        let archived = read(scene.ws.root(), &trust::archive(&hash))?.ok_or_else(malformed)?;
        if sha256_hex(&archived) != hash {
            return Err(malformed());
        }
        let roster = Roster::parse(&archived)?;
        if roster.repository != scene.roster.repository {
            return Err(malformed());
        }
        if let Ok(record) = Record::verify(bytes, &roster) {
            return Ok(Some(record));
        }
        ancestors.extend(roster.parents);
    }
    Ok(None)
}

pub(super) fn current(ws: &Workspace) -> Result<Lineage> {
    Ok(Lineage::at(RULES, trust::head(ws, ws.root())?))
}

fn require_first(ws: &Workspace, local: &Trust) -> Result<()> {
    let found = trust::git(
        ws,
        ws.root(),
        &[
            "log",
            "-1",
            "--format=%H",
            "--all",
            "HEAD",
            "--full-history",
            "-m",
            "--diff-filter=AMT",
            "--",
            PATH,
        ],
    )?;
    let revision = std::str::from_utf8(&found).map_err(|_| malformed())?.trim();
    let seen = if revision.is_empty() {
        local.declaration_commit.as_deref()
    } else {
        Some(revision)
    };
    if let Some(commit) = seen {
        return Err(fail(format!(
            "{PATH} is missing. Restore it from commit {commit} before continuing. If this clone lacks that commit, fetch its history first."
        )));
    }
    if local
        .branches
        .values()
        .any(|files| files.contains_key(PATH))
    {
        return Err(fail(format!(
            "{PATH} is missing but this clone has seen it. Fetch the signed history and restore the record."
        )));
    }
    Ok(())
}

impl Snapshot {
    pub(super) fn subject(&self) -> trust::Subject<'_> {
        trust::Subject {
            path: PATH,
            directory: "",
            bytes: Some(&self.bytes),
            entries: None,
        }
    }

    pub(in crate::signing) fn load(
        ws: &Workspace,
        roster: &Roster,
        local: &mut Trust,
        allow: bool,
    ) -> Result<Self> {
        Self::open(ws, roster, local, allow)?.ok_or_else(|| {
            fail(format!(
                "{PATH} is missing. Review the first record with safix sign --declarations."
            ))
        })
    }

    pub(super) fn open(
        ws: &Workspace,
        roster: &Roster,
        local: &mut Trust,
        allow: bool,
    ) -> Result<Option<Self>> {
        let Some(bytes) = read(ws.root(), PATH)? else {
            require_first(ws, local)?;
            return Ok(None);
        };
        let mut current = Self::verified(Some(bytes), roster)?;
        let scene = Scene {
            ws,
            root: ws.root(),
            roster,
        };
        let history = self::current(ws)?;
        let branch = trust::line(ws, ws.root())?;
        if local.observe(scene, &history, &branch, current.subject(), allow)? {
            let mut known = vec![current.version()];
            known.extend(local.known(&branch, PATH).cloned());
            current.reconcile = history.tips(scene, PATH, "", known)?;
        } else {
            local.declaration_commit = Some(history.head().to_owned());
        }
        Ok(Some(current))
    }

    pub(super) fn version(&self) -> Version {
        Version {
            serial: self.record.serial,
            digest: sha256_hex(&self.bytes),
        }
    }

    pub(super) fn merge_base(scene: Scene<'_>, bytes: &[u8]) -> Result<Record> {
        previous(scene, bytes)?.ok_or_else(malformed)
    }

    pub(super) fn verify_tip(
        &self,
        scene: Scene<'_>,
        revision: &str,
        base: &Version,
    ) -> Result<()> {
        let history = Lineage::at(RULES, revision.to_owned());
        let node = history.read(&self.bytes)?;
        let now = self.version();
        if (now != *base && history.builds_on(scene, &node, base)? != Some(true))
            || history
                .passed_over(scene, PATH, "", Some((&now, &node)))?
                .is_some()
        {
            return Err(fail(format!(
                "{PATH}: {revision} is missing an earlier approval. Restore its signed history before merging."
            )));
        }
        Ok(())
    }
}
