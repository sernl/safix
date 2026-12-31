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
        let mut current = Self::verified(read(ws.root(), PATH)?, roster)?;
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
        }
        Ok(current)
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
