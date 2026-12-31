use super::{
    Author, BTreeSet, PATH, Parts, Record, Result, Roster, Selection, Snapshot, Trust, Workspace,
    confirm, permitted, review, sha256_hex, trust,
};
use crate::{
    merge::{Index, Operation, Repo, Side},
    signing::history::{Scene, Version},
};

pub(in crate::signing) fn merge(
    ws: &Workspace,
    repo: &Repo<'_>,
    index: &Index,
    operation: &Operation,
    roster: &Roster,
    author: &Author,
    local: &mut Trust,
) -> Result<Option<Vec<u8>>> {
    let Some(stages) = index.get(PATH).filter(|_| ws.root() == repo.root) else {
        let current = Snapshot::load(ws, roster, local, false)?;
        current.verify_vault(ws)?;
        return Ok(None);
    };
    permitted(&roster.signers, author.name(), None)?;
    let scene = Scene {
        ws,
        root: ws.root(),
        roster,
    };
    let bytes = repo
        .stage_blob(stages, stages.base.as_deref())?
        .ok_or_else(super::malformed)?;
    let base = Snapshot::merge_base(scene, &bytes)?;
    let version = Version {
        serial: base.serial,
        digest: sha256_hex(&bytes),
    };
    let ours = Snapshot::verified(repo.record(index, PATH, Side::Ours, operation)?, roster)?;
    let theirs = Snapshot::verified(repo.record(index, PATH, Side::Theirs, operation)?, roster)?;
    ours.verify_tip(scene, "HEAD", &version)?;
    theirs.verify_tip(scene, &operation.incoming, &version)?;
    let history = super::lineage::current(ws)?;
    local.observe(
        scene,
        &history,
        &trust::line(ws, ws.root())?,
        ours.subject(),
        false,
    )?;
    let parts = resolve(ws, &base.parts, &ours.record.parts, &theirs.record.parts)?;
    Ok(Some(
        Record::seal(parts, roster, author, &[&ours, &theirs])?.bytes,
    ))
}

fn resolve(ws: &Workspace, base: &Parts, left: &Parts, right: &Parts) -> Result<Parts> {
    let merged = Selection::prefix("").project(ws)?;
    let mut ours = Parts::new();
    let mut theirs = Parts::new();
    let mut chosen = Parts::new();
    let names = base
        .keys()
        .chain(left.keys())
        .chain(right.keys())
        .chain(merged.keys())
        .collect::<BTreeSet<_>>();
    for path in names {
        let old = base.get(path);
        let a = left.get(path);
        let b = right.get(path);
        let result = merged.get(path);
        if (a == b && result == a) || (a == old && result == b) || (b == old && result == a) {
            continue;
        }
        for (parts, value) in [(&mut ours, a), (&mut theirs, b), (&mut chosen, result)] {
            if let Some(value) = value {
                parts.insert(path.clone(), value.clone());
            }
        }
    }
    if !ours.is_empty() || !theirs.is_empty() || !chosen.is_empty() {
        confirm(&format!(
            "From ours to the resolved declarations:\n{}From theirs to the resolved declarations:\n{}",
            review::difference(&ours, &chosen),
            review::difference(&theirs, &chosen)
        ))?;
    }
    Ok(merged)
}
