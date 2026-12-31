//! Only machines need history outside Git. A current signature authenticates
//! the parent hashes, not permission to install an ancestor.
use super::{PLANS, Result, Workspace, ancestor, put, read, required, sha256_hex, trust};
use crate::check::files_under;
use crate::progress::Progress;
use crate::signing::history::{Kind, Lineage, STATEMENTS, Scene};
use crate::signing::{digest, malformed};
use std::collections::BTreeSet;
use std::path::Path;

pub(in crate::signing) fn enabled(ws: &Workspace) -> Result<bool> {
    Ok(!files_under(ws.root(), PLANS.tree)?.is_empty())
}

pub(super) fn seed(
    scene: Scene<'_>,
    paths: &mut Vec<String>,
    progress: &dyn Progress,
) -> Result<()> {
    let ws = scene.ws;
    let root = ws.vault_root();
    let lineage = Lineage::at(STATEMENTS, trust::head(ws, root)?);
    let history = lineage.reachable(Scene { root, ..scene })?;
    let mut written = Vec::new();
    for file in files_under(root, STATEMENTS.tree)? {
        let current = lineage.read(&required(root, &file)?)?;
        let mut pending = current.parents;
        let mut seen = BTreeSet::new();
        while let Some(hash) = pending.pop_first() {
            if !seen.insert(hash.clone()) {
                continue;
            }
            let Some(prior) = history.get(&current.path, &hash) else {
                continue;
            };
            pending.extend(prior.node.parents.iter().cloned());
            let at = ancestor(&hash);
            if read(root, &at)?.is_none() {
                put(root, &at, &prior.bytes)?;
                written.push(at);
            }
        }
    }
    if root == ws.root() {
        paths.append(&mut written);
    } else if !written.is_empty() {
        crate::git::commit_written_files(
            ws.git(),
            root,
            progress,
            "chore(safix): retain document history for offline verification",
            &written,
            Some(&ws.git().author_identity(ws.root())?),
        )?;
        if let Some(pointer) = ws.changed_gitlink()? {
            paths.push(pointer);
        }
    }
    Ok(())
}

fn protect(
    root: &Path,
    kind: Kind,
    removed: &[String],
    unused: &mut BTreeSet<String>,
) -> Result<()> {
    let mut pending = BTreeSet::new();
    for file in files_under(root, kind.tree)? {
        if !removed.contains(&file) {
            let record = (kind.read)(&required(root, &file)?).ok_or_else(malformed)?;
            pending.extend(record.parents);
        }
    }
    while let Some(hash) = pending.pop_first() {
        let file = ancestor(&hash);
        if unused.remove(&file) {
            let bytes = required(root, &file)?;
            if sha256_hex(&bytes) != hash {
                return Err(malformed());
            }
            pending.extend((kind.read)(&bytes).ok_or_else(malformed)?.parents);
        }
    }
    Ok(())
}

pub(crate) fn obsolete(root: &Path, removed: &[String]) -> Result<Vec<String>> {
    let mut unused: BTreeSet<_> = files_under(root, ".safix/ancestors")?.into_iter().collect();
    if unused.is_empty() {
        return Ok(Vec::new());
    }
    protect(root, STATEMENTS, removed, &mut unused)?;
    protect(root, PLANS, removed, &mut unused)?;
    let mut files = Vec::new();
    for path in unused {
        if let Some(hash) = path.strip_prefix(".safix/ancestors/")
            && digest(hash)
        {
            let bytes = required(root, &path)?;
            if sha256_hex(&bytes) == hash
                && ((STATEMENTS.read)(&bytes).is_some() || (PLANS.read)(&bytes).is_some())
            {
                files.push(path);
            }
        }
    }
    Ok(files)
}
