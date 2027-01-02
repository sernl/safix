//! Prepare immutable, per-machine directories without signing in CI.
use super::{Bundle, Result, Workspace, bundle, fail, io, proof, sync};
use crate::{progress::Silent, signing::plans};
use std::{fs, os::unix::fs::DirBuilderExt as _, path::Path};

pub(super) fn safe_name(name: &str) -> bool {
    !matches!(name, "" | "." | "..")
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

/// Publish every enrolled standalone machine to a new directory.
///
/// # Errors
/// Refuses unsigned projects, missing approvals, existing destinations and incomplete writes.
pub fn publish(ws: &Workspace, output: &Path) -> Result<()> {
    let session = ws
        .signed
        .as_ref()
        .ok_or_else(|| fail("bundle --all requires a signed project"))?;
    session.check_deployments(ws)?;
    let managed = ws.managed_machines()?;
    let mut resolved = Vec::new();
    for (name, machine) in &ws.subjects()?.machines {
        if machine.pending || managed.contains(name) {
            continue;
        }
        if !safe_name(name) {
            return Err(fail(
                "use a machine name with letters, digits, dots, underscores or hyphens",
            ));
        }
        let bundle = Bundle::resolve(ws.machine_install(name, None)?, name, None, false)?;
        let policy = proof::project(ws, &bundle)?;
        resolved.push((bundle.target(), policy, bundle));
    }
    if resolved.is_empty() {
        return Err(fail("no enrolled standalone machines to publish"));
    }
    let review = plans::approve_many(
        ws,
        resolved.iter().map(|(t, p, _)| (t, p)),
        false,
        true,
        &Silent,
    )?;
    if !review.is_empty() {
        return Err(fail(
            "review and approve changed plans with safix sign --machine NAME before publishing",
        ));
    }
    fs::DirBuilder::new()
        .mode(0o700)
        .create(output)
        .map_err(io(output))?;
    let result = (|| {
        for (target, policy, bundle) in resolved {
            let proof = proof::prepared(ws, session, &target, &policy)?;
            bundle
                .pack(Some(proof), |path| {
                    bundle::read_file(&ws.vault_absolute(path)?)
                })?
                .save(&output.join(target.machine))?;
        }
        sync(output)
    })();
    if result.is_err() {
        fs::remove_dir_all(output).map_err(io(output))?;
    }
    result
}
