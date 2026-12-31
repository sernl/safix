//! Approval history is local to a target. The adjacent review copy is authenticated
//! by the plan digest; it is never itself authority to install anything.
pub(crate) mod ancestors;
use super::{
    BTreeMap, BTreeSet, MachinePlan, MachineScope, MachineTarget, Result, Session, Version,
    Workspace, canonical, fail,
    history::{Kind, Lineage, Node, Scene},
    inventory::{inventory, put},
    malformed, read, sha256_hex,
    trust::{self, Trust},
};
use crate::{host::Policy, progress::Progress};
use std::path::Path;

pub(crate) use super::trust::{CURRENT, archive};

pub(crate) fn path(target: &MachineTarget) -> Result<String> {
    Ok(format!(".safix/plans/{}", sha256_hex(&canonical(target)?)))
}

pub(crate) fn copy(target: &MachineTarget) -> Result<String> {
    Ok(format!(
        ".safix/installations/{}",
        sha256_hex(&canonical(target)?)
    ))
}

pub(crate) fn ancestor(hash: &str) -> String {
    format!(".safix/ancestors/{hash}")
}

pub(super) fn retain(root: &Path, bytes: &[u8]) -> Result<String> {
    let at = ancestor(&sha256_hex(bytes));
    put(root, &at, bytes)?;
    Ok(at)
}

pub(crate) fn optional(root: &Path, at: &str) -> Result<Option<Vec<u8>>> {
    read(root, at)
}

fn required(root: &Path, at: &str) -> Result<Vec<u8>> {
    read(root, at)?.ok_or_else(|| fail(format!("Restore missing signed record {at} from history.")))
}

pub(crate) fn directories(
    ws: &Workspace,
    files: BTreeSet<String>,
) -> Result<BTreeMap<String, String>> {
    let mut docs = inventory(ws)?;
    files
        .into_iter()
        .map(|file| {
            let doc = docs.remove(&file).ok_or_else(malformed)?;
            Ok((file, doc.directory))
        })
        .collect()
}

fn vouched(scene: Scene<'_>, bytes: &[u8]) -> Result<bool> {
    let record = MachinePlan::parse(bytes)?;
    if record.repository != scene.roster.repository {
        return Ok(false);
    }
    if MachinePlan::authenticate(bytes, &scene.roster.signers).is_ok() {
        return Ok(true);
    }
    let chain = trust::Chain::load(scene.ws, &trust::current(scene.ws)?, None)?;
    Ok(chain
        .records
        .values()
        .any(|prior| MachinePlan::authenticate(bytes, &prior.signers).is_ok()))
}

const PLANS: Kind = Kind {
    tree: ".safix/plans",
    read: |bytes| {
        let record = MachinePlan::parse(bytes).ok()?;
        Some(Node {
            path: path(&record.target).ok()?,
            serial: record.serial,
            parents: record.parents,
        })
    },
    vouched: |scene, _, _, bytes| vouched(scene, bytes),
};

fn current(
    scene: Scene<'_>,
    lineage: &Lineage,
    local: Option<&Trust>,
    at: &str,
) -> Result<Option<Vec<u8>>> {
    let data = read(scene.root, at)?;
    let now = data
        .as_ref()
        .map(|bytes| {
            let node = lineage.read(bytes)?;
            if node.path != at || !vouched(scene, bytes)? {
                return Err(malformed());
            }
            Ok((
                Version {
                    serial: node.serial,
                    digest: sha256_hex(bytes),
                },
                node,
            ))
        })
        .transpose()?;
    let line = trust::line(scene.ws, scene.root)?;
    let known = local.and_then(|l| l.known(&line, at));
    let pair = now.as_ref().map(|(v, n)| (v, n));
    if lineage.passed_over(scene, at, "", pair)?.is_some()
        || match (known, pair) {
            (Some(old), Some((version, node))) => {
                old != version && lineage.builds_on(scene, node, old)? != Some(true)
            }
            (Some(_), None) => true,
            _ => false,
        }
    {
        return Err(fail(format!(
            "Missing, older or unrelated machine plan {at}. Restore the latest signed plan from history."
        )));
    }
    Ok(data)
}

fn scene<'a>(ws: &'a Workspace, session: &'a Session) -> Scene<'a> {
    Scene {
        ws,
        root: ws.root(),
        roster: &session.roster,
    }
}

pub(crate) fn check(ws: &Workspace, session: &Session) -> Result<()> {
    let scene = scene(ws, session);
    let lineage = Lineage::at(PLANS, trust::head(ws, ws.root())?);
    let _lock = trust::lock(ws)?;
    let mut local = Trust::load(ws)?;
    let line = trust::line(ws, ws.root())?;
    let mut paths: BTreeSet<_> = crate::check::files_under(ws.root(), PLANS.tree)?
        .into_iter()
        .collect();
    paths.extend(lineage.reachable(scene)?.paths().cloned());
    if let Some(known) = local.as_ref().and_then(|t| t.branches.get(&line.key)) {
        paths.extend(
            known
                .keys()
                .filter(|k| k.starts_with(".safix/plans/"))
                .cloned(),
        );
    }
    for machine in ws.subjects()?.machines.keys() {
        let target = MachineTarget {
            machine: machine.clone(),
            subject: machine.clone(),
            scope: MachineScope::System,
        };
        if !paths.contains(&path(&target)?) {
            crate::terminal::say!(
                "safix: no signed installation plan for {machine}. Before deploying without Nix, run safix sign --machine {machine}."
            );
        }
    }
    for at in paths {
        let Some(bytes) = current(scene, &lineage, local.as_ref(), &at)? else {
            continue;
        };
        let record = MachinePlan::parse(&bytes)?;
        let policy = crate::host::policy(ws, &record.target)?;
        let normalized = crate::host::json(&policy)?;
        MachinePlan::verify(
            &bytes,
            &session.roster.repository,
            &session.roster.signers,
            &record.target,
            &normalized,
        )?;
        if required(ws.root(), &copy(&record.target)?)? != normalized {
            return Err(malformed());
        }
        if let Some(trust) = &mut local {
            trust.remember(
                &line,
                &at,
                Version {
                    serial: record.serial,
                    digest: sha256_hex(&bytes),
                },
                None,
            );
        }
    }
    if session.persist
        && let Some(trust) = local
    {
        trust.save(ws)?;
    }
    Ok(())
}

fn entries(bytes: &[u8]) -> Result<BTreeMap<String, serde_json::Value>> {
    let mut policy: serde_json::Value = serde_json::from_slice(bytes).map_err(|_| malformed())?;
    let mut entries = BTreeMap::new();
    let manifest = policy.get_mut("manifest").ok_or_else(malformed)?;
    for (field, kind) in [("secrets", "install"), ("templates", "render")] {
        let values = manifest
            .get_mut(field)
            .and_then(serde_json::Value::as_array_mut)
            .ok_or_else(malformed)?;
        for entry in values.drain(..) {
            let name = entry
                .get("name")
                .and_then(serde_json::Value::as_str)
                .ok_or_else(malformed)?;
            if entries.insert(format!("{kind} {name}"), entry).is_some() {
                return Err(malformed());
            }
        }
    }
    entries.insert("installation settings".into(), policy);
    Ok(entries)
}

fn review_changes(old: &[u8], new: &[u8], display: &mut String) -> Result<()> {
    use std::fmt::Write as _;
    let before = entries(old)?;
    let after = entries(new)?;
    let unchanged = before
        .iter()
        .filter(|(key, value)| {
            key.as_str() != "installation settings" && after.get(*key) == Some(*value)
        })
        .count();
    display.push_str(&super::declarations::difference(&before, &after));
    let _ = writeln!(
        display,
        "{unchanged} entries unchanged. Use --full with safix sign for both plans."
    );
    Ok(())
}

pub(crate) fn approve(
    ws: &Workspace,
    target: &MachineTarget,
    policy: &Policy,
    full: bool,
    progress: &dyn Progress,
) -> Result<()> {
    approve_many(ws, [(target, policy)], full, false, progress).map(|_| ())
}

struct Change<'a> {
    target: &'a MachineTarget,
    normalized: Vec<u8>,
    prior: Option<Vec<u8>>,
    display: String,
}

pub(crate) fn approve_many<'a>(
    ws: &Workspace,
    plans: impl IntoIterator<Item = (&'a MachineTarget, &'a Policy)>,
    full: bool,
    dry_run: bool,
    progress: &dyn Progress,
) -> Result<BTreeMap<String, String>> {
    let session = ws
        .signed
        .as_ref()
        .ok_or_else(|| fail("Adopt signing before signing a machine plan."))?;
    let scene = scene(ws, session);
    let _lock = trust::lock(ws)?;
    let mut local = Trust::load(ws)?;
    let lineage = Lineage::at(PLANS, trust::head(ws, ws.root())?);
    let mut changes = Vec::new();
    for (target, policy) in plans {
        let prior = current(scene, &lineage, local.as_ref(), &path(target)?)?;
        if let Some(change) = review_plan(scene, target, policy, prior, full, progress)? {
            changes.push(change);
        }
    }
    if dry_run {
        return Ok(changes
            .into_iter()
            .map(|c| (c.target.machine.clone(), c.display))
            .collect());
    }
    if changes.is_empty() {
        return Ok(BTreeMap::new());
    }
    let mut question = String::new();
    for change in &changes {
        question.push_str(&change.display);
    }
    question.push_str(if changes.len() == 1 {
        "Sign this installation plan? [y/N] "
    } else {
        "Sign all these installation plans? [y/N] "
    });
    if session.options.unattended
        || !session.persist
        || crate::terminal::ask("", &question) != Some(true)
    {
        return Err(fail(
            "Installation plan not approved. Review it at a terminal with safix sign --machine NAME or safix sign --user PERSON [--machine NAME].",
        ));
    }
    let author = session.author(ws)?;
    let mut signed = Vec::new();
    for change in changes {
        let parents = change.prior.as_deref().into_iter().collect::<Vec<_>>();
        let record = MachinePlan::new(
            &session.roster.repository,
            change.target,
            &change.normalized,
            author,
            &parents,
        )?;
        let bytes = record.sign(author, &session.roster.signers)?;
        signed.push((change, bytes, record.serial));
    }
    let mut paths = Vec::new();
    if !ancestors::enabled(ws)? {
        ancestors::seed(scene, &mut paths, progress)?;
    }
    let line = trust::line(ws, ws.root())?;
    for (change, bytes, serial) in signed {
        let at = path(change.target)?;
        let review = copy(change.target)?;
        if let Some(old) = change.prior {
            paths.push(retain(ws.root(), &old)?);
        }
        put(ws.root(), &at, &bytes)?;
        put(ws.root(), &review, &change.normalized)?;
        if let Some(trust) = &mut local {
            trust.remember(
                &line,
                &at,
                Version {
                    serial,
                    digest: sha256_hex(&bytes),
                },
                None,
            );
        }
        paths.extend([at, review]);
    }
    crate::git::commit_written_files(
        ws.git(),
        ws.root(),
        progress,
        "chore(safix): approve installation plan",
        &paths,
        Some(&ws.git().author_identity(ws.root())?),
    )?;
    if let Some(trust) = local {
        trust.save(ws)?;
    }
    Ok(BTreeMap::new())
}

fn review_plan<'a>(
    scene: Scene<'_>,
    target: &'a MachineTarget,
    policy: &Policy,
    prior: Option<Vec<u8>>,
    full: bool,
    progress: &dyn Progress,
) -> Result<Option<Change<'a>>> {
    let normalized = crate::host::json(policy)?;
    let roster = scene.roster;
    let mut display = format!(
        "{:?} installation of {:?} on {:?}\n",
        target.scope, target.subject, target.machine
    );
    if let Some(bytes) = prior.as_deref() {
        let old = required(scene.root, &copy(target)?)?;
        if MachinePlan::parse(bytes)?.plan != sha256_hex(&old) {
            return Err(malformed());
        }
        if old == normalized
            && MachinePlan::verify(
                bytes,
                &roster.repository,
                &roster.signers,
                target,
                &normalized,
            )
            .is_ok()
        {
            if full {
                policy.describe(&mut display);
                progress.write(&display);
            }
            return Ok(None);
        }
        if full {
            display.push_str("Previous plan:\n");
            let previous: Policy = serde_json::from_slice(&old).map_err(|_| malformed())?;
            previous.describe(&mut display);
        } else {
            review_changes(&old, &normalized, &mut display)?;
        }
    }
    if prior.is_none() || full {
        display.push_str("New plan:\n");
        policy.describe(&mut display);
    }
    Ok(Some(Change {
        target,
        normalized,
        prior,
        display,
    }))
}
