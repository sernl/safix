//! Prepare a complete rollout before opening the first SSH connection.

pub(super) mod ssh;
mod status;
pub use status::{Comparison, State, Values};

use super::{Bundle, Result, Workspace, bundle, fail, proof, require, valid_address};
use crate::{
    progress::{Progress, log},
    scratch,
    signing::plans,
};
use serde::Serialize;
use std::{
    collections::{BTreeMap, BTreeSet},
    num::NonZeroUsize,
    sync::{Mutex, mpsc},
    thread,
};

/// Selection of standalone targets, in operator order or machine-name order.
#[derive(Clone, Copy)]
pub enum Targets<'a> {
    /// Explicit machines, with an optional override for a single name.
    Named(&'a [&'a str], Option<&'a str>),
    /// Every eligible machine, optionally restricted to one tag.
    All(Option<&'a str>),
    /// One personal installation, optionally on a specific machine.
    User(&'a str, Option<&'a str>, Option<&'a str>),
}

/// Outcome of one selection or transfer.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum Status {
    /// Local preview only.
    Planned,
    /// Excluded by automatic selection.
    Skipped,
    /// The receiver acknowledged installation.
    Installed,
    /// SSH could not establish a connection.
    Unreachable,
    /// SSH login or installation was refused.
    Failed,
    /// The SSH connection ended without a definite result.
    NotAcknowledged,
    /// An earlier failure or interruption stopped scheduling.
    NotStarted,
}

/// Per-machine result, with public installation paths only.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Machine {
    /// Target system or personal installation name.
    pub name: String,
    /// Effective SSH address, absent for excluded machines.
    pub address: Option<String>,
    /// Outcome, distinct from the reason for it.
    pub status: Status,
    /// Why the target was skipped or did not succeed.
    pub reason: Option<&'static str>,
    /// Paths in the proposed installation.
    pub outputs: Vec<String>,
    /// Whether a preview found changes needing a signature.
    pub needs_approval: bool,
    /// The review that would be shown before signing.
    pub changes: Option<String>,
}

struct Candidate {
    report: Machine,
    bundle: Bundle,
    sources: Option<Vec<std::path::PathBuf>>,
}

struct Transfer {
    report: Machine,
    files: Vec<Vec<u8>>,
    user: bool,
    rollback: bool,
    comparison: Option<status::Outcome>,
}

/// A fully checked batch, ready to send, or an offline preview with no payloads.
pub struct Deployment {
    ready: Vec<Transfer>,
    skipped: Vec<Machine>,
}

fn address(value: Option<&str>, name: &str) -> Result<String> {
    value.filter(|s| valid_address(s)).map(str::to_owned).ok_or_else(|| {
        fail(format!("{name:?}: set deploy_to (Nix: deployTo) to an SSH host or user@host, or use --to for one machine"))
    })
}

struct Target<'a> {
    name: &'a str,
    user: Option<&'a str>,
    address: String,
}

fn select<'a>(
    ws: &'a Workspace,
    targets: Targets<'a>,
    skipped: &mut Vec<Machine>,
) -> Result<Vec<Target<'a>>> {
    let machines = &ws.subjects()?.machines;
    let mut selected = Vec::new();
    match targets {
        Targets::User(person, machine, to) => {
            let name = machine.unwrap_or(person);
            let declared = machine
                .and_then(|m| machines.get(m))
                .and_then(|m| m.deploy_to.as_deref());
            selected.push(Target {
                name,
                user: Some(person),
                address: address(to.or(declared), name)?,
            });
        }
        Targets::Named(names, to) => {
            if to.is_some() && names.len() != 1 {
                return Err(fail("use --to only with a single machine"));
            }
            let mut seen = BTreeSet::new();
            for &name in names {
                if !seen.insert(name) {
                    return Err(fail(format!("{name:?}: name each machine only once")));
                }
                let machine = machines
                    .get(name)
                    .ok_or_else(|| fail(format!("declare machine {name:?} before deploying")))?;
                if machine.pending {
                    return Err(fail(format!(
                        "enroll pending machine {name:?} before deploying"
                    )));
                }
                selected.push(Target {
                    name,
                    user: None,
                    address: address(to.or(machine.deploy_to.as_deref()), name)?,
                });
            }
        }
        Targets::All(tag) => {
            let managed = ws.managed_machines()?;
            for (name, machine) in machines {
                let reason = if tag.is_some_and(|tag| !machine.tags.iter().any(|s| s == tag)) {
                    "tag does not match"
                } else if machine.pending {
                    "pending"
                } else if managed.contains(name) {
                    "managed by system configuration"
                } else if let Some(to) = &machine.deploy_to {
                    selected.push(Target {
                        name,
                        user: None,
                        address: address(Some(to), name)?,
                    });
                    continue;
                } else {
                    "no deploy_to address"
                };
                skipped.push(Machine {
                    name: name.clone(),
                    address: None,
                    status: Status::Skipped,
                    reason: Some(reason),
                    outputs: Vec::new(),
                    needs_approval: false,
                    changes: None,
                });
            }
        }
    }
    if selected.is_empty() {
        let mut message = String::from("no eligible machines; check the tag and SSH destinations");
        for machine in skipped {
            use std::fmt::Write as _;
            let _ = write!(
                message,
                "; {:?}: {}",
                machine.name,
                machine.reason.unwrap_or_default()
            );
        }
        return Err(fail(message));
    }
    Ok(selected)
}

/// Select a read-only comparison, preview, or transfer policy.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// Preview locally without SSH.
    Preview,
    /// Ask each machine without approving or installing changes.
    Status,
    /// Install, optionally skipping current hosts and protecting service health.
    Install {
        /// Transfer only to machines not known to be current.
        changed: bool,
        /// Restore the previous installation on service failure.
        rollback: bool,
    },
}

fn outputs(bundle: &Bundle) -> Vec<String> {
    let manifest = &bundle.manifest;
    manifest
        .secrets
        .iter()
        .map(|entry| &entry.path)
        .chain(manifest.templates.iter().map(|entry| &entry.path))
        .cloned()
        .collect()
}

/// Resolve and validate all bundles, approving changed plans together unless previewing.
///
/// # Errors
/// Refuses invalid selections, unsigned changes to routing, bad bundles and denied approval.
pub fn prepare(
    ws: &Workspace,
    targets: Targets<'_>,
    mode: Mode,
    jobs: NonZeroUsize,
    progress: &dyn Progress,
) -> Result<Deployment> {
    let dry_run = matches!(mode, Mode::Status | Mode::Preview);
    if let Some(session) = &ws.signed {
        session.check_deployments(ws)?;
    }
    let mut skipped = Vec::new();
    let selected = select(ws, targets, &mut skipped)?;
    if mode != Mode::Preview {
        require("ssh")?;
    }
    let mut bundles = Vec::with_capacity(selected.len());
    let mut plans = Vec::new();
    for target in selected {
        let install = ws.machine_install(target.name, target.user)?;
        let bundle = Bundle::resolve(
            install,
            target.user.unwrap_or(target.name),
            Some(target.name),
            target.user.is_some(),
        )?;
        if ws.signed.is_some() {
            plans.push((bundle.target(), proof::project(ws, &bundle)?));
        }
        // Packing replaces stored paths with digests, but module receipts use paths.
        let sources = (mode == Mode::Status).then(|| {
            bundle
                .manifest
                .secrets
                .iter()
                .map(|entry| entry.sops_file.clone())
                .collect()
        });
        let bundle = bundle.pack(None, |name| bundle::read_file(&ws.vault_absolute(name)?))?;
        bundles.push((target, bundle, sources));
    }
    let mut changes = if ws.signed.is_some() {
        plans::approve_many(
            ws,
            plans.iter().map(|(t, p)| (t, p)),
            false,
            dry_run,
            progress,
        )?
    } else {
        BTreeMap::new()
    };
    let mut candidates = Vec::with_capacity(bundles.len());
    let mut policies = plans.into_iter();
    for (target, mut bundle, sources) in bundles {
        let review = changes.remove(target.name);
        if let Some(session) = &ws.signed {
            let (subject, policy) = policies
                .next()
                .ok_or_else(|| fail("missing installation plan"))?;
            if review.is_none() {
                bundle.attach(proof::prepared(ws, session, &subject, &policy)?)?;
            }
        }
        log(
            progress,
            &format!(
                "{} -> {}",
                crate::terminal::inline(target.name),
                target.address
            ),
        );
        bundle.preview(progress);
        let report = Machine {
            name: target.name.into(),
            address: Some(target.address),
            outputs: outputs(&bundle),
            status: if dry_run {
                Status::Planned
            } else {
                Status::NotStarted
            },
            reason: None,
            needs_approval: review.is_some(),
            changes: review,
        };
        candidates.push(Candidate {
            report,
            bundle,
            sources,
        });
    }
    transfers(ws, candidates, skipped, mode, jobs)
}

fn transfers(
    ws: &Workspace,
    candidates: Vec<Candidate>,
    mut skipped: Vec<Machine>,
    mode: Mode,
    jobs: NonZeroUsize,
) -> Result<Deployment> {
    let dry_run = matches!(mode, Mode::Status | Mode::Preview);
    let mut ready = Vec::with_capacity(candidates.len());
    let mut comparisons = if matches!(mode, Mode::Status | Mode::Install { changed: true, .. }) {
        status::compare_all(ws, &candidates, jobs)?.into_iter()
    } else {
        Vec::new().into_iter()
    };
    for Candidate { report, bundle, .. } in candidates {
        let comparison = comparisons.next();
        if !dry_run
            && comparison
                .as_ref()
                .is_some_and(|c| c.status == State::Current)
        {
            skipped.push(Machine {
                status: Status::Skipped,
                reason: Some("current"),
                ..report
            });
            continue;
        }
        let user = bundle.manifest.user_mode;
        let files = if dry_run {
            Vec::new()
        } else {
            bundle.transfer()?
        };
        ready.push(Transfer {
            report,
            rollback: matches!(mode, Mode::Install { rollback: true, .. }),
            comparison,
            user,
            files,
        });
    }
    Ok(Deployment { ready, skipped })
}

impl Transfer {
    fn send(mut self, foreground: Option<&dyn Progress>) -> (Machine, String) {
        let outcome = ssh::send(
            self.report.address.as_deref().unwrap_or_default(),
            self.user,
            self.rollback,
            &self.files,
            foreground.map(|progress| (self.report.name.as_str(), progress)),
        );
        self.report.status = outcome.status;
        self.report.reason = outcome.reason;
        (self.report, outcome.text)
    }
}

fn messages(progress: &dyn Progress, name: &str, text: &str) {
    for line in text.lines() {
        log(
            progress,
            &format!(
                "{}: {}",
                crate::terminal::inline(name),
                crate::terminal::inline(line)
            ),
        );
    }
}

pub(super) fn single(bundle: Bundle, address: &str, progress: &dyn Progress) -> Result<()> {
    let name = bundle.machine().to_owned();
    let outcome = ssh::send(
        address,
        bundle.manifest.user_mode,
        false,
        &bundle.transfer()?,
        Some((&name, progress)),
    );
    messages(progress, &name, &outcome.text);
    if outcome.status == Status::Installed {
        Ok(())
    } else {
        Err(fail(outcome.reason.unwrap_or("check safix host status")))
    }
}

impl Deployment {
    /// Send one first. A connection failure can move that role to the next machine,
    /// but a refused or unacknowledged first installation always stops the rollout.
    pub fn run(
        self,
        jobs: NonZeroUsize,
        keep_going: bool,
        progress: &dyn Progress,
        mut finished: impl FnMut(Machine),
    ) {
        let mut queue = self.ready.into_iter();
        let foreground = (queue.len() == 1).then_some(progress);
        let mut accepted = false;
        while scratch::interrupted().is_none() {
            let Some(next) = queue.next() else { break };
            if next.report.status == Status::Planned {
                finished(next.report);
                continue;
            }
            let (report, text) = next.send(foreground);
            messages(progress, &report.name, &text);
            let status = report.status;
            finished(report);
            accepted = status == Status::Installed;
            if status != Status::Unreachable || !keep_going {
                break;
            }
        }
        if accepted {
            let count = jobs.get().min(queue.len());
            let state = Mutex::new((&mut queue, false));
            thread::scope(|scope| {
                let (tx, rx) = mpsc::channel();
                for _ in 0..count {
                    let state = &state;
                    let tx = tx.clone();
                    scope.spawn(move || {
                        loop {
                            let next = {
                                let mut guard = state
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                                if guard.1 || scratch::interrupted().is_some() {
                                    break;
                                }
                                guard.0.next()
                            };
                            let Some(next) = next else { break };
                            let result = next.send(None);
                            if !keep_going && result.0.status != Status::Installed {
                                state
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                                    .1 = true;
                            }
                            if tx.send(result).is_err() {
                                break;
                            }
                        }
                    });
                }
                drop(tx);
                for (report, text) in rx {
                    messages(progress, &report.name, &text);
                    finished(report);
                }
            });
        }
        for mut remaining in queue {
            remaining.report.reason = Some(if scratch::interrupted().is_some() {
                "interrupted"
            } else {
                "previous transfer failed"
            });
            finished(remaining.report);
        }
        for excluded in self.skipped {
            finished(excluded);
        }
    }
}
