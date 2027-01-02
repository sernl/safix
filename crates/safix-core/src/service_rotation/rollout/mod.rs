//! Reconcile delivery from the current checkout, stores and installed generations.
mod fleet;
mod machines;

use super::{Intent, Phase, Record, Selection, act, fail, invalid};
use crate::enroll::custody::DatabasePassword;
use crate::merge::Repo;
use crate::progress::note;
use crate::{Progress, Result, Workspace, definition, generate, rotate, stamps, sync};
use fleet::Snapshot;
pub use machines::Advisory;
pub(crate) use machines::compare_values;
use machines::{Inventory, Machines, Receipt};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Confirmation {
    pub(super) since: Option<u64>,
    definition: String,
    machines: Receipt,
}

/// How this invocation handled the request, independent of the final service phase.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Report {
    action: &'static str,
    written_at: Option<String>,
    next: Option<String>,
    waiting_until: Option<String>,
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    waiting_for_rebuild: BTreeSet<String>,
}

impl Report {
    fn new(action: &'static str, written_at: Option<String>) -> Self {
        Self {
            action,
            written_at,
            next: None,
            waiting_until: None,
            waiting_for_rebuild: BTreeSet::new(),
        }
    }
}

struct Credential<'a> {
    ws: &'a Workspace,
    progress: &'a dyn Progress,
    user: &'a str,
    name: &'a str,
    entries: Vec<String>,
    started: u64,
}

impl<'a> Credential<'a> {
    fn new(
        ws: &'a Workspace,
        progress: &'a dyn Progress,
        user: &'a str,
        name: &'a str,
        started: u64,
    ) -> Result<Self> {
        let plan = ws
            .generator_plan()?
            .for_user(user)
            .ok_or_else(super::missing)?;
        let mut entries = Vec::new();
        for producer in plan.cascade(name) {
            if let Some(outputs) = plan.outputs.get(&producer) {
                entries.extend(outputs.iter().map(|output| format!("{user}/{output}")));
            }
        }
        if entries.is_empty() {
            return Err(super::missing());
        }
        Ok(Self {
            ws,
            progress,
            user,
            name,
            entries,
            started,
        })
    }

    fn copies(&self, password: &mut dyn DatabasePassword, check: bool) -> Result<()> {
        sync::after_rotation(self.ws, self.progress, password, &self.entries, check)
    }

    fn record(&self, intent: Intent) -> Result<()> {
        let entry = self.ws.resolve(self.user, self.name)?;
        self.ws.review_writes(
            &Selection::generators(self.user, &[self.name.to_owned()]),
            &[entry],
        )?;
        act(self.ws, self.progress, self.user, self.name, entry, intent)?;
        Ok(())
    }

    fn stage(
        &self,
        password: &mut dyn DatabasePassword,
        machines: &Machines<'_>,
        snapshot: &Snapshot,
    ) -> Result<Option<Confirmation>> {
        let entry = self.ws.resolve(self.user, self.name)?;
        let open = super::phase(self.ws, entry)?;
        if open == Some(Phase::Pending) {
            return Err(fail("Finish the pending service change before deployment."));
        }
        let saved = if open.is_some() {
            Record::load(self.ws, entry)?.and_then(|r| r.confirmation)
        } else {
            None
        };
        if let Some(previous) = &saved
            && previous.since.is_some()
        {
            let current = self.confirm(machines, snapshot)?;
            if current != previous.machines {
                self.record(Intent::Invalidate)?;
                return Err(changed(&previous.machines, &current));
            }
            self.copies(password, true)?;
        } else {
            note(self.progress, "Checking outbound copies before deployment.");
            self.copies(password, false)?;
        }
        Ok(saved)
    }

    fn confirm(&self, machines: &Machines<'_>, snapshot: &Snapshot) -> Result<Receipt> {
        let receipt = machines.observe(snapshot);
        if receipt.is_err() && machines.changed(snapshot) {
            self.record(Intent::Invalidate)?;
        }
        receipt
    }

    fn finish(
        &self,
        password: &mut dyn DatabasePassword,
        report: &mut Report,
        machines: &Machines<'_>,
        snapshot: &Snapshot,
        saved: Option<&Confirmation>,
    ) -> Result<()> {
        let entry = self.ws.resolve(self.user, self.name)?;
        let generator = entry.generator.as_ref().ok_or_else(super::missing)?;
        report.waiting_for_rebuild = machines.awaiting_rebuild(snapshot);
        if !report.waiting_for_rebuild.is_empty() {
            let names = report
                .waiting_for_rebuild
                .iter()
                .cloned()
                .collect::<Vec<_>>()
                .join(", ");
            let next = if super::phase(self.ws, entry)?.is_some() {
                format!(
                    "Waiting for a rebuild: {names}. Rebuild with your usual tool, then repeat this command to continue retirement."
                )
            } else {
                let targets = report
                    .waiting_for_rebuild
                    .iter()
                    .cloned()
                    .collect::<Vec<_>>()
                    .join(" ");
                format!(
                    "The new credential is live at the service. Rebuild {names} with your usual tool, then check safix deploy --status {targets}. Another named rotation can issue a new credential."
                )
            };
            note(self.progress, &next);
            report.next = Some(next);
            machines.observe_except(snapshot, &report.waiting_for_rebuild)?;
            return self.copies(password, true);
        }
        let receipt = machines.observe(snapshot)?;
        self.copies(password, true)?;
        if super::phase(self.ws, entry)?.is_none() {
            return Ok(());
        }
        let Some(policy) = generator.automatic_retirement else {
            let next = format!("safix rotate --retire {} {}", self.user, self.name);
            note(
                self.progress,
                &format!("Previous credential retained. After checking clients, run {next}."),
            );
            report.next = Some(next);
            return Ok(());
        };
        if receipt.is_empty() {
            return Err(fail(
                "No installing machine confirmed this credential. Refusing automatic retirement.",
            ));
        }
        let definition = definition::digest(generator);
        let now = stamps::now();
        let earliest = self.started.min(now);
        let since = saved
            .filter(|old| old.since.is_some())
            .filter(|old| old.definition == definition && old.machines == receipt)
            .and_then(|old| old.since)
            .filter(|since| *since <= earliest);
        let until = since.unwrap_or(now).saturating_add(policy.after_seconds);
        if since.is_none() {
            self.record(Intent::Confirm(Confirmation {
                since: Some(now),
                definition,
                machines: receipt,
            }))?;
        } else if earliest >= until {
            let fresh = Snapshot::query(std::iter::once(machines));
            let current = self.confirm(machines, &fresh)?;
            if receipt != current {
                self.record(Intent::Invalidate)?;
                return Err(changed(&receipt, &current));
            }
            return self.record(Intent::Automatic);
        }
        let when = crate::access::log::rfc3339(until);
        note(
            self.progress,
            &format!(
                "{} {} confirmed. Retry --deploy at or after {when} to retire.",
                self.user, self.name
            ),
        );
        report.waiting_until = Some(when);
        Ok(())
    }
}

fn changed(old: &Receipt, new: &Receipt) -> crate::Error {
    let names = old
        .keys()
        .chain(new.keys())
        .filter(|k| old.get(*k) != new.get(*k))
        .map(String::as_str)
        .collect::<std::collections::BTreeSet<_>>();
    fail(format!(
        "Installation changed on {names:?}. Refusing retirement. Retry --deploy to confirm again."
    ))
}

fn review(ws: &Workspace) -> Result<()> {
    if let Some(session) = &ws.signed {
        session.check_deployments(ws)?;
    }
    ws.verify_rules(|| Selection::store(None, &[]))
}

/// Reconcile an interrupted delivery before considering a new named change.
///
/// # Errors
/// Refuses a failed rotation or an unconfirmed delivery step.
pub fn named(
    ws: &Workspace,
    progress: &dyn Progress,
    interaction: &mut (impl generate::Interaction + DatabasePassword),
    user: &str,
    name: &str,
    options: generate::Options,
) -> Result<Report> {
    let started = stamps::now();
    let (producer, _) = ws
        .placements()?
        .producer_of(user, name)
        .ok_or_else(super::missing)?;
    let entry = ws.resolve(user, producer)?;
    review(ws)?;
    ws.verify_rules(|| Selection::generators(user, &[producer.to_owned()]))?;
    let credential = Credential::new(ws, progress, user, producer, started)?;
    let open = super::phase(ws, entry)?;
    let written_at = stamps::read(ws, entry)?.map(|s| crate::access::log::rfc3339(s.updated));
    let when = written_at.as_deref().unwrap_or("an unknown date");
    let mut report = Report::new("resume", written_at.clone());
    let inventory = Inventory::load(ws)?;
    let mut machines = Machines::for_entries(ws, &inventory, &credential.entries)?;
    let mut snapshot = Snapshot::query(std::iter::once(&machines));
    if open.is_none() {
        let current =
            machines.observe(&snapshot).is_ok() && credential.copies(interaction, true).is_ok();
        let plain = format!("safix rotate {user} {producer}");
        let question = if current {
            report.action = "rotate";
            format!("Last written on {when}. Start a fresh rotation?")
        } else {
            report.action = "deliver";
            note(
                progress,
                &format!(
                    "Finishing the delivery of the value written on {when}; no new value is made."
                ),
            );
            report.next = Some(plain.clone());
            format!("Finish delivery? To make a new value instead, decline and run {plain}.")
        };
        note(progress, &question);
        if !options.assume_yes && !interaction.confirm("Continue? [y/N] ")? {
            return Err(fail("Rotation declined."));
        }
    }
    if report.action == "rotate" || open == Some(Phase::Pending) {
        let status = rotate::one(ws, progress, interaction, user, producer, options)?;
        if status != 0 {
            return Err(fail(
                "Rotation stopped before delivery. Resolve the generator failure. Check safix list before rotating again; the service may already have changed.",
            ));
        }
        machines = Machines::for_entries(ws, &inventory, &credential.entries)?;
    }
    let recovery = |_: &crate::Error| match super::phase(ws, entry) {
        Ok(Some(Phase::Previous | Phase::Retiring)) => note(
            progress,
            &format!(
                "After correcting the problem, resume retirement with safix rotate --deploy {user} {producer}."
            ),
        ),
        Ok(None) => note(
            progress,
            "Do not repeat the named rotation: it can issue another credential. \
             For a failed store copy, run safix audit, check the direction and use safix sync <target> <mapping>. \
             Rebuild managed machines or run safix deploy <machine> for standalone machines, then check safix deploy --status <machine>.",
        ),
        _ => note(progress, "Check the service rotation state before retrying."),
    };
    let saved = credential
        .stage(interaction, &machines, &snapshot)
        .inspect_err(recovery)?;
    snapshot
        .deploy(ws, progress, std::iter::once(&machines))
        .inspect_err(recovery)?;
    credential
        .finish(interaction, &mut report, &machines, &snapshot, saved.as_ref())
        .inspect_err(recovery)?;
    if report.action == "deliver"
        && report.waiting_for_rebuild.is_empty()
        && let Some(next) = &report.next
    {
        note(
            progress,
            &format!("Delivered without minting. To make a new value, run {next}."),
        );
    }
    Ok(report)
}

fn credentials<'a>(
    ws: &'a Workspace,
    progress: &'a dyn Progress,
    only: Option<&str>,
    blocked: &BTreeSet<String>,
    started: u64,
) -> Result<Vec<Credential<'a>>> {
    let placements = ws.placements()?;
    let mut credentials = Vec::new();
    for user in placements.users().filter(|u| only.is_none_or(|v| v == *u)) {
        let Some(plan) = ws.generator_plan()?.for_user(user) else {
            continue;
        };
        for name in &plan.order {
            let entry = ws.resolve(user, name)?;
            let open = super::phase(ws, entry)?.is_some();
            if !open
                && !plan.outputs.get(name).into_iter().flatten().any(|n| {
                    placements
                        .held_by(user)
                        .and_then(|held| held.get(n))
                        .is_some_and(|p| p.rotation.is_some())
                })
            {
                continue;
            }
            if !open && ws.stored_at(entry)?.is_none() {
                continue;
            }
            let credential = Credential::new(ws, progress, user, name, started)?;
            if !credential
                .entries
                .iter()
                .any(|entry| blocked.contains(entry))
            {
                credentials.push(credential);
            }
        }
    }
    Ok(credentials)
}

/// Deliver every governed generator, even after promotion reset its stamp.
///
/// # Errors
/// Reports each failed credential after attempting independent deliveries.
pub fn due(
    ws: &Workspace,
    progress: &dyn Progress,
    password: &mut (impl generate::Interaction + DatabasePassword),
    only: Option<&str>,
    options: generate::Options,
) -> Result<BTreeSet<String>> {
    let started = stamps::now();
    review(ws)?;
    let rotate::Batch {
        mut failures,
        blocked,
        ..
    } = rotate::mint_due(ws, progress, password, only, options)?;
    let credentials = credentials(ws, progress, only, &blocked, started)?;
    if credentials.is_empty() && failures.is_empty() {
        return Ok(BTreeSet::new());
    }
    let inventory = Inventory::load(ws)?;
    let mut jobs = Vec::new();
    let mut snapshot_blocked = BTreeSet::new();
    for credential in &credentials {
        match Machines::for_entries(ws, &inventory, &credential.entries) {
            Ok(machines) => jobs.push((credential, machines)),
            Err(error) => {
                for qualified in &credential.entries {
                    let (user, name) = qualified.split_once('/').ok_or_else(invalid)?;
                    snapshot_blocked.insert(ws.resolve(user, name)?.file.as_str());
                }
                failures.push(format!("{}/{}: {error}", credential.user, credential.name));
            }
        }
    }
    let mut snapshot = Snapshot::query(jobs.iter().map(|(_, machines)| machines));
    for file in snapshot_blocked {
        snapshot.exclude_document(&inventory, file);
    }
    for qualified in blocked {
        let (user, name) = qualified.split_once('/').ok_or_else(invalid)?;
        snapshot.exclude_document(&inventory, &ws.resolve(user, name)?.file);
    }
    let mut ready = Vec::new();
    for (credential, machines) in &jobs {
        match credential.stage(password, machines, &snapshot) {
            Ok(saved) => ready.push((*credential, machines, saved)),
            Err(error) => {
                snapshot.exclude(machines);
                failures.push(format!("{}/{}: {error}", credential.user, credential.name));
            }
        }
    }
    let mut waiting = BTreeSet::new();
    if let Err(error) =
        snapshot.deploy(ws, progress, ready.iter().map(|(_, machines, _)| *machines))
    {
        failures.push(error.to_string());
    } else {
        for (credential, machines, saved) in ready {
            let mut report = Report::new("reconcile", None);
            if let Err(error) =
                credential.finish(password, &mut report, machines, &snapshot, saved.as_ref())
            {
                failures.push(format!("{}/{}: {error}", credential.user, credential.name));
            }
            waiting.append(&mut report.waiting_for_rebuild);
        }
    }
    if !failures.is_empty() {
        return Err(fail(failures.join("; ")));
    }
    Ok(waiting)
}

/// Push only the checked-out branch to its configured upstream, vault first.
///
/// # Errors
/// Refuses when no upstream exists or Git rejects the push.
pub fn push(ws: &Workspace) -> Result<()> {
    let send = |repo: Repo<'_>| {
        let branch = repo.text(&["symbolic-ref", "--short", "HEAD"])?;
        let remote = repo.text(&["config", "--get", &format!("branch.{branch}.remote")])?;
        let upstream = repo.text(&["config", "--get", &format!("branch.{branch}.merge")])?;
        if !upstream.starts_with("refs/heads/") || remote.starts_with('-') {
            return Err(invalid());
        }
        repo.run(&[
            "push",
            "--no-force",
            "--no-follow-tags",
            "--",
            &remote,
            &format!("HEAD:{upstream}"),
        ])?;
        Ok(())
    };
    let refusal = |_| {
        fail(
            "Push failed. Check the branch upstream and reconcile its history. Retry git push without force.",
        )
    };
    send(Repo::vault(ws)).map_err(refusal)?;
    if ws.root() != ws.vault_root() {
        send(Repo {
            root: ws.root(),
            git: ws.git(),
        })
        .map_err(refusal)?;
    }
    Ok(())
}
/// Inspect consumers before an explicit retirement without requiring network access.
/// A policy that cannot be verified never supplies an SSH destination.
#[must_use]
pub fn advisory(
    ws: &Workspace,
    progress: &dyn Progress,
    user: &str,
    name: &str,
    offline: bool,
) -> Advisory {
    let mut groups = Advisory::default();
    if advise(ws, progress, user, name, offline, &mut groups).is_err() {
        groups
            .unchecked
            .insert("incomplete declarations or unverified deployment policy".to_owned());
    }
    groups
}

fn advise(
    ws: &Workspace,
    progress: &dyn Progress,
    user: &str,
    name: &str,
    offline: bool,
    groups: &mut Advisory,
) -> Result<()> {
    let credential = Credential::new(ws, progress, user, name, 0)?;
    let placements = ws.placements()?;
    let outputs = credential
        .entries
        .iter()
        .map(|pair| {
            let (who, key) = pair.split_once('/').ok_or_else(invalid)?;
            ws.resolve(who, key)
        })
        .collect::<Result<Vec<_>>>()?;
    for person in placements.holders() {
        if placements.held_by(person).is_some_and(|held| {
            held.values().any(|entry| {
                !entry.intermediary
                    && outputs
                        .iter()
                        .any(|output| output.file == entry.file && output.key == entry.key)
            })
        }) {
            groups.unchecked.insert(format!("personal:{person}"));
        }
    }
    groups
        .unchecked
        .extend(sync::copy_names(ws, &credential.entries)?);
    let inventory = Inventory::load(ws)?;
    let machines = Machines::for_entries(ws, &inventory, &credential.entries)?;
    let approved = offline || review(ws).is_ok();
    machines.advise(groups, offline || !approved);
    if !approved {
        return Err(invalid());
    }
    Ok(())
}
