//! Reconcile delivery from the current checkout, stores and installed generations.
mod fleet;
mod machines;

use super::{Intent, Phase, Record, Selection, act, fail, invalid};
use crate::enroll::custody::DatabasePassword;
use crate::merge::Repo;
use crate::progress::note;
use crate::{Progress, Result, Workspace, definition, generate, rotate, stamps, sync};
use fleet::Snapshot;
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
}

struct Credential<'a> {
    ws: &'a Workspace,
    progress: &'a dyn Progress,
    user: &'a str,
    name: &'a str,
    entries: Vec<String>,
}

impl<'a> Credential<'a> {
    fn new(
        ws: &'a Workspace,
        progress: &'a dyn Progress,
        user: &'a str,
        name: &'a str,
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
        let since = saved
            .filter(|old| old.since.is_some())
            .filter(|old| old.definition == definition && old.machines == receipt)
            .and_then(|old| old.since);
        let until = since.unwrap_or(now).saturating_add(policy.after_seconds);
        if since.is_none() {
            self.record(Intent::Confirm(Confirmation {
                since: Some(now),
                definition,
                machines: receipt,
            }))?;
        } else if now >= until {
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
    let (producer, _) = ws
        .placements()?
        .producer_of(user, name)
        .ok_or_else(super::missing)?;
    let entry = ws.resolve(user, producer)?;
    review(ws)?;
    ws.verify_rules(|| Selection::generators(user, &[producer.to_owned()]))?;
    let credential = Credential::new(ws, progress, user, producer)?;
    let open = super::phase(ws, entry)?;
    let written_at = stamps::read(ws, entry)?.map(|s| crate::access::log::rfc3339(s.updated));
    let when = written_at.as_deref().unwrap_or("an unknown date");
    let mut report = Report {
        action: "resume",
        written_at: written_at.clone(),
        next: None,
        waiting_until: None,
    };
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
                "Rotation stopped before delivery. Resolve the generator failure and retry.",
            ));
        }
        machines = Machines::for_entries(ws, &inventory, &credential.entries)?;
    }
    let saved = credential.stage(interaction, &machines, &snapshot)?;
    snapshot.deploy(ws, progress, std::iter::once(&machines))?;
    credential.finish(
        interaction,
        &mut report,
        &machines,
        &snapshot,
        saved.as_ref(),
    )?;
    if report.action == "deliver"
        && let Some(next) = &report.next
    {
        note(
            progress,
            &format!("Delivered without minting. To make a new value, run {next}."),
        );
    }
    Ok(report)
}

#[derive(Default)]
struct Batch {
    failures: Vec<String>,
    blocked: BTreeSet<String>,
}

fn mint_due(
    ws: &Workspace,
    progress: &dyn Progress,
    interaction: &mut dyn generate::Interaction,
    only: Option<&str>,
    options: generate::Options,
) -> Result<Batch> {
    let plan = rotate::prepared(ws, only, options)?;
    let mut batch = Batch::default();
    for run in &plan.runs {
        let user = &run.user;
        let graph = ws.generator_plan()?.for_user(user).ok_or_else(invalid)?;
        generate::confirm_rotation(progress, interaction, &run.order, options.assume_yes)?;
        let mut skip = BTreeSet::new();
        for name in &run.order {
            if skip.contains(name) {
                continue;
            }
            let result = generate::run_order(
                ws,
                progress,
                interaction,
                user,
                std::slice::from_ref(name),
                generate::Options {
                    regenerate: true,
                    ..options
                },
            );
            if crate::scratch::interrupted().is_some() {
                return Err(fail("Rotation interrupted before deployment."));
            }
            let reason = match result {
                Ok(0) => continue,
                Ok(status) => format!("generator exited {status}"),
                Err(
                    error @ (crate::Error::GeneratorFailed { .. }
                    | crate::Error::GeneratorOutputMissing { .. }
                    | crate::Error::GeneratorToolFailed { .. }
                    | crate::Error::GeneratorProducedNothing { .. }
                    | crate::Error::ValidationRejected { .. }
                    | crate::Error::ServiceRotation { .. }),
                ) => {
                    ws.rotation_guard
                        .as_ref()
                        .ok_or_else(invalid)?
                        .require_published()?;
                    error.to_string()
                }
                Err(error) => return Err(error),
            };
            batch.failures.push(format!("{user}/{name}: {reason}"));
            for producer in graph.cascade(name) {
                for output in graph.outputs.get(&producer).into_iter().flatten() {
                    batch.blocked.insert(format!("{user}/{output}"));
                }
                skip.insert(producer);
            }
        }
    }
    rotate::report_manual(progress, &plan);
    Ok(batch)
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
) -> Result<()> {
    review(ws)?;
    let Batch {
        mut failures,
        blocked,
    } = mint_due(ws, progress, password, only, options)?;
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
            let credential = Credential::new(ws, progress, user, name)?;
            if !credential
                .entries
                .iter()
                .any(|entry| blocked.contains(entry))
            {
                credentials.push(credential);
            }
        }
    }
    if credentials.is_empty() && failures.is_empty() {
        return Ok(());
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
    if let Err(error) =
        snapshot.deploy(ws, progress, ready.iter().map(|(_, machines, _)| *machines))
    {
        failures.push(error.to_string());
    } else {
        for (credential, machines, saved) in ready {
            let mut report = Report {
                action: "reconcile",
                written_at: None,
                next: None,
                waiting_until: None,
            };
            if let Err(error) =
                credential.finish(password, &mut report, machines, &snapshot, saved.as_ref())
            {
                failures.push(format!("{}/{}: {error}", credential.user, credential.name));
            }
        }
    }
    if !failures.is_empty() {
        return Err(fail(failures.join("; ")));
    }
    Ok(())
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
