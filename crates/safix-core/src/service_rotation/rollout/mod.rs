//! Reconcile delivery from the current checkout, stores and installed generations.
mod machines;

use super::{Intent, Phase, Record, Selection, act, fail, invalid};
use crate::enroll::custody::DatabasePassword;
use crate::merge::Repo;
use crate::progress::note;
use crate::{Progress, Result, Workspace, definition, generate, rotate, stamps, sync};
use machines::{Machines, Receipt};
use serde::{Deserialize, Serialize};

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

    fn finish(&self, password: &mut dyn DatabasePassword, report: &mut Report) -> Result<()> {
        let entry = self.ws.resolve(self.user, self.name)?;
        let generator = entry.generator.as_ref().ok_or_else(super::missing)?;
        let machines = Machines::for_entries(self.ws, &self.entries)?;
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
            let check = self
                .copies(password, true)
                .and_then(|()| machines.observe());
            if !matches!(&check,Ok(receipt) if *receipt == previous.machines) {
                self.record(Intent::Invalidate)?;
                let current = check?;
                return Err(changed(&previous.machines, &current));
            }
        }
        note(self.progress, "Checking outbound copies before deployment.");
        self.copies(password, false)?;
        machines.deploy(self.ws, self.progress)?;
        let receipt = machines.observe()?;
        self.copies(password, true)?;
        if open.is_none() {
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
            .as_ref()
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
            self.copies(password, true)?;
            let current = machines.observe()?;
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
    if open.is_none() {
        let machines = Machines::for_entries(ws, &credential.entries)?;
        let current = machines.observe().is_ok() && credential.copies(interaction, true).is_ok();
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
    }
    credential.finish(interaction, &mut report)?;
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

/// Deliver every governed generator, even after promotion reset its stamp.
pub fn due(
    ws: &Workspace,
    progress: &dyn Progress,
    password: &mut dyn DatabasePassword,
    only: Option<&str>,
) -> Result<()> {
    review(ws)?;
    let placements = ws.placements()?;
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
            let mut report = Report {
                action: "reconcile",
                written_at: None,
                next: None,
                waiting_until: None,
            };
            credential.finish(password, &mut report)?;
        }
    }
    Ok(())
}

/// Push only the checked-out branch to its configured upstream, vault first.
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
