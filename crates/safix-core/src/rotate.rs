//! Re-minting a value because of its age, and declaring how long values live.
//!
//! Two verbs over one idea. `rotate` acts on the deadline
//! [`crate::stamps::Deadline`] computes: one entry now, or everything past its
//! deadline in one run. `rotation set`/`unset` edits the declaration that sets
//! the deadline, the way [`crate::group`] edits a membership.
//!
//! # Nothing here mints
//!
//! Every value this verb replaces travels [`crate::generate`]'s own path: the
//! same sandbox, the same staging root, the same pipe, the same per-generator
//! commit, the same definition and stamp records. What this module adds is
//! which generators run and in which order — the deadline is a reason to run
//! them and not a second way of running them.
//!
//! # What it refuses
//!
//! An entry nothing mints. `rotate` on a typed value would have to ask a
//! person for it, and a verb that sometimes prompts and sometimes does not is
//! a verb a timer cannot run; the refusal names `safix set`. The bulk form
//! does not refuse over one — it lists every due typed entry and exits zero,
//! because a run that refused would leave the values it could mint unminted.

use crate::error::{Error, Result};
use crate::model::{GeneratorPlan, UserPlan};
use crate::progress::{Progress, log, note};
use crate::stamps::Deadline;
use crate::workspace::Workspace;
use crate::{declaration, delegation, generate, git, stamps};
use std::collections::BTreeSet;

/// One entry whose deadline has passed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Due {
    /// The user who holds it.
    pub user: String,
    /// The entry's name.
    pub name: String,
    /// The policy that set the deadline.
    pub policy: String,
    /// How long ago the deadline passed, in seconds.
    pub overdue_seconds: u64,
    /// The entry the generator of `user`'s that mints it is declared on, when
    /// one does.
    pub producer: Option<String>,
    /// The person whose generator mints it, where that is not `user`: a grant
    /// reaches the value and not its owner's generator, so no run of `user`'s
    /// mints it.
    pub minted_by: Option<String>,
}

impl Due {
    /// How to start a single-password rotation skipped by the timer.
    #[must_use]
    pub fn manual_command(&self) -> String {
        format!(
            "One password is due and needs a person. Run safix rotate {} {}.",
            self.user, self.name
        )
    }

    /// The command that replaces a value [`Plan::runs`] does not: the owner's
    /// generator for one granted to `user`, and `safix set` for a typed one.
    #[must_use]
    pub fn remedy(&self) -> String {
        match &self.minted_by {
            Some(owner) => format!("safix generate --regenerate {owner} {}", self.name),
            None => format!("safix set {} {}", self.user, self.name),
        }
    }
}

/// Everything past its deadline, in placement order, for every user or for
/// one.
///
/// Read through [`Deadline::at`] like every other answer about a deadline, and
/// deduplicated by stamp record: a shared value has one write and one deadline
/// however many people hold it, and rotating it once is rotating it. A value a
/// person was granted is listed under the owner whose generator mints it, unless
/// the listing is of that one person's.
///
/// # Errors
///
/// Any refusal from evaluating the nix half, and
/// [`Error::StampRecordUnparsable`] for a record that cannot be read.
pub fn due(workspace: &Workspace, only: Option<&str>) -> Result<Vec<Due>> {
    workspace.verify_rules(|| crate::signing::declarations::Selection::rotation(only, &[]))?;
    Ok(collect_due(workspace, only)?.due)
}

/// A deadline that has not triggered a rotation.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Upcoming {
    /// Holder of this entry.
    pub user: String,
    /// Entry name.
    pub name: String,
    /// Seconds until the deadline.
    pub remaining_seconds: u64,
    /// The issuer's date, absent for policy warnings.
    pub expires: Option<String>,
}

fn collect_due(workspace: &Workspace, only: Option<&str>) -> Result<Plan> {
    let placements = workspace.placements()?;
    let plan = workspace.generator_plan()?;
    let now = stamps::now();
    let mut seen: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    let mut found = Vec::new();
    let mut upcoming = Vec::new();

    for user in placements.users() {
        if only.is_some_and(|wanted| wanted != user) {
            continue;
        }
        for (name, placement) in placements.held_by(user).into_iter().flatten() {
            let open = crate::service_rotation::declared(placement)
                && workspace.vault_exists(&crate::service_rotation::path(placement))?;
            if !open && placement.rotation.is_none() && placement.expires.is_none() {
                continue;
            }
            if !seen.insert(placement.stamp_record.clone()) {
                continue;
            }
            let recorded = stamps::read(workspace, placement)?;
            let deadline = Deadline::at(recorded, placement, now);
            if !open && let Some(left) = deadline.warning(placement) {
                upcoming.push(Upcoming {
                    user: user.to_owned(),
                    name: name.clone(),
                    remaining_seconds: left,
                    expires: None,
                });
            }
            if let Some(date) = &placement.expires
                && let Some(at) = stamps::expiration(date)
            {
                if at > now {
                    upcoming.push(Upcoming {
                        user: user.to_owned(),
                        name: name.clone(),
                        remaining_seconds: at.saturating_sub(now),
                        expires: Some(date.clone()),
                    });
                } else {
                    found.push(Due {
                        user: user.to_owned(),
                        name: name.clone(),
                        policy: format!("expires {date}"),
                        overdue_seconds: now.saturating_sub(at),
                        minted_by: None,
                        producer: None,
                    });
                }
            }
            let overdue = match deadline.overdue() {
                Some(seconds) => seconds,
                None if open => 0,
                None => continue,
            };
            let elsewhere = placements
                .minted_by(user, name)
                .filter(|minter| *minter != user);
            let (holder, minted_by) = match elsewhere {
                Some(owner) if only.is_none() => (owner, None),
                _ => (user, elsewhere.map(str::to_owned)),
            };
            found.push(Due {
                user: holder.to_owned(),
                name: name.clone(),
                policy: placement
                    .rotation
                    .as_ref()
                    .map_or_else(|| "service".to_owned(), |r| r.policy.clone()),
                overdue_seconds: overdue,
                minted_by,
                producer: plan
                    .for_user(holder)
                    .and_then(|mine| mine.producer_of(name))
                    .map(str::to_owned),
            });
        }
    }
    Ok(Plan {
        due: found,
        upcoming,
        runs: Vec::new(),
    })
}

/// Re-mint one generator-backed entry now, with the cascade its dependents
/// require.
///
/// [`generate::run`] with `regenerate` set, which is the whole of it: the
/// cascade, its confirmation, the sandbox and the commits are that function's,
/// so a value rotated here and a value regenerated there are the same write.
///
/// # Errors
///
/// [`Error::NoGenerator`] for an entry nothing mints, naming `safix set`, and
/// every refusal [`generate::run`] can raise.
pub fn one(
    workspace: &Workspace,
    progress: &dyn Progress,
    interaction: &mut dyn generate::Interaction,
    user: &str,
    name: &str,
    options: generate::Options,
) -> Result<i32> {
    generate::run(
        workspace,
        progress,
        interaction,
        user,
        generate::Select::Name(name),
        generate::Options {
            regenerate: true,
            ..options
        },
    )
}

/// The generators one holder's rotation runs, in the order it runs them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Run {
    /// The holder whose generators run.
    pub user: String,
    /// The entries the generators are declared on, in the generator plan's
    /// order.
    pub order: Vec<String>,
}

/// What `rotate --due` would do: everything past its deadline, and the
/// generators that re-mint what a generator can.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    /// Every entry past its deadline, as [`due`] lists them.
    pub due: Vec<Due>,
    /// Warnings and external dates that have not passed.
    pub upcoming: Vec<Upcoming>,
    /// One run per holder with at least one due generated entry, in the order
    /// the holders were found.
    pub runs: Vec<Run>,
}

impl Plan {
    /// Service entries that need a person to start the change.
    pub fn manual(&self) -> impl Iterator<Item = &Due> {
        self.due.iter().filter(|entry| {
            entry.producer.as_ref().is_some_and(|producer| {
                !self
                    .runs
                    .iter()
                    .any(|run| run.user == entry.user && run.order.contains(producer))
            })
        })
    }
}

/// Everything past its deadline and the generators a rotation of it runs.
///
/// [`all`] executes exactly this, so a listing of it is the order a rotation
/// takes. See [`runs`] for how the order is chosen.
///
/// # Errors
///
/// Every refusal [`due`] raises, and every refusal [`runs`] raises.
pub fn plan(workspace: &Workspace, only: Option<&str>) -> Result<Plan> {
    workspace.verify_rules(|| crate::signing::declarations::Selection::rotation(only, &[]))?;
    plan_for(workspace, collect_due(workspace, only)?)
}

fn plan_for(workspace: &Workspace, mut plan: Plan) -> Result<Plan> {
    if !plan.due.is_empty() {
        plan.runs = select_runs(Some(workspace), &plan.due, workspace.generator_plan()?)?;
    }
    Ok(plan)
}

/// The generators a rotation of `overdue` runs, per holder.
///
/// The order of each run is the union of the due generators' cascades, taken
/// in the plan's own order rather than the order the due entries were found
/// in, so that a generator reading another's output still runs after it. A
/// holder with no due generated entry has no run.
///
/// # Errors
///
/// [`Error::GeneratorCycle`] for a holder whose generator plan has a cycle,
/// before any holder's run is returned.
pub fn runs(overdue: &[Due], generators: &GeneratorPlan) -> Result<Vec<Run>> {
    select_runs(None, overdue, generators)
}

fn select_runs(
    workspace: Option<&Workspace>,
    overdue: &[Due],
    generators: &GeneratorPlan,
) -> Result<Vec<Run>> {
    let mut users: Vec<&str> = Vec::new();
    for entry in overdue {
        if !users.contains(&entry.user.as_str()) {
            users.push(&entry.user);
        }
    }

    let mut runs = Vec::new();
    for user in users {
        let Some(mine) = generators.for_user(user) else {
            continue;
        };
        if let Some(cycle) = UserPlan::cycle(mine) {
            return Err(Error::GeneratorCycle {
                user: user.to_owned(),
                cycle,
            });
        }
        let mut selected = Vec::new();
        for entry in overdue.iter().filter(|entry| entry.user == user) {
            if let Some(generator) = &entry.producer {
                if let Some(ws) = workspace
                    && crate::service_rotation::needs_operator(ws, ws.resolve(user, generator)?)?
                {
                    continue;
                }
                selected.push(generator.clone());
            }
        }
        if selected.is_empty() {
            continue;
        }
        let order = generate::rotation_order(workspace, user, Some(mine), &selected)?;
        runs.push(Run {
            user: user.to_owned(),
            order,
        });
    }
    Ok(runs)
}

pub(crate) fn prepared(
    workspace: &Workspace,
    only: Option<&str>,
    options: generate::Options,
) -> Result<Plan> {
    prepare(workspace, only, options, collect_due(workspace, only)?)
}

fn prepare(
    workspace: &Workspace,
    only: Option<&str>,
    options: generate::Options,
    entries: Plan,
) -> Result<Plan> {
    let plan = plan_for(workspace, entries)?;
    if workspace.signed.is_some() {
        let mut files = Vec::new();
        for run in &plan.runs {
            let regenerating = generate::Options {
                regenerate: true,
                ..options
            };
            files.extend(generate::writes(
                workspace,
                &run.user,
                &run.order,
                regenerating,
            )?);
        }
        workspace.review_writes(
            &crate::signing::declarations::Selection::rotation(only, &plan.runs),
            &files,
        )?;
    }
    Ok(plan)
}

pub(crate) fn report_manual(progress: &dyn Progress, plan: &Plan) {
    report_typed(progress, &plan.due);
    for item in plan.manual() {
        note(progress, &item.manual_command());
    }
}

#[derive(Default)]
pub(crate) struct Batch {
    first_error: Option<Error>,
    status: i32,
    pub(crate) failures: Vec<String>,
    pub(crate) blocked: BTreeSet<String>,
}

pub(crate) fn mint_due(
    ws: &Workspace,
    progress: &dyn Progress,
    interaction: &mut dyn generate::Interaction,
    only: Option<&str>,
    options: generate::Options,
) -> Result<Batch> {
    let plan = prepared(ws, only, options)?;
    if plan.due.is_empty() {
        note(progress, "Nothing is past its rotation deadline.");
    }
    mint(ws, progress, interaction, options, &plan)
}

fn mint(
    ws: &Workspace,
    progress: &dyn Progress,
    interaction: &mut dyn generate::Interaction,
    options: generate::Options,
    plan: &Plan,
) -> Result<Batch> {
    let mut batch = Batch::default();
    for run in &plan.runs {
        let user = &run.user;
        let graph = ws
            .generator_plan()?
            .for_user(user)
            .ok_or_else(|| crate::service_rotation::fail("Missing generator plan."))?;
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
                return Err(crate::service_rotation::fail("Rotation interrupted."));
            }
            let reason = match result {
                Ok(0) => continue,
                Ok(status) => {
                    batch.status = status;
                    format!("generator exited {status}")
                }
                Err(
                    error @ (crate::Error::GeneratorFailed { .. }
                    | crate::Error::GeneratorOutputMissing { .. }
                    | crate::Error::GeneratorToolFailed { .. }
                    | crate::Error::GeneratorProducedNothing { .. }
                    | crate::Error::ValidationRejected { .. }
                    | crate::Error::ServiceRotation { .. }),
                ) => {
                    if let Some(guard) = &ws.rotation_guard {
                        guard.require_published()?;
                    }
                    let reason = error.to_string();
                    batch.first_error.get_or_insert(error);
                    reason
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
    report_manual(progress, plan);
    Ok(batch)
}

/// Re-mint everything past its deadline that a generator can mint, and list
/// what it cannot.
///
/// Runs [`plan`]'s runs in its order. One confirmation per holder covers that
/// holder's whole set, before the first commit: declining afterwards takes
/// nothing back out of history.
///
/// Exits zero when nothing is due, and zero when the only due entries are ones
/// no generator mints: both are reports rather than failures, and the second
/// prints the `safix set` each of them needs.
///
/// # Errors
///
/// [`Error::CascadeDeclined`] when the set is declined, and every refusal
/// [`plan`] or one generator's run can raise.
pub fn all(
    workspace: &Workspace,
    progress: &dyn Progress,
    interaction: &mut dyn generate::Interaction,
    only: Option<&str>,
    options: generate::Options,
) -> Result<i32> {
    let batch = mint_due(workspace, progress, interaction, only, options)?;
    result(progress, batch)
}

/// Replace exposed entries using the same ordered generator runs as `--due`.
///
/// # Errors
/// Propagates record, review and generator failures.
pub fn exposed(
    ws: &Workspace,
    progress: &dyn Progress,
    interaction: &mut dyn generate::Interaction,
    options: generate::Options,
) -> Result<i32> {
    let record = crate::exposure::Record::load(ws)?;
    let placements = ws.placements()?;
    let mut seen = std::collections::BTreeSet::new();
    let mut entries = Vec::new();
    for (user, held) in &placements.0 {
        for (name, entry) in held {
            if !seen.insert(&entry.stamp_record) || !record.open(ws, entry)? {
                continue;
            }
            let owner = placements.minted_by(user, name).unwrap_or(&entry.owner);
            if crate::service_rotation::phase(ws, entry)?.is_some()
                || crate::service_rotation::needs_operator(ws, entry)?
                || placements.producer_of(owner, name).is_none()
            {
                note(progress, &crate::exposure::remedy(ws, owner, name, entry)?);
                continue;
            }
            entries.push(Due {
                user: owner.to_owned(),
                name: name.clone(),
                policy: "exposure".to_owned(),
                overdue_seconds: 0,
                producer: placements
                    .producer_of(owner, name)
                    .map(|(id, _)| id.to_owned()),
                minted_by: None,
            });
        }
    }
    if entries.is_empty() {
        return Ok(0);
    }
    let entries = Plan {
        due: entries,
        upcoming: Vec::new(),
        runs: Vec::new(),
    };
    let plan = prepare(ws, None, options, entries)?;
    let batch = mint(ws, progress, interaction, options, &plan)?;
    result(progress, batch)
}

fn result(progress: &dyn Progress, batch: Batch) -> Result<i32> {
    if let Some(error) = batch.first_error {
        for failure in batch.failures.iter().skip(1) {
            note(progress, failure);
        }
        return Err(error);
    }
    Ok(batch.status)
}

/// Return normal deployment overlaps separately from failures.
///
/// # Errors
/// Refuses an unreadable or unverified service record.
pub fn overlaps(workspace: &Workspace, only: Option<&str>) -> Result<Vec<String>> {
    let placements = workspace.placements()?;
    let mut notes = Vec::new();
    for user in placements
        .users()
        .filter(|user| only.is_none_or(|wanted| wanted == *user))
    {
        for (name, entry) in placements.held_by(user).into_iter().flatten() {
            let owner = placements.minted_by(user, name).unwrap_or(user);
            if (only.is_some() || user == owner)
                && let Some(
                    phase @ (crate::service_rotation::Phase::Previous
                    | crate::service_rotation::Phase::Retiring),
                ) = crate::service_rotation::phase(workspace, entry)?
            {
                notes.push(phase.notice(owner, name));
            }
        }
    }
    Ok(notes)
}

/// The due entries no generator can mint, with the command each of them needs.
///
/// Printed after the run rather than before it, so the last thing an operator
/// reads is the work that is still theirs.
fn report_typed(progress: &dyn Progress, overdue: &[Due]) {
    let (granted, typed): (Vec<&Due>, Vec<&Due>) = overdue
        .iter()
        .filter(|entry| entry.producer.is_none())
        .partition(|entry| entry.minted_by.is_some());
    for (entries, why) in [
        (typed, "have no generator, so nothing here can mint them"),
        (granted, "are generated by the person who granted them"),
    ] {
        if entries.is_empty() {
            continue;
        }
        let mut report = format!("\nsafix: {} due value(s) {why}:\n\n", entries.len());
        for entry in entries {
            let _ = std::fmt::Write::write_fmt(
                &mut report,
                format_args!("    {}    ({}, overdue)\n", entry.remedy(), entry.policy),
            );
        }
        report.push('\n');
        progress.write(&report);
    }
}

/// Which edit an invocation of `rotation` asked for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Act {
    /// Assign or replace the entry's policy.
    Set(String),
    /// Remove it.
    Unset,
}

impl Act {
    fn policy(&self) -> Option<&str> {
        match self {
            Self::Set(policy) => Some(policy),
            Self::Unset => None,
        }
    }

    /// The word the report and the commit use.
    #[must_use]
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Set(_) => "set",
            Self::Unset => "unset",
        }
    }
}

/// The file an entry's declaration is edited in.
///
/// The layout [`crate::adduser`] chooses for a person's record, because that
/// is where [`declaration::add_private_entry`] writes an entry and where a
/// scaffolded one therefore is. An entry declared elsewhere is a supported
/// declaration and not one this verb can edit; the refusal says so and names
/// the path it looked at.
#[must_use]
pub fn declaration_path(user: &str) -> String {
    crate::adduser::scaffold_path(user)
}

/// Assign or remove one entry's rotation policy, and commit the edit.
///
/// The mechanism is [`crate::group`]'s, act for act: refuse what the
/// declarations do not define before anything is read, judge the delegation,
/// refuse a repository that is mid-operation or dirty, edit the file as text,
/// parse it with the real parser and put it back when it does not parse, then
/// stage and commit.
///
/// A deadline does not change an audience. A declaration file travels with
/// its regenerated policy even when that policy needs no change.
///
/// # Errors
///
/// [`Error::UnknownUser`], [`Error::UnknownName`],
/// [`Error::UnknownRotationPolicy`], [`Error::ActorUndeclared`],
/// [`Error::ScaffoldOutOfScope`], [`Error::MidOperation`],
/// [`Error::UncommittedChanges`], [`Error::NoEntryDeclaration`],
/// [`Error::Unparsable`] and [`Error::FileUnwritable`], in that order of
/// reachability.
pub fn scaffold(
    workspace: &Workspace,
    progress: &dyn Progress,
    act: &Act,
    user: &str,
    name: &str,
) -> Result<()> {
    use crate::declaration_file::edit;
    crate::service_rotation::refuse_interrupted(&crate::merge::Repo::vault(workspace))?;
    let placement = workspace.placement_name(name)?;
    refuse_undeclared(workspace, act, user, &placement)?;

    let scope = delegation::over_person(workspace, user)?;
    scope.announce(progress);

    let (target, entry) = edit::Target::entry(workspace, user, &placement)?;
    let relative = target.relative.clone();
    let mut paths = vec![relative.clone()];
    if target.toml() {
        paths.push(".sops.yaml".to_owned());
    }
    let touches: Vec<_> = paths
        .iter()
        .map(|path| (workspace.root(), path.as_str()))
        .collect();
    crate::set::refuse_bad_repository_state(workspace, &touches)?;
    let original =
        workspace
            .read_relative(&relative)?
            .ok_or_else(|| Error::NoEntryDeclaration {
                user: user.to_owned(),
                name: name.to_owned(),
                file: relative.clone(),
            })?;

    let policy = act.policy();
    let edited = if let Some((profile, key)) = entry {
        let edited = edit::rotation(&original, &profile, &key, policy)?;
        if edited.is_none() {
            note(
                progress,
                &format!(
                    "'{name}' needs no change to its local rotation setting; nothing was written."
                ),
            );
        }
        edited
    } else {
        edit_native(act, user, name, &relative, &original, progress)?
    };

    let Some(edited) = edited else {
        return Ok(());
    };

    log(
        progress,
        &match act {
            Act::Set(policy) => {
                format!("safix: declaring {name} rotates on {policy} in {relative}")
            }
            Act::Unset => format!("safix: removing {name}'s rotation policy from {relative}"),
        },
    );
    if let Some(session) = &workspace.signed {
        session.roster_author(workspace)?;
    }
    target.write(
        workspace,
        &original,
        &edited,
        edit::Change::Rotation(&placement, policy),
    )?;
    let fresh = edit::fresh(workspace);
    if let Some(session) = &workspace.signed
        && let Err(error) = session.sign_edit(workspace, &fresh, &mut paths)
    {
        target.restore(workspace, &edited, &original)?;
        return Err(error);
    }

    workspace
        .git()
        .stage(workspace.root(), std::slice::from_ref(&relative))?;
    if target.toml() {
        crate::group::regenerate_policy(&fresh)?;
    }

    let mut message = match act {
        Act::Set(policy) => {
            format!("feat(safix): rotate {user}'s {name} on the {policy} policy")
        }
        Act::Unset => format!("feat(safix): unset {user}'s {name} rotation policy"),
    };
    if let Some(context) = scope.commit_context() {
        message.push_str("\n\n");
        message.push_str(&context);
    }
    let identity = workspace.git().author_identity(workspace.root())?;
    git::commit_two_roots(
        workspace.git(),
        workspace.vault_root(),
        workspace.root(),
        progress,
        "",
        &message,
        &[],
        &paths,
        &identity,
    )?;

    progress.write(&report(act, user, name, &relative, target.toml()));
    Ok(())
}

fn edit_native(
    act: &Act,
    user: &str,
    name: &str,
    relative: &str,
    original: &str,
    progress: &dyn Progress,
) -> Result<Option<String>> {
    Ok(match act {
        Act::Set(policy) => match declaration::set_entry_rotation(original, name, policy) {
            declaration::Edit::Inserted(edited) => Some(edited),
            declaration::Edit::AlreadyPresent => {
                note(
                    progress,
                    &format!("'{name}' already rotates on '{policy}'; nothing was written."),
                );
                None
            }
            declaration::Edit::NoAnchor => {
                return Err(Error::NoEntryDeclaration {
                    user: user.to_owned(),
                    name: name.to_owned(),
                    file: relative.to_owned(),
                });
            }
        },
        Act::Unset => match declaration::remove_entry_rotation(original, name) {
            declaration::Removal::Removed(edited) => Some(edited),
            declaration::Removal::NotPresent => {
                note(
                    progress,
                    &format!("'{name}' declares no rotation policy; nothing was removed."),
                );
                None
            }
            declaration::Removal::NoAnchor => {
                return Err(Error::NoEntryDeclaration {
                    user: user.to_owned(),
                    name: name.to_owned(),
                    file: relative.to_owned(),
                });
            }
        },
    })
}

/// Refuse an entry or a policy the declarations do not carry.
///
/// Before the declaration is read and before the delegation is judged, for
/// [`crate::group`]'s reason: an entry naming an undeclared policy is refused
/// at the next evaluation, so writing one would commit a tree that no longer
/// resolves.
fn refuse_undeclared(workspace: &Workspace, act: &Act, user: &str, name: &str) -> Result<()> {
    let placements = workspace.placements()?;
    let held = placements.held_by(user).ok_or_else(|| Error::UnknownUser {
        user: user.to_owned(),
        declared: placements.users().map(str::to_owned).collect(),
        declarations: workspace.declared(),
    })?;
    if !held.contains_key(name) {
        return Err(workspace.unheld(user, name, held.keys().cloned().collect()));
    }
    if let Act::Set(policy) = act {
        let policies = workspace.rotation_policies()?;
        if !policies.declares(policy) {
            return Err(Error::UnknownRotationPolicy {
                policy: policy.clone(),
                declared: policies.names().map(str::to_owned).collect(),
            });
        }
    }
    Ok(())
}

/// What the edit did, and what it does not do.
///
/// A deadline is not custody: assigning one encrypts nothing and revokes
/// nothing, and the report says so rather than leaving an operator to wonder
/// whether the value just changed hands.
fn report(act: &Act, user: &str, name: &str, relative: &str, toml: bool) -> String {
    match act {
        Act::Set(policy) => format!(
            "\nsafix: {user}'s '{name}' rotates on the '{policy}' policy.\n\
            \n\
            What was done:\n\
            \x20 - {relative}, one line\n\
            \x20 - committed\n\
            \n\
            No value moved and no file was re-wrapped. The deadline is the value's\n\
            last write plus the policy's interval, and an entry with no recorded\n\
            write is due at once:\n\
            \n\
            \x20   safix check\n\
            \n"
        ),
        Act::Unset if toml => format!(
            "safix: removed the local rotation setting for {user}'s '{name}' in {relative} and committed it. Any inherited rotation policy still applies.\n"
        ),
        Act::Unset => format!(
            "\nsafix: {user}'s '{name}' has no rotation policy.\n\
            \n\
            What was done:\n\
            \x20 - {relative}, one removed line\n\
            \x20 - committed\n\
            \n\
            What this does NOT do: shorten anything already read. It stops the\n\
            reporting, not the ageing — a value nobody rotates is a value whose\n\
            readers keep it.\n\
            \n"
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn overdue(user: &str, name: &str, producer: Option<&str>) -> Due {
        Due {
            user: user.to_owned(),
            name: name.to_owned(),
            policy: String::from("monthly"),
            overdue_seconds: 1,
            producer: producer.map(str::to_owned),
            minted_by: None,
        }
    }

    /// `hash` reads `token`; `unrelated` reads nothing. The order puts
    /// `unrelated` first, so an order taken from discovery rather than from the
    /// plan would put `hash` before `token` below.
    fn generators() -> GeneratorPlan {
        serde_json::from_value(serde_json::json!({
            "alice": {
                "inputs": {
                    "hash": { "token": { "kind": "dependency", "name": "token" } },
                },
                "order": ["unrelated", "token", "hash"],
                "outputs": {
                    "unrelated": ["unrelated"],
                    "token": ["token"],
                    "hash": ["hash"],
                },
            },
        }))
        .expect("the fixture is the shape the resolver emits")
    }

    #[test]
    fn the_plan_orders_a_cascade_as_the_generator_plan_does() {
        let found = [
            overdue("alice", "hash", Some("hash")),
            overdue("alice", "typed", None),
            overdue("alice", "token", Some("token")),
        ];
        let planned = runs(&found, &generators()).expect("the plan has no cycle");
        assert_eq!(
            planned,
            vec![Run {
                user: String::from("alice"),
                order: vec![String::from("token"), String::from("hash")],
            }]
        );
    }

    #[test]
    fn typed_entries_alone_run_nothing() {
        let planned =
            runs(&[overdue("alice", "typed", None)], &generators()).expect("the plan has no cycle");
        assert_eq!(planned.len(), 0, "a typed entry alone runs no generator");
    }
}
