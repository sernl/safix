//! Minting values from the generators the declarations attach to them.
//!
//! The order is the resolver's. `flake.safix.lib.generatorPlan` computes a
//! topological order over one user's generators and refuses a cycle, so an order
//! existing at all is that refusal's postcondition; this module walks it and
//! derives no order of its own.
//!
//! It does check that postcondition before the first generator runs — see
//! [`UserPlan::cycle`] — and the reason is the same one that put the question at
//! evaluation. A run commits as it walks, so a cycle met part-way through has
//! already committed values it cannot finish deriving from. The plan is a value
//! with public fields that a stand-in for nix can print and an embedder can
//! build, and for those two callers the refusal has not already been thrown.
//!
//! # One generator at a time
//!
//! The walk is sequential, and that is a property rather than an omission.
//! Three things depend on it. A prompt is read from one standard input, and two
//! generators prompting at once is not a faster question but an unanswerable
//! one. Each generator commits as it goes, so the order of the commits is the
//! order of the plan and not of the scheduler. And each generator's plaintext
//! lives in a staging root for the duration of its run — see [`crate::inputs`]
//! and [`crate::staging`] — so a fan-out would buy latency at the price of
//! several roots holding plaintext at once, over a longer window, with no
//! ordering between the shreds.
//!
//! # What a run records about the declaration it ran
//!
//! Each generator's outputs are accompanied by a [`definition`] record — a digest
//! of the declaration that minted them, written in the same commit as the values.
//! Nothing here reads it; [`crate::check`] does, and reports a value whose
//! declaration has changed since. It is written from this module because this is
//! the only place that knows a mint happened, and it rides the mint's own commit
//! because a record and a value that landed in different commits would be a pair
//! `git log` reads as two unrelated events.
//!
//! # What a run leaves when it stops
//!
//! Outputs are prepared in candidates before publication. YAML outputs sharing
//! a document use one candidate and one rename. Other formats may require
//! several files: publication is not crash-atomic across those files.
//! A regeneration cascade commits per generator; earlier commits remain when
//! a later generator fails.

use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Stdio};
use std::thread::JoinHandle;

use crate::error::{Error, Result};
use crate::inputs::Tree;
use crate::model::{Generator, Placement, PromptKind, TypedKind, UserPlan};
use crate::progress::{Progress, log, note};
use crate::sandbox::{Envelope, NativeShell};
use crate::secret::Secret;
use crate::sops::document;
use crate::workspace::Workspace;
use crate::{definition, public, scratch, set, stamps, typed};

/// Where a generator's prompts are answered and its cascade confirmed.
///
/// The command's, because both need a terminal and this crate has none. Both
/// methods are also where the shell runtime writes its "no terminal" line, so an
/// implementation that falls back to standard input says so there.
pub trait Interaction {
    /// One prompt, answered.
    ///
    /// # Errors
    ///
    /// [`Error::NoValueForPrompt`] when the stream ended before an answer did,
    /// and whatever reading it failed with otherwise.
    fn prompt(&mut self, kind: PromptKind, name: &str, description: &str) -> Result<Secret>;

    /// One yes-or-no question, answered. Anything but yes is no.
    ///
    /// # Errors
    ///
    /// Whatever reading the answer failed with. A stream that ends without one
    /// is not an error — it is a no.
    fn confirm(&mut self, question: &str) -> Result<bool>;
}

/// How a run was asked for.
#[derive(Debug, Clone, Copy, Default)]
pub struct Options {
    /// Re-run over outputs that already hold a value, which is the rotation.
    pub regenerate: bool,
    /// Answer the cascade confirmation in advance.
    pub assume_yes: bool,
    /// Accept that plaintext will be staged on a disk-backed filesystem.
    pub allow_disk_staging: bool,
}

/// What running one generator came to.
enum Outcome {
    /// It ran, wrote its outputs and committed them.
    Ran,
    /// Every output already held a value and no rotation was asked for.
    Skipped,
    /// The run stopped before anything was renamed, and this is the status it
    /// is to end with.
    ///
    /// Two things reach here. `sops` refusing, with its own status, which the
    /// command exits with because sops has already said why. And a signal,
    /// with 130 or 143, which is not a refusal of anything and must not be
    /// reported as one — see [`Step`].
    Refused(i32),
}

/// A step a signal can cut short.
///
/// The distinction this carries is the one an interrupted generator lost. A
/// script killed by the `SIGINT` the operator sent is waited on like any other
/// child, and what `wait` reports is a process that died on a signal: no exit
/// code, which the surrounding code reads as a failure and reports as "the
/// generator failed". It did not fail. It was interrupted, and the run has to
/// end with 130 or 143 rather than with 1 and a sentence blaming the script.
///
/// So every wait in this module answers with this, and the interrupt is read
/// before the status is interpreted.
enum Step<T> {
    /// The step finished, with this.
    Done(T),
    /// The run was asked to stop, and is to end with this status.
    Stopped(i32),
}

/// Which of one person's generators a run is asked for.
#[derive(Debug, Clone, Copy)]
#[non_exhaustive]
pub enum Select<'a> {
    /// Every generator, in the plan's order.
    All,
    /// The one generator that writes this name.
    Name(&'a str),
    /// Every generator carrying any of these tags, in the plan's order.
    Tags(&'a [String]),
}

/// Run one user's generators: all of them, the one that writes a named
/// secret, or those carrying a tag.
///
/// Returns zero, or the status `sops` exited with when `sops` refused.
///
/// # Errors
///
/// [`Error::UnknownUser`] and [`Error::UnknownName`] for a name no declaration
/// places, [`Error::NoGenerator`] for one nothing mints, [`Error::UnknownTag`]
/// for a tag none of the person's generators carries,
/// [`Error::CascadeDeclined`] when a rotation is declined, and every refusal
/// one generator's run can raise.
pub fn run(
    workspace: &Workspace,
    progress: &dyn Progress,
    interaction: &mut dyn Interaction,
    user: &str,
    select: Select<'_>,
    options: Options,
) -> Result<i32> {
    scratch::set_floor(workspace.vault_root());
    let _guard = scratch::Guard;

    let placements = workspace.placements()?;
    let plan = workspace.generator_plan()?;
    workspace.require_user(user)?;
    let held = placements.held_by(user).ok_or_else(|| Error::UnknownUser {
        user: user.to_owned(),
        declared: placements.users().map(str::to_owned).collect(),
        declarations: workspace.declared(),
    })?;
    let mine = plan.for_user(user);
    if let Some(cycle) = mine.and_then(UserPlan::cycle) {
        return Err(Error::GeneratorCycle {
            user: user.to_owned(),
            cycle,
        });
    }

    let order: Vec<String> = match select {
        Select::Name(want) => {
            if !held.contains_key(want) {
                return Err(workspace.unheld(user, want, held.keys().cloned().collect()));
            }
            let producer = mine
                .and_then(|mine| mine.producer_of(want))
                .ok_or_else(|| Error::NoGenerator {
                    user: user.to_owned(),
                    name: want.to_owned(),
                    minted_by: placements.minted_by(user, want).map(str::to_owned),
                })?
                .to_owned();

            // Only a rotation cascades. A first mint of one name leaves nothing
            // derived from a value that no longer exists, and the bulk form already
            // walks every generator in this same order.
            if options.regenerate {
                let cascade =
                    rotation_order(Some(workspace), user, mine, std::slice::from_ref(&producer))?;
                confirm_cascade(
                    progress,
                    interaction,
                    &producer,
                    &cascade,
                    options.assume_yes,
                )?;
                cascade
            } else {
                vec![producer]
            }
        }
        Select::Tags(tags) => {
            let tagged = tagged(workspace, user, mine, tags)?;
            if options.regenerate {
                let order = rotation_order(Some(workspace), user, mine, &tagged)?;
                confirm_tagged(progress, interaction, tags, &order, options.assume_yes)?;
                order
            } else {
                tagged
            }
        }
        Select::All => mine.map(|mine| mine.order.clone()).unwrap_or_default(),
    };

    if order.is_empty() {
        log(
            progress,
            &format!(
                "safix: {} declares no generator.",
                workspace.declared().user(user)
            ),
        );
        return Ok(0);
    }

    walk(workspace, progress, interaction, user, &order, options)
}

/// The generators of `user` carrying any of `tags`, in the plan's order.
///
/// # Errors
///
/// [`Error::UnknownTag`] naming each tag no generator of the person carries,
/// with the tags they do carry: a misspelt tag that selected nothing would
/// report "0 generator(s) ran" over a rotation the operator believes happened.
fn tagged(
    workspace: &Workspace,
    user: &str,
    mine: Option<&UserPlan>,
    tags: &[String],
) -> Result<Vec<String>> {
    let order = mine.map(|mine| mine.order.as_slice()).unwrap_or_default();
    let mut carried: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    let mut selected = Vec::new();
    for generator in order {
        let record = workspace.resolve(user, generator)?.generator.as_ref();
        let own = record
            .map(|record| record.tags.as_slice())
            .unwrap_or_default();
        carried.extend(own.iter().cloned());
        if own.iter().any(|tag| tags.contains(tag)) {
            selected.push(generator.clone());
        }
    }
    let unknown: Vec<String> = tags
        .iter()
        .filter(|tag| !carried.contains(*tag))
        .cloned()
        .collect();
    if unknown.is_empty() {
        Ok(selected)
    } else {
        Err(Error::UnknownTag {
            user: user.to_owned(),
            unknown,
            carried: carried.into_iter().collect(),
        })
    }
}

/// Run an order somebody else computed, in the order they computed it.
///
/// What [`run`] does once it knows which generators to walk, exposed because
/// [`crate::rotate`] computes a different order — the union of the cascades of
/// everything past its deadline — and must otherwise travel this exact path:
/// one generator at a time, one staging root at a time, one commit each. A
/// second walker would be a second set of those guarantees.
///
/// # Errors
///
/// Every refusal one generator's run can raise.
pub fn run_order(
    workspace: &Workspace,
    progress: &dyn Progress,
    interaction: &mut dyn Interaction,
    user: &str,
    order: &[String],
    options: Options,
) -> Result<i32> {
    scratch::set_floor(workspace.vault_root());
    let _guard = scratch::Guard;
    walk(workspace, progress, interaction, user, order, options)
}

/// What the generators of `order` that have something to mint write.
///
/// # Errors
///
/// Whatever reading the declarations or a governed document refuses.
pub(crate) fn writes<'w>(
    workspace: &'w Workspace,
    user: &str,
    order: &[String],
    options: Options,
) -> Result<Vec<&'w Placement>> {
    let mut files = Vec::new();
    let Some(mine) = workspace.generator_plan()?.for_user(user) else {
        return Ok(files);
    };
    for generator in order {
        let mut minted = Vec::new();
        let mut missing = options.regenerate;
        for output in mine.outputs.get(generator).into_iter().flatten() {
            let placement = workspace.resolve(user, output)?;
            let target = match &placement.public {
                Some(file) => Target::Public { file: file.clone() },
                None => Target::Secret {
                    file: placement.file.clone(),
                    key: placement.key.clone(),
                },
            };
            missing = missing || !holds_a_value(workspace, &target)?;
            minted.push(placement);
        }
        if missing {
            files.extend(minted);
        }
    }
    Ok(files)
}

/// The walk itself: the probe once, then each generator in turn.
fn walk(
    workspace: &Workspace,
    progress: &dyn Progress,
    interaction: &mut dyn Interaction,
    user: &str,
    order: &[String],
    options: Options,
) -> Result<i32> {
    if order.is_empty() {
        return Ok(0);
    }
    workspace.refuse_unwalkable_storage()?;
    if workspace.signed.is_some() {
        workspace.review_writes(
            &crate::signing::declarations::Selection::generators(user, order),
            &writes(workspace, user, order, options)?,
        )?;
    }

    let fragments = prepare_fragments(workspace, user, order, options.allow_disk_staging)?;

    // The same question for the conversions, which run OpenSSL in the envelope
    // without nix: asked once, and before anything is committed.
    let mut converting = None;
    for generator in order {
        if workspace
            .resolve(user, generator)?
            .generator
            .as_ref()
            .and_then(|record| record.kind)
            .is_some_and(TypedKind::converts)
        {
            converting = Some(typed::conversion_envelope(generator)?);
            break;
        }
    }
    let envelopes = Envelopes {
        fragments: fragments.as_ref(),
        converting: converting.as_ref(),
    };

    let mut ran = 0_usize;
    let mut replaced: Vec<String> = Vec::new();
    for generator in order {
        match run_one(
            workspace,
            progress,
            interaction,
            user,
            generator,
            envelopes,
            options,
        )? {
            Outcome::Ran => {
                ran = ran.saturating_add(1);
                if let Some(outputs) = workspace
                    .generator_plan()?
                    .for_user(user)
                    .and_then(|mine| mine.outputs.get(generator))
                {
                    replaced.extend(outputs.iter().cloned());
                }
            }
            Outcome::Skipped => {}
            Outcome::Refused(status) => return Ok(status),
        }
    }
    note(progress, &format!("{ran} generator(s) ran."));
    if options.regenerate {
        report_dependents_elsewhere(workspace, progress, user, &replaced)?;
    }
    Ok(0)
}

/// Name every generator of another person that reads a value this run
/// replaced, with the command that re-derives it.
///
/// They are not run here. Each reads through a grant or a public output, and
/// its run writes into its owner's custody, which needs its owner's identity
/// to verify; a run that minted for them would be the cross-custody write the
/// plan refuses. `safix check` reports each as stale, off the stamps, until it
/// is regenerated.
fn report_dependents_elsewhere(
    workspace: &Workspace,
    progress: &dyn Progress,
    user: &str,
    replaced: &[String],
) -> Result<()> {
    if replaced.is_empty() {
        return Ok(());
    }
    let dependents = workspace.placements()?.dependents_elsewhere(user, replaced);
    if dependents.is_empty() {
        return Ok(());
    }
    let mut text = String::from(
        "safix: these generators of other people read a value this run replaced, and were not \
         re-run:\n",
    );
    text.extend(dependents.iter().map(|(person, generator)| {
        format!("    safix generate --regenerate {person} {generator}\n")
    }));
    text.push_str("  Each runs under its owner's identity; `safix check` reports it until then.");
    log(progress, &text);
    Ok(())
}

/// Say what a rotation carries with it, and get an answer before anything runs.
///
/// A rotation that stopped at the value it was asked to rotate would leave every
/// value derived from it standing, and a derived value outlives its input
/// silently: nothing in the tree records which run it came from, so a hash of a
/// retired password reads exactly like a hash of the current one. The set is
/// therefore announced before the first commit rather than after the last —
/// declining afterwards takes nothing back out of history.
/// The same question over a set nobody named: everything due, and everything
/// derived from it.
///
/// A separate announcement rather than [`confirm_cascade`] with a stand-in
/// generator name, because the set has no one generator at its head — it is the
/// union of several cascades — and a sentence claiming one would name a
/// generator the operator did not ask about.
///
/// # Errors
///
/// [`Error::CascadeDeclined`] when the answer is anything but yes.
pub fn confirm_rotation(
    progress: &dyn Progress,
    interaction: &mut dyn Interaction,
    order: &[String],
    assume_yes: bool,
) -> Result<()> {
    let count = order.len();
    let mut announcement = format!(
        "\nsafix: {count} generator(s) run, which is everything past its deadline\n\
        and everything derived from one. In this order:\n\n",
    );
    for name in order {
        announcement.push_str("    ");
        announcement.push_str(name);
        announcement.push('\n');
    }
    announcement.push_str(
        "\nEach commits as it goes. Leaving them alone would leave values derived\n\
        from the values being replaced, which nothing afterwards can tell apart\n\
        from values derived from the new ones.\n\n",
    );
    progress.write(&announcement);

    if assume_yes {
        log(
            progress,
            &format!("safix: --yes given; re-running all {count}."),
        );
        return Ok(());
    }
    if interaction.confirm(&format!("  re-run all {count}? [y/N] "))? {
        return Ok(());
    }
    Err(Error::CascadeDeclined)
}

/// The same question over the generators a tag selected and everything
/// derived from them, asked before the first commit for the reason
/// [`confirm_cascade`] asks it. One generator alone asks nothing, as one
/// named generator nothing reads asks nothing.
fn confirm_tagged(
    progress: &dyn Progress,
    interaction: &mut dyn Interaction,
    tags: &[String],
    order: &[String],
    assume_yes: bool,
) -> Result<()> {
    let count = order.len();
    if count <= 1 {
        return Ok(());
    }
    let mut announcement = format!(
        "\nsafix: {count} generator(s) re-run, which is every one tagged {} and\n\
        everything derived from one. In this order:\n\n",
        tags.iter()
            .map(|tag| format!("'{tag}'"))
            .collect::<Vec<_>>()
            .join(" or "),
    );
    for name in order {
        announcement.push_str("    ");
        announcement.push_str(name);
        announcement.push('\n');
    }
    announcement.push_str(
        "\nEach commits as it goes. Leaving them alone would leave values derived\n\
        from the values being replaced, which nothing afterwards can tell apart\n\
        from values derived from the new ones.\n\n",
    );
    progress.write(&announcement);

    if assume_yes {
        log(
            progress,
            &format!("safix: --yes given; re-running all {count}."),
        );
        return Ok(());
    }
    if interaction.confirm(&format!("  re-run all {count}? [y/N] "))? {
        return Ok(());
    }
    Err(Error::CascadeDeclined)
}

fn confirm_cascade(
    progress: &dyn Progress,
    interaction: &mut dyn Interaction,
    generator: &str,
    cascade: &[String],
    assume_yes: bool,
) -> Result<()> {
    let count = cascade.len();
    if count <= 1 {
        return Ok(());
    }

    let mut announcement = format!(
        "\nsafix: {generator} outputs are read by {} other generator(s), which this\n\
        rotation retires the input of. All of them re-run, in this order:\n\n",
        count.saturating_sub(1),
    );
    for name in cascade {
        announcement.push_str("    ");
        announcement.push_str(name);
        announcement.push('\n');
    }
    announcement.push_str(
        "\nEach commits as it goes. Leaving them alone would leave values derived\n\
        from the value being replaced, which nothing afterwards can tell apart\n\
        from values derived from the new one.\n\n",
    );
    progress.write(&announcement);

    if assume_yes {
        log(
            progress,
            &format!("safix: --yes given; re-running all {count}."),
        );
        return Ok(());
    }
    if interaction.confirm(&format!("  re-run all {count}? [y/N] "))? {
        return Ok(());
    }
    Err(Error::CascadeDeclined)
}

/// Where one declared output's value is written.
///
/// The fork is the generator's own `files.<name>.secret`, resolved by the nix
/// half into [`crate::model::Placement::public`] so that the layout of the
/// plaintext store has one implementation rather than two that can disagree
/// about where a value is.
#[derive(Debug, Clone)]
enum Target {
    /// Into an encrypted document, under a key inside it.
    Secret {
        /// The repository-relative path of the document.
        file: String,
        /// The key the value is written under.
        key: String,
    },
    /// Into the repository in the clear, at a path of its own.
    Public {
        /// The repository-relative path of the `value` file.
        file: String,
    },
}

impl Target {
    /// The repository-relative path a commit names for this output.
    fn file(&self) -> &str {
        match self {
            Self::Secret { file, .. } | Self::Public { file } => file,
        }
    }
}

/// The definition records one generator's run is to leave behind, and the
/// placements whose stamps it is to move.
///
/// One line for the whole run, because one generator has one declaration however
/// many outputs it writes, and one path per output, because drift is reported
/// against the entry an operator holds rather than against the generator. They
/// travel together so that the write path takes one argument rather than a pair
/// it could be handed out of step.
///
/// The placements travel with them for the same reason: a stamp is written from
/// the placement it is recorded for, and a stamp path handed over separately
/// from the entry it dates is a pair that can be assembled wrong.
struct Records<'a> {
    /// The repository-relative path of each output's record.
    paths: Vec<String>,
    /// The line every one of them holds.
    line: String,
    /// The placement of each output, in the same order.
    stamps: Vec<&'a Placement>,
}

/// The distinct files `targets` write, once every path the run writes has
/// been walked and the repository preflight has passed for them.
///
/// Distinct paths, because the preflight and the write both work per file: two
/// secret outputs of one generator share a document whenever they share an
/// audience, which — since a generator's outputs are constrained to one
/// audience — is always. The walk covers the records and stamps too, so a
/// link anywhere the run would write refuses it before a value is minted.
fn preflight(
    workspace: &Workspace,
    targets: &[Target],
    records: &Records<'_>,
) -> Result<Vec<String>> {
    let mut distinct: Vec<String> = Vec::new();
    for target in targets {
        if !distinct.iter().any(|file| file == target.file()) {
            distinct.push(target.file().to_owned());
        }
    }
    for record in &records.paths {
        crate::records::Sidecar::Definition.read(workspace, record)?;
    }
    for relative in distinct.iter().chain(
        records
            .stamps
            .iter()
            .map(|placement| &placement.stamp_record),
    ) {
        workspace.vault_absolute(relative)?;
    }
    let touches: Vec<(&Path, &str)> = distinct
        .iter()
        .map(|file| (workspace.vault_root(), file.as_str()))
        .collect();
    set::refuse_bad_repository_state(workspace, &touches)?;
    workspace.prepare_writes(&records.stamps)?;
    Ok(distinct)
}

/// One generator: its inputs, its run, its outputs, and one commit.
fn run_one(
    workspace: &Workspace,
    progress: &dyn Progress,
    interaction: &mut dyn Interaction,
    user: &str,
    generator: &str,
    envelopes: Envelopes<'_>,
    options: Options,
) -> Result<Outcome> {
    let plan = workspace.generator_plan()?;
    let missing_generator = || Error::NoGenerator {
        user: user.to_owned(),
        name: generator.to_owned(),
        minted_by: None,
    };
    let mine = plan.for_user(user).ok_or_else(missing_generator)?;
    let outputs = mine.outputs.get(generator).cloned().unwrap_or_default();

    let placement = workspace.resolve(user, generator)?;
    let record = placement.generator.as_ref().ok_or_else(missing_generator)?;

    let mut targets = Vec::with_capacity(outputs.len());
    let mut records = Records {
        paths: Vec::with_capacity(outputs.len()),
        line: definition::line(record),
        stamps: Vec::with_capacity(outputs.len()),
    };
    let mut missing = 0_usize;
    for output in &outputs {
        let placement = workspace.resolve(user, output)?;
        let target = match &placement.public {
            Some(file) => Target::Public { file: file.clone() },
            None => Target::Secret {
                file: placement.file.clone(),
                key: placement.key.clone(),
            },
        };
        if !holds_a_value(workspace, &target)? {
            missing = missing.saturating_add(1);
        }
        records.paths.push(definition::record_path(placement));
        records.stamps.push(placement);
        targets.push(target);
    }

    if missing == 0 && !options.regenerate {
        note(
            progress,
            &format!(
                "{generator} already holds a value for every output; --regenerate rotates it."
            ),
        );
        return Ok(Outcome::Skipped);
    }

    if record.service.is_some() {
        let promoted =
            crate::service_rotation::rotate(workspace, progress, user, generator, placement, None)?;
        return Ok(if promoted {
            Outcome::Ran
        } else {
            Outcome::Skipped
        });
    }
    crate::service_rotation::refuse_replacement(workspace, placement)?;

    let distinct = preflight(workspace, &targets, &records)?;

    let names = outputs.join(", ");
    log(progress, &format!("safix: generating {names} for {user}"));

    let values = match mint(
        workspace,
        interaction,
        user,
        generator,
        record,
        &outputs,
        envelopes,
        options,
    )? {
        Step::Done(values) => values,
        Step::Stopped(status) => return Ok(Outcome::Refused(status)),
    };

    // Every candidate is judged before any is written. A validation that ran
    // after the first write would leave one output committed and the rest
    // refused, which for a keypair is the state where the halves do not match.
    for (output, value) in outputs.iter().zip(values.iter()) {
        if value.is_empty() {
            return Err(Error::GeneratorProducedNothing {
                generator: generator.to_owned(),
                output: output.clone(),
            });
        }
        if let Some(validation) = record.validation.as_deref().filter(|text| !text.is_empty())
            && let Step::Stopped(status) = validate(
                workspace,
                record,
                validation,
                generator,
                output,
                value,
                confined(envelopes.fragments)?,
            )?
        {
            return Ok(Outcome::Refused(status));
        }
    }

    write(
        workspace,
        progress,
        &format!("chore(safix): generate {names} for {user}"),
        &distinct,
        &targets,
        &values,
        &records,
    )
}

/// Whether an output already holds a value.
///
/// For an encrypted output, answered off the ciphertext: `check` asks the same
/// question about people whose files it cannot decrypt, so it may not decrypt to
/// find out, and asking the same way keeps the two from disagreeing about one
/// file. For a public output, answered off the file, and an empty file counts as
/// holding nothing for the same reason an empty key does — it is the state a
/// truncated write leaves behind.
fn holds_a_value(workspace: &Workspace, target: &Target) -> Result<bool> {
    match target {
        Target::Secret { file, key } => {
            if key.is_empty() {
                return Ok(public::holds_a_value(&workspace.vault_absolute(file)?));
            }
            let Some(text) = workspace.read_vault_relative(file)? else {
                return Ok(false);
            };
            Ok(document::keys_of(&text)?
                .get(key)
                .is_some_and(|state| !state.empty))
        }
        Target::Public { file } => Ok(public::holds_a_value(&workspace.vault_absolute(file)?)),
    }
}

/// Place one declared dependency of `generator` under `$in`.
fn stage_dependency(
    workspace: &Workspace,
    tree: &Tree,
    user: &str,
    generator: &str,
    name: &str,
) -> Result<()> {
    // The directory is named for the entry the value's producer is
    // declared on, which is clan's keying: `$in/openssh/…` means
    // here what it means there. A dependency nothing generates —
    // a hand-set value, which safix has and clan does not — is
    // keyed by its own name, because there is no producer to name
    // it after and inventing one would be a directory naming
    // nothing. Another person's public output, `<owner>/<name>`,
    // is keyed by its owner first, so two people's generators of
    // one name never share a directory.
    //
    // Only the declared dependency is placed under it. clan
    // materializes every file of the dependency generator, which
    // would hand a script depending on a keypair's public half the
    // private half as well.
    let placements = workspace.placements()?;
    let mismatch = || Error::NixSchemaMismatch {
        attribute: "flake.safix.lib.generatorPlan",
        cause: format!("'{generator}' depends on '{name}', which no placement resolves"),
    };
    let found = placements.dependency(user, name).ok_or_else(mismatch)?;
    let under = placements.staged_under(user, name).ok_or_else(mismatch)?;
    let placement = found.placement;
    match &placement.public {
        Some(public) => tree.add_public_dependency(
            &under,
            found.name,
            public,
            &workspace.vault_absolute(public)?,
        )?,
        None if name.contains('/') => {
            return Err(Error::NixSchemaMismatch {
                attribute: "flake.safix.lib.generatorPlan",
                cause: format!("'{generator}' depends on '{name}', another person's secret"),
            });
        }
        None => tree.add_dependency(
            &under,
            found.name,
            workspace.sops(),
            &placement.file,
            &workspace.vault_absolute(&placement.file)?,
            &placement.key,
        )?,
    }
    Ok(())
}

/// Stage every input, run the script, and read every declared output back.
///
/// The staging tree is established before a prompt is asked, so an operator who
/// answers a prompt has already had the refusal a disk-backed host would raise.
/// It is dropped when this returns, however it returns, which is what shreds the
/// answers and the outputs once they are values in memory.
#[expect(
    clippy::too_many_arguments,
    reason = "one run's whole context, and every argument is read here rather \
              than passed on: bundling them into a record would name the same \
              fields one indirection away"
)]
fn mint(
    workspace: &Workspace,
    interaction: &mut dyn Interaction,
    user: &str,
    generator: &str,
    record: &Generator,
    outputs: &[String],
    envelopes: Envelopes<'_>,
    options: Options,
) -> Result<Step<Vec<Secret>>> {
    // A typed generator that runs no fragment mints here and returns, and
    // everything after — the empty-value refusal, the validation, the write and
    // the commit — is the path a script's values take.
    if let Some(kind) = record
        .kind
        .filter(|kind| !kind.needs_envelope() && !kind.converts())
    {
        return typed::mint(kind, record, generator, outputs, options.allow_disk_staging)
            .map(Step::Done);
    }
    let fragment = record
        .kind
        .filter(|kind| !kind.converts())
        .map(|kind| typed::fragment(kind, record))
        .transpose()?;

    let plan = workspace.generator_plan()?;
    let declared = plan
        .for_user(user)
        .and_then(|mine| mine.inputs.get(generator));

    let tree = Tree::establish(options.allow_disk_staging, !record.prompts.is_empty())?;

    for input in declared.into_iter().flatten().map(|(_, input)| input) {
        match input.kind {
            crate::model::InputKind::Prompt => {
                let asked =
                    record
                        .prompts
                        .get(&input.name)
                        .ok_or_else(|| Error::NixSchemaMismatch {
                            attribute: "flake.safix.lib.generatorPlan",
                            cause: format!(
                                "the plan names a prompt '{}' the entry does not declare",
                                input.name
                            ),
                        })?;
                let answer = interaction.prompt(asked.kind, &input.name, &asked.description)?;
                if answer.is_empty() {
                    return Err(Error::PromptUnanswered {
                        name: input.name.clone(),
                    });
                }
                tree.add_prompt(&input.name, &answer)?;
                if asked.persist {
                    tree.persist_prompt(&input.name, &answer)?;
                }
            }
            crate::model::InputKind::Dependency => {
                stage_dependency(workspace, &tree, user, generator, &input.name)?;
            }
        }
    }

    if let Some(kind) = record.kind.filter(|kind| kind.converts()) {
        return convert(
            workspace, user, generator, kind, record, outputs, &tree, envelopes,
        );
    }

    // A script generator with no script: every output is a persisted prompt,
    // already under `$out`, and there is nothing to run.
    if fragment.is_none() && record.script.is_empty() {
        return Ok(Step::Done(tree.collect(generator, outputs)?));
    }
    let envelope = confined(envelopes.fragments)?;

    // Standard input is `/dev/null`, and that is part of the interface rather
    // than tidiness. A generator's inputs are files under its staging root; this
    // command's own standard input is where an operator's prompt answers arrive,
    // and a script that read it would eat the answers to every prompt after it —
    // silently, since a prompt reading end-of-input looks exactly like one
    // nobody answered. That property held under the descriptor interface too,
    // but it held there for a different reason, so it is re-asserted rather than
    // assumed to have carried over.
    //
    // Standard output and standard error are pipes this process copies to its
    // own, rather than its own descriptors handed down. A script's output is
    // diagnostic, and copying it keeps a `set -x` trace the operator asked for
    // on their screen; what handing the descriptors down would add is the
    // terminal itself, opened for reading as well as writing, so a script could
    // read what the operator types, change the terminal's settings, and — since
    // bubblewrap binds the terminal at `/dev/console` when standard output is
    // one — reach it by name. With pipes no descriptor a fragment holds is a
    // terminal; [`crate::sandbox`] removes the controlling terminal, which is the
    // other way in.
    //
    // The staging root is bound read-write at the path it has outside the
    // envelope, so the three directories `tree.apply` names resolve inside it by
    // the names the fragment was written against. What else a fragment can reach
    // is [`crate::sandbox`]'s to state rather than this call site's.
    let mut command = envelope.command(
        workspace,
        generator,
        record,
        fragment
            .as_ref()
            .map_or(record.script.as_str(), |fragment| fragment.script.as_str()),
        Some(tree.root()),
    )?;
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    tree.apply(&mut command);
    for (name, value) in fragment.iter().flat_map(|fragment| &fragment.environment) {
        command.env(name, value);
    }

    // A nix that cannot be run at all is reported as the generator exiting 127,
    // which is what the shell runtime records for it: there the failure is the
    // subshell's status, and 127 is what a shell exits with for a command it
    // could not find.
    let failed = |status: i32| Error::GeneratorFailed {
        generator: generator.to_owned(),
        status,
    };

    // Held across the script for the reason `set` holds it across sops, and for
    // one more that is specific to here. The shared reason is ordering: bash
    // runs a trap between commands, so an interruption is acted on once the
    // foreground child has been waited on, and a sweep from the handler thread
    // borrows that discipline rather than having one of its own. The reason
    // specific to here is that the thing the sweep would remove is the staging
    // root the script is still writing into.
    let finished = run_fragment(&mut command, None).map_err(|_| failed(127))?;

    // Before the status is interpreted, not after. A script the operator
    // interrupted is a child that died on a signal, so it has no exit code and
    // reads as a failure; reporting it as one would blame the script for the
    // operator's Ctrl-C and would end the run with 1 where 130 is the answer.
    if let Some(status) = stopped(finished) {
        return Ok(Step::Stopped(status));
    }

    let status = finished.code().unwrap_or(1);
    if status != 0 {
        return Err(exited(record, generator, status));
    }

    Ok(Step::Done(collected(
        fragment.as_ref(),
        &tree,
        record,
        generator,
        outputs,
    )?))
}

/// What a fragment's non-zero exit means: for `x509_identity` the status its
/// own self-check exits with is a mismatch between its halves, and any other
/// status, for any fragment, is the generator failing.
fn exited(record: &Generator, generator: &str, status: i32) -> Error {
    if status == typed::X509_MISMATCH && record.kind == Some(TypedKind::X509Identity) {
        Error::TypedGeneratorMismatch {
            generator: generator.to_owned(),
            role: "certificate".to_owned(),
        }
    } else {
        Error::GeneratorFailed {
            generator: generator.to_owned(),
            status,
        }
    }
}

/// The values a finished fragment left under `$out`: a typed fragment's by
/// its roles, a script's by the declared outputs.
fn collected(
    fragment: Option<&typed::Fragment>,
    tree: &Tree,
    record: &Generator,
    generator: &str,
    outputs: &[String],
) -> Result<Vec<Secret>> {
    match fragment {
        Some(fragment) => {
            typed::collect_fragment(fragment, &tree.output(), record, generator, outputs)
        }
        None => tree.collect(generator, outputs),
    }
}

/// The envelopes [`walk`] probed for what its order holds.
#[derive(Clone, Copy)]
struct Envelopes<'a> {
    fragments: Option<&'a Fragments<'a>>,
    /// For the conversions, around the OpenSSL safix resolved.
    converting: Option<&'a crate::sandbox::ToolEnvelope>,
}

/// Mint a value from the entries staged under `tree`.
#[expect(
    clippy::too_many_arguments,
    reason = "one mint's whole context, as in mint() above"
)]
fn convert(
    workspace: &Workspace,
    user: &str,
    generator: &str,
    kind: TypedKind,
    record: &Generator,
    outputs: &[String],
    tree: &Tree,
    envelopes: Envelopes<'_>,
) -> Result<Step<Vec<Secret>>> {
    use crate::ciphertext::Format;

    let mismatch = |cause: String| Error::NixSchemaMismatch {
        attribute: "flake.safix.lib.generatorPlan",
        cause,
    };
    let envelope = envelopes.converting.ok_or_else(|| {
        mismatch(format!(
            "'{generator}' converts and the run did not probe an envelope for it"
        ))
    })?;
    let placements = workspace.placements()?;
    let staged = |entry: &str| {
        let resolved = placements
            .dependency(user, entry)
            .zip(placements.staged_under(user, entry));
        let (found, under) = resolved.ok_or_else(|| {
            mismatch(format!(
                "'{generator}' reads '{entry}', which no placement resolves"
            ))
        })?;
        let path = tree.dependency_path(&under, found.name)?;
        if path.is_file() {
            Ok(path)
        } else {
            Err(mismatch(format!(
                "'{generator}' reads '{entry}', which its plan does not stage"
            )))
        }
    };
    let whole_file = matches!(
        workspace.resolve(user, generator)?.format,
        Format::Binary | Format::Age
    );
    let minted = typed::convert(
        kind, record, generator, outputs, tree, envelope, whole_file, &staged,
    );
    match (minted, scratch::interrupted()) {
        (_, Some(status)) => Ok(Step::Stopped(status)),
        (minted, None) => minted.map(Step::Done),
    }
}

pub(crate) enum Fragments<'a> {
    Nix(Envelope),
    Native {
        shells: std::collections::BTreeMap<&'a str, NativeShell>,
        accounts: Option<crate::staging::Staging>,
    },
}

pub(crate) fn prepare_fragments<'a>(
    workspace: &Workspace,
    user: &str,
    order: &'a [String],
    allow_disk_staging: bool,
) -> Result<Option<Fragments<'a>>> {
    let mut shells = std::collections::BTreeMap::new();
    let mut accounts = None;
    for name in order {
        let Some(record) = workspace
            .resolve(user, name)?
            .generator
            .as_ref()
            .filter(|record| record.service.is_none() && record.runs_a_fragment())
        else {
            continue;
        };
        if !workspace.resolved_without_nix() {
            let nix = workspace.nix();
            if nix.entry().is_some() && nix.nixpkgs().is_none() {
                return Err(Error::GenerateNeedsNixpkgs);
            }
            return Envelope::probe(nix, workspace.root()).map(|e| Some(Fragments::Nix(e)));
        }
        if cfg!(target_os = "linux") && accounts.is_none() {
            accounts = Some(NativeShell::accounts(allow_disk_staging)?);
        }
        shells.insert(
            name.as_str(),
            NativeShell::probe(name, record, accounts.as_ref())?,
        );
    }
    Ok((!shells.is_empty()).then_some(Fragments::Native { shells, accounts }))
}

impl Fragments<'_> {
    fn command(
        &self,
        workspace: &Workspace,
        name: &str,
        record: &Generator,
        script: &str,
        staging: Option<&std::path::Path>,
    ) -> Result<std::process::Command> {
        match self {
            Self::Nix(envelope) => Ok(workspace.nix().generator_shell(
                workspace.root(),
                &record.runtime_inputs,
                script,
                &envelope.confine(staging, record.network),
            )),
            Self::Native { shells, accounts } => {
                Ok(confined(shells.get(name))?.command(staging, accounts.as_ref(), script))
            }
        }
    }
}

/// The envelope a fragment runs in, which [`walk`] probed because the order
/// holds a fragment.
///
/// # Errors
///
/// [`Error::NixSchemaMismatch`] when a fragment is reached that the order did
/// not announce, which [`walk`]'s scan of the same records rules out.
fn confined<T>(envelope: Option<T>) -> Result<T> {
    envelope.ok_or_else(|| Error::NixSchemaMismatch {
        attribute: "flake.safix.lib.generatorPlan",
        cause: "a generator runs a fragment the run did not probe an envelope for".to_owned(),
    })
}

/// The status a run is to end with, when this child's end means it was
/// interrupted.
///
/// Two readings, because there are two ways the interruption arrives and only
/// one of them is a race this process can win.
///
/// The first is [`scratch::interrupted`], which the signal handler sets. It is
/// the only reading available when the child *finished normally* after the
/// runtime was signalled — the shape the sops abort drill has, where the child
/// is signalled by nothing and exits zero.
///
/// The second is the child's own termination signal, and it is what makes the
/// answer deterministic. A keyboard interrupt reaches the whole process group,
/// so the child dies at the same instant the runtime is signalled; the handler
/// runs on another thread, and `wait` can return before that thread has been
/// scheduled at all. Reading the flag alone therefore answers "not interrupted"
/// on a run that plainly was, and reports the operator's Ctrl-C as the generator
/// failing — which is a race this lost often enough to be found.
///
/// Only `SIGINT` and `SIGTERM` are read this way. A child killed by `SIGSEGV`
/// or `SIGKILL` failed, and calling that an interruption would hide a crashing
/// generator behind an exit code that says the operator asked to stop.
///
/// The flag is set from here as well, so the rest of the run and the sweep agree
/// with what this concluded however the conclusion was reached.
pub(crate) fn stopped(finished: std::process::ExitStatus) -> Option<i32> {
    /// `SIGINT`, as the kernel numbers it.
    const INTERRUPT: i32 = 2;
    /// `SIGTERM`.
    const TERMINATE: i32 = 15;

    use std::os::unix::process::ExitStatusExt as _;

    if let Some(status) = scratch::interrupted() {
        return Some(status);
    }
    let status = match finished.signal()? {
        INTERRUPT => 130,
        TERMINATE => 143,
        _ => return None,
    };
    scratch::interrupt(status);
    Some(status)
}

/// The sweep must wait for the fragment and its background processes, even
/// while a validation is blocked accepting its candidate.
fn run_fragment(
    command: &mut std::process::Command,
    candidate: Option<&Secret>,
) -> std::io::Result<std::process::ExitStatus> {
    let _quiet = scratch::writing().ok_or(std::io::ErrorKind::Interrupted)?;
    #[cfg(target_os = "macos")]
    {
        use std::os::unix::process::CommandExt as _;
        command.process_group(0);
    }
    let mut child = command.spawn()?;
    let relay = Relay::of(&mut child);
    let input = child.stdin.take();
    let feed = move || match (candidate, input) {
        (Some(value), Some(mut pipe)) => value.write_to(&mut pipe),
        (Some(_), None) => Err(std::io::Error::other(
            "validation input pipe is unavailable",
        )),
        (None, _) => Ok(()),
    };
    #[cfg(target_os = "macos")]
    let (written, waited) = std::thread::scope(|scope| {
        // A background job can keep stdin open after the shell exits.
        let writer = candidate.map(|_| scope.spawn(feed));
        let waited = wait_group(&mut child);
        let written = writer.map_or(Ok(()), |thread| {
            thread
                .join()
                .map_err(|_| std::io::Error::other("validation input failed"))?
        });
        (written, waited)
    });
    #[cfg(not(target_os = "macos"))]
    let (written, waited) = (feed(), child.wait());
    relay.finish();
    let status = waited?;
    if status.success() {
        written?;
    }
    Ok(status)
}

/// Keep the leader unreaped until the group is signalled, so the kernel
/// cannot reuse its identifier for an unrelated process.
#[cfg(target_os = "macos")]
fn wait_group(child: &mut Child) -> std::io::Result<std::process::ExitStatus> {
    use rustix::io::Errno;
    use rustix::process::{Pid, Signal, WaitId, WaitIdOptions, kill_process_group, waitid};

    let group = Pid::from_child(child);
    let options = WaitIdOptions::EXITED | WaitIdOptions::NOWAIT | WaitIdOptions::NOHANG;
    let observed = loop {
        if scratch::interrupted().is_some() {
            break Ok(());
        }
        match waitid(WaitId::Pid(group), options) {
            Ok(Some(_)) => break Ok(()),
            Ok(None) => std::thread::sleep(std::time::Duration::from_millis(10)),
            Err(Errno::INTR) => {}
            Err(error) => break Err(error),
        }
    };
    let ended = kill_process_group(group, Signal::KILL);
    let waited = child.wait();
    observed?;
    // Darwin returns EPERM when the only member is the unreaped zombie.
    // A live leader, including one interrupted by the operator, is signalable.
    if let Err(error) = ended
        && !matches!(error, Errno::SRCH | Errno::PERM)
    {
        return Err(error.into());
    }
    waited
}

/// The entry's validation fragment, judging one candidate value.
///
/// `$out_name` names which output is being judged, so one fragment can cover a
/// generator that writes several. The same shell and the same `runtimeInputs` as
/// the script, because a validation that could not run the tool that produced the
/// value could check almost nothing about it. The same envelope too, under the
/// same generator's grant — a validation verifying a minted token against the
/// API that issued it has the same need its script had — with one difference it
/// does not choose: the staging root has already been shredded by the time a
/// candidate is judged, so this fragment has no writable path on the host at
/// all. The candidate itself arrives on standard input, which is a pipe and
/// crosses the envelope as one.
fn validate(
    workspace: &Workspace,
    record: &Generator,
    validation: &str,
    generator: &str,
    output: &str,
    value: &Secret,
    envelope: &Fragments<'_>,
) -> Result<Step<()>> {
    let mut command = envelope.command(workspace, generator, record, validation, None)?;
    command
        .env("out_name", output)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let rejected = || Error::ValidationRejected {
        generator: generator.to_owned(),
        output: output.to_owned(),
    };

    let finished = run_fragment(&mut command, Some(value)).map_err(|_| rejected())?;

    // The same reading as in `mint`: an interrupted validation is a child that
    // died on a signal, and calling that a rejected candidate would tell the
    // operator their value was judged and found wanting when nothing judged it.
    if let Some(status) = stopped(finished) {
        return Ok(Step::Stopped(status));
    }

    if finished.success() {
        Ok(Step::Done(()))
    } else {
        Err(rejected())
    }
}

/// A fragment's standard output and standard error, each copied to this
/// process's own on a thread of its own as it arrives.
///
/// The fragment's half of the terminal's absence: see the note in [`mint`].
/// A thread per stream so that neither pipe fills while the other is read, and
/// so that a validation fragment writing before it has read its candidate
/// cannot stall the write that feeds it.
struct Relay {
    streams: [Option<JoinHandle<()>>; 2],
}

impl Relay {
    /// Start copying both of `child`'s output pipes.
    fn of(child: &mut Child) -> Self {
        Self {
            streams: [
                child
                    .stdout
                    .take()
                    .map(|pipe| std::thread::spawn(move || copied(pipe, std::io::stdout()))),
                child
                    .stderr
                    .take()
                    .map(|pipe| std::thread::spawn(move || copied(pipe, std::io::stderr()))),
            ],
        }
    }

    /// Wait for both pipes to reach their end, after the child has exited.
    ///
    /// The end comes when the fragment and everything it started have closed
    /// them. On linux that is when the fragment exits, because the envelope's
    /// pid namespace ends every process left in it.
    fn finish(self) {
        for stream in self.streams.into_iter().flatten() {
            // A copy that panicked has nothing to report that its output did
            // not already show.
            let _ = stream.join();
        }
    }
}

/// Copy `from` to `to` until `from` ends.
///
/// A destination that stops taking bytes — a closed pipe downstream of safix —
/// stops the copying and not the reading: the fragment's pipe is drained to its
/// end either way, so a fragment is never left blocked on a full pipe.
fn copied(mut from: impl Read, mut to: impl Write) {
    let mut buffer = [0_u8; 8192];
    let mut open = true;
    loop {
        match from.read(&mut buffer) {
            Ok(0) => break,
            Ok(read) => {
                if let (true, Some(chunk)) = (open, buffer.get(..read)) {
                    open = to.write_all(chunk).and_then(|()| to.flush()).is_ok();
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
            Err(_) => break,
        }
    }
}

/// Stage every output into a candidate beside its target, judge the recipients,
/// then move them all into place and commit once.
///
/// Public outputs take the same staging discipline as encrypted ones and are
/// renamed in the same pass, so a generator writing a private half and a public
/// half lands both or neither. What they do not take is sops: no creation rule
/// covers the public store, so an encrypted public output would be a document
/// nothing has a rule for — which is exactly what `safix-public-no-rule` checks
/// stays impossible.
///
/// The definition records ride the same staging and the same commit, for the
/// reason they exist: a record left behind by a run that did not commit its value
/// would assert a mint this repository never made, and a value committed without
/// its record would be one `check` has nothing to say about until the next
/// rotation.
#[expect(
    clippy::too_many_lines,
    reason = "the loop body is one file's whole write sequence — candidate, \
              creation-or-copy, every key, the recipient-drift check — and \
              splitting it loses the sequence a reader needs to see it as \
              one atomic unit, the same tradeoff mint() above already takes"
)]
fn write(
    workspace: &Workspace,
    progress: &dyn Progress,
    message: &str,
    distinct: &[String],
    targets: &[Target],
    values: &[Secret],
    records: &Records<'_>,
) -> Result<Outcome> {
    let mut absent = false;
    for relative in distinct {
        absent |= !workspace.vault_exists(relative)?;
    }
    let config = if absent {
        workspace.stage_vault_rules()?
    } else {
        None
    };

    let mut candidates = Vec::with_capacity(distinct.len());
    for relative in distinct {
        let absolute = workspace.vault_absolute(relative)?;
        let candidate = set::candidate_path(&absolute);
        scratch::register_file(&candidate);

        let written = targets.iter().zip(values.iter()).filter(|(target, _)| {
            let Target::Secret { file, .. } = target else {
                return false;
            };
            file == relative
        });

        if let Some((_, value)) = targets
            .iter()
            .zip(values.iter())
            .find(|(target, _)| matches!(target, Target::Public { file } if file == relative))
        {
            public::stage(&candidate, value)?;
            candidates.push(candidate);
            continue;
        }

        if absolute.exists() {
            std::fs::copy(&absolute, &candidate).map_err(|cause| Error::FileUnwritable {
                path: candidate.display().to_string(),
                cause,
            })?;
        } else {
            if let Some(directory) = absolute.parent()
                && !directory.is_dir()
            {
                scratch::register_dir(directory);
                std::fs::create_dir_all(directory).map_err(|cause| Error::FileUnwritable {
                    path: directory.display().to_string(),
                    cause,
                })?;
            }
            let first = targets
                .iter()
                .find_map(|target| match target {
                    Target::Secret { file, key } if file == relative => Some(key.clone()),
                    _ => None,
                })
                .unwrap_or_default();
            note(
                progress,
                &format!(
                    "{relative} does not exist yet; creating it through sops so the creation rules apply."
                ),
            );
            let _quiet = scratch::quiet();
            let placement = records
                .stamps
                .iter()
                .find(|placement| placement.file == *relative)
                .ok_or_else(|| Error::NoAudienceForFile {
                    file: relative.clone(),
                })?;
            if matches!(placement.format, crate::ciphertext::Format::Yaml) && !first.is_empty() {
                workspace.sops().create_empty_document(
                    workspace.document_root(),
                    relative,
                    &first,
                    &candidate,
                    config.as_deref(),
                )?;
            }
        }

        // One data key per candidate: the first value written into a committed
        // file draws a new one, and the values after it are written under that.
        let mut data_key = set::DataKey::of(&absolute);
        for (target, value) in written {
            let Target::Secret { key, .. } = target else {
                continue;
            };
            data_key = {
                let _quiet = scratch::quiet();
                set::write_candidate(workspace, relative, &candidate, key, value, data_key)?
            };
            if let Some(status) = scratch::interrupted() {
                return Ok(Outcome::Refused(status));
            }
        }

        // Once per file rather than once per key: recipients are a property of
        // the file, and the document judged is the one holding every key this run
        // writes, so the assertion covers the bytes that are about to land.
        let placement = records
            .stamps
            .iter()
            .find(|placement| placement.file == *relative)
            .ok_or_else(|| Error::NoAudienceForFile {
                file: relative.clone(),
            })?;
        if !matches!(placement.format, crate::ciphertext::Format::Age) {
            set::refuse_recipient_drift(workspace, relative, &candidate)?;
        }
        candidates.push(candidate);
    }

    let staged_records = stage_records(workspace, records)?;

    let _publication = crate::add::publishing(workspace)?;
    let exposures = crate::exposure::Record::load(workspace)?;
    let replacements = records
        .stamps
        .iter()
        .zip(values)
        .map(|(entry, value)| exposures.replacement(workspace, entry, value, progress))
        .collect::<Result<Vec<_>>>()?;
    for (candidate, relative) in candidates
        .iter()
        .zip(distinct.iter())
        .chain(staged_records.iter().zip(records.paths.iter()))
    {
        let absolute = workspace.vault_absolute(relative)?;
        std::fs::rename(candidate, &absolute).map_err(|cause| Error::FileUnwritable {
            path: absolute.display().to_string(),
            cause,
        })?;
    }
    scratch::keep_dirs();

    let mut committed: Vec<String> = distinct.to_vec();
    committed.extend(records.paths.iter().cloned());

    // A mint is always a change — this is only reached for an output that held
    // nothing or for a `--regenerate` that rotated it — so every stamp moves,
    // and each rides the commit its value rides.
    let minted = stamps::now();
    for (stamp, replacement) in records.stamps.iter().zip(replacements) {
        stamps::record(workspace, stamp, minted, replacement)?;
        committed.push(stamp.stamp_record.clone());
    }

    workspace.commit_documents(progress, workspace.vault_message(message), &committed)?;
    crate::pending::disclose(workspace, progress, distinct)?;
    if workspace.addition.is_none() && workspace.vault_root() != workspace.root() {
        workspace.record_vault_commit(progress)?;
    }
    Ok(Outcome::Ran)
}

/// Write each definition record to a candidate beside its target.
///
/// A candidate and a rename rather than a write in place, which is the discipline
/// every other write here takes and is what makes an interrupted run leave no
/// record: the candidate is registered before it exists, so the sweep removes it
/// however the run ends, and the file at the real path is only ever a complete
/// one.
///
/// The candidate carries no `.yaml` suffix, unlike [`set::candidate_path`]'s.
/// That suffix is there because sops reads a document's format off the extension,
/// and nothing here goes through sops: a record is one line of plaintext this
/// module writes and [`crate::check`] reads.
fn stage_records(workspace: &Workspace, records: &Records<'_>) -> Result<Vec<PathBuf>> {
    let mut staged = Vec::with_capacity(records.paths.len());
    for relative in &records.paths {
        let absolute = workspace.vault_absolute(relative)?;
        let mut name = absolute.as_os_str().to_owned();
        name.push(format!(".safix-tmp.{}", std::process::id()));
        let candidate = PathBuf::from(name);
        scratch::register_file(&candidate);

        if let Some(directory) = absolute.parent()
            && !directory.is_dir()
        {
            scratch::register_dir(directory);
            std::fs::create_dir_all(directory).map_err(|cause| Error::FileUnwritable {
                path: directory.display().to_string(),
                cause,
            })?;
        }

        std::fs::write(&candidate, &records.line).map_err(|cause| Error::FileUnwritable {
            path: candidate.display().to_string(),
            cause,
        })?;
        staged.push(candidate);
    }
    Ok(staged)
}

// Retaining or retiring a previous credential never changes a generator input.
pub(crate) fn rotation_order(
    workspace: Option<&Workspace>,
    user: &str,
    plan: Option<&UserPlan>,
    selected: &[String],
) -> Result<Vec<String>> {
    let Some(plan) = plan else {
        return Ok(Vec::new());
    };
    let Some(ws) = workspace else {
        return Ok(plan.cascade_all(selected));
    };
    let mut changing = None;
    for (index, name) in selected.iter().enumerate() {
        if crate::service_rotation::retiring(ws, ws.resolve(user, name)?)? {
            changing
                .get_or_insert_with(|| selected.iter().take(index).cloned().collect::<Vec<_>>());
        } else if let Some(names) = &mut changing {
            names.push(name.clone());
        }
    }
    let Some(changing) = changing else {
        return Ok(plan.cascade_all(selected));
    };
    let affected = plan.cascade_all(&changing);
    Ok(plan
        .order
        .iter()
        .filter(|name| selected.contains(name) || affected.contains(name))
        .cloned()
        .collect())
}
