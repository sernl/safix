//! The prose a drift report is printed as.
//!
//! [`safix_core::check`] answers the questions and returns findings; this turns
//! each finding into the paragraph the retired shell runtime printed for it,
//! word for word. That prose is the tested contract: it was held to the shell
//! runtime's byte for byte while both existed, and is now held to the literals
//! the integration suite asserts.
//!
//! The shape is the shell's two functions. A finding is a blank line, then its
//! headline; detail lines under it are indented two spaces, and the items they
//! list four; every remedy is indented four. A note — a finding that does not
//! fail the run — is printed the same way and is not counted. The whole report
//! goes to standard error — `check` writes nothing to standard output, which is
//! what lets it be run with output redirected and still be read.

use safix_core::audit::{self, Disagreement, Side};
use safix_core::check::{Finding, Mint, PublicCopy};
use safix_core::declared::Declared;
use safix_core::model::{Direction, Holders};

use crate::reporter::PROGRAM;

/// The whole report, findings in order, and the closing line.
///
/// A report with no findings is one line and no blank line before it. A report
/// with findings ends with a blank line and the count of those that fail, and
/// the caller exits non-zero. A report whose findings are all notes ends with a
/// blank line and a closing that says there is no drift and that the notes
/// qualify it, and the caller exits zero.
#[must_use]
pub fn report(findings: &[Finding], declared: &Declared) -> String {
    let mut out = String::new();
    for finding in findings {
        push_finding(&mut out, finding, declared);
    }
    let failing = findings.iter().filter(|finding| finding.fails()).count();
    if findings.is_empty() {
        out.push_str(
            "safix: no drift. The policy, the recipients and the values all agree with the declarations.\n",
        );
    } else if failing == 0 {
        let closing = format!("\n{PROGRAM}: no drift; the note(s) above qualify that.\n");
        out.push_str(&closing);
    } else {
        let closing = format!("\n{PROGRAM}: {failing} finding(s).\n");
        out.push_str(&closing);
    }
    out
}

/// What each recovery key can open, printed after a report; empty when none
/// is declared.
#[must_use]
pub fn recovery_keys(opened: &[safix_core::recovery::Opened]) -> String {
    let mut out = String::new();
    if opened.is_empty() {
        return out;
    }
    headline(
        &mut out,
        "Recovery keys. Whoever holds one can open every value listed under it.",
    );
    for key in opened {
        let note = key
            .note
            .as_deref()
            .map(|note| format!(" ({})", one_line(note)))
            .unwrap_or_default();
        let nothing = if key.entries.is_empty() {
            " opens nothing"
        } else {
            ""
        };
        detail(&mut out, &format!("{}{note}:{nothing}", key.key));
        for entry in &key.entries {
            item(&mut out, &format!("{} {}", entry.user, entry.name));
        }
    }
    out
}

/// A note of any number of lines, on one.
fn one_line(note: &str) -> String {
    note.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// The remedy lines the prose prints under one finding, trimmed, in order.
///
/// Read off the paragraph [`report`] prints rather than kept beside it, so the
/// remedies a JSON report lists are the prose's own and cannot drift from
/// them. A remedy line is indented four spaces and is not a `- ` item.
#[must_use]
pub fn remedies(finding: &Finding, declared: &Declared) -> Vec<String> {
    let mut paragraph = String::new();
    push_finding(&mut paragraph, finding, declared);
    paragraph
        .lines()
        .filter(|line| line.starts_with("    ") && !line.starts_with("    - "))
        .map(|line| line.trim().to_owned())
        .collect()
}

/// The account `check --explain` prints after the findings: one line per held
/// entry, saying what the report found about it.
///
/// Read off the same findings the report prints, so a line never says what the
/// paragraphs above it contradict.
#[must_use]
pub fn explanation(entries: &[crate::json::explain::Entry]) -> String {
    let mut out = String::from(
        "\nWhat each entry resolved to. `present` means the file's structure holds a key for it; \
         nothing was decrypted.\n\n",
    );
    if entries.is_empty() {
        out.push_str("  no entry is held\n");
    }
    for entry in entries {
        let mut states = vec![entry.value.to_owned()];
        states.push(entry.generator.as_ref().map_or_else(
            || String::from("typed"),
            |generator| format!("generator {generator}"),
        ));
        if entry.definition_drift {
            states.push(String::from("definition changed"));
        }
        if !entry.stale_since.is_empty() {
            states.push(format!("stale since {}", entry.stale_since.join(", ")));
        }
        if !entry.stranded_in.is_empty() {
            states.push(format!(
                "an earlier value stranded in {}",
                entry.stranded_in.join(", ")
            ));
        }
        if let Some(due) = &entry.due {
            states.push(format!(
                "due ({}, deadline passed {})",
                due.policy,
                elapsed(due.overdue_seconds)
            ));
        }
        if !entry.contract.required {
            states.push(String::from("optional"));
        }
        if !entry.recoverable_by.is_empty() {
            states.push(format!(
                "recoverable by {}",
                entry.recoverable_by.join(", ")
            ));
        }
        if entry.contract.prompt.is_some() {
            states.push(String::from("asked for by a run while it has no value"));
        }
        out.push_str("  ");
        out.push_str(&entry.user);
        out.push(' ');
        out.push_str(&entry.name);
        out.push_str(": ");
        out.push_str(&states.join("; "));
        out.push('\n');
    }
    out
}

fn headline(out: &mut String, text: &str) {
    out.push('\n');
    out.push_str(text);
    out.push('\n');
}

fn detail(out: &mut String, text: &str) {
    out.push_str("  ");
    out.push_str(text);
    out.push('\n');
}

fn item(out: &mut String, text: &str) {
    out.push_str("    - ");
    out.push_str(text);
    out.push('\n');
}

fn remedy(out: &mut String, text: &str) {
    out.push_str("    ");
    out.push_str(text);
    out.push('\n');
}

/// The command that mints the value a shared-copy finding asks for.
fn mint_command(mint: &Mint) -> String {
    let Mint {
        carrier,
        name,
        generated,
    } = mint;
    if *generated {
        format!("    {PROGRAM} generate --regenerate {carrier} {name}")
    } else {
        format!("    {PROGRAM} set {carrier} {name}")
    }
}

/// Dispatch to the family a finding belongs to.
///
/// Split by family rather than written as one arm per variant, because the five
/// families are the five questions `check` asks and each one's prose is a
/// paragraph that reads as a whole.
fn push_finding(out: &mut String, finding: &Finding, declared: &Declared) {
    match finding {
        Finding::SignatureInvalid { reason } => {
            out.push_str("  signing refused:\n");
            for line in reason.lines() {
                out.push_str("    ");
                out.push_str(line);
                out.push('\n');
            }
        }
        Finding::PolicyMissing
        | Finding::PolicyDiffers
        | Finding::UngovernableExtra { .. }
        | Finding::VaultGitignoreMissing
        | Finding::VaultCommitDiffers { .. }
        | Finding::VaultRelocationPending { .. } => {
            push_policy(out, finding, declared);
        }
        Finding::RecipientDrift { .. } => push_recipients(out, finding),
        Finding::RecipientTagDrift { .. }
        | Finding::RecipientRosterTagMatched { .. }
        | Finding::RecipientRosterUnverifiable { .. }
        | Finding::AgeAudienceChanged { .. } => push_raw_age(out, finding),
        Finding::SharedStrayMigration { .. } | Finding::SharedStrayRevocation { .. } => {
            push_shared(out, finding, declared);
        }
        Finding::ValuelessName { .. }
        | Finding::ValuelessPublic { .. }
        | Finding::UnclaimedValue { .. } => push_values(out, finding, declared),
        Finding::StrandedValue { .. } => push_stranded(out, finding, declared),
        Finding::StorageRootUnwalkable { .. } => push_unwalkable(out, finding),
        Finding::GeneratedOrphan { .. } => push_orphan(out, finding),
        Finding::DefinitionDrift { .. } => push_definition(out, finding, declared),
        Finding::DerivedValueStale { .. } => push_stale(out, finding, declared),
        Finding::RotationUpcoming {
            user,
            name,
            remaining_seconds,
            expires,
        } => {
            let reason = expires.as_ref().map_or_else(
                || "is due for rotation".to_owned(),
                |date| format!("expires on {date} UTC"),
            );
            headline(
                out,
                &format!(
                    "{user}/{name} {reason} in {}.",
                    remaining(*remaining_seconds)
                ),
            );
        }
        Finding::Expired {
            user,
            name,
            expires,
        } => {
            headline(
                out,
                &format!(
                    "{user}/{name} expired on {expires} UTC. Replace it with safix set {user} {name} and update expires. Setting the value does not move the expiry date."
                ),
            );
        }
        Finding::RotationDue { .. } => push_rotation(out, finding, declared),
        Finding::Exposed { user, name, remedy } => {
            headline(out, &format!("{user} {name} is exposed. {remedy}"));
        }
        Finding::RotationPending { user, name } => {
            headline(
                out,
                &safix_core::service_rotation::Phase::Pending.notice(user, name),
            );
        }
        Finding::ValuelessOptional { .. }
        | Finding::RestsOnFallback { .. }
        | Finding::PresenceUnsatisfied { .. }
        | Finding::ToolResolvedFromPath { .. }
        | Finding::AskedEachRun { .. } => push_declaration_file(out, finding),
        Finding::RecoveryKeyUnused { .. }
        | Finding::RecoveryKeyPending { .. }
        | Finding::RecoveryAudienceChanged { .. } => push_recovery(out, finding, declared),
        Finding::MachinePending { machine, files } => push_pending(out, machine, files, declared),
        _ => {}
    }
}

/// A machine granted secrets before its recipient is known.
fn push_pending(out: &mut String, machine: &str, files: &[String], declared: &Declared) {
    headline(
        out,
        &format!(
            "{machine} is pending: no recipient is declared for it, so nothing is encrypted to \
             it and its installation refuses."
        ),
    );
    if !files.is_empty() {
        detail(out, "is not yet among those who can open:");
        for file in files {
            item(out, file);
        }
    }
    remedy(
        out,
        &format!(
            "set {} to the recipient its refused installation prints, and remove pending:",
            declared.machine_recipient(machine)
        ),
    );
    remedy(out, &format!("{PROGRAM} fix"));
}

/// What a declaration file's own promises make of the tree: optional values,
/// values a store may hold, presence groups, and tools nothing pinned.
fn push_declaration_file(out: &mut String, finding: &Finding) {
    match finding {
        Finding::RestsOnFallback {
            user,
            name,
            file,
            fallback,
        } => {
            let stores: Vec<&str> = fallback.iter().map(|store| store.target.as_str()).collect();
            headline(
                out,
                &format!(
                    "'{name}' of {user} rests on a fallback: {file} holds no value for it, so run, env and get read it from {}. No machine or user profile installs it.",
                    stores.join(", then ")
                ),
            );
            for store in fallback {
                remedy(
                    out,
                    &format!("{PROGRAM} sync {} {}", store.target, store.mapping),
                );
            }
        }
        Finding::ValuelessOptional {
            user,
            name,
            file,
            profile,
            defaulted,
        } => {
            let clause = if *defaulted {
                "Its default is delivered instead."
            } else {
                "Nothing is delivered for it."
            };
            headline(
                out,
                &format!(
                    "'{name}' of {user} in profile {profile} is optional and {file} holds no value for it. {clause}"
                ),
            );
        }
        Finding::PresenceUnsatisfied {
            profile,
            group,
            mode,
            members,
            present,
        } => {
            let wanted = if *mode == "exactly_one" {
                "exactly one"
            } else {
                "at least one"
            };
            headline(
                out,
                &format!(
                    "Profile {profile} wants {wanted} of presence group '{group}' present, and {} are.",
                    present.len()
                ),
            );
            for member in members {
                item(out, member);
            }
        }
        Finding::ToolResolvedFromPath { tool, variable } => {
            headline(
                out,
                &format!(
                    "{tool} is the one found on PATH, because no flake pins it here. Set {variable} to pin one."
                ),
            );
        }
        Finding::AskedEachRun {
            profile,
            name,
            variable,
        } => {
            headline(
                out,
                &format!(
                    "'{name}' in profile {profile} is asked for at each run that delivers {variable}, and nothing stores it."
                ),
            );
        }
        _ => {}
    }
}

/// The policy artifact, and the files no rule can reach.
fn push_policy(out: &mut String, finding: &Finding, declared: &Declared) {
    match finding {
        Finding::PolicyMissing => {
            headline(
                out,
                ".sops.yaml does not exist, so no creation rule covers any file.",
            );
            remedy(out, &format!("{PROGRAM} fix"));
        }

        Finding::PolicyDiffers => {
            headline(
                out,
                &format!(
                    ".sops.yaml differs from the policy {} implies.",
                    declared.users()
                ),
            );
            remedy(out, &format!("{PROGRAM} fix"));
            remedy(out, "git diff .sops.yaml");
        }

        Finding::UngovernableExtra { file } => {
            headline(
                out,
                &format!(
                    "{file} is named in flake.safix.extraGovernedFiles and no creation rule's \
                     directory covers it, so nothing declares who should be able to open it and \
                     `{PROGRAM} fix` cannot re-wrap it."
                ),
            );
            remedy(
                out,
                "move it beside the secrets of the audience it belongs to, or drop it from flake.safix.extraGovernedFiles",
            );
        }

        Finding::VaultGitignoreMissing => {
            headline(
                out,
                "the vault's .gitignore does not cover .sops-vault-rules.yaml, so a scratch \
                 rendering left behind by an interrupted run could be staged and committed.",
            );
            remedy(out, "add .sops-vault-rules.yaml to the vault's .gitignore");
        }

        Finding::VaultCommitDiffers { file } => {
            headline(
                out,
                &format!(
                    "the vault at {file} is not at the commit recorded in the declaration repository."
                ),
            );
            remedy(
                out,
                &format!(
                    "review the vault commit, then stage it with git add -- {} and commit the pointer, or restore the recorded checkout with git submodule update",
                    quoted(&format!(":(literal){file}"))
                ),
            );
        }

        Finding::VaultRelocationPending { file } => {
            headline(
                out,
                &format!(
                    "{file} is still at the declaration root, and a vault is declared: \
                     `{PROGRAM} fix` has not yet moved it into the vault."
                ),
            );
            remedy(out, &format!("{PROGRAM} fix"));
        }

        _ => {}
    }
}

/// A governed file's stanzas against the audience declared for it.
fn push_recipients(out: &mut String, finding: &Finding) {
    if let Finding::RecipientDrift {
        file,
        extra,
        missing,
        narrowed,
        mints,
    } = finding
    {
        headline(
            out,
            &format!("{file} is not encrypted to the audience declared for it."),
        );
        if !extra.is_empty() {
            detail(out, "can open it and is not in its audience:");
            for key in extra {
                item(out, key);
            }
        }
        if !missing.is_empty() {
            detail(out, "is in its audience and cannot open it:");
            for key in missing {
                item(out, key);
            }
        }
        push_narrowing(out, narrowed);
        remedy(out, &format!("{PROGRAM} fix"));
        remedy(out, &format!("git diff -- {file}"));
        if !extra.is_empty() && !mints.is_empty() {
            remedy(out, "then, to revoke rather than align, mint new values:");
            for mint in mints {
                remedy(out, &mint_command(mint));
            }
        }
    }
}

/// Whose custody the keys outside the audience are, and what a re-wrap of them
/// is not.
///
/// A key on a governed file that its declared audience does not name is what
/// every narrowing looks like from here — a grant dropped, a member removed from
/// a group, a machine changed hands — and `fix` is the right way to align the
/// ciphertext with the policy afterwards. It is not the remedy for the narrowing
/// itself, and saying so here is the whole point: whoever held that data key has
/// read what the file holds, and no re-wrap unreads it.
fn push_narrowing(out: &mut String, narrowed: &Holders) {
    let Holders { named, orphaned } = narrowed;
    if named.is_empty() && orphaned.is_empty() {
        return;
    }
    if !named.is_empty() {
        detail(out, "those keys are the custody of:");
        for subject in named {
            item(out, subject);
        }
    }
    if !orphaned.is_empty() {
        detail(out, "and of no declared subject:");
        for key in orphaned {
            item(out, key);
        }
    }
    push_not_revocation(out);
}

/// The four lines every narrowing ends with: what a re-wrap is not.
fn push_not_revocation(out: &mut String) {
    detail(
        out,
        "A key the declared audience does not name is a narrowing — a grant dropped, a",
    );
    detail(
        out,
        "member removed from a group, a machine changed hands — so this is a revocation.",
    );
    detail(
        out,
        "Re-wrapping is not how one happens: whoever held that data key has read every",
    );
    detail(
        out,
        "value in the file, and no re-wrap unreads it. Only a new value revokes.",
    );
}

/// What a raw age header says about a file's roster, and what its audience
/// record says.
///
/// Each paragraph says how strong its evidence is, because the header's is
/// uneven: an SSH stanza names its key by a four-byte tag, and every other
/// stanza names nobody. A disagreement in a tag is a disagreement in the key;
/// an agreement is a note, never a pass.
fn push_raw_age(out: &mut String, finding: &Finding) {
    match finding {
        Finding::RecipientTagDrift { .. } => push_tag_drift(out, finding),

        Finding::RecipientRosterTagMatched { file, matched } => {
            headline(
                out,
                &format!("Recipient roster matched by tag only: {file}"),
            );
            detail(
                out,
                &format!(
                    "Each of the {matched} stanza(s) matches a declared SSH key by a four-byte tag, \
                     which anyone can collide with, so the match does not establish which keys the \
                     file is wrapped to."
                ),
            );
            remedy(
                out,
                "Use a SOPS container when inspectable recipient metadata is required.",
            );
        }

        Finding::RecipientRosterUnverifiable { file } => {
            headline(out, &format!("Recipient roster cannot be audited: {file}"));
            detail(
                out,
                "Raw age names an SSH recipient by a four-byte tag and every other recipient \
                 not at all, and this file holds, or its audience declares, recipients whose \
                 stanzas disclose no tag. Successful decryption proves access, not the absence \
                 of other recipients.",
            );
            remedy(
                out,
                "Use a SOPS container when inspectable recipient metadata is required.",
            );
        }

        Finding::AgeAudienceChanged { file, record } => {
            headline(
                out,
                &format!("{file} is wrapped to an audience that is no longer declared for it."),
            );
            detail(
                out,
                &format!(
                    "{record} records the audience `{PROGRAM} fix` wrapped these exact bytes to, \
                     and the audience declared now is not that one."
                ),
            );
            push_not_revocation(out);
            remedy(out, &format!("{PROGRAM} fix --yes"));
            remedy(out, &format!("git diff -- {file}"));
        }

        _ => {}
    }
}

/// A raw age file whose SSH stanza tags disagree with its declared audience.
fn push_tag_drift(out: &mut String, finding: &Finding) {
    let Finding::RecipientTagDrift {
        file,
        missing,
        extra,
        duplicate,
        narrowed,
        mints,
    } = finding
    else {
        return;
    };
    headline(
        out,
        &format!(
            "{file} is not encrypted to the SSH recipients declared for it, by the tags \
             age writes into its stanzas."
        ),
    );
    if !extra.is_empty() {
        detail(
            out,
            "carries a stanza whose tag no SSH recipient of its audience has:",
        );
        for key in extra {
            item(out, key);
        }
    }
    if !missing.is_empty() {
        detail(
            out,
            "is in its audience and has no stanza carrying its tag:",
        );
        for key in missing {
            item(out, key);
        }
    }
    if !duplicate.is_empty() {
        detail(
            out,
            "carries more stanzas with this tag than its audience declares keys with it:",
        );
        for key in duplicate {
            item(out, key);
        }
    }
    push_narrowing(out, narrowed);
    if narrowed.named.is_empty() && narrowed.orphaned.is_empty() && !extra.is_empty() {
        push_not_revocation(out);
    }
    remedy(out, &format!("{PROGRAM} fix --yes"));
    remedy(out, &format!("git diff -- {file}"));
    if !extra.is_empty() && !mints.is_empty() {
        remedy(out, "then, to revoke rather than align, mint new values:");
        for mint in mints {
            remedy(out, &mint_command(mint));
        }
    }
}

/// A shared name with a copy outside the file its audience reads.
///
/// The two kinds are rendered apart because they are different events with
/// different remedies, and the report says which it is in its first sentence.
fn push_shared(out: &mut String, finding: &Finding, declared: &Declared) {
    match finding {
        Finding::SharedStrayMigration { .. } => push_migration(out, finding, declared),
        Finding::SharedStrayRevocation { .. } => push_revocation(out, finding, declared),
        _ => {}
    }
}

/// Every reader of the copy is still in the audience, so no value has escaped.
fn push_migration(out: &mut String, finding: &Finding, declared: &Declared) {
    if let Finding::SharedStrayMigration {
        name,
        audience_file,
        stray_file,
        key,
        mint,
    } = finding
    {
        headline(
            out,
            &format!(
                "{} is shared, so one value in {audience_file} \
                 serves every carrier, but {stray_file} holds a value under '{key}' of its own.",
                declared.entry(name)
            ),
        );
        detail(
            out,
            "Everyone who can open that copy is still in the audience, so this is a",
        );
        detail(
            out,
            "migration rather than a disclosure: the value the audience holds in common",
        );
        detail(
            out,
            &format!(
                "has not been minted into {audience_file} yet, and the copies left behind can disagree"
            ),
        );
        detail(
            out,
            "with each other. Which one should win is yours to say, not this tool's.",
        );
        remedy(out, "mint the value the audience is to share:");
        remedy(out, &mint_command(mint));
        remedy(
            out,
            &format!("then delete the superseded key:  sops {stray_file}"),
        );
        remedy(
            out,
            &format!("then converge the policy:        {PROGRAM} fix"),
        );
    }
}

/// Someone outside the audience can open the copy, so a value has escaped and
/// only a new one revokes it.
fn push_revocation(out: &mut String, finding: &Finding, declared: &Declared) {
    if let Finding::SharedStrayRevocation {
        name,
        audience_file,
        stray_file,
        key,
        named,
        orphaned,
        mint,
    } = finding
    {
        headline(
            out,
            &format!(
                "{} is shared and its audience reads \
                 {audience_file}, but {stray_file} still holds a value under '{key}' that \
                 someone outside that audience can open. This is a revocation.",
                declared.entry(name)
            ),
        );
        if !named.is_empty() {
            detail(
                out,
                &format!("can open the copy in {stray_file} and is no longer a carrier:"),
            );
            for person in named {
                item(out, person);
            }
        }
        if !orphaned.is_empty() {
            detail(out, "can open it and answers to no declared user:");
            for key in orphaned {
                item(out, key);
            }
        }
        detail(
            out,
            "They have held the data key that copy is wrapped under, so re-wrapping it",
        );
        detail(
            out,
            &format!(
                "does not unread what they have already read. {PROGRAM} fix is not the remedy"
            ),
        );
        detail(
            out,
            "here and will not be: revoking means a value they never saw.",
        );
        remedy(out, "mint a new value for the audience that remains:");
        remedy(out, &mint_command(mint));
        remedy(
            out,
            &format!("then delete the revoked copy:    sops {stray_file}"),
        );
        remedy(
            out,
            &format!("then converge the policy:        {PROGRAM} fix"),
        );
    }
}

/// Declared names with no value, and values no declaration claims.
fn push_values(out: &mut String, finding: &Finding, declared: &Declared) {
    match finding {
        Finding::ValuelessName {
            user,
            name,
            file,
            generated,
        } => {
            let clause = if *generated {
                "It has a generator."
            } else {
                "It has no generator."
            };
            headline(
                out,
                &format!(
                    "{} declares '{name}' and {file} holds no value for it. {clause}",
                    declared.user(user)
                ),
            );
            if *generated {
                remedy(out, &format!("{PROGRAM} generate {user} {name}"));
            } else {
                remedy(out, &format!("{PROGRAM} set {user} {name}"));
                remedy(
                    out,
                    &format!("or every required entry without one: {PROGRAM} set --missing {user}"),
                );
            }
        }

        Finding::ValuelessPublic {
            user,
            name,
            file,
            generator,
        } => {
            headline(
                out,
                &format!(
                    "{} declares '{name}' and {file} holds no value for it. \
                     It is a public output of the '{generator}' generator.",
                    declared.user(user)
                ),
            );
            remedy(out, &format!("{PROGRAM} generate {user} {generator}"));
        }

        Finding::UnclaimedValue {
            file,
            key,
            output: Some(copy),
        } => push_public_copy(out, file, key, copy),

        Finding::UnclaimedValue {
            file,
            key,
            output: None,
        } => {
            headline(
                out,
                &format!("{file} holds a value under '{key}' and no declaration claims it."),
            );
            remedy(
                out,
                &format!(
                    "declare it in {}, or remove it with: sops {file}",
                    declared.secrets()
                ),
            );
        }

        _ => {}
    }
}

/// An encrypted copy of a public output, and the command that removes it.
fn push_public_copy(out: &mut String, file: &str, key: &str, copy: &PublicCopy) {
    headline(
        out,
        &format!(
            "{file} holds an encrypted copy of '{}', a public output, and nothing reads it.",
            copy.name
        ),
    );
    detail(
        out,
        &format!("The value in use is the plaintext in {}.", copy.plaintext),
    );
    remedy(out, "remove the copy, then commit the file:");
    let command = if key.is_empty() {
        format!("    git rm -- {}", quoted(file))
    } else {
        format!("    sops unset {} {}", quoted(file), index(key))
    };
    remedy(out, &command);
}

/// An encrypted file nothing names, and who can still open it.
///
/// The remedy says what removing the file does and what it does not: it
/// leaves every later checkout without the file, and every earlier commit
/// still carries it, readable by everyone listed. So the new value comes
/// first when the readers listed are to lose it, and the file goes after.
fn push_stranded(out: &mut String, finding: &Finding, declared: &Declared) {
    let Finding::StrandedValue {
        file,
        in_vault,
        entries,
        beyond,
        mints,
    } = finding
    else {
        return;
    };
    let held = if entries.is_empty() {
        String::from("no value")
    } else {
        let quoted: Vec<String> = entries.iter().map(|entry| format!("'{entry}'")).collect();
        format!("a value of {}", quoted.join(", "))
    };
    let repository = if *in_vault {
        " in the vault repository"
    } else {
        ""
    };
    headline(
        out,
        &format!(
            "{file}{repository} holds {held}, and nothing declared in {} places a value in that file.",
            declared.secrets()
        ),
    );
    detail(
        out,
        &format!("{PROGRAM} fix re-wraps only files a placement names, so this one stays"),
    );
    detail(
        out,
        "encrypted to whoever it was encrypted to when it was written.",
    );
    let Holders { named, orphaned } = beyond;
    if !named.is_empty() {
        detail(
            out,
            "can open it and is outside the current audience of what it holds:",
        );
        for subject in named {
            item(out, subject);
        }
    }
    if !orphaned.is_empty() {
        detail(out, "can open it and answers to no declared subject:");
        for key in orphaned {
            item(out, key);
        }
    }
    if named.is_empty() && orphaned.is_empty() {
        detail(
            out,
            "Everyone who can open it is in the current audience of everything it holds,",
        );
        detail(out, "so it is a leftover rather than a disclosure.");
    } else {
        detail(
            out,
            "Removing the file keeps later checkouts from carrying it. It does not take it",
        );
        detail(
            out,
            "out of git history: every commit that holds it still opens with those keys.",
        );
        if mints.is_empty() {
            detail(
                out,
                "No declared entry answers to what it holds; if that value is in use",
            );
            detail(out, "anywhere, replace it there before removing the file.");
        } else {
            remedy(
                out,
                "if they are to lose the value, mint a new one in its current file first:",
            );
            for mint in mints {
                remedy(out, &mint_command(mint));
            }
        }
    }
    let directory = if *in_vault {
        " (in the vault repository)"
    } else {
        ""
    };
    let then = if mints.is_empty() || (named.is_empty() && orphaned.is_empty()) {
        "remove"
    } else {
        "then remove"
    };
    remedy(out, &format!("{then} the file{directory}:"));
    remedy(out, &format!("    git rm -- {file}"));
}

/// The three notes about recovery keys.
fn push_recovery(out: &mut String, finding: &Finding, declared: &Declared) {
    match finding {
        Finding::RecoveryKeyUnused { key, note } => {
            headline(
                out,
                &format!(
                    "Recovery key {key} is declared and no entry names it, so it opens nothing."
                ),
            );
            detail(out, &format!("Its note: {}", one_line(note)));
            remedy(
                out,
                &format!(
                    "name it in {} of an entry it is to open, or drop it",
                    declared.recoverable_by()
                ),
            );
        }
        Finding::RecoveryKeyPending {
            file,
            keys,
            entries,
        } => {
            headline(
                out,
                &format!(
                    "{file} is to be opened by recovery key(s) that cannot open it yet: {}.",
                    keys.join(", ")
                ),
            );
            detail(out, "That widens who can read what it holds:");
            for entry in entries {
                item(out, entry);
            }
            remedy(out, &format!("{PROGRAM} fix"));
        }
        Finding::RecoveryAudienceChanged { .. } => push_recovery_change(out, finding),
        _ => {}
    }
}

/// An entry whose recovery keys changed, and how its value follows it.
///
/// A value may be carried over only while nobody who could read the old file
/// has lost the entry; once a key was dropped the old value is one that key can
/// still read, so a new one is asked for instead.
fn push_recovery_change(out: &mut String, finding: &Finding) {
    let Finding::RecoveryAudienceChanged {
        user,
        name,
        file,
        old_file,
        old_key,
        added,
        removed,
        written,
        old_file_in_use,
        mint,
    } = finding
    else {
        return;
    };
    headline(
        out,
        &format!(
            "The recovery keys of {user}'s '{name}' changed, so its value now belongs in another file."
        ),
    );
    detail(out, &format!("now:    {file}"));
    detail(
        out,
        &format!("before: {old_file}, which still holds a value of it"),
    );
    if !added.is_empty() {
        detail(
            out,
            &format!(
                "This widens who can read it: {} can open every value written to the new file.",
                added.join(", ")
            ),
        );
    }
    if !removed.is_empty() {
        detail(
            out,
            &format!(
                "{} can no longer open new values, and still opens the old file in every commit",
                removed.join(", ")
            ),
        );
        detail(
            out,
            "that holds it, so write a new value rather than carrying the old one over.",
        );
    }
    if !written {
        if mint.generated || !removed.is_empty() {
            remedy(out, "write a new value:");
            remedy(out, &mint_command(mint));
        } else {
            remedy(
                out,
                "carry the value over on a pipe, so that it is never on disk:",
            );
            let read = if std::path::Path::new(old_file)
                .extension()
                .is_some_and(|extension| extension == "age")
            {
                format!(
                    "age --decrypt --identity <identity file> {}",
                    quoted(old_file)
                )
            } else if old_key.is_empty() {
                format!("sops decrypt {}", quoted(old_file))
            } else {
                format!(
                    "sops decrypt --extract {} {}",
                    index(old_key),
                    quoted(old_file)
                )
            };
            remedy(
                out,
                &format!("    {read} | {PROGRAM} set {} {name}", mint.carrier),
            );
        }
    }
    let then = if *written { "remove" } else { "then remove" };
    if *old_file_in_use {
        remedy(
            out,
            &format!("{then} it from the old file, which other entries are still placed in:"),
        );
        remedy(
            out,
            &format!("    sops unset {} {}", quoted(old_file), index(old_key)),
        );
    } else {
        remedy(out, &format!("{then} the old file:"));
        remedy(out, &format!("    git rm -- {}", quoted(old_file)));
    }
}

/// One string index into a sops document, as one shell word.
fn index(key: &str) -> String {
    quoted(&format!("[{}]", serde_json::Value::from(key)))
}

/// A path as one shell word.
fn quoted(path: &str) -> String {
    if path
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || b"/._-,@%+=".contains(&byte))
    {
        path.to_owned()
    } else {
        format!("'{}'", path.replace('\'', "'\\''"))
    }
}

/// A generated file no declaration names, and the verb that removes it.
fn push_orphan(out: &mut String, finding: &Finding) {
    let Finding::GeneratedOrphan { file, in_vault } = finding else {
        return;
    };
    let repository = if *in_vault {
        " in the vault repository"
    } else {
        ""
    };
    headline(
        out,
        &format!("{file}{repository} was generated for a declaration that no longer names it."),
    );
    detail(
        out,
        "It holds no secret: a public output or a generator's record. Nothing governs it now.",
    );
    remedy(
        out,
        &format!("list and remove every such file, asked once, in one commit: {PROGRAM} prune"),
    );
}

/// A storage root that was not walked, and why.
fn push_unwalkable(out: &mut String, finding: &Finding) {
    let Finding::StorageRootUnwalkable { root, at, in_vault } = finding else {
        return;
    };
    let repository = if *in_vault {
        " in the vault repository"
    } else {
        ""
    };
    headline(
        out,
        &format!(
            "{root}{repository} was not searched for files no placement names, because {at} is a symbolic link or a .git directory."
        ),
    );
    detail(
        out,
        "Following it would read outside the repository, so nothing under it is judged.",
    );
    remedy(
        out,
        &format!("make {at} a plain directory inside the repository, then rerun {PROGRAM} check"),
    );
}

/// A generated value whose declaration has changed since it was minted.
///
/// The paragraph names both remedies and recommends neither, because the tree
/// holds a value and a declaration that disagree about how the value comes to be
/// and nothing here knows which of the two the operator meant. Regenerating adopts
/// the declaration; reverting the edit adopts the value.
///
/// No value appears, and none could: the finding is derived from a digest of the
/// declaration, and `check` never opened the file the value is in.
///
/// This is the one paragraph on this page with no shell antecedent — the record it
/// reads did not exist then — so it is held to the literals `crates/safix/tests/`
/// asserts and to nothing else.
fn push_definition(out: &mut String, finding: &Finding, declared: &Declared) {
    if let Finding::DefinitionDrift {
        user,
        name,
        generator,
        record,
    } = finding
    {
        headline(
            out,
            &format!(
                "{} holds '{name}', minted by the generator on \
                 '{generator}', and that declaration is not the one it was minted under.",
                declared.user(user)
            ),
        );
        detail(
            out,
            &format!("{record} records the definition the value was minted under, and the"),
        );
        detail(
            out,
            "declaration no longer produces it. The value in the tree is a function of a",
        );
        detail(
            out,
            "generator that no longer exists, and reads exactly like one the current",
        );
        detail(out, "declaration would produce.");
        detail(
            out,
            "Which of the two is right is yours to say, not this tool's.",
        );
        remedy(out, "adopt the declaration by minting a new value:");
        remedy(
            out,
            &format!("    {PROGRAM} generate --regenerate {user} {name}"),
        );
        remedy(
            out,
            &format!("or adopt the value by reverting the edit to the '{generator}' generator"),
        );
    }
}

/// A generated value one of whose dependencies was written after it.
///
/// One remedy, naming the dependent: `generate --regenerate` on the entry the
/// generator is declared on re-runs it against the dependency as it now
/// stands, and its own cascade re-runs everything derived from it in turn.
/// Naming the dependency instead would refuse for a typed value and discard a
/// generated one the operator just wrote.
///
/// No value appears, and none could: the finding is a comparison of two
/// plaintext timestamps, and `check` opened no ciphertext.
fn push_stale(out: &mut String, finding: &Finding, declared: &Declared) {
    if let Finding::DerivedValueStale {
        user,
        generator,
        dependency,
        record,
    } = finding
    {
        headline(
            out,
            &format!(
                "{} holds the values the generator on '{generator}' \
                 derived from '{dependency}', and '{dependency}' has been written since.",
                declared.user(user)
            ),
        );
        detail(
            out,
            &format!("{record} dates that write after the generator's last run. A value"),
        );
        detail(
            out,
            "derived before the dependency changed reads exactly like one derived after,",
        );
        detail(out, "so nothing else in the tree shows this.");
        remedy(
            out,
            "derive them again from the dependency as it now stands:",
        );
        remedy(
            out,
            &format!("    {PROGRAM} generate --regenerate {user} {generator}"),
        );
    }
}

/// A value that has outlived the policy governing it.
///
/// The remedy is the entry's own: a generator-backed value is re-minted by
/// `rotate`, and a value nothing can mint is typed by a person through `set`.
/// Naming both would leave the operator to work out which of the two their
/// entry is, which is the one fact the finding already knows.
///
/// `rotate` rather than `generate --regenerate`, though the two do the same
/// thing to a generator-backed value: what is wrong here is the value's age
/// and not its declaration, and the verb the report names should be the one
/// whose meaning is the deadline.
///
/// No value appears, and none could: the finding is arithmetic over a declared
/// interval and a plaintext timestamp, and `check` opened no ciphertext.
fn push_rotation(out: &mut String, finding: &Finding, declared: &Declared) {
    if let Finding::RotationDue {
        user,
        name,
        policy,
        overdue_seconds,
        generator,
    } = finding
    {
        headline(
            out,
            &format!(
                "{} holds '{name}', which the '{policy}' rotation \
                 policy says may not be this old.",
                declared.user(user)
            ),
        );
        detail(
            out,
            &format!("Its deadline passed {}.", elapsed(*overdue_seconds)),
        );
        detail(
            out,
            "A value past its deadline has been readable for longer than the declarations",
        );
        detail(out, "allow. Only a new value shortens that.");
        if *generator {
            remedy(out, "mint a new value from the generator that mints it:");
            remedy(out, &format!("    {PROGRAM} rotate {user} {name}"));
        } else {
            remedy(out, "nothing here can mint this value; type a new one:");
            remedy(out, &format!("    {PROGRAM} set {user} {name}"));
        }
    }
}

/// How long ago something happened, in the coarsest unit that says it.
///
/// A deadline is days, so a report that said "7776012 seconds ago" would be
/// making the reader do the division. Under a day the answer is hours, and
/// under an hour it is "just now": a value overdue by minutes is overdue, and
/// the minute count is not what the operator acts on.
fn elapsed(seconds: u64) -> String {
    let days = seconds / 86_400;
    if days > 0 {
        return format!("{days} day(s) ago");
    }
    let hours = seconds / 3_600;
    if hours > 0 {
        return format!("{hours} hour(s) ago");
    }
    String::from("within the hour")
}

/// The nine facts `list` reports about one entry, in column order.
///
/// Named once because two tables show them: `list`'s own output and the
/// picker's candidate rows. Two tables claiming to show the same nine facts,
/// built by two pieces of code, drift on the first column that gains a rule —
/// the `GENERATOR` column's description/`yes`/`-` fallback below is already
/// such a rule, the two stamp columns are two more, and `ROTATES` is the
/// fourth.
///
/// `FILE` is not the last column any more, and the tail of the row is still
/// what the picker keeps behind tab: where a value is served from and how long
/// it has left both answer a question about one entry rather than about a
/// list. `list` prints both unconditionally, because a deadline is not
/// optional information about a value that has one.
const LISTING_COLUMNS: [&str; 9] = [
    "NAME",
    "ORIGIN",
    "SHARED",
    "GENERATOR",
    "KEY",
    "CREATED",
    "UPDATED",
    "FILE",
    "ROTATES",
];

/// The header row `list` and the picker both align their columns against.
#[must_use]
pub fn listing_header() -> Vec<String> {
    LISTING_COLUMNS.into_iter().map(str::to_owned).collect()
}

/// How long one entry has left, as its `ROTATES` cell reads.
///
/// `12d 04:12:09` under a year, `due` past the deadline, `-` for an entry
/// naming no policy. Days are separated from the clock because a countdown
/// measured in days is read as a date and one measured in seconds is read as a
/// clock, and a cell carrying only one of the two is unreadable at whichever
/// end the reader was not looking at.
///
/// A year or more prints as days alone — `410d` — because the seconds of a
/// countdown that long are a column width spent on a digit nobody reads.
///
/// `now` arrives rather than being read here, so the picker can recompute the
/// cell on every frame from its own clock and a test can assert each of the
/// three states without one.
#[must_use]
pub fn rotation_cell(
    placement: &safix_core::model::Placement,
    stamps: Option<safix_core::stamps::Stamps>,
    now: u64,
) -> String {
    let deadline = safix_core::stamps::Deadline::at(stamps, placement, now);
    let mut cell = deadline_cell(deadline);
    if deadline.warning(placement).is_some() {
        cell.push_str(" (soon)");
    }
    if let Some(date) = &placement.expires {
        let state = if safix_core::stamps::expiration(date).is_some_and(|at| at <= now) {
            "expired"
        } else {
            "expires"
        };
        return format!("{cell} {state} {date}");
    }
    cell
}

/// The `ROTATES` cell for a deadline already computed, which is what the
/// picker holds per candidate so it can tick without a placement in hand.
#[must_use]
pub fn deadline_cell(deadline: safix_core::stamps::Deadline) -> String {
    match deadline {
        safix_core::stamps::Deadline::None => "-".to_owned(),
        safix_core::stamps::Deadline::Due(_) => "due".to_owned(),
        safix_core::stamps::Deadline::Remaining(left) => remaining(left),
    }
}

/// Seconds left, as the cell spells them.
fn remaining(left: u64) -> String {
    let days = left / 86_400;
    if days >= 365 {
        return format!("{days}d");
    }
    let clock = left % 86_400;
    format!(
        "{days}d {:02}:{:02}:{:02}",
        clock / 3_600,
        (clock % 3_600) / 60,
        clock % 60
    )
}

/// One held name, as the row `list` aligns and the picker offers.
///
/// The stamps arrive rather than being read here, because the two callers reach
/// them differently — `list` walks a whole user's entries and the picker holds
/// one record per candidate — and because a row builder that read files would
/// be a row builder a test could not call.
///
/// The clock does not arrive, and the `ROTATES` cell is therefore this row's
/// one perishable value: it is right at the instant the row is built, which is
/// what `list` prints and what the picker recomputes through [`rotation_cell`]
/// while it is open.
#[must_use]
pub fn listing_row(
    name: &str,
    placement: &safix_core::model::Placement,
    stamps: Option<safix_core::stamps::Stamps>,
) -> Vec<String> {
    vec![
        name.to_owned(),
        placement.origin.as_str().to_owned(),
        if placement.shared { "yes" } else { "-" }.to_owned(),
        placement.generator.as_ref().map_or_else(
            || "-".to_owned(),
            |generator| {
                generator
                    .description
                    .as_deref()
                    .map_or_else(|| "yes".to_owned(), crate::output::inline)
            },
        ),
        placement.key.clone(),
        crate::picker::stamp(stamps.map(|stamps| stamps.created)),
        crate::picker::stamp(stamps.map(|stamps| stamps.updated)),
        placement.file.clone(),
        rotation_cell(placement, stamps, safix_core::stamps::now()),
    ]
}

/// One user's held names, as the rows `list` aligns.
///
/// The header is a row like any other, which is what makes the column widths
/// account for it.
///
/// `stamps` is asked for each entry by name rather than read here: `list` hands
/// it what it read out of the records and a test hands it a literal, which is
/// what keeps the two stamp columns assertable without a repository.
#[must_use]
pub fn listing(
    held: &std::collections::BTreeMap<String, safix_core::model::Placement>,
    stamps: impl Fn(&str) -> Option<safix_core::stamps::Stamps>,
) -> Vec<Vec<String>> {
    let mut rows = vec![listing_header()];
    rows.extend(
        held.iter()
            .map(|(name, placement)| listing_row(name, placement, stamps(name))),
    );
    // The column appears with the first entry that names a recovery key, so a
    // listing without one is the listing it always was.
    if held
        .values()
        .any(|placement| !placement.recoverable_by.is_empty())
    {
        let cells =
            std::iter::once("RECOVERABLE BY".to_owned()).chain(held.values().map(|placement| {
                match placement.recoverable_by.as_slice() {
                    [] => "-".to_owned(),
                    keys => keys.join(","),
                }
            }));
        for (row, cell) in rows.iter_mut().zip(cells) {
            row.push(cell);
        }
    }
    rows
}

/// The entries `list` names after the held ones: each asked for by a run, and
/// held by nobody.
#[must_use]
pub fn asked_each_run(entries: &[crate::json::context::Asked]) -> String {
    let mut out = String::from("\nAsked for at each run, and stored nowhere:\n");
    for entry in entries {
        out.push_str("  ");
        out.push_str(&entry.name);
        if entry.profile != safix_core::declaration_file::DEFAULT_PROFILE {
            out.push_str(" (profile ");
            out.push_str(&entry.profile);
            out.push(')');
        }
        if let Some(description) = &entry.description {
            out.push_str(": ");
            out.push_str(&crate::output::inline(description));
        }
        out.push('\n');
    }
    out
}

/// What a transfer run did, one line per mapping and a closing count.
///
/// Each line names the mapping and the outcome. An `updated` mapping's line
/// names its direction as an arrow instead of the outcome word, because the
/// direction is the fact a reader of a mixed run needs and the word alone
/// does not carry it; `unchanged`, `absent at source` and `refused` render as
/// a bare outcome word, because none of the three is a write a reader needs
/// an arrow to understand.
///
/// A refused mapping's reason is printed under its line rather than only
/// counted, because a run that says "refused" and not why is a run the operator
/// has to reproduce one mapping at a time to understand.
#[must_use]
pub fn transfer(run: &safix_core::bridge::Run) -> String {
    let mut out = String::new();
    if run.transferred.is_empty() {
        out.push_str(PROGRAM);
        out.push_str(": no mapping is declared.\n");
        return out;
    }

    for entry in &run.transferred {
        let line = if matches!(entry.outcome, safix_core::bridge::Outcome::Updated) {
            let arrow = match entry.direction {
                safix_core::model::Direction::ClanToSafix => {
                    format!("pulled {} \u{2190} clan", entry.mapping)
                }
                safix_core::model::Direction::SafixToClan => {
                    format!("pushed {} \u{2192} clan", entry.mapping)
                }
                // Never reached: `bridge::sync` reports a two-way mapping's
                // outcome through `bridge::bridge_sync::converge` and its own
                // `Run`, never through this one. Kept exhaustive rather than
                // guarded, so a future caller that did put one here would get
                // sensible text instead of a compile error pointing nowhere.
                safix_core::model::Direction::TwoWay => format!("converged {}", entry.mapping),
            };
            format!("{PROGRAM}: {arrow}\n")
        } else {
            let (from, to) = match entry.direction {
                safix_core::model::Direction::SafixToClan => (&entry.safix, &entry.clan),
                safix_core::model::Direction::ClanToSafix
                | safix_core::model::Direction::TwoWay => (&entry.clan, &entry.safix),
            };
            format!(
                "{PROGRAM}: {mapping}  {from} -> {to}  {outcome}\n",
                mapping = entry.mapping,
                outcome = entry.outcome.as_str(),
            )
        };
        out.push_str(&line);
        if let safix_core::bridge::Outcome::Refused(reason) = &entry.outcome {
            out.push('\n');
            for line in reason.to_string().lines() {
                out.push_str("  ");
                out.push_str(line);
                out.push('\n');
            }
            out.push('\n');
        }
    }

    let tally = run.tally();
    let closing = format!(
        "{PROGRAM}: {total} mapping(s): {} updated, {} unchanged, {} absent at source, {} refused.\n",
        tally.updated,
        tally.unchanged,
        tally.absent,
        tally.refused,
        total = run.transferred.len(),
    );
    out.push_str(&closing);
    out
}

/// Entries under a declared group that no declared mapping accounts for, in
/// the shape both `sync`'s and `audit`'s keepassxc reports give it.
fn push_lingering(out: &mut String, entries: &[String]) {
    for entry in entries {
        out.push('\n');
        if safix_core::store::is_companion(entry) {
            detail(
                out,
                &format!("{entry} is safix's own record of a two-way agreement, and the"),
            );
            detail(
                out,
                "mapping it belonged to is no longer declared. It holds no value \u{2014} only a",
            );
            detail(out, "digest of one \u{2014} and removing it is safe.");
        } else {
            detail(
                out,
                &format!("{entry} is in the group and no mapping declares it."),
            );
            detail(
                out,
                "A mapping removed after this entry was created leaves it looking",
            );
            detail(
                out,
                "exactly like this, and so does an entry a person placed in the",
            );
            detail(
                out,
                "group by hand \u{2014} the declarations cannot tell the two apart.",
            );
        }
        detail(out, "Nothing here will remove it; a person does that.");
    }
}

/// What an audit found, over whichever target or targets the run scoped to.
///
/// The shape is [`report`]'s, because this is the same kind of report over a
/// different question: a finding is a blank line and a headline, the lines
/// explaining it are indented two spaces, and the command that converges it is
/// indented four. Every headline names the mapping and its two endpoints, and
/// none of them names a value. The two target sections print one after the
/// other, each with its own closing line, because [`audit::Report`] carries
/// them as two independent sections rather than one merged list.
#[must_use]
pub fn audit(report: &audit::Report) -> String {
    let mut out = String::new();
    if let Some(clan) = &report.clan {
        push_clan_audit(&mut out, clan);
    }
    if let Some(keepassxc) = &report.keepassxc {
        push_keepassxc_audit(&mut out, keepassxc);
    }
    if let Some(pass) = &report.pass {
        push_pass_audit(&mut out, pass);
    }
    if let Some(bitwarden) = &report.bitwarden {
        push_bitwarden_audit(&mut out, bitwarden);
    }
    if let Some(onepassword) = &report.onepassword {
        push_onepassword_audit(&mut out, onepassword);
    }
    for store in &report.stores {
        push_store_audit(&mut out, store);
    }
    push_linked(&mut out, &report.linked);
    out
}

/// Every entry mapped to more than one store, one block each: the entry, then
/// one line per store saying what it holds against safix.
///
/// After every target's own section, because it is a view across them: the
/// findings above already decided the exit status, and this is where an
/// operator sees one entry's drift in every store at once.
fn push_linked(out: &mut String, rows: &[audit::Linked]) {
    use std::fmt::Write as _;
    if rows.is_empty() {
        return;
    }
    out.push_str("\nacross stores:\n");
    for row in rows {
        let _ = writeln!(out, "  {}", row.safix);
        let wide = row
            .cells
            .iter()
            .map(|cell| cell.target.len())
            .max()
            .unwrap_or(0);
        for cell in &row.cells {
            let _ = writeln!(
                out,
                "    {target:<wide$}  {holds:<13}  {address}  ({mapping})",
                target = cell.target,
                holds = cell.holds.as_str(),
                address = cell.address,
                mapping = cell.mapping,
            );
        }
    }
}

/// The clan target's section of an audit report.
fn push_clan_audit(out: &mut String, report: &audit::ClanReport) {
    for finding in &report.findings {
        push_disagreement(out, finding);
    }
    push_clan_lingering(out, &report.lingering);
    if report.findings.is_empty() {
        out.push_str(&agreed(report.examined));
    } else {
        let closing = format!(
            "\n{PROGRAM}: {} finding(s) over {} mapping(s).\n",
            report.findings.len(),
            report.examined,
        );
        out.push_str(&closing);
    }
}

/// Clan vars no currently declared mapping's clan side accounts for.
///
/// Placed the same way [`push_lingering`] is: after the section's own
/// findings and before its closing line. Unlike a keepassxc entry, a clan var
/// has no companion counterpart to distinguish, so every entry renders the
/// same way.
fn push_clan_lingering(out: &mut String, entries: &[String]) {
    for entry in entries {
        out.push('\n');
        detail(
            out,
            &format!("{entry} is a clan var and no declared mapping accounts for it."),
        );
        detail(
            out,
            "Nothing here reads, moves, or deletes it. A mapping removed after this var",
        );
        detail(
            out,
            "was created leaves it looking exactly like this, and so does a var that",
        );
        detail(
            out,
            "only clan's own services use \u{2014} the declarations cannot tell the two apart.",
        );
        detail(
            out,
            "If a person decides it is the former, it leaves clan's listing once clan's",
        );
        detail(out, "configuration stops declaring it.");
    }
}

/// The keepassxc target's section of an audit report.
///
/// One line per compared mapping — agreeing included, the way [`sync`]'s own
/// report lists every mapping rather than only the ones that need a person —
/// because a keepassxc mapping's outcome is one of exactly four words rather
/// than the clan target's open-ended disagreement, and a report that named
/// all four is as short as one that named only two of them.
fn push_keepassxc_audit(out: &mut String, report: &audit::KeepassxcReport) {
    use audit::KeepassxcOutcome;
    use safix_core::model::Mode;

    if report.compared.is_empty() {
        out.push_str(PROGRAM);
        out.push_str(": no mapping is declared.\n");
        return;
    }

    for entry in &report.compared {
        let line = format!(
            "{PROGRAM}: {mapping}  {safix} <-> {kdbx}  {mode}  {outcome}\n",
            mapping = entry.mapping,
            safix = entry.safix,
            kdbx = entry.kdbx,
            mode = entry.mode,
            outcome = entry.outcome.as_str(),
        );
        out.push_str(&line);
        match &entry.outcome {
            KeepassxcOutcome::Diverged => {
                remedy(out, &format!("{PROGRAM} sync keepassxc {}", entry.mapping));
            }
            KeepassxcOutcome::FieldsDiverged(fields) => {
                out.push('\n');
                detail(
                    out,
                    &format!(
                        "The two sides agree on the value; these declared fields differ: {}.",
                        named_fields(fields),
                    ),
                );
                match entry.mode {
                    Mode::KeepassxcToSafix => {
                        detail(
                            out,
                            "A field has one author, and it is the declaration. Edit the \
                             declaration to",
                        );
                        detail(
                            out,
                            "say what the entry holds, or declare a mode that writes the database.",
                        );
                    }
                    Mode::Backup => {
                        detail(
                            out,
                            "backup never overwrites an existing entry, so nothing here would \
                             write them.",
                        );
                    }
                    Mode::SafixToKeepassxc | Mode::TwoWay => {
                        remedy(out, &format!("{PROGRAM} sync keepassxc {}", entry.mapping));
                    }
                }
                out.push('\n');
            }
            KeepassxcOutcome::Unjudgeable(reason) => {
                out.push('\n');
                for line in reason.to_string().lines() {
                    out.push_str("  ");
                    out.push_str(line);
                    out.push('\n');
                }
                out.push('\n');
            }
            KeepassxcOutcome::Agreeing => {}
        }
    }

    push_lingering(out, &report.lingering);

    let agreeing = report
        .compared
        .iter()
        .filter(|entry| matches!(entry.outcome, KeepassxcOutcome::Agreeing))
        .count();
    let diverged = report
        .compared
        .iter()
        .filter(|entry| matches!(entry.outcome, KeepassxcOutcome::Diverged))
        .count();
    let fields_diverged = report
        .compared
        .iter()
        .filter(|entry| matches!(entry.outcome, KeepassxcOutcome::FieldsDiverged(_)))
        .count();
    let unjudgeable = report
        .compared
        .iter()
        .filter(|entry| matches!(entry.outcome, KeepassxcOutcome::Unjudgeable(_)))
        .count();
    // The field count is printed only when there is one, so a report over
    // mappings declaring no field reads exactly as it read before fields
    // existed.
    let fields = counted("fields diverged", fields_diverged);
    let closing = format!(
        "{PROGRAM}: {total} mapping(s) against {database}: {agreeing} agreeing, {diverged} \
         diverged, {unjudgeable} unjudgeable{fields}.\n",
        total = report.compared.len(),
        database = report.database,
    );
    out.push_str(&closing);
}

/// The pass target's section of an audit report.
///
/// One line per compared mapping — agreeing included, the way
/// [`push_keepassxc_audit`] lists every mapping and for its reason.
fn push_pass_audit(out: &mut String, report: &audit::PassReport) {
    use audit::PassOutcome;
    use safix_core::model::PassMode;

    if report.compared.is_empty() {
        out.push_str(PROGRAM);
        out.push_str(": no mapping is declared.\n");
        return;
    }

    for entry in &report.compared {
        let line = format!(
            "{PROGRAM}: {mapping}  {safix} <-> {store} {mode}  {outcome}\n",
            mapping = entry.mapping,
            safix = entry.safix,
            store = entry.entry,
            mode = entry.mode,
            outcome = entry.outcome.as_str(),
        );
        out.push_str(&line);
        match &entry.outcome {
            PassOutcome::Diverged => {
                remedy(out, &format!("{PROGRAM} sync pass {}", entry.mapping));
            }
            PassOutcome::FieldsDiverged(fields) => {
                out.push('\n');
                detail(
                    out,
                    &format!(
                        "The two sides agree on the value; these declared fields differ: {}.",
                        named_fields(fields),
                    ),
                );
                match entry.mode {
                    PassMode::PassToSafix => {
                        detail(
                            out,
                            "A field has one author, and it is the declaration. Edit the \
                             declaration to",
                        );
                        detail(
                            out,
                            "say what the record holds, or declare a mode that writes the store.",
                        );
                    }
                    PassMode::Backup => {
                        detail(
                            out,
                            "backup never overwrites an existing entry, so nothing here would \
                             write them.",
                        );
                    }
                    PassMode::SafixToPass | PassMode::TwoWay => {
                        remedy(out, &format!("{PROGRAM} sync pass {}", entry.mapping));
                    }
                }
                out.push('\n');
            }
            PassOutcome::Unjudgeable(reason) => {
                out.push('\n');
                for line in reason.to_string().lines() {
                    out.push_str("  ");
                    out.push_str(line);
                    out.push('\n');
                }
                out.push('\n');
            }
            PassOutcome::Agreeing => {}
        }
    }

    push_pass_lingering(out, &report.lingering);

    let counting = |wanted: &str| {
        report
            .compared
            .iter()
            .filter(|entry| entry.outcome.as_str() == wanted)
            .count()
    };
    // The field count is printed only when there is one, so a report over
    // mappings declaring no field reads as the other store target's does.
    let fields = counted("fields diverged", counting("fields diverged"));
    let closing = format!(
        "{PROGRAM}: {total} mapping(s) against {store}: {agreeing} agreeing, {diverged} \
         diverged, {unjudgeable} unjudgeable{fields}.\n",
        total = report.compared.len(),
        store = report.store,
        agreeing = counting("agreeing"),
        diverged = counting("diverged"),
        unjudgeable = counting("unjudgeable"),
    );
    out.push_str(&closing);
}

/// Entries in the store that no declared mapping accounts for, in the shape
/// both `sync`'s and `audit`'s pass reports give it.
///
/// A separate function from [`push_lingering`] rather than a shared one: that
/// one asks `safix_core::store::is_companion`, and a companion here is an entry
/// in a `pass` store rather than a kdbx entry. The two suffixes are equal
/// today, and a shared renderer would make the prose as well as the name depend
/// on that equality.
fn push_pass_lingering(out: &mut String, entries: &[String]) {
    for entry in entries {
        out.push('\n');
        if safix_core::pass::is_companion(entry) {
            detail(
                out,
                &format!("{entry} is safix's own record of a two-way agreement, and the"),
            );
            detail(
                out,
                "mapping it belonged to is no longer declared. It holds no value \u{2014} only a",
            );
            detail(out, "digest of one \u{2014} and removing it is safe.");
        } else {
            detail(
                out,
                &format!("{entry} is in the store and no mapping declares it."),
            );
            detail(
                out,
                "A mapping removed after this entry was created leaves it looking",
            );
            detail(
                out,
                "exactly like this, and so does an entry a person put in the store",
            );
            detail(
                out,
                "by hand \u{2014} the declarations cannot tell the two apart.",
            );
        }
        detail(out, "Nothing here will remove it; a person does that.");
    }
}

/// The one line a run with nothing to report prints.
///
/// A bridge with no mapping declared and a bridge whose every mapping agrees
/// are different states. One sentence covering both would be read as the second
/// by a consumer who is in the first, which is the failure a report of nothing
/// is most able to hide.
fn agreed(examined: usize) -> String {
    if examined == 0 {
        format!("{PROGRAM}: no mapping is declared.\n")
    } else {
        format!("{PROGRAM}: no disagreement. All {examined} declared mapping(s) agree.\n")
    }
}

/// One mapping's paragraph, by what was found about it.
fn push_disagreement(out: &mut String, finding: &audit::Finding) {
    match &finding.disagreement {
        Disagreement::Values if finding.direction == Direction::TwoWay => {
            let (from, to) = flow(finding);
            headline(
                out,
                &format!(
                    "flake.safix.bridge.mappings.{mapping} is two-way, and {from} and {to} hold \
                     different values.",
                    mapping = finding.mapping,
                ),
            );
            remedy(out, &converging(finding));
        }

        Disagreement::Values => {
            let (from, to) = flow(finding);
            headline(
                out,
                &format!(
                    "flake.safix.bridge.mappings.{mapping} is {direction}, from {from} to {to}, \
                     and the two hold different values.",
                    mapping = finding.mapping,
                    direction = finding.direction,
                ),
            );
            remedy(out, &converging(finding));
        }

        Disagreement::OneSided(side) => push_one_sided(out, finding, *side),

        Disagreement::SafixSideUnreadable => {
            headline(
                out,
                &format!(
                    "flake.safix.bridge.mappings.{mapping} could not be judged: {safix} did not \
                     decrypt for you, so what it holds could not be compared with {clan}.",
                    mapping = finding.mapping,
                    safix = finding.safix,
                    clan = finding.clan,
                ),
            );
            detail(
                out,
                &format!(
                    "safix get {} says why.",
                    finding.safix.replacen('.', " ", 1)
                ),
            );
            detail(
                out,
                "A mapping you cannot open is reported rather than left out: a report that",
            );
            detail(
                out,
                "dropped them would be a report about who ran it, and a clean one would mean",
            );
            detail(out, "less than it reads as.");
        }

        Disagreement::Unjudgeable(reason) => {
            let (from, to) = flow(finding);
            headline(
                out,
                &format!(
                    "flake.safix.bridge.mappings.{mapping} could not be judged, so whether {from} \
                     and {to} agree is not known.",
                    mapping = finding.mapping,
                ),
            );
            for line in reason.to_string().lines() {
                detail(out, line);
            }
        }
    }
}

/// One side holds a value and the other does not.
///
/// Which of the two is the source is what decides the remedy, and it comes off
/// the direction rather than off the side. A destination holding nothing is a
/// mapping nothing has transferred yet, and running the verb resolves it. A
/// source holding nothing is a mapping with nothing to send, and the verb would
/// refuse it — so what this names is minting the source first.
fn push_one_sided(out: &mut String, finding: &audit::Finding, side: Side) {
    let (holder, empty) = match side {
        Side::Clan => (&finding.clan, &finding.safix),
        Side::Safix => (&finding.safix, &finding.clan),
    };

    if side.is_source_of(finding.direction) {
        headline(
            out,
            &format!(
                "flake.safix.bridge.mappings.{mapping} is {direction}, and {holder} holds a value \
                 that {empty} does not.",
                mapping = finding.mapping,
                direction = finding.direction,
            ),
        );
        remedy(out, &converging(finding));
        return;
    }

    headline(
        out,
        &format!(
            "flake.safix.bridge.mappings.{mapping} is {direction}, and its source {empty} holds no \
             value while {holder} holds one.",
            mapping = finding.mapping,
            direction = finding.direction,
        ),
    );
    detail(
        out,
        "The direction says the value comes from the source, so there is nothing to send",
    );
    detail(
        out,
        "and nothing here decides which of the two sides should win.",
    );
    remedy(out, &format!("mint the source at {empty}, then:"));
    remedy(out, &format!("    {}", converging(finding)));
}

/// What a sync run did, one line per declared mapping and a closing count.
///
/// The shape [`transfer`] has, because it is the same kind of report over a
/// different relationship: each line names the mapping, its mode, both endpoints
/// and the outcome, the arrow points the way the value moved, and none of them
/// names a value. A mapping that needs a person — a conflict, a refusal, a side
/// that could not be judged — gets its paragraph under its line, because a run
/// that says "conflict" and not what to do about it is a run the operator has to
/// reproduce one mapping at a time to understand.
#[must_use]
pub fn sync(report: &safix_core::sync::Report) -> String {
    let mut out = String::new();
    if report.converged.is_empty() {
        let empty = format!("{PROGRAM}: no mapping is declared.\n");
        out.push_str(&empty);
        return out;
    }

    for entry in &report.converged {
        let line = format!(
            "{PROGRAM}: {mapping}  {flow}  {mode}  {outcome}\n",
            mapping = entry.mapping,
            flow = sync_flow(entry),
            mode = entry.mode,
            outcome = entry.outcome.as_str(),
        );
        out.push_str(&line);
        push_sync_detail(&mut out, entry);
    }

    push_lingering(&mut out, &report.lingering);

    let tally = report.tally();
    // The two field counts are printed only when there is one to print, so a
    // run over mappings declaring no field closes exactly as it closed before
    // fields existed.
    let fields_updated = counted("fields updated", tally.fields_updated);
    let fields_diverged = counted("fields diverged", tally.fields_diverged);
    let closing = format!(
        "{PROGRAM}: {total} mapping(s) against {database}: {} updated, {} pulled, {} unchanged, \
         {} conflict, {} refused, {} not judged{fields_updated}{fields_diverged}.\n",
        tally.updated,
        tally.pulled,
        tally.unchanged,
        tally.conflict,
        tally.refused,
        tally.not_judged,
        total = report.converged.len(),
        database = report.database,
    );
    out.push_str(&closing);
    out
}

/// One mapping's endpoints, in the order the value moved between them.
///
/// A mapping that wrote nothing has no direction to show, so its endpoints are
/// joined by a two-headed arrow: the line is about a relationship rather than
/// about a transfer. `fields updated` is a write toward the database and points
/// the way `updated` does; `fields diverged` wrote nothing and therefore shows
/// no arrow, exactly as a conflict does.
fn sync_flow(entry: &safix_core::sync::Converged) -> String {
    use safix_core::sync::Outcome;
    match entry.outcome {
        Outcome::Updated | Outcome::FieldsUpdated(_) => {
            format!("{} -> {}", entry.safix, entry.kdbx)
        }
        Outcome::Pulled => format!("{} -> {}", entry.kdbx, entry.safix),
        _ => format!("{} <-> {}", entry.safix, entry.kdbx),
    }
}

/// The paragraph under a mapping that needs a person.
fn push_sync_detail(out: &mut String, entry: &safix_core::sync::Converged) {
    use safix_core::model::Mode;
    use safix_core::sync::Outcome;

    match &entry.outcome {
        Outcome::Contested(movers) => push_contested(out, &entry.safix, movers),
        Outcome::Conflict if entry.mode == Mode::Backup => {
            out.push('\n');
            detail(
                out,
                &format!(
                    "{} holds a value that is not {}'s, and backup never overwrites one.",
                    entry.kdbx, entry.safix
                ),
            );
            detail(
                out,
                "Nothing was written. Either accept the database's value, or declare",
            );
            remedy(out, "mode = \"safix-to-keepassxc\";");
            detail(
                out,
                "on that mapping, which makes the database follow safix.",
            );
        }

        Outcome::Conflict => {
            out.push('\n');
            detail(
                out,
                &format!(
                    "{} and {} have both changed since the last agreement.",
                    entry.safix, entry.kdbx
                ),
            );
            detail(
                out,
                "Nothing was written, and nothing here decides which of the two was meant:",
            );
            detail(
                out,
                "last-writer-wins over secrets rewards whichever clock lied best.",
            );
            remedy(out, "to keep safix's value, declare on this mapping:");
            remedy(out, "    mode = \"safix-to-keepassxc\";");
            remedy(out, "to keep the database's, declare instead:");
            remedy(out, "    mode = \"keepassxc-to-safix\";");
            remedy(
                out,
                &format!(
                    "then:  {PROGRAM} sync keepassxc {mapping}",
                    mapping = entry.mapping
                ),
            );
            remedy(out, "and put the mode back to two-way afterwards.");
        }

        Outcome::Refused(reason) | Outcome::NotJudged(reason) => {
            out.push('\n');
            for line in reason.to_string().lines() {
                detail(out, line);
            }
            out.push('\n');
        }

        Outcome::FieldsUpdated(fields) => {
            out.push('\n');
            detail(
                out,
                &format!(
                    "{} already held {}'s value; the declared fields written are: {}.",
                    entry.kdbx,
                    entry.safix,
                    named_fields(fields),
                ),
            );
            detail(
                out,
                "One write, carrying the value the entry already held: a kdbx save rewrites",
            );
            detail(
                out,
                "the whole file, so a field repair is one of those and not two.",
            );
        }

        Outcome::FieldsDiverged(fields) => push_fields_diverged(out, entry, fields),

        Outcome::Unchanged | Outcome::Updated | Outcome::Pulled => {}
    }
}

/// The paragraph under a mapping whose declared fields differ and whose mode
/// does not write them.
///
/// The remedy is the mode's: a pushing mode resolves it by running again, a
/// pulling mode cannot resolve it at all because a field's one author is the
/// declaration, and `backup` refuses to touch an existing entry on purpose.
fn push_fields_diverged(
    out: &mut String,
    entry: &safix_core::sync::Converged,
    fields: &[&'static str],
) {
    use safix_core::model::Mode;

    out.push('\n');
    detail(
        out,
        &format!(
            "{} and {} agree on the value; these declared fields differ: {}.",
            entry.safix,
            entry.kdbx,
            named_fields(fields),
        ),
    );
    detail(out, "Nothing was written.");
    match entry.mode {
        Mode::KeepassxcToSafix => {
            detail(
                out,
                "This mode writes safix rather than the database, and a field has one",
            );
            detail(
                out,
                "author: the declaration. Edit the declaration to say what the entry",
            );
            detail(out, "holds, or declare a mode that writes the database:");
            remedy(out, "mode = \"safix-to-keepassxc\";");
        }
        Mode::Backup => {
            detail(
                out,
                "backup never overwrites an existing entry, and writing its fields while",
            );
            detail(out, "refusing its value would make backup half a mode.");
        }
        Mode::SafixToKeepassxc | Mode::TwoWay => {
            remedy(
                out,
                &format!(
                    "{PROGRAM} sync keepassxc {mapping}",
                    mapping = entry.mapping
                ),
            );
        }
    }
}

/// One count for a report's closing line, or nothing at all when it is zero.
///
/// `counted("fields updated", 2)` is `", 2 fields updated"`. Absent rather
/// than zero, so a report over mappings declaring no field carries no word
/// about fields anywhere.
fn counted(word: &str, howmany: usize) -> String {
    if howmany == 0 {
        return String::new();
    }
    format!(", {howmany} {word}")
}

/// The declared fields a report names, as a list an operator reads.
///
/// The only thing interpolated anywhere in a field's report: every element is a
/// `&'static str` that came from the field's own name, so no field's content
/// can reach a report through this function or any other — the property is the
/// type's rather than a reviewer's.
fn named_fields(fields: &[&'static str]) -> String {
    match fields {
        [] => String::from("none"),
        [one] => (*one).to_owned(),
        [others @ .., last] => format!("{} and {last}", others.join(", ")),
    }
}

/// A mapping's two endpoints in the order its value moves between them.
///
/// A two-way mapping has no fixed order: `push_disagreement`'s own two-way
/// wording never says "from X to Y", so which of the pair lands in `from` and
/// which in `to` is unobserved here — clan first is arbitrary but consistent.
fn flow(finding: &audit::Finding) -> (&String, &String) {
    match finding.direction {
        Direction::SafixToClan => (&finding.safix, &finding.clan),
        Direction::ClanToSafix | Direction::TwoWay => (&finding.clan, &finding.safix),
    }
}

/// The command that converges one mapping, over the clan target.
///
/// `sync clan <mapping>` rather than a `--direction`-narrowed form: `sync`
/// converges the mapping in its own declared direction regardless, so naming
/// the filter would ask for something the plain form already does.
fn converging(finding: &audit::Finding) -> String {
    format!("{PROGRAM} sync clan {}", finding.mapping)
}

/// What a two-way convergence did, one line per two-way mapping acted on and
/// a closing count.
///
/// The shape [`transfer`] and [`sync`] both have, over
/// [`safix_core::bridge::bridge_sync::Report`] instead: each line names the
/// mapping and both endpoints, and a settled write prints `converged
/// <mapping>` rather than an arrow, because a two-way convergence names no
/// source and no destination \u{2014} the same wording `transfer`'s own dead
/// `TwoWay` arm already carries, for the case that in practice never reaches
/// it: a two-way mapping's outcome is reported through this function rather
/// than through `transfer`'s. A mapping that needs a person \u{2014} a conflict or
/// a refusal \u{2014} gets its paragraph under its line.
///
/// An empty report prints nothing at all, rather than a "no mapping is
/// declared" line of its own: [`transfer`] already prints that sentence
/// for a fleet with nothing declared \u{2014} `bridge::sync`'s own early return
/// covers both a genuinely empty bridge and one whose mappings are all
/// two-way \u{2014} and the ordinary case this covers, a fleet whose bridge
/// declares one-way mappings only, should read exactly as it did before
/// this convergence existed.
#[must_use]
pub fn bridge_sync(report: &safix_core::bridge::bridge_sync::Report) -> String {
    use safix_core::bridge::bridge_sync::Outcome;

    if report.converged.is_empty() {
        return String::new();
    }

    let mut out = String::new();

    for entry in &report.converged {
        let line = if matches!(
            entry.outcome,
            Outcome::UpdatedTowardClan | Outcome::UpdatedTowardSafix
        ) {
            format!("{PROGRAM}: converged {}\n", entry.mapping)
        } else {
            format!(
                "{PROGRAM}: {mapping}  {clan} <-> {safix}  {outcome}\n",
                mapping = entry.mapping,
                clan = entry.clan,
                safix = entry.safix,
                outcome = entry.outcome.as_str(),
            )
        };
        out.push_str(&line);
        push_bridge_sync_detail(&mut out, entry);
    }

    let tally = report.tally();
    let closing = format!(
        "{PROGRAM}: {total} mapping(s): {} converged, {} unchanged, {} conflict, {} refused.\n",
        tally
            .updated_toward_clan
            .saturating_add(tally.updated_toward_safix),
        tally.unchanged,
        tally.conflict,
        tally.refused,
        total = report.converged.len(),
    );
    out.push_str(&closing);
    out
}

/// The paragraph under a two-way mapping that needs a person.
fn push_bridge_sync_detail(out: &mut String, entry: &safix_core::bridge::bridge_sync::Converged) {
    use safix_core::bridge::bridge_sync::Outcome;

    match &entry.outcome {
        Outcome::Conflict => {
            out.push('\n');
            detail(
                out,
                &format!(
                    "{} and {} have both changed since the last agreement.",
                    entry.safix, entry.clan
                ),
            );
            detail(
                out,
                "Nothing was written, and nothing here decides which of the two was meant:",
            );
            detail(
                out,
                "last-writer-wins over secrets rewards whichever clock lied best.",
            );
            remedy(out, "to keep safix's value, declare on this mapping:");
            remedy(out, "    direction = \"safix-to-clan\";");
            remedy(out, "to keep clan's, declare instead:");
            remedy(out, "    direction = \"clan-to-safix\";");
            remedy(
                out,
                &format!("then:  {PROGRAM} sync clan {}", entry.mapping),
            );
            remedy(out, "and put the direction back to two-way afterwards.");
        }

        Outcome::Refused(reason) => {
            out.push('\n');
            for line in reason.to_string().lines() {
                detail(out, line);
            }
            out.push('\n');
        }

        Outcome::Unchanged | Outcome::UpdatedTowardClan | Outcome::UpdatedTowardSafix => {}
    }
}

/// The 1password target's section of an audit report.
///
/// The shape [`push_keepassxc_audit`] has, and for its reason: this target's
/// outcome is one of exactly four words, so a report that names all four is as
/// short as one that named only the two needing a person. No content of a value
/// or of a field reaches it — a diverged field is named and never printed,
/// because a note body and a field sourced from another entry are themselves
/// secrets.
fn push_onepassword_audit(out: &mut String, report: &audit::OnePasswordReport) {
    use audit::OnePasswordOutcome;

    if report.compared.is_empty() {
        out.push_str(PROGRAM);
        out.push_str(": no mapping is declared.\n");
        return;
    }

    for entry in &report.compared {
        let line = format!(
            "{PROGRAM}: {mapping}  {safix} <-> {item}  {mode}  {outcome}\n",
            mapping = entry.mapping,
            safix = entry.safix,
            item = entry.item,
            mode = entry.mode,
            outcome = entry.outcome.as_str(),
        );
        out.push_str(&line);
        match &entry.outcome {
            OnePasswordOutcome::Diverged => {
                onepassword_remedy(out, entry.mode, &entry.mapping);
            }
            OnePasswordOutcome::FieldsDiverged(fields) => {
                out.push('\n');
                detail(
                    out,
                    &format!(
                        "The two sides agree on the value; these declared fields differ: {}.",
                        named_fields(fields),
                    ),
                );
                onepassword_remedy(out, entry.mode, &entry.mapping);
                out.push('\n');
            }
            OnePasswordOutcome::Unjudgeable(reason) => {
                out.push('\n');
                for line in reason.to_string().lines() {
                    detail(out, line);
                }
                out.push('\n');
            }
            OnePasswordOutcome::Agreeing => {}
        }
    }

    push_onepassword_lingering(out, &report.lingering);

    let counting = |wanted: &str| {
        report
            .compared
            .iter()
            .filter(|entry| entry.outcome.as_str() == wanted)
            .count()
    };
    let fields = counted("fields diverged", counting("fields diverged"));
    let closing = format!(
        "{PROGRAM}: {total} mapping(s) against {account}: {agreeing} agreeing, {diverged} \
         diverged, {unjudgeable} unjudgeable{fields}.\n",
        total = report.compared.len(),
        account = onepassword_account(report.account.as_deref()),
        agreeing = counting("agreeing"),
        diverged = counting("diverged"),
        unjudgeable = counting("unjudgeable"),
    );
    out.push_str(&closing);
}

/// What a diverged 1password mapping's remedy is, which the mode decides.
///
/// A pushing mode resolves it by running again. `1password-to-safix` cannot:
/// for that mode converging toward the declaration is what the mode already
/// means, so the declaration is the author and the remedy is to edit it.
/// `backup` refuses to touch an existing item on purpose.
fn onepassword_remedy(out: &mut String, mode: safix_core::model::OnePasswordMode, mapping: &str) {
    use safix_core::model::OnePasswordMode;

    match mode {
        OnePasswordMode::OnePasswordToSafix => {
            detail(
                out,
                "This mode writes safix rather than the item, and a field has one author:",
            );
            detail(
                out,
                "the declaration. Edit the declaration to say what the item holds, or",
            );
            detail(out, "declare a mode that writes the item:");
            remedy(out, "mode = \"safix-to-1password\";");
        }
        OnePasswordMode::Backup => {
            detail(
                out,
                "backup never overwrites an existing item, and writing its fields while",
            );
            detail(out, "refusing its value would make backup half a mode.");
        }
        OnePasswordMode::SafixToOnePassword | OnePasswordMode::TwoWay => {
            remedy(out, &format!("{PROGRAM} sync 1password {mapping}"));
        }
    }
}

/// Items in a declared vault that no declared mapping accounts for.
///
/// Placed the way [`push_lingering`] is: after the section's own lines and
/// before its closing line. No companion counterpart to distinguish, because
/// this target's memory is a field of the mapped item rather than a second
/// object beside it, so every entry renders the same way.
fn push_onepassword_lingering(out: &mut String, entries: &[String]) {
    for entry in entries {
        out.push('\n');
        detail(
            out,
            &format!("{entry} is in a declared vault and no mapping declares it."),
        );
        detail(
            out,
            "A mapping removed after this item was created leaves it looking exactly",
        );
        detail(
            out,
            "like this, and so does an item a person put in the vault themselves \u{2014} the",
        );
        detail(out, "declarations cannot tell the two apart.");
        detail(out, "Nothing here will remove it; a person does that.");
    }
}

/// How a report names the account it converged against.
///
/// An undeclared account is a working configuration rather than a missing
/// declaration, so the report says which posture it was rather than printing an
/// empty string where a name would be.
fn onepassword_account(account: Option<&str>) -> String {
    match account {
        Some(account) => account.to_owned(),
        None => String::from("the account op resolved"),
    }
}

/// What a pass sync run did, one line per declared mapping.
///
/// The shape [`sync`] has, because the two store targets report the same set
/// of outcomes. The difference is the closing line's subject — a store root
/// rather than a database — and that there is no value-shape refusal to
/// explain, because this store's write takes the whole body on a pipe.
#[must_use]
pub fn pass(report: &safix_core::pass::Report) -> String {
    let mut out = String::new();
    if report.converged.is_empty() {
        let empty = format!("{PROGRAM}: no mapping is declared.\n");
        out.push_str(&empty);
        return out;
    }

    for entry in &report.converged {
        let line = format!(
            "{PROGRAM}: {mapping}  {flow}  {mode}  {outcome}\n",
            mapping = entry.mapping,
            flow = pass_flow(entry),
            mode = entry.mode,
            outcome = entry.outcome.as_str(),
        );
        out.push_str(&line);
        push_pass_detail(&mut out, entry);
    }

    push_pass_lingering(&mut out, &report.lingering);

    let tally = report.tally();
    let fields_updated = counted("fields updated", tally.fields_updated);
    let fields_diverged = counted("fields diverged", tally.fields_diverged);
    let closing = format!(
        "{PROGRAM}: {total} mapping(s) against {store}: {} updated, {} pulled, {} unchanged, \
         {} conflict, {} refused, {} not judged{fields_updated}{fields_diverged}.\n",
        tally.updated,
        tally.pulled,
        tally.unchanged,
        tally.conflict,
        tally.refused,
        tally.not_judged,
        total = report.converged.len(),
        store = report.store,
    );
    out.push_str(&closing);
    out
}

/// One mapping's endpoints, in the order the value moved between them.
///
/// [`sync_flow`]'s rule, over this target's own endpoints: a mapping that wrote
/// nothing has no direction to show, `fields updated` is a write toward the
/// store and points the way `updated` does, and `fields diverged` wrote nothing
/// and therefore shows no arrow.
fn pass_flow(entry: &safix_core::pass::Converged) -> String {
    use safix_core::sync::Outcome;
    match entry.outcome {
        Outcome::Updated | Outcome::FieldsUpdated(_) => {
            format!("{} -> {}", entry.safix, entry.entry)
        }
        Outcome::Pulled => format!("{} -> {}", entry.entry, entry.safix),
        _ => format!("{} <-> {}", entry.safix, entry.entry),
    }
}

/// The paragraph under a pass mapping whose two sides both moved.
fn push_pass_conflict(out: &mut String, entry: &safix_core::pass::Converged) {
    use safix_core::model::PassMode;

    out.push('\n');
    if entry.mode == PassMode::Backup {
        detail(
            out,
            &format!(
                "{} holds a value that is not {}'s, and backup never overwrites one.",
                entry.entry, entry.safix
            ),
        );
        detail(
            out,
            "Nothing was written, and no field either. Either accept the store's value,",
        );
        detail(out, "or declare");
        remedy(out, "mode = \"safix-to-pass\";");
        detail(out, "on that mapping, which makes the store follow safix.");
        return;
    }
    detail(
        out,
        &format!(
            "{} and {} have both changed since the last agreement.",
            entry.safix, entry.entry
        ),
    );
    detail(
        out,
        "Nothing was written, and nothing here decides which of the two was meant:",
    );
    detail(
        out,
        "last-writer-wins over secrets rewards whichever clock lied best.",
    );
    remedy(out, "to keep safix's value, declare on this mapping:");
    remedy(out, "    mode = \"safix-to-pass\";");
    remedy(out, "to keep the store's, declare instead:");
    remedy(out, "    mode = \"pass-to-safix\";");
    remedy(
        out,
        &format!(
            "then:  {PROGRAM} sync pass {mapping}",
            mapping = entry.mapping
        ),
    );
    remedy(out, "and put the mode back to two-way afterwards.");
}

/// The paragraph under a pass mapping that needs a person.
fn push_pass_detail(out: &mut String, entry: &safix_core::pass::Converged) {
    use safix_core::model::PassMode;
    use safix_core::sync::Outcome;

    match &entry.outcome {
        Outcome::Contested(movers) => push_contested(out, &entry.safix, movers),
        Outcome::Conflict => push_pass_conflict(out, entry),

        Outcome::Refused(reason) | Outcome::NotJudged(reason) => {
            out.push('\n');
            for line in reason.to_string().lines() {
                detail(out, line);
            }
            out.push('\n');
        }

        Outcome::FieldsUpdated(fields) => {
            out.push('\n');
            detail(
                out,
                &format!(
                    "{} already held {}'s value; the declared fields written are: {}.",
                    entry.entry,
                    entry.safix,
                    named_fields(fields),
                ),
            );
            detail(
                out,
                "One write, carrying the value the record already held: the whole body",
            );
            detail(
                out,
                "crosses on one pipe, so a field repair is one write and not two.",
            );
        }

        Outcome::FieldsDiverged(fields) => {
            out.push('\n');
            detail(
                out,
                &format!(
                    "{} and {} agree on the value; these declared fields differ: {}.",
                    entry.safix,
                    entry.entry,
                    named_fields(fields),
                ),
            );
            detail(out, "Nothing was written.");
            match entry.mode {
                PassMode::PassToSafix => {
                    detail(
                        out,
                        "This mode writes safix rather than the store, and a field has one",
                    );
                    detail(
                        out,
                        "author: the declaration. Edit the declaration to say what the record",
                    );
                    detail(out, "holds, or declare a mode that writes the store:");
                    remedy(out, "mode = \"safix-to-pass\";");
                }
                PassMode::Backup => {
                    detail(
                        out,
                        "backup never overwrites an existing entry, and writing its fields while",
                    );
                    detail(out, "refusing its value would make backup half a mode.");
                }
                PassMode::SafixToPass | PassMode::TwoWay => {
                    remedy(
                        out,
                        &format!("{PROGRAM} sync pass {mapping}", mapping = entry.mapping),
                    );
                }
            }
        }

        Outcome::Unchanged | Outcome::Updated | Outcome::Pulled => {}
    }
}

/// What a 1password sync run did, one line per declared mapping.
///
/// The shape [`sync`] has. The difference is the closing line's subject — an
/// account rather than a database — and that a refusal here is one mapping's:
/// a failure against the service refuses its own mapping and the run goes on,
/// so every declared mapping has a line whatever happened.
#[must_use]
pub fn onepassword(report: &safix_core::onepassword::Report) -> String {
    let mut out = String::new();
    if report.converged.is_empty() {
        let empty = format!("{PROGRAM}: no mapping is declared.\n");
        out.push_str(&empty);
        return out;
    }

    for entry in &report.converged {
        let line = format!(
            "{PROGRAM}: {mapping}  {flow}  {mode}  {outcome}\n",
            mapping = entry.mapping,
            flow = onepassword_flow(entry),
            mode = entry.mode,
            outcome = entry.outcome.as_str(),
        );
        out.push_str(&line);
        push_onepassword_detail(&mut out, entry);
    }

    push_onepassword_lingering(&mut out, &report.lingering);

    let counting = |wanted: &str| {
        report
            .converged
            .iter()
            .filter(|entry| entry.outcome.as_str() == wanted)
            .count()
    };
    let fields_updated = counted("fields updated", counting("fields updated"));
    let fields_diverged = counted("fields diverged", counting("fields diverged"));
    let closing = format!(
        "{PROGRAM}: {total} mapping(s) against {account}: {} updated, {} pulled, {} unchanged, \
         {} conflict, {} refused, {} not judged{fields_updated}{fields_diverged}.\n",
        counting("updated"),
        counting("pulled"),
        counting("unchanged"),
        counting("conflict"),
        counting("refused"),
        counting("not judged"),
        total = report.converged.len(),
        account = onepassword_account(report.account.as_deref()),
    );
    out.push_str(&closing);
    out
}

/// One mapping's endpoints, in the order the value moved between them.
fn onepassword_flow(entry: &safix_core::onepassword::Converged) -> String {
    use safix_core::sync::Outcome;
    match entry.outcome {
        Outcome::Updated | Outcome::FieldsUpdated(_) => {
            format!("{} -> {}", entry.safix, entry.item)
        }
        Outcome::Pulled => format!("{} -> {}", entry.item, entry.safix),
        _ => format!("{} <-> {}", entry.safix, entry.item),
    }
}

/// The paragraph under a 1password mapping that needs a person.
fn push_onepassword_detail(out: &mut String, entry: &safix_core::onepassword::Converged) {
    use safix_core::model::OnePasswordMode;
    use safix_core::sync::Outcome;

    match &entry.outcome {
        Outcome::Contested(movers) => push_contested(out, &entry.safix, movers),
        Outcome::Conflict if entry.mode == OnePasswordMode::Backup => {
            out.push('\n');
            detail(
                out,
                &format!(
                    "{} holds a value that is not {}'s, and backup never overwrites one.",
                    entry.item, entry.safix
                ),
            );
            detail(
                out,
                "Nothing was written. Either accept the item's value, or declare",
            );
            remedy(out, "mode = \"safix-to-1password\";");
            detail(out, "on that mapping, which makes the item follow safix.");
        }

        Outcome::Conflict => {
            out.push('\n');
            detail(
                out,
                &format!(
                    "{} and {} have both changed since the last agreement.",
                    entry.safix, entry.item
                ),
            );
            detail(
                out,
                "Nothing was written, and nothing here decides which of the two was meant:",
            );
            detail(
                out,
                "last-writer-wins over secrets rewards whichever clock lied best.",
            );
            remedy(out, "to keep safix's value, declare on this mapping:");
            remedy(out, "    mode = \"safix-to-1password\";");
            remedy(out, "to keep the item's, declare instead:");
            remedy(out, "    mode = \"1password-to-safix\";");
            remedy(
                out,
                &format!(
                    "then:  {PROGRAM} sync 1password {mapping}",
                    mapping = entry.mapping
                ),
            );
            remedy(out, "and put the mode back to two-way afterwards.");
        }

        Outcome::Refused(reason) | Outcome::NotJudged(reason) => {
            out.push('\n');
            for line in reason.to_string().lines() {
                detail(out, line);
            }
            out.push('\n');
        }

        Outcome::FieldsUpdated(fields) => {
            out.push('\n');
            detail(
                out,
                &format!(
                    "{} already held {}'s value; the declared fields written are: {}.",
                    entry.item,
                    entry.safix,
                    named_fields(fields),
                ),
            );
            detail(
                out,
                "One write, carrying the value the item already held: the whole item",
            );
            detail(
                out,
                "crosses standard input, so a field repair is one edit and not two.",
            );
        }

        Outcome::FieldsDiverged(fields) => {
            out.push('\n');
            detail(
                out,
                &format!(
                    "{} and {} agree on the value; these declared fields differ: {}.",
                    entry.safix,
                    entry.item,
                    named_fields(fields),
                ),
            );
            detail(out, "Nothing was written.");
            onepassword_remedy(out, entry.mode, &entry.mapping);
        }

        Outcome::Unchanged | Outcome::Updated | Outcome::Pulled => {}
    }
}

/// What a bitwarden sync run did, one line per declared mapping.
///
/// The shape [`sync`] has. The differences are the closing line's subject — a
/// server rather than a database — and that a refusal here is one mapping's: a
/// failure against one item refuses its own mapping and the run goes on, so
/// every declared mapping has a line whatever happened. A refusal that is the
/// run's rather than a mapping's — a locked client, a server that is not the
/// one reached, a failed refresh — never reaches this function at all.
#[must_use]
pub fn bitwarden(report: &safix_core::bitwarden::Report) -> String {
    let mut out = String::new();
    if report.converged.is_empty() {
        let empty = format!("{PROGRAM}: no mapping is declared.\n");
        out.push_str(&empty);
        return out;
    }

    for entry in &report.converged {
        let line = format!(
            "{PROGRAM}: {mapping}  {flow}  {mode}  {outcome}\n",
            mapping = entry.mapping,
            flow = bitwarden_flow(entry),
            mode = entry.mode,
            outcome = entry.outcome.as_str(),
        );
        out.push_str(&line);
        push_bitwarden_detail(&mut out, entry);
    }

    push_bitwarden_lingering(&mut out, &report.lingering);

    let tally = report.tally();
    let fields_updated = counted("fields updated", tally.fields_updated);
    let fields_diverged = counted("fields diverged", tally.fields_diverged);
    let closing = format!(
        "{PROGRAM}: {total} mapping(s) against {server}: {} updated, {} pulled, {} unchanged, \
         {} conflict, {} refused, {} not judged{fields_updated}{fields_diverged}.\n",
        tally.updated,
        tally.pulled,
        tally.unchanged,
        tally.conflict,
        tally.refused,
        tally.not_judged,
        total = report.converged.len(),
        server = bitwarden_server(&report.server),
    );
    out.push_str(&closing);
    out
}

/// How a report names the server it converged against.
///
/// An undeclared server is a working configuration rather than a missing
/// declaration — the client already holds that configuration — so the report
/// says which posture it was rather than printing an empty string where a URL
/// would be.
fn bitwarden_server(server: &str) -> String {
    if server.is_empty() {
        return String::from("the server the client is configured against");
    }
    server.to_owned()
}

/// The paragraph under a mapping whose entry moved in more than one store.
///
/// The same paragraph on every store target, because the conflict is the
/// entry's rather than any one target's, and every mapping of the entry
/// carries it.
fn push_contested(out: &mut String, safix: &str, movers: &[String]) {
    out.push('\n');
    detail(
        out,
        &format!(
            "{safix} moved in more than one place since the last run: {}.",
            movers.join(", "),
        ),
    );
    detail(
        out,
        "nothing was written for this entry; taking one change would overwrite",
    );
    detail(out, "the other without anyone deciding which one stands.");
    remedy(
        out,
        "make the stores agree on the value to keep, or declare all but",
    );
    remedy(out, "one of these mappings one-way from safix, then:");
    remedy(out, &format!("    {PROGRAM} sync"));
    out.push('\n');
}

/// One mapping's endpoints, in the order the value moved between them.
fn bitwarden_flow(entry: &safix_core::bitwarden::Converged) -> String {
    use safix_core::sync::Outcome;
    match entry.outcome {
        Outcome::Updated | Outcome::FieldsUpdated(_) => {
            format!("{} -> {}", entry.safix, entry.address)
        }
        Outcome::Pulled => format!("{} -> {}", entry.address, entry.safix),
        _ => format!("{} <-> {}", entry.safix, entry.address),
    }
}

/// The paragraph under a bitwarden mapping that needs a person.
fn push_bitwarden_detail(out: &mut String, entry: &safix_core::bitwarden::Converged) {
    use safix_core::model::BitwardenMode;
    use safix_core::sync::Outcome;

    match &entry.outcome {
        Outcome::Contested(movers) => push_contested(out, &entry.safix, movers),
        Outcome::Conflict if entry.mode == BitwardenMode::Backup => {
            out.push('\n');
            detail(
                out,
                &format!(
                    "{} holds a value that is not {}'s, and backup never overwrites one.",
                    entry.address, entry.safix
                ),
            );
            detail(
                out,
                "Nothing was written. Either accept the vault's value, or declare",
            );
            remedy(out, "mode = \"safix-to-bitwarden\";");
            detail(out, "on that mapping, which makes the vault follow safix.");
        }

        Outcome::Conflict => {
            out.push('\n');
            detail(
                out,
                &format!(
                    "{} and {} have both changed since the last agreement.",
                    entry.safix, entry.address
                ),
            );
            detail(
                out,
                "Nothing was written, and nothing here decides which of the two was meant:",
            );
            detail(
                out,
                "last-writer-wins over secrets rewards whichever clock lied best.",
            );
            remedy(out, "to keep safix's value, declare on this mapping:");
            remedy(out, "    mode = \"safix-to-bitwarden\";");
            remedy(out, "to keep the vault's, declare instead:");
            remedy(out, "    mode = \"bitwarden-to-safix\";");
            remedy(
                out,
                &format!(
                    "then:  {PROGRAM} sync bitwarden {mapping}",
                    mapping = entry.mapping
                ),
            );
            remedy(out, "and put the mode back to two-way afterwards.");
        }

        Outcome::Refused(reason) | Outcome::NotJudged(reason) => {
            out.push('\n');
            for line in reason.to_string().lines() {
                detail(out, line);
            }
            out.push('\n');
        }

        Outcome::FieldsUpdated(fields) => {
            out.push('\n');
            detail(
                out,
                &format!(
                    "{} already held {}'s value; the declared fields written are: {}.",
                    entry.address,
                    entry.safix,
                    named_fields(fields),
                ),
            );
            detail(
                out,
                "One write, carrying the value the item already held: this client replaces",
            );
            detail(
                out,
                "a whole item, so a field repair is one edit and not two.",
            );
        }

        Outcome::FieldsDiverged(fields) => {
            out.push('\n');
            detail(
                out,
                &format!(
                    "{} and {} agree on the value; these declared fields differ: {}.",
                    entry.safix,
                    entry.address,
                    named_fields(fields),
                ),
            );
            detail(out, "Nothing was written.");
            bitwarden_remedy(out, entry.mode, &entry.mapping);
        }

        Outcome::Unchanged | Outcome::Updated | Outcome::Pulled => {}
    }
}

/// The bitwarden target's section of an audit report.
///
/// One line per compared mapping, agreeing included, the way
/// [`push_keepassxc_audit`] lists every one of them.
fn push_bitwarden_audit(out: &mut String, report: &audit::BitwardenReport) {
    use audit::BitwardenOutcome;

    if report.compared.is_empty() {
        out.push_str(PROGRAM);
        out.push_str(": no mapping is declared.\n");
        return;
    }

    for entry in &report.compared {
        let line = format!(
            "{PROGRAM}: {mapping}  {safix} <-> {address}  {mode}  {outcome}\n",
            mapping = entry.mapping,
            safix = entry.safix,
            address = entry.address,
            mode = entry.mode,
            outcome = entry.outcome.as_str(),
        );
        out.push_str(&line);
        match &entry.outcome {
            BitwardenOutcome::Diverged => {
                bitwarden_remedy(out, entry.mode, &entry.mapping);
            }
            BitwardenOutcome::FieldsDiverged(fields) => {
                out.push('\n');
                detail(
                    out,
                    &format!(
                        "The two sides agree on the value; these declared fields differ: {}.",
                        named_fields(fields),
                    ),
                );
                bitwarden_remedy(out, entry.mode, &entry.mapping);
                out.push('\n');
            }
            BitwardenOutcome::Unjudgeable(reason) => {
                out.push('\n');
                for line in reason.to_string().lines() {
                    detail(out, line);
                }
                out.push('\n');
            }
            BitwardenOutcome::Agreeing => {}
        }
    }

    push_bitwarden_lingering(out, &report.lingering);

    let counting = |wanted: &str| {
        report
            .compared
            .iter()
            .filter(|entry| entry.outcome.as_str() == wanted)
            .count()
    };
    let fields = counted("fields diverged", counting("fields diverged"));
    let closing = format!(
        "{PROGRAM}: {total} mapping(s) against {server}: {agreeing} agreeing, {diverged} \
         diverged, {unjudgeable} unjudgeable{fields}.\n",
        total = report.compared.len(),
        server = bitwarden_server(&report.server),
        agreeing = counting("agreeing"),
        diverged = counting("diverged"),
        unjudgeable = counting("unjudgeable"),
    );
    out.push_str(&closing);
}

/// What a diverged bitwarden mapping's remedy is, which the mode decides.
///
/// A pushing mode resolves it by running again. `bitwarden-to-safix` cannot:
/// for that mode converging toward the declaration is what the mode already
/// means, so the declaration is the author and the remedy is to edit it.
/// `backup` refuses to touch an existing item on purpose.
fn bitwarden_remedy(out: &mut String, mode: safix_core::model::BitwardenMode, mapping: &str) {
    use safix_core::model::BitwardenMode;

    match mode {
        BitwardenMode::BitwardenToSafix => {
            detail(
                out,
                "This mode writes safix rather than the item, and a field has one author:",
            );
            detail(
                out,
                "the declaration. Edit the declaration to say what the item holds, or",
            );
            detail(out, "declare a mode that writes the item:");
            remedy(out, "mode = \"safix-to-bitwarden\";");
        }
        BitwardenMode::Backup => {
            detail(
                out,
                "backup never overwrites an existing item, and writing its fields while",
            );
            detail(out, "refusing its value would make backup half a mode.");
        }
        BitwardenMode::SafixToBitwarden | BitwardenMode::TwoWay => {
            remedy(out, &format!("{PROGRAM} sync bitwarden {mapping}"));
        }
    }
}

/// Items under a declared folder that no declared mapping accounts for.
///
/// Placed the way [`push_lingering`] is: after the section's own lines and
/// before its closing line. No companion counterpart to distinguish, because
/// this target's memory is a hidden field of the mapped item rather than a
/// second object beside it, so every entry renders the same way.
fn push_bitwarden_lingering(out: &mut String, entries: &[String]) {
    for entry in entries {
        out.push('\n');
        detail(
            out,
            &format!("{entry} is under a declared folder and no mapping declares it."),
        );
        detail(
            out,
            "A mapping removed after this item was created leaves it looking exactly",
        );
        detail(
            out,
            "like this, and so does an item a person put in the vault themselves \u{2014} the",
        );
        detail(out, "declarations cannot tell the two apart.");
        detail(out, "Nothing here will remove it; a person does that.");
    }
}

/// What a sync run did on one store target added since the first four, one
/// line per selected mapping.
///
/// [`pass`]'s shape, over the target's own word: every such target reports the
/// same set of outcomes, so one renderer serves them all and the remedies name
/// the target the mapping is declared on.
#[must_use]
pub fn store_target(report: &safix_core::target_report::Report) -> String {
    let mut out = String::new();
    if report.converged.is_empty() {
        let empty = format!("{PROGRAM}: no {} mapping is declared.\n", report.target);
        out.push_str(&empty);
        return out;
    }

    for entry in &report.converged {
        let line = format!(
            "{PROGRAM}: {mapping}  {flow}  {mode}  {outcome}\n",
            mapping = entry.mapping,
            flow = store_flow(entry),
            mode = entry.mode,
            outcome = entry.outcome.as_str(),
        );
        out.push_str(&line);
        push_store_detail(&mut out, report.target, entry);
    }

    push_store_lingering(&mut out, &report.lingering);

    let tally = report.tally();
    let fields_updated = counted("fields updated", tally.fields_updated);
    let fields_diverged = counted("fields diverged", tally.fields_diverged);
    let closing = format!(
        "{PROGRAM}: {total} {target} mapping(s) against {location}: {} updated, {} pulled, \
         {} unchanged, {} conflict, {} refused, {} not judged{fields_updated}{fields_diverged}.\n",
        tally.updated,
        tally.pulled,
        tally.unchanged,
        tally.conflict,
        tally.refused,
        tally.not_judged,
        total = report.converged.len(),
        target = report.target,
        location = report.location.as_deref().unwrap_or(report.target),
    );
    out.push_str(&closing);
    out
}

/// One mapping's endpoints, in the order the value moved between them, by
/// [`pass_flow`]'s rule.
fn store_flow(entry: &safix_core::target_report::Converged) -> String {
    use safix_core::sync::Outcome;
    match entry.outcome {
        Outcome::Updated | Outcome::FieldsUpdated(_) => {
            format!("{} -> {}", entry.safix, entry.address)
        }
        Outcome::Pulled => format!("{} -> {}", entry.address, entry.safix),
        _ => format!("{} <-> {}", entry.safix, entry.address),
    }
}

/// The paragraph under a store-target mapping whose two sides both moved.
fn push_store_conflict(
    out: &mut String,
    target: &str,
    entry: &safix_core::target_report::Converged,
) {
    out.push('\n');
    if entry.mode == "backup" {
        detail(
            out,
            &format!(
                "{} holds a value that is not {}'s, and backup never overwrites one.",
                entry.address, entry.safix
            ),
        );
        detail(
            out,
            "Nothing was written, and no field either. Either accept the store's value,",
        );
        detail(out, "or declare");
        remedy(out, &format!("mode = \"safix-to-{target}\";"));
        detail(out, "on that mapping, which makes the store follow safix.");
        return;
    }
    detail(
        out,
        &format!(
            "{} and {} have both changed since the last agreement.",
            entry.safix, entry.address
        ),
    );
    detail(
        out,
        "Nothing was written, and nothing here decides which of the two was meant:",
    );
    detail(
        out,
        "last-writer-wins over secrets rewards whichever clock lied best.",
    );
    remedy(out, "to keep safix's value, declare on this mapping:");
    remedy(out, &format!("    mode = \"safix-to-{target}\";"));
    remedy(out, "to keep the store's, declare instead:");
    remedy(out, &format!("    mode = \"{target}-to-safix\";"));
    remedy(
        out,
        &format!(
            "then:  {PROGRAM} sync {target} {mapping}",
            mapping = entry.mapping
        ),
    );
    remedy(out, "and put the mode back to two-way afterwards.");
}

/// The paragraph under a store-target mapping that needs a person.
fn push_store_detail(out: &mut String, target: &str, entry: &safix_core::target_report::Converged) {
    use safix_core::sync::Outcome;

    match &entry.outcome {
        Outcome::Contested(movers) => push_contested(out, &entry.safix, movers),
        Outcome::Conflict => push_store_conflict(out, target, entry),

        Outcome::Refused(reason) | Outcome::NotJudged(reason) => {
            out.push('\n');
            for line in reason.to_string().lines() {
                detail(out, line);
            }
            out.push('\n');
        }

        Outcome::FieldsUpdated(fields) => {
            out.push('\n');
            detail(
                out,
                &format!(
                    "{} already held {}'s value; the declared fields written are: {}.",
                    entry.address,
                    entry.safix,
                    named_fields(fields),
                ),
            );
        }

        Outcome::FieldsDiverged(fields) => {
            out.push('\n');
            detail(
                out,
                &format!(
                    "{} and {} agree on the value; these declared fields differ: {}.",
                    entry.safix,
                    entry.address,
                    named_fields(fields),
                ),
            );
            detail(out, "Nothing was written.");
            push_store_field_remedy(out, target, entry.mode, &entry.mapping);
        }

        Outcome::Unchanged | Outcome::Updated | Outcome::Pulled => {
            if let Some(staged) = &entry.staged {
                push_store_staged(out, staged);
            }
        }
    }
}

/// The paragraph under a value that is written and not deployed.
fn push_store_staged(out: &mut String, staged: &safix_core::target_report::Staged) {
    out.push('\n');
    detail(out, &format!("staged in version {}", staged.version));
    detail(
        out,
        &format!(
            "(number {}), which is not deployed. The value was not read back, because",
            staged.number
        ),
    );
    detail(
        out,
        "the store never returns one. safix deploys nothing; to deploy that version",
    );
    detail(out, "with everything this run staged there:");
    remedy(out, &staged.deploy);
}

/// What resolves a field divergence under one mode, for `sync` and `audit`
/// alike.
fn push_store_field_remedy(out: &mut String, target: &str, mode: &str, mapping: &str) {
    if mode == "backup" {
        detail(
            out,
            "backup never overwrites an existing entry, and writing its fields while",
        );
        detail(out, "refusing its value would make backup half a mode.");
    } else if mode.starts_with("safix-to-") || mode == "two-way" {
        remedy(out, &format!("{PROGRAM} sync {target} {mapping}"));
    } else {
        detail(
            out,
            "This mode writes safix rather than the store, and a field has one",
        );
        detail(
            out,
            "author: the declaration. Edit the declaration to say what the store",
        );
        detail(out, "holds, or declare a mode that writes the store:");
        remedy(out, &format!("mode = \"safix-to-{target}\";"));
    }
}

/// One store target's section of an audit report, one line per compared
/// mapping, agreeing included.
fn push_store_audit(out: &mut String, report: &safix_core::target_report::Audit) {
    use safix_core::target_report::Found;

    if report.compared.is_empty() {
        let empty = format!("{PROGRAM}: no {} mapping is declared.\n", report.target);
        out.push_str(&empty);
        return;
    }

    for entry in &report.compared {
        let line = format!(
            "{PROGRAM}: {mapping}  {safix} <-> {address} {mode}  {outcome}\n",
            mapping = entry.mapping,
            safix = entry.safix,
            address = entry.address,
            mode = entry.mode,
            outcome = entry.found.as_str(),
        );
        out.push_str(&line);
        match &entry.found {
            Found::Diverged => {
                remedy(
                    out,
                    &format!("{PROGRAM} sync {} {}", report.target, entry.mapping),
                );
            }
            Found::FieldsDiverged(fields) => {
                out.push('\n');
                detail(
                    out,
                    &format!(
                        "The two sides agree on the value; these declared fields differ: {}.",
                        named_fields(fields),
                    ),
                );
                push_store_field_remedy(out, report.target, entry.mode, &entry.mapping);
                out.push('\n');
            }
            Found::Unjudgeable(reason) => {
                out.push('\n');
                for line in reason.to_string().lines() {
                    out.push_str("  ");
                    out.push_str(line);
                    out.push('\n');
                }
                out.push('\n');
            }
            Found::Agreeing => {}
        }
    }

    push_store_lingering(out, &report.lingering);

    let counting = |wanted: &str| {
        report
            .compared
            .iter()
            .filter(|entry| entry.found.as_str() == wanted)
            .count()
    };
    let fields = counted("fields diverged", counting("fields diverged"));
    let closing = format!(
        "{PROGRAM}: {total} {target} mapping(s) against {location}: {agreeing} agreeing, \
         {diverged} diverged, {unjudgeable} unjudgeable{fields}.\n",
        total = report.compared.len(),
        target = report.target,
        location = report.location.as_deref().unwrap_or(report.target),
        agreeing = counting("agreeing"),
        diverged = counting("diverged"),
        unjudgeable = counting("unjudgeable"),
    );
    out.push_str(&closing);
}

/// Addresses in a store target that no declared mapping accounts for.
fn push_store_lingering(out: &mut String, entries: &[safix_core::target_report::Lingering]) {
    for entry in entries {
        out.push('\n');
        if entry.companion {
            detail(
                out,
                &format!(
                    "{} is safix's own record of a two-way agreement, and the",
                    entry.address
                ),
            );
            detail(
                out,
                "mapping it belonged to is no longer declared. It holds no value \u{2014} only a",
            );
            detail(out, "digest of one \u{2014} and removing it is safe.");
        } else {
            detail(
                out,
                &format!(
                    "{} is in the store and no mapping declares it.",
                    entry.address
                ),
            );
            detail(
                out,
                "A removed mapping and an item a person made by hand look the same here.",
            );
        }
        detail(out, "Nothing here will remove it; a person does that.");
    }
}

#[cfg(test)]
mod tests {
    use safix_core::audit::{ClanReport, Report};

    use super::*;

    #[test]
    fn a_clan_lingering_entry_renders_after_the_findings_and_names_no_value() {
        let report = Report {
            clan: Some(ClanReport {
                examined: 1,
                findings: Vec::new(),
                lingering: vec!["meridian ntfy/orphan".into()],
            }),
            keepassxc: None,
            pass: None,
            bitwarden: None,
            onepassword: None,
            stores: Vec::new(),
            linked: Vec::new(),
        };
        let rendered = audit(&report);
        assert!(rendered.contains(
            "meridian ntfy/orphan is a clan var and no declared mapping accounts for it."
        ));
        assert!(rendered.contains("no disagreement. All 1 declared mapping(s) agree."));
    }

    /// A placement with a policy of `seconds`, or with none at all.
    fn governed(seconds: Option<u64>) -> safix_core::model::Placement {
        let rotation = seconds.map(|every_seconds| {
            serde_json::json!({ "policy": "quarterly", "everySeconds": every_seconds })
        });
        serde_json::from_value(serde_json::json!({
            "file": "secrets/safix/users/alice/secrets.yaml", "key": "api-token",
            "origin": "private", "owner": "alice", "shared": false,
            "generator": null, "public": null,
            "definitionRecord": "state/safix/definitions/alice/api-token",
            "logicalFile": null, "logicalKey": null, "logicalPublic": null,
            "logicalRecord": null,
            "stampRecord": "state/safix/definitions/alice/api-token.stamps",
            "logicalStamp": null,
            "rotation": rotation,
        }))
        .expect("the fixture is the shape the resolver emits")
    }

    fn written_at(updated: u64) -> safix_core::stamps::Stamps {
        safix_core::stamps::Stamps {
            created: 0,
            updated,
        }
    }

    /// The three states the column has, and the two shapes a remaining time
    /// is written in.
    #[test]
    fn the_rotates_cell_counts_down_says_due_and_marks_an_ungoverned_entry_absent() {
        let thirty_days = governed(Some(30 * 86_400));
        assert_eq!(
            rotation_cell(
                &thirty_days,
                Some(written_at(1_000_000)),
                1_000_000 + 10 * 86_400
            ),
            "20d 00:00:00"
        );
        assert_eq!(
            rotation_cell(
                &thirty_days,
                Some(written_at(1_000_000)),
                1_000_000 + 18 * 86_400 - (4 * 3_600 + 12 * 60 + 9)
            ),
            "12d 04:12:09"
        );
        assert_eq!(
            rotation_cell(
                &thirty_days,
                Some(written_at(1_000_000)),
                1_000_000 + 30 * 86_400
            ),
            "due"
        );
        assert_eq!(rotation_cell(&thirty_days, None, 1_000_000), "due");
        assert_eq!(
            rotation_cell(&governed(None), Some(written_at(1_000_000)), 2),
            "-"
        );
    }

    /// A countdown of a year or more drops the clock: the seconds of it are a
    /// column width spent on a digit nobody reads.
    #[test]
    fn a_countdown_of_a_year_or_more_is_days_alone() {
        let long = governed(Some(500 * 86_400));
        assert_eq!(
            rotation_cell(&long, Some(written_at(0)), 90 * 86_400),
            "410d"
        );
    }

    /// The header and every row carry the same number of cells, which is what
    /// the aligner and the picker's column narrowing both rest on.
    #[test]
    fn the_listing_row_is_as_wide_as_the_header_and_ends_in_the_rotation_cell() {
        let placement = governed(None);
        let row = listing_row("api-token", &placement, None);
        assert_eq!(row.len(), listing_header().len());
        assert_eq!(listing_header().last().map(String::as_str), Some("ROTATES"));
        assert_eq!(row.last().map(String::as_str), Some("-"));
    }

    fn matched_note() -> Finding {
        Finding::RecipientRosterTagMatched {
            file: "secrets/safix/users/alice/token.age".into(),
            matched: 2,
        }
    }

    /// A report holding only notes prints them, counts nothing, and closes by
    /// saying there is no drift and that the notes qualify it.
    #[test]
    fn a_report_of_notes_alone_closes_without_drift() {
        let rendered = report(&[matched_note()], &Declared::Flake);
        assert!(
            rendered.contains(
                "Recipient roster matched by tag only: secrets/safix/users/alice/token.age"
            )
        );
        assert!(
            rendered
                .contains("Each of the 2 stanza(s) matches a declared SSH key by a four-byte tag")
        );
        assert!(rendered.contains("does not establish which keys the file is wrapped to"));
        assert!(rendered.ends_with("\n\nsafix: no drift; the note(s) above qualify that.\n"));
        assert!(!rendered.contains("finding(s)"));
    }

    /// A note beside a failing finding is printed and not counted.
    #[test]
    fn a_note_beside_a_failing_finding_is_not_counted() {
        let rendered = report(&[matched_note(), Finding::PolicyMissing], &Declared::Flake);
        assert!(rendered.contains("Recipient roster matched by tag only"));
        assert!(rendered.ends_with("\nsafix: 1 finding(s).\n"));
    }

    /// The staleness paragraph names the holder, the generator's entry and the
    /// dependency, and its one remedy regenerates the dependent.
    #[test]
    fn a_stale_derivation_names_the_dependent_as_its_remedy() {
        let rendered = report(
            &[Finding::DerivedValueStale {
                user: "alice".into(),
                generator: "db-hash".into(),
                dependency: "db-password".into(),
                record: "state/safix/definitions/alice/db-password.stamps".into(),
            }],
            &Declared::Flake,
        );
        assert!(rendered.contains(
            "flake.safix.users.alice holds the values the generator on 'db-hash' derived from \
             'db-password', and 'db-password' has been written since."
        ));
        assert!(rendered.contains("reads exactly like one derived after"));
        assert!(rendered.contains("safix generate --regenerate alice db-hash"));
        assert!(!rendered.contains("--regenerate alice db-password"));
        assert!(rendered.ends_with("\nsafix: 1 finding(s).\n"));
    }

    /// Tag drift lists each disagreement, says a re-wrap is not revocation,
    /// and names `fix --yes` and the mint commands.
    #[test]
    fn tag_drift_names_each_disagreement_and_the_mints() {
        let rendered = report(
            &[Finding::RecipientTagDrift {
                file: "secrets/safix/users/alice/token.age".into(),
                missing: vec!["ssh-ed25519 AAAAmissing".into()],
                extra: vec!["ssh-ed25519 AAAAbob".into(), "ssh-rsa +6Q5OA".into()],
                duplicate: vec!["ssh-ed25519 AAAAalice".into()],
                narrowed: Holders {
                    named: vec!["bob".into()],
                    orphaned: Vec::new(),
                },
                mints: vec![Mint {
                    carrier: "alice".into(),
                    name: "token".into(),
                    generated: false,
                }],
            }],
            &Declared::Flake,
        );
        for expected in [
            "secrets/safix/users/alice/token.age is not encrypted to the SSH recipients declared for it",
            "carries a stanza whose tag no SSH recipient of its audience has:\n    - ssh-ed25519 AAAAbob\n    - ssh-rsa +6Q5OA",
            "is in its audience and has no stanza carrying its tag:\n    - ssh-ed25519 AAAAmissing",
            "carries more stanzas with this tag than its audience declares keys with it:\n    - ssh-ed25519 AAAAalice",
            "those keys are the custody of:\n    - bob",
            "Only a new value revokes.",
            "    safix fix --yes\n",
            "    safix set alice token",
        ] {
            assert!(
                rendered.contains(expected),
                "missing {expected:?} in {rendered}"
            );
        }
    }

    /// An extra stanza attributed to nobody still carries the not-revocation
    /// sentence.
    #[test]
    fn an_unattributed_extra_stanza_still_says_a_re_wrap_is_not_revocation() {
        let rendered = report(
            &[Finding::RecipientTagDrift {
                file: "secrets/safix/users/alice/token.age".into(),
                missing: Vec::new(),
                extra: vec!["ssh-ed25519 ySQJdg".into()],
                duplicate: Vec::new(),
                narrowed: Holders {
                    named: Vec::new(),
                    orphaned: Vec::new(),
                },
                mints: Vec::new(),
            }],
            &Declared::Flake,
        );
        assert!(rendered.contains("Only a new value revokes."));
    }

    #[test]
    fn a_changed_recorded_audience_names_the_record_and_fix_yes() {
        let rendered = report(
            &[Finding::AgeAudienceChanged {
                file: "secrets/safix/users/alice/token.age".into(),
                record: "state/safix/definitions/alice/token.audience".into(),
            }],
            &Declared::Flake,
        );
        assert!(rendered.contains(
            "secrets/safix/users/alice/token.age is wrapped to an audience that is no longer declared for it."
        ));
        assert!(
            rendered.contains("state/safix/definitions/alice/token.audience records the audience")
        );
        assert!(rendered.contains("Only a new value revokes."));
        assert!(rendered.contains("    safix fix --yes\n"));
    }

    #[test]
    fn an_unverifiable_roster_says_its_stanzas_disclose_no_tag() {
        let rendered = report(
            &[Finding::RecipientRosterUnverifiable {
                file: "secrets/safix/users/alice/token.age".into(),
            }],
            &Declared::Flake,
        );
        assert!(
            rendered.contains(
                "Recipient roster cannot be audited: secrets/safix/users/alice/token.age"
            )
        );
        assert!(rendered.contains("stanzas disclose no tag"));
        assert!(rendered.ends_with("\nsafix: 1 finding(s).\n"));
    }

    fn stranded(beyond: Holders, mints: Vec<Mint>, in_vault: bool) -> Finding {
        Finding::StrandedValue {
            file: "secrets/safix/shared/alice,bob/secrets.yaml".into(),
            in_vault,
            entries: vec!["token".into()],
            beyond,
            mints,
        }
    }

    /// The paragraph names who can still open the file, says what removal
    /// does not do, and orders the remedies new value first, under both
    /// declaration sources.
    #[test]
    fn a_stranded_file_names_its_readers_and_the_limits_of_removing_it() {
        let finding = stranded(
            Holders {
                named: vec!["bob".into()],
                orphaned: vec!["age1gone".into()],
            },
            vec![Mint {
                carrier: "alice".into(),
                name: "token".into(),
                generated: false,
            }],
            false,
        );
        for (declared, source) in [
            (Declared::Flake, "flake.safix.users"),
            (
                Declared::File("safix.toml".into()),
                "a [profiles.<profile>] table of safix.toml",
            ),
        ] {
            let rendered = report(std::slice::from_ref(&finding), &declared);
            assert!(rendered.contains(&format!(
                "secrets/safix/shared/alice,bob/secrets.yaml holds a value of 'token', and nothing declared in {source} places a value in that file."
            )), "{rendered}");
            assert!(
                rendered.contains("is outside the current audience of what it holds:\n    - bob\n")
            );
            assert!(rendered.contains("answers to no declared subject:\n    - age1gone\n"));
            assert!(rendered.contains("It does not take it\n"));
            assert!(rendered.contains("out of git history"));
            assert_eq!(
                remedies(&finding, &declared),
                vec![
                    "if they are to lose the value, mint a new one in its current file first:",
                    "safix set alice token",
                    "then remove the file:",
                    "git rm -- secrets/safix/shared/alice,bob/secrets.yaml",
                ]
            );
        }
    }

    /// A file only the current audience can open is a leftover: it is still
    /// reported, nothing is to be minted, and the vault's repository is named.
    #[test]
    fn a_stranded_leftover_in_the_vault_asks_only_for_its_removal() {
        let finding = stranded(
            Holders {
                named: Vec::new(),
                orphaned: Vec::new(),
            },
            Vec::new(),
            true,
        );
        let rendered = report(std::slice::from_ref(&finding), &Declared::Flake);
        assert!(rendered.contains(" in the vault repository holds a value of 'token'"));
        assert!(rendered.contains("so it is a leftover rather than a disclosure."));
        assert!(rendered.ends_with("\nsafix: 1 finding(s).\n"));
        assert_eq!(
            remedies(&finding, &Declared::Flake),
            vec![
                "remove the file (in the vault repository):",
                "git rm -- secrets/safix/shared/alice,bob/secrets.yaml",
            ]
        );
    }
}
