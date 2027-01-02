//! Editing a group's membership, which is a declaration and never a value.
//!
//! One subject into or out of one group's `members`, written the way
//! [`enroll`](crate::enroll) writes a recovery recipient: a text edit through
//! [`declaration`], parsed by the real parser before anything is staged, the
//! recipient policy regenerated from the declarations that edit implies, and the
//! two committed together. Nothing here encrypts, decrypts or mints, and nothing
//! here re-wraps a file — that is [`fix`](crate::fix), and a membership change is
//! a reason to run it rather than something this does on the operator's behalf.
//!
//! # Why a verb at all
//!
//! Because the disclosures a hand edit owes are easy to not make. Membership
//! growth is a re-wrap and membership shrink is a revocation, and the shrink's
//! not-retroactive disclosure is the same one every other narrowing in safix
//! carries: a subject that has been in a group has read what that group's
//! audience could read, and no re-wrap unreads it. This verb prints it, and names
//! the report that will carry the shrink.
//!
//! # Where the declaration is
//!
//! `safix/groups/<group>.nix`, which is the layout [`adduser`](crate::adduser)
//! chooses for a person's record and is chosen here for the same reason: safix
//! imposes no layout on declarations, an attrset option merges from anywhere, and
//! an edit still has to have a file to make. A group declared somewhere else is a
//! supported declaration and not one this verb can edit; the refusal says so and
//! names the path it looked at.
//!
//! # What is refused
//!
//! A group or a subject the fleet does not declare, before anything is read: a
//! membership naming either is refused at the next evaluation, so writing one
//! would commit a tree that no longer resolves. And an out-of-scope actor, where
//! the group is one an organization's silo declarations cover — see
//! [`delegation`], and note that a group no silo set names is editable by whoever
//! can commit, exactly as it was before delegation was recorded.

use crate::declaration_file::edit;
use crate::error::{Error, Result};
use crate::progress::{Progress, log, note};
use crate::workspace::Workspace;
use crate::{declaration, delegation, git};

/// Which edit an invocation asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Act {
    /// One subject into the group's `members`.
    Add,
    /// One subject out of it.
    Remove,
}

impl Act {
    /// The word the report and the commit use.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Add => "add",
            Self::Remove => "remove",
        }
    }
}

/// The file a group's declaration is edited in.
#[must_use]
pub fn declaration_path(group: &str) -> String {
    format!("safix/groups/{group}.nix")
}

/// Add or remove one subject, regenerate the policy, and commit the two.
///
/// # Errors
///
/// [`Error::UnknownGroup`], [`Error::UnknownSubject`],
/// [`Error::ActorUndeclared`], [`Error::ScaffoldOutOfScope`],
/// [`Error::MidOperation`], [`Error::ConflictEntries`],
/// [`Error::UncommittedChanges`], [`Error::NoGroupDeclaration`],
/// [`Error::Unparsable`], [`Error::PolicyEvalAfterScaffold`] and
/// [`Error::FileUnwritable`], in that order of reachability.
pub fn run(
    workspace: &Workspace,
    progress: &dyn Progress,
    act: Act,
    group: &str,
    subject: &str,
) -> Result<()> {
    crate::service_rotation::refuse_interrupted(&crate::merge::Repo::vault(workspace))?;
    refuse_undeclared(workspace, group, subject)?;

    let scope = delegation::over_group(workspace, group)?;
    scope.announce(progress);

    let target = edit::Target::group(workspace, group)?;
    let relative = target.relative.clone();
    crate::set::refuse_bad_repository_state(
        workspace,
        &[
            (workspace.root(), relative.as_str()),
            (workspace.root(), ".sops.yaml"),
        ],
    )?;

    let missing = || Error::NoGroupDeclaration {
        group: group.to_owned(),
        file: relative.clone(),
    };
    let original = workspace.read_relative(&relative)?.ok_or_else(missing)?;
    if act == Act::Remove {
        workspace.audiences()?;
        crate::exposure::Record::load(workspace)?;
        crate::set::refuse_bad_repository_state(
            workspace,
            &[(workspace.root(), crate::exposure::PATH)],
        )?;
    }
    let present = workspace
        .delegation()?
        .group(group)
        .is_some_and(|g| g.members.iter().any(|name| name == subject));
    let edited = match act {
        Act::Add => match if target.toml() {
            edit::add_member(&original, group, subject)?
        } else {
            declaration::add_group_member(&original, group, subject)
        } {
            declaration::Edit::Inserted(_) if present => return Err(missing()),
            declaration::Edit::Inserted(edited) => Some(edited),
            declaration::Edit::AlreadyPresent => {
                if !present {
                    return Err(missing());
                }
                note(
                    progress,
                    &format!("{subject} is already a member of {group}; nothing was written."),
                );
                None
            }
            declaration::Edit::NoAnchor => return Err(missing()),
        },
        Act::Remove => match if target.toml() {
            edit::remove_member(&original, group, subject)?
        } else {
            declaration::remove_group_member(&original, group, subject)
        } {
            declaration::Removal::Removed(edited) => Some(edited),
            declaration::Removal::NotPresent => {
                if present {
                    return Err(manual_removal(&original, &relative, group, subject));
                }
                note(
                    progress,
                    &format!("{subject} is not a member of {group}; nothing was removed."),
                );
                None
            }
            declaration::Removal::NoAnchor => {
                return Err(manual_removal(&original, &relative, group, subject));
            }
        },
    };

    let Some(edited) = edited else {
        return Ok(());
    };

    log(
        progress,
        &match act {
            Act::Add => format!("safix: adding {subject} to {relative}"),
            Act::Remove => format!("safix: removing {subject} from {relative}"),
        },
    );
    if let Some(session) = &workspace.signed {
        session.roster_author(workspace)?;
    }
    target.write(
        workspace,
        &original,
        &edited,
        edit::Change::Membership(act, group, subject),
    )?;

    let mut paths = stage_membership(workspace, &relative, Some(&original))?;
    if act == Act::Remove
        && crate::exposure::losses(&edit::fresh(workspace), Some(workspace), progress, &mut || Ok(false))?
    {
        paths.push(crate::exposure::PATH.to_owned());
    }
    commit(workspace, progress, &scope, act, group, subject, &paths)?;
    progress.write(&report(act, group, subject, &relative));
    Ok(())
}

fn commit(
    workspace: &Workspace,
    progress: &dyn Progress,
    scope: &delegation::Scope,
    act: Act,
    group: &str,
    subject: &str,
    paths: &[String],
) -> Result<()> {
    let mut message = format!(
        "feat(safix): {} {subject} {} the {group} group",
        act.as_str(),
        match act {
            Act::Add => "to",
            Act::Remove => "from",
        }
    );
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
        paths,
        &identity,
    )
}

fn manual_removal(text: &str, file: &str, group: &str, subject: &str) -> Error {
    let quoted = format!("\"{subject}\"");
    let locations: Vec<_> = text
        .lines()
        .enumerate()
        .filter(|(_, line)| line.contains(&quoted))
        .map(|(index, _)| format!("{file}:{}", index.saturating_add(1)))
        .collect();
    Error::NoGroupDeclaration {
        group: group.to_owned(),
        file: if locations.is_empty() {
            file.to_owned()
        } else {
            locations.join(", ")
        },
    }
}

pub(crate) fn stage_membership(
    workspace: &Workspace,
    relative: &str,
    original: Option<&str>,
) -> Result<Vec<String>> {
    let root = workspace.root();
    let declaration = relative.to_owned();
    let staged = std::slice::from_ref(&declaration);
    // A new Nix declaration must be tracked before evaluation can see it.
    workspace.git().stage(root, staged)?;
    let fresh = edit::fresh(workspace);
    let mut paths = Vec::new();
    if let Some(session) = &workspace.signed {
        let signed = match session.enrolling(&fresh, false).and_then(|signed| {
            session.sign_edit(workspace, &fresh, &mut paths)?;
            Ok(signed)
        }) {
            Ok(signed) => signed,
            Err(error) => {
                let path = workspace.absolute(relative)?;
                match original {
                    Some(text) => std::fs::write(path, text),
                    None => std::fs::remove_file(path),
                }
                .map_err(|cause| Error::FileUnwritable {
                    path: relative.to_owned(),
                    cause,
                })?;
                workspace.git().unstage(root, staged)?;
                return Err(error);
            }
        };
        signed.publish_enrollment(&fresh, &mut paths)?;
    }
    paths.extend([declaration, String::from(".sops.yaml")]);
    regenerate_policy(&fresh)?;
    Ok(paths)
}

/// Refuse a group or a subject the fleet does not declare.
///
/// Before the declaration is read and before the delegation is judged, because a
/// membership naming either is refused at the next evaluation: an edit that wrote
/// one would commit a tree that no longer resolves, and the operator's next build
/// would carry a refusal about a file this verb wrote.
fn refuse_undeclared(workspace: &Workspace, group: &str, subject: &str) -> Result<()> {
    let delegation = workspace.delegation()?;
    if delegation.group(group).is_none() {
        return Err(Error::UnknownGroup {
            group: group.to_owned(),
            declared: delegation.groups().map(str::to_owned).collect(),
        });
    }
    if !delegation.declares_subject(subject) {
        return Err(Error::UnknownSubject {
            subject: subject.to_owned(),
            declared: delegation.subjects.clone(),
        });
    }
    Ok(())
}

/// The recipient policy the edited declarations imply, in place of the committed
/// one.
pub(crate) fn regenerate_policy(workspace: &Workspace) -> Result<()> {
    let root = workspace.root();
    let staging = workspace.absolute(".sops.yaml.new")?;
    workspace
        .write_policy_to(&staging)
        .map_err(|_| Error::PolicyEvalAfterScaffold {
            root: root.display().to_string(),
        })?;
    let policy = workspace.absolute(".sops.yaml")?;
    std::fs::rename(&staging, &policy).map_err(|cause| Error::FileUnwritable {
        path: policy.display().to_string(),
        cause,
    })
}

/// What the edit did, and — for a removal — what it did not.
///
/// The disclosure is the one every narrowing in safix carries, and it names the
/// report that will carry the shrink rather than offering `fix` as the remedy:
/// `fix` aligns the ciphertext with the policy, which is right and is not
/// revocation.
fn report(act: Act, group: &str, subject: &str, relative: &str) -> String {
    match act {
        Act::Add => format!(
            "\nsafix: {subject} is a member of {group}.\n\
            \n\
            What was done:\n\
            \x20 - {relative}, added {subject} to members\n\
            \x20 - .sops.yaml regenerated from the declarations that edit implies\n\
            \x20 - both committed together\n\
            \n\
            Membership growth is a re-wrap. Every file the group's audience names is\n\
            still encrypted to the audience that was, until:\n\
            \n\
            \x20   safix fix\n\
            \n"
        ),
        Act::Remove => format!(
            "\nsafix: {subject} is no longer a member of {group}.\n\
            \n\
            What was done:\n\
            \x20 - {relative}, removed every occurrence of {subject} from members\n\
            \x20 - .sops.yaml regenerated from the declarations that edit implies\n\
            \x20 - both committed together\n\
            \n\
            What this does NOT do, and no edit can:\n\
            \x20 - it takes nothing back. {subject} has held the data key of every file\n\
            \x20   the group's audience names, so they have read every value in them,\n\
            \x20   and no re-wrap unreads it. Only minting a new value revokes.\n\
            \n\
            safix check reports the shrink as the revocation it is, with rotation named\n\
            as the remedy. safix fix aligns the ciphertext with the policy now declared,\n\
            which is worth doing and is explicitly not that remedy.\n\
            \n"
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_declaration_is_scaffolded_under_a_directory_of_safixs_own() {
        assert_eq!(declaration_path("oncall"), "safix/groups/oncall.nix");
    }

    #[test]
    fn a_removal_says_what_it_does_not_undo_and_names_the_report_that_carries_it() {
        let rendered = report(Act::Remove, "oncall", "bob", "safix/groups/oncall.nix");
        assert!(rendered.contains("no longer a member"));
        assert!(rendered.contains("takes nothing back"));
        assert!(rendered.contains("no re-wrap unreads it"));
        assert!(rendered.contains("safix check reports the shrink as the revocation it is"));
    }

    #[test]
    fn an_addition_names_the_re_wrap_and_carries_no_revocation_prose() {
        let rendered = report(Act::Add, "oncall", "bob", "safix/groups/oncall.nix");
        assert!(rendered.contains("Membership growth is a re-wrap"));
        assert!(rendered.contains("safix fix"));
        assert!(!rendered.contains("revoke"));
    }
}
