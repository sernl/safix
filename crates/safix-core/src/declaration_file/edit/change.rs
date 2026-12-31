//! Judge the entire parsed declaration independently of the text splice.

use crate::declaration_file::{DEFAULT_PROFILE, DeclarationFile, names, parse};
use crate::group::Act;
use crate::workspace::Workspace;
use crate::{Error, Result};

#[derive(Clone, Copy)]
pub(crate) enum Change<'a> {
    User(&'a str, &'a str),
    Recovery(&'a str, &'a str, &'a str),
    Custody(&'a str, &'a str),
    Membership(Act, &'a str, &'a str),
    Rotation(&'a str, Option<&'a str>),
}

fn mismatch(file: &str) -> Error {
    Error::DeclarationInvalid {
        file: file.to_owned(),
        table: "the declaration to edit".to_owned(),
        rule: "the result does not match the requested change; edit it by hand".to_owned(),
    }
}

fn update(members: &mut Vec<String>, act: Act, subject: &str) {
    match act {
        Act::Add => {
            if !members.iter().any(|name| name == subject) {
                members.push(subject.to_owned());
            }
        }
        Act::Remove => members.retain(|name| name != subject),
    }
}

impl Change<'_> {
    fn apply(self, file: &mut DeclarationFile) -> Option<()> {
        match self {
            Self::User(name, recipient) => {
                let user = parse::User {
                    recipient: Some(recipient.to_owned()),
                    ..parse::User::default()
                };
                if file.users.insert(name.to_owned(), user).is_some() {
                    return None;
                }
            }
            Self::Recovery(user, anchor, key) => {
                let record = parse::Recovery {
                    key: key.to_owned(),
                    note: None,
                };
                let keys = &mut file.users.get_mut(user)?.recovery;
                if keys.insert(anchor.to_owned(), record).is_some() {
                    return None;
                }
            }
            Self::Custody(user, name) => {
                let (entry, derived_variable) = names::of_key(name)?;
                let record = parse::Declaration {
                    key: name.to_owned(),
                    derived_variable,
                    held_by: Some(user.to_owned()),
                    ..parse::Declaration::default()
                };
                let profile = file.profiles.entry(DEFAULT_PROFILE.to_owned()).or_default();
                if profile.declarations.insert(entry, record).is_some() {
                    return None;
                }
            }
            Self::Membership(act, group, subject) => {
                update(&mut file.fleet.groups.get_mut(group)?.members, act, subject);
            }
            Self::Rotation(placement, policy) => {
                let (name, profile) = placement
                    .split_once(names::PROFILE_SEPARATOR)
                    .unwrap_or((placement, DEFAULT_PROFILE));
                let entries = &mut file.profiles.get_mut(profile)?.declarations;
                entries.get_mut(name)?.rotation = policy.map(str::to_owned);
            }
        }
        Some(())
    }

    pub(super) fn check(self, before: &mut DeclarationFile, text: &str) -> Result<()> {
        let after = parse::parse_named(text, &before.file)?;
        if self.apply(before).is_none() || *before != after {
            return Err(mismatch(&before.file));
        }
        Ok(())
    }

    pub(super) fn check_groups(self, workspace: &Workspace, file: &str) -> Result<()> {
        let Self::Membership(act, group, subject) = self else {
            return Ok(());
        };
        // The verb has already read the original delegation to authorize the edit.
        let before = &workspace.delegation()?.groups;
        let fresh = super::fresh(workspace);
        let after = &fresh.delegation()?.groups;
        let mut expected = before
            .get(group)
            .ok_or_else(|| mismatch(file))?
            .members
            .clone();
        update(&mut expected, act, subject);
        if before.len() != after.len()
            || before.iter().any(|(name, old)| {
                let members = if name == group {
                    &expected
                } else {
                    &old.members
                };
                after.get(name).is_none_or(|new| new.members != *members)
            })
        {
            return Err(mismatch(file));
        }
        Ok(())
    }
}
