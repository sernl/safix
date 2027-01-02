//! Review the old graph, compute the new graph in isolation, publish one change.

mod documents;
mod native;
mod preflight;
mod projection;
mod stage;

use std::path::Path;

use crate::{Error, Progress, Result, Workspace, delegation, exposure, service_rotation};

/// Choices made when removing a reader.
#[derive(Default)]
pub struct Request<'a> {
    /// The departing person.
    pub name: &'a str,
    /// Who takes over entries and ownership.
    pub successor: Option<&'a str>,
    /// Delete rather than transfer the person's own entries.
    pub discard: bool,
    /// Print the review without publishing.
    pub preview: bool,
    /// Skip the ordinary prompt, not the signing review.
    pub assume_yes: bool,
}

pub(crate) fn refuse(reason: impl Into<String>) -> Error {
    Error::RemovalRefused {
        reason: reason.into(),
    }
}

pub(crate) fn write(path: &Path, bytes: &[u8]) -> Result<()> {
    let parent = path.parent().ok_or_else(|| refuse("Invalid path."))?;
    std::fs::create_dir_all(parent)
        .and_then(|()| std::fs::write(path, bytes))
        .map_err(|cause| Error::FileUnwritable {
            path: path.display().to_string(),
            cause,
        })
}

impl<'a> Request<'a> {
    pub(crate) fn owner(&self) -> Result<&'a str> {
        self.successor.ok_or_else(|| refuse("Specify --successor for ownership or held entries, or --discard-entries to discard held entries."))
    }

    fn review(&self, ws: &Workspace, progress: &dyn Progress) -> Result<()> {
        ws.require_user(self.name)?;
        if self.name == crate::login_name()
            || self.name == ws.git().author_identity(ws.root())?.name
        {
            return Err(refuse("Another person must remove you."));
        }
        if let Some(session) = &ws.signed {
            session.roster_author(ws)?;
            if self.name == session.author(ws)?.name() {
                return Err(refuse("Another signer must remove you."));
            }
            session.check_rules(ws)?;
        }
        delegation::over_person(ws, self.name)?.announce(progress);
        if let Some(next) = self.successor {
            ws.require_user(next)?;
            if next == self.name
                || self.discard
                || ws.recipients()?.0.get(next).is_none_or(Vec::is_empty)
            {
                return Err(refuse(
                    "Choose another person with a decryption key as successor.",
                ));
            }
            delegation::over_person(ws, next)?.announce(progress);
        }
        progress.write(&format!("Remove {}.\n", self.name));
        for (org, managers) in &ws.delegation()?.managers {
            if managers.iter().any(|m| m == self.name) {
                progress.write(&format!("  manager of {org}\n"));
            }
        }
        Ok(())
    }
}

fn reminder(ws: &Workspace, name: &str) -> Result<String> {
    use crate::signing::{MachineScope, MachineTarget, plans};
    use std::fmt::Write as _;
    let mut text = String::from(
        "Revoke access to Git hosting, servers and other services separately. Replace copied values with safix rotate --exposed and the commands it lists.\n",
    );
    for (machine, subject) in &ws.subjects()?.machines {
        let target = MachineTarget {
            scope: MachineScope::User,
            machine: machine.clone(),
            subject: name.to_owned(),
        };
        if subject.owner.as_deref() == Some(name) || ws.absolute(&plans::path(&target)?)?.exists() {
            let _ = writeln!(
                text,
                "Review access to {machine}: root can read its installed values."
            );
        }
    }
    for key in ws.governed_files()?.recovery_keys.keys() {
        let _ = writeln!(text, "Check who holds shared recovery key {key}.");
    }
    for (store, declared) in ws.stores()? {
        if !declared.mappings.is_empty() {
            let _ = writeln!(text, "Review copies in {store}.");
        }
    }
    for (store, mapped) in [
        ("KeePassXC", !ws.keepassxc()?.mappings.is_empty()),
        ("pass", !ws.pass()?.mappings.is_empty()),
        ("Bitwarden", !ws.bitwarden()?.mappings.is_empty()),
        ("1Password", !ws.onepassword()?.mappings.is_empty()),
        ("Clan", !ws.bridge()?.mappings.is_empty()),
    ] {
        if mapped {
            let _ = writeln!(text, "Review copies in {store}.");
        }
    }
    Ok(text)
}

// Classify the evaluated references even when a Nix expression hid them from the editor.
fn remaining(ws: &Workspace, name: &str) -> Result<Vec<String>> {
    use crate::model::{Delegation, GroupSubject, MachineSubject, ServiceSubject, Subjects};
    let Subjects {
        machines,
        services,
        groups,
    } = ws.subjects()?;
    let Delegation {
        managers,
        managed_by,
        groups: _,
        subjects: _,
    } = ws.delegation()?;
    let mut places = Vec::new();
    if ws.placements()?.declares(name) || managed_by.contains_key(name) {
        places.push(format!("users.{name}"));
    }
    for (
        id,
        MachineSubject {
            owner,
            tags: _,
            deploy_to: _,
            pending: _,
        },
    ) in machines
    {
        if owner.as_deref() == Some(name) {
            places.push(format!("machines.{id}.owner"));
        }
    }
    for (
        id,
        ServiceSubject {
            owner,
            machines: _,
            user: _,
            group: _,
        },
    ) in services
    {
        if owner.as_deref() == Some(name) {
            places.push(format!("services.{id}.owner"));
        }
    }
    for (id, GroupSubject { members }) in groups {
        if members.iter().any(|m| m == name) {
            places.push(format!("groups.{id}.members"));
        }
    }
    for (id, people) in managers {
        if people.iter().any(|m| m == name) {
            places.push(format!("organizations.{id}.managers"));
        }
    }
    if let Some(signing) = ws.signing_declaration()? {
        if signing.signers.contains_key(name) {
            places.push(format!("signing.signers.{name}"));
        }
        if signing.signers.values().all(|s| s.directories.is_some()) {
            return Err(refuse("Keep at least one unrestricted signer."));
        }
    }
    Ok(places)
}

/// Recover an interrupted publication before taking the signed snapshot.
///
/// # Errors
/// Refuses concurrent edits or an unverifiable project.
pub fn open(nix: crate::nix::Nix, options: crate::signing::Options) -> Result<Workspace> {
    preflight::project(&nix)?;
    let ws = Workspace::discover_roots(nix.clone())?;
    preflight::documents(&ws)?;
    let guard = service_rotation::acquire(&ws)?;
    let mut fresh = Workspace::discover_for(nix, options)?;
    if fresh.vault_root() != ws.vault_root() {
        return Err(refuse("Vault location changed during recovery."));
    }
    fresh.rotation_guard = Some(guard);
    Ok(fresh)
}

/// Remove one reader from the project and record the values to replace.
///
/// # Errors
/// Refuses ambiguous declarations, unsafe transfers and failed publication.
pub fn run(
    ws: &Workspace,
    progress: &dyn Progress,
    confirm: &mut dyn crate::adduser::Confirm,
    request: &Request<'_>,
) -> Result<()> {
    let guard = ws
        .rotation_guard
        .as_ref()
        .ok_or_else(|| refuse("Open a removal session first."))?;
    projection::snapshot(ws)?;
    request.review(ws, progress)?;
    let lockout = preflight::lockout(ws, request.name, progress)?;
    if lockout && !request.preview && !confirm.scaffold("  risk locking yourself out? [y/N] ")? {
        return Err(refuse("Ask another person to remove this identity."));
    }
    let stage = stage::Stage::new(ws)?;
    let next = &stage.workspace;
    if !crate::declaration_file::edit::remove_person(ws, next, request, progress)? {
        native::edit(ws, next, request, progress)?;
    }
    projection::snapshot(next)?;
    let references = remaining(next, request.name)?;
    if !references.is_empty() {
        return Err(refuse(format!(
            "Edit computed references by hand: {}",
            references.join(", ")
        )));
    }
    projection::validate(ws, next, request)?;
    let plan = documents::Plan::review(ws, next, request, progress)?;
    let reminder = reminder(ws, request.name)?;
    if request.preview {
        progress.write(&reminder);
        return Ok(());
    }
    if !request.assume_yes && !confirm.scaffold("  remove this person? [y/N] ")? {
        return Err(Error::ScaffoldDeclined);
    }
    let mut exposures = exposure::Record::load(ws)?;
    if plan.apply(ws, next, &mut exposures)? {
        exposures.save(next)?;
    }
    next.write_policy_to(&next.absolute(".sops.yaml")?)?;
    if let Some(session) = &ws.signed {
        session.sign_removal(ws, next)?;
    }
    stage.publish(ws, guard, progress)?;
    progress.write(&reminder);
    Ok(())
}
