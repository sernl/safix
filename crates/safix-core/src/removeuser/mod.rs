//! Review the old graph, compute the new graph in isolation, publish one change.

mod documents;
mod native;
mod stage;

use std::path::PathBuf;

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

pub(crate) fn write(path: PathBuf, bytes: &[u8]) -> Result<()> {
    let parent = path.parent().ok_or_else(|| refuse("Invalid path."))?;
    std::fs::create_dir_all(parent)
        .and_then(|()| std::fs::write(&path, bytes))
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

/// Recover an interrupted publication before taking the signed snapshot.
///
/// # Errors
/// Refuses concurrent edits or an unverifiable project.
pub fn open(nix: crate::nix::Nix, options: crate::signing::Options) -> Result<Workspace> {
    let ws = Workspace::discover_roots(nix.clone())?;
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
    request.review(ws, progress)?;
    let stage = stage::Stage::new(ws)?;
    let next = &stage.workspace;
    if !crate::declaration_file::edit::remove_person(ws, next, request, progress)? {
        native::edit(ws, next, request, progress)?;
    }
    if next.placements()?.declares(request.name) {
        return Err(refuse(
            "The declaration still names this person. Edit the computed references by hand.",
        ));
    }
    if let Some(signing) = next.signing_declaration()?
        && signing.signers.values().all(|s| s.directories.is_some())
    {
        return Err(refuse("Keep at least one unrestricted signer."));
    }
    let plan = documents::Plan::review(ws, next, request, progress)?;
    let reminder = "Revoke access to Git hosting, servers and other services separately. Replace copied values with safix rotate --exposed and the commands it lists.\n";
    if request.preview {
        progress.write(reminder);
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
    progress.write(reminder);
    Ok(())
}
