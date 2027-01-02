//! Only tracked, committed files enter the private preview tree.

use std::path::Path;

use crate::merge::{Files, Repo};
use crate::service_rotation::fail as refuse;
use crate::{DeclarationSource, Progress, Result, Workspace, service_rotation, signing};

pub(crate) struct Stage {
    pub workspace: Workspace,
    _directory: signing::Directory,
}

fn path(path: &Path) -> Result<&str> {
    path.to_str()
        .ok_or_else(|| refuse("Use a UTF-8 repository path."))
}

fn clean(repo: &Repo<'_>) -> Result<()> {
    if !repo
        .run(&["status", "--porcelain", "--untracked-files=no"])?
        .is_empty()
        || repo.git.operation_in_progress(repo.root)?.is_some()
    {
        return Err(refuse(
            "Finish pending Git work and commit tracked changes before editing declarations.",
        ));
    }
    Ok(())
}

fn snapshot(repo: &Repo<'_>, target: &Path) -> Result<()> {
    clean(repo)?;
    repo.run(&[
        "clone",
        "--quiet",
        "--shared",
        "--no-hardlinks",
        "--",
        ".",
        path(target)?,
    ])?;
    Ok(())
}

fn files(repo: &Repo<'_>, live: &Repo<'_>, skip: Option<&str>) -> Result<Files> {
    clean(live)?;
    if repo.git.head_oid(repo.root)? != live.git.head_oid(live.root)? {
        return Err(refuse("The repository changed during review. Start again."));
    }
    let mut changed = Files::new();
    // An ignored output must make Git refuse the whole commit, not disappear
    // from the proposal. Only the temporary vault policy is never published.
    let names = repo.text(&[
        "ls-files",
        "-z",
        "--modified",
        "--others",
        &format!("--exclude=/{}", crate::workspace::VAULT_RULES_FILE),
    ])?;
    for name in names.split_terminator('\0') {
        if Some(name.trim_end_matches('/')) == skip {
            continue;
        }
        let path = crate::workspace::beneath(repo.root, name, false)?;
        let value = match std::fs::read(path) {
            Ok(bytes) => Some(bytes),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(_) => return Err(refuse("Cannot read a proposed change.")),
        };
        changed.insert(name.to_owned(), value);
    }
    Ok(changed)
}

impl Stage {
    pub fn new(ws: &Workspace) -> Result<Self> {
        let directory = signing::Directory::new()?;
        let root = directory.0.join("project");
        snapshot(
            &Repo {
                git: ws.git(),
                root: ws.root(),
            },
            &root,
        )?;
        let vault = if ws.root() == ws.vault_root() {
            root.clone()
        } else {
            let vault = ws
                .portable_vault()
                .map_or_else(|| directory.0.join("vault"), |p| root.join(p));
            snapshot(&Repo::vault(ws), &vault)?;
            vault
        };
        let mapped = |p: &Path| {
            p.strip_prefix(ws.root())
                .map(|p| root.join(p))
                .map_err(|_| refuse("Edit declarations outside this repository by hand."))
        };
        let mut nix = ws.nix().clone();
        let source = match ws.declaration_source() {
            DeclarationSource::DeclarationFile { path } => DeclarationSource::DeclarationFile {
                path: mapped(path)?,
            },
            DeclarationSource::Flake { .. } => DeclarationSource::Flake { root: root.clone() },
            DeclarationSource::NixEntry { path } => {
                let path = mapped(path)?;
                nix = nix.with_entry(path.clone());
                DeclarationSource::NixEntry { path }
            }
        };
        let mut workspace = Workspace::at(root, vault, ws.git().clone(), nix, ws.sops().clone())
            .with_source(source)
            .with_profile(ws.profile_selected().then(|| ws.profile().to_owned()));
        workspace.staged = true;
        Ok(Self {
            workspace,
            _directory: directory,
        })
    }

    pub fn publish(
        &self,
        ws: &Workspace,
        guard: &service_rotation::Guard,
        progress: &dyn Progress,
        action: service_rotation::Edit,
    ) -> Result<()> {
        let next = &self.workspace;
        let vault = files(&Repo::vault(next), &Repo::vault(ws), None)?;
        let outer = if ws.root() == ws.vault_root() {
            Files::new()
        } else {
            files(
                &Repo {
                    git: next.git(),
                    root: next.root(),
                },
                &Repo {
                    git: ws.git(),
                    root: ws.root(),
                },
                ws.portable_vault(),
            )?
        };
        guard.publish_edit(ws, progress, &vault, &outer, action)?;
        if ws.root() != ws.vault_root() && !ws.resolved_without_nix() {
            progress.write(&ws.disclose_lock_bump());
        }
        Ok(())
    }
}
