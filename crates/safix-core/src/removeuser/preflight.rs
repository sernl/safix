//! Check the selected tools without executing a plugin or unlocking a device.
use std::path::Path;

use crate::ciphertext::{Format, Identities, executable};
use crate::{DeclarationSource, Error, Progress, Result, Workspace};

fn tool(program: &Path, packages: &str) -> Result<()> {
    crate::declaration_file::edit::require_program(program).map_err(|_| Error::CommandUnavailable {
        command: program.display().to_string(),
        reason: format!("not executable; install {packages}"),
        status: 127,
    })
}

pub(super) fn project(nix: &crate::nix::Nix) -> Result<()> {
    tool(
        Path::new(&executable("SAFIX_GIT", "git")),
        "git (Debian, Alpine, Homebrew) or git-core (Fedora)",
    )?;
    if !matches!(Workspace::origin(nix)?.1, DeclarationSource::DeclarationFile { .. }) {
        tool(nix.program(), "Nix with flakes for this Nix project")?;
    }
    Ok(())
}

pub(super) fn documents(ws: &Workspace) -> Result<()> {
    if ws.signing_declaration()?.is_some() {
        tool(
            Path::new(crate::signing::SSH_KEYGEN),
            "openssh-client (Debian), openssh-clients (Fedora), openssh-keygen (Alpine) or openssh (Homebrew)",
        )?;
    }
    let mut raw = false;
    let mut sops = false;
    for file in &ws.governed_files()?.managed {
        if ws.vault_exists(file)? {
            if Format::from_path(Path::new(file))? == Format::Age {
                raw = true;
            } else {
                sops = true;
            }
        }
    }
    let age = "age (Debian, Fedora, Alpine, Homebrew)";
    if raw {
        tool(Path::new(&executable("SAFIX_AGE", "age")), age)?;
    }
    if Identities::from_environment()?.age_key_file.is_some() {
        tool(&crate::keygen::keygen_binary(), age)?;
    }
    if sops {
        tool(
            Path::new(&executable("SAFIX_SOPS", "sops")),
            "sops (Alpine community, Homebrew) or the verified upstream SOPS release (Debian, Fedora)",
        )?;
    }
    Ok(())
}

pub(super) fn lockout(ws: &Workspace, name: &str, progress: &dyn Progress) -> Result<bool> {
    let Some(keys) = ws.recipients()?.0.get(name).filter(|keys| !keys.is_empty()) else {
        return Ok(false);
    };
    let identities = Identities::from_environment()?;
    let public = identities.age_key_file.as_deref().map(crate::pending::age_key_recipients);
    let matches = public.as_ref().is_some_and(|result| {
        result.as_ref().is_ok_and(|ours| ours.iter().any(|key| keys.contains(key)))
    });
    if matches {
        progress.write("This session has a decryption identity belonging to the person you are removing.\n");
    } else if !matches!(public, Some(Ok(_)))
        || keys.iter().any(|key| !key.starts_with("age1"))
        || ["SOPS_AGE_KEY_CMD", "SOPS_AGE_KEY"].iter().any(|var| std::env::var_os(var).is_some())
    {
        progress.write("Cannot rule out removing your decryption identity without unlocking a key or querying an external identity source.\n");
    } else {
        return Ok(false);
    }
    Ok(true)
}
