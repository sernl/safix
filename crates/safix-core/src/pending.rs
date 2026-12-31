//! A machine declared before its identity exists.
//!
//! `flake.safix.machines.<name>.pending` lets a host that mints its own
//! identity at its first boot be granted secrets, evaluated and deployed before
//! anyone can know its recipient. Nothing stands in for what is missing: no
//! ciphertext, recipient or text exists for the machine anywhere, its installer
//! refuses before it touches the store, and a value written meanwhile is
//! encrypted to the rest of its audience, with a line saying so.

use std::path::Path;

use crate::error::{Error, Result};
use crate::install::Manifest;
use crate::progress::{Progress, log, note};
use crate::workspace::Workspace;

/// Print the recipients a pending host decrypts with, and return the refusal
/// its installation ends in.
///
/// The recipients are lines of their own rather than part of the refusal: the
/// refusal is wrapped to a terminal's width, and a hybrid recipient broken
/// across lines cannot be copied.
pub(crate) fn refuse(
    manifest: &Manifest,
    machine: &str,
    converter: &Path,
    progress: &dyn Progress,
) -> Error {
    let recipients = host_recipients(manifest, converter, progress);
    if !recipients.is_empty() {
        let which = if recipients.len() == 1 {
            "this host's recipient"
        } else {
            "this host decrypts with each of these; one of them is"
        };
        log(
            progress,
            &format!("safix: {which} to declare as flake.safix.machines.{machine}.recipient:"),
        );
        for recipient in &recipients {
            log(progress, recipient);
        }
    }
    Error::MachinePending {
        machine: machine.to_owned(),
        printed: !recipients.is_empty(),
    }
}

/// The public half of every identity the manifest names and this host holds.
///
/// Derived from the private half, so that what is printed is what the host
/// decrypts with; an identity that yields none is one line and a skip, because
/// the run is refused either way.
pub(crate) fn host_recipients(
    manifest: &Manifest,
    converter: &Path,
    progress: &dyn Progress,
) -> Vec<String> {
    let mut found = Vec::new();
    let mut add = |source: &str, derived: Result<Vec<String>>| match derived {
        Ok(recipients) => {
            for recipient in recipients {
                if !found.contains(&recipient) {
                    found.push(recipient);
                }
            }
        }
        Err(refusal) => log(
            progress,
            &format!("safix: no recipient could be read from {source}: {refusal}"),
        ),
    };
    if let Some(named) = &manifest.age_key_file {
        add(named, age_key_recipients(Path::new(named)));
    }
    for named in &manifest.age_ssh_key_paths {
        let key = Path::new(named);
        if key.exists() {
            add(named, ssh_key_recipients(converter, key));
        } else {
            log(progress, &format!("safix: {named} is not there yet"));
        }
    }
    if let Some(command) = &manifest.age_ssh_key_command {
        add(
            command.first().map_or("", String::as_str),
            crate::install::convert_commanded_ssh_key(converter, command)
                .and_then(|identity| crate::identity::age_recipients_of(&identity)),
        );
    }
    found
}

pub(crate) fn age_key_recipients(path: &Path) -> Result<Vec<String>> {
    let unreadable = |cause| Error::IdentityKeyFileUnreadable {
        path: path.display().to_string(),
        cause,
    };
    let mut file = std::fs::File::open(path).map_err(unreadable)?;
    crate::identity::age_recipients_of(&crate::secret::Secret::read_from(&mut file)?)
}

/// Only an installed converter can add an age recipient to the native SSH line.
fn ssh_key_recipients(converter: &Path, key: &Path) -> Result<Vec<String>> {
    let unreadable = |path: &Path, cause| Error::FileUnreadable {
        path: path.display().to_string(),
        cause,
    };
    let private = std::fs::read(key)
        .map(zeroize::Zeroizing::new)
        .map_err(|cause| unreadable(key, cause))?;
    if crate::openssh_key::is_rsa_private_key(&private) || !crate::install::available(converter) {
        let mut public = key.as_os_str().to_owned();
        public.push(".pub");
        let public = Path::new(&public);
        let text = std::fs::read_to_string(public).map_err(|cause| unreadable(public, cause))?;
        return match crate::openssh_key::public_line(&text) {
            Some(
                crate::openssh_key::PublicKey::Ed25519(_)
                | crate::openssh_key::PublicKey::Rsa { .. },
            ) => Ok(vec![
                text.split_whitespace()
                    .take(2)
                    .collect::<Vec<_>>()
                    .join(" "),
            ]),
            _ => Err(Error::InstallSshKeyUnconvertible {
                path: public.display().to_string(),
                reason: "expected an ssh-ed25519 or ssh-rsa public key".into(),
            }),
        };
    }
    crate::identity::age_recipients_of(&crate::install::convert_ssh_key(converter, key)?)
}

/// Say which machines these files are for and are not yet encrypted to.
pub(crate) fn disclose(
    workspace: &Workspace,
    progress: &dyn Progress,
    files: &[String],
) -> Result<()> {
    let audiences = workspace.audiences()?;
    let mut machines: Vec<&str> = files
        .iter()
        .filter_map(|file| audiences.for_file(file))
        .flat_map(|audience| audience.pending.iter().map(String::as_str))
        .collect();
    machines.sort_unstable();
    machines.dedup();
    for machine in machines {
        let declaration = if workspace.resolved_without_nix() {
            format!("recipient in [machines.{machine}]")
        } else {
            format!("flake.safix.machines.{machine}.recipient")
        };
        note(
            progress,
            &format!(
                "{machine} is pending, so it cannot read this yet; `safix fix` admits it once \
                 {declaration} is declared and pending is removed."
            ),
        );
    }
    Ok(())
}
