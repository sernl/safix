//! The claim file secretspec discovers the endpoint through.
//!
//! secretspec launches an external provider with a fixed base environment
//! plus the variables its claim lists. The list here is what a read needs and
//! nothing more: where the identities are, which declarations and profile,
//! the reason, and the agent-detection variables, so detection inside the
//! endpoint sees what `safix get` would. No variable that redirects safix to
//! another tool (`SAFIX_SOPS`, `SAFIX_AGE`, `SAFIX_NIX` and the like) is
//! listed, so a manifest's caller cannot swap the cryptography.

use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use serde_json::{Value, json};

use super::SCHEME;
use crate::{Error, Result};

/// The variables the claim asks secretspec to pass besides its base set.
#[must_use]
pub fn environment() -> Vec<&'static str> {
    let mut names = vec![
        "SOPS_AGE_KEY_FILE",
        "SAFIX_AGE_KEY_FILE",
        "SAFIX_AGE_SSH_KEY_PATHS",
        "GNUPGHOME",
        "SAFIX_GNUPGHOME",
        "SOPS_AGE_SSH_PRIVATE_KEY_FILE",
        "SAFIX_IDENTITY_ORDER",
        "SAFIX_ENTRY",
        "SAFIX_PROFILE",
        "SAFIX_REASON",
    ];
    names.extend_from_slice(&crate::access::VARIABLES);
    names
}

/// The claim naming `executable`, as the JSON document secretspec reads.
#[must_use]
pub fn document(executable: &Path) -> Value {
    json!({
        "executable": executable.to_string_lossy(),
        "environment": environment(),
    })
}

/// The user claim directory secretspec reads on this platform.
#[must_use]
pub fn directory() -> Option<PathBuf> {
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .filter(|home| home.is_absolute());
    if cfg!(target_os = "macos") {
        return home.map(|home| {
            home.join("Library")
                .join("Application Support")
                .join("SecretSpec")
                .join("providers.d")
        });
    }
    std::env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
        .or_else(|| home.map(|home| home.join(".config")))
        .map(|root| root.join("secretspec").join("providers.d"))
}

/// What [`register_in`] did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Registered {
    /// The claim was written at this path.
    Written(PathBuf),
    /// An identical claim was already at this path.
    Unchanged(PathBuf),
}

/// Write the claim for `executable` into `directory`, as a regular file of
/// mode `0644`.
///
/// # Errors
///
/// [`Error::ProviderClaimConflict`] when a different claim for the scheme is
/// there, and [`Error::DocumentOperation`] when it cannot be written.
pub fn register_in(directory: &Path, executable: &Path) -> Result<Registered> {
    let path = directory.join(format!("{SCHEME}.secretspec.json"));
    let wanted = document(executable);
    let failed = |cause: std::io::Error| Error::DocumentOperation {
        operation: "register",
        path: path.display().to_string(),
        cause: cause.to_string(),
    };
    match std::fs::read(&path) {
        Ok(bytes) => {
            let existing: Option<Value> = serde_json::from_slice(&bytes).ok();
            return if existing.as_ref() == Some(&wanted) {
                Ok(Registered::Unchanged(path))
            } else {
                Err(Error::ProviderClaimConflict {
                    path: path.display().to_string(),
                })
            };
        }
        Err(cause) if cause.kind() == std::io::ErrorKind::NotFound => {}
        Err(cause) => return Err(failed(cause)),
    }
    std::fs::create_dir_all(directory).map_err(failed)?;
    let mut text =
        serde_json::to_string_pretty(&wanted).map_err(|cause| Error::DocumentOperation {
            operation: "register",
            path: path.display().to_string(),
            cause: cause.to_string(),
        })?;
    text.push('\n');
    let staged = directory.join(format!(".{SCHEME}.secretspec.json.{}", std::process::id()));
    let written = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o644)
        .open(&staged)
        .and_then(|mut file| {
            file.write_all(text.as_bytes())?;
            file.set_permissions(std::fs::Permissions::from_mode(0o644))?;
            file.sync_all()
        })
        .and_then(|()| std::fs::rename(&staged, &path));
    if let Err(cause) = written {
        let _ = std::fs::remove_file(&staged);
        return Err(failed(cause));
    }
    Ok(Registered::Written(path))
}

#[cfg(test)]
mod tests {
    use super::*;

    // Drill: adding `SAFIX_SOPS` to `environment()` turns this red.
    #[test]
    fn the_claim_names_no_tool_override() {
        let names = environment();
        for refused in [
            "SAFIX_SOPS",
            "SAFIX_AGE",
            "SAFIX_GPG",
            "SAFIX_NIX",
            "SAFIX_GIT",
            "SOPS_GPG_EXEC",
        ] {
            assert!(!names.contains(&refused), "{refused} is listed");
        }
        assert!(names.iter().all(|name| !name.contains('*')));
        assert!(names.contains(&"SAFIX_REASON"));
        assert!(names.contains(&"CLAUDECODE"));
    }
}
