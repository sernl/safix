//! The one child `safix run` starts, and the environment it starts with.
//!
//! The child inherits the operator's environment with the delivered variables
//! set over it. Removed from it are the variables of entries the person holds
//! that the selection left out, the variables of selected optional entries that
//! hold nothing, and, unless the operator asks otherwise, the variables naming
//! the identity safix decrypted with: a child handed some entries should not be
//! handed the key that opens every other one by an inherited pointer.
//!
//! [`Child`] wraps the process builder and implements no rendering trait,
//! because the builder's own `Debug` prints its environment. It is constructed
//! only here, and [`crate::Secret`] places a value in its environment and in no
//! other process builder's.
//!
//! The standard library copies an environment value into its own map when it
//! is set and into the array it hands `execve`, and frees both without zeroing.
//! That is accepted rather than worked around: the child's own environment,
//! readable through `/proc/<pid>/environ` by the same user for the child's
//! lifetime, holds the same bytes, so zeroing safix's copies would not change
//! who can read them. The builder is dropped as soon as the child is spawned.

use std::ffi::{OsStr, OsString};
use std::process::{Command, ExitStatus, Stdio};

use crate::error::{Error, Result};
use crate::probe::{DebugFallback as _, DisplayFallback as _, Implements, SerializeFallback as _};

use super::{Delivery, Value};

/// The variables naming the identity safix decrypts with, removed from the
/// child's environment unless the operator passes `--inherit-identity`.
pub const IDENTITY_VARIABLES: &[&str] = &[
    "SOPS_AGE_KEY",
    "SOPS_AGE_KEY_CMD",
    "SOPS_AGE_KEY_FILE",
    "SOPS_AGE_SSH_PRIVATE_KEY_FILE",
    "SAFIX_AGE_KEY_FILE",
    "SAFIX_AGE_SSH_KEY_PATHS",
    "SAFIX_GNUPGHOME",
    "SOPS_AGE_SSH_PRIVATE_KEY_CMD",
];

/// The process a delivery starts, before it is started.
pub struct Child {
    command: Command,
    program: OsString,
}

// Drill: adding `#[derive(Debug)]` to `Child` fails the build on this probe.
const _: () = assert!(
    !Implements::<Child>::DEBUG,
    "Child must not implement Debug: the process builder's Debug prints the environment"
);
const _: () = assert!(
    !Implements::<Child>::DISPLAY,
    "Child must not implement Display"
);
const _: () = assert!(
    !Implements::<Child>::SERIALIZE,
    "Child must not implement serde::Serialize"
);

impl Child {
    /// The operator's `program` and `arguments`, with `delivery` in its
    /// environment and every standard descriptor inherited.
    #[must_use]
    pub fn new(
        program: &OsStr,
        arguments: &[OsString],
        delivery: &Delivery,
        inherit_identity: bool,
    ) -> Self {
        let mut command = Command::new(program);
        command
            .args(arguments)
            .stdin(Stdio::inherit())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit());
        for variable in &delivery.withheld {
            command.env_remove(variable);
        }
        if !inherit_identity {
            for variable in IDENTITY_VARIABLES {
                command.env_remove(variable);
            }
        }
        let mut child = Self {
            command,
            program: program.to_owned(),
        };
        for one in &delivery.delivered {
            match &one.value {
                Value::Inline(value) => value.set_in(&mut child, &one.variable),
                Value::File(path) => child.set_environment(&one.variable, path.as_os_str()),
            }
        }
        child
    }

    /// Pipe the child's standard output and standard error, for
    /// [`super::redact::wait`] to carry through masking. Standard input stays
    /// inherited.
    pub fn pipe_output(&mut self) {
        self.command.stdout(Stdio::piped()).stderr(Stdio::piped());
    }

    /// Set one variable in the child's environment.
    pub(crate) fn set_environment(&mut self, variable: &str, value: &OsStr) {
        self.command.env(variable, value);
    }

    /// Start the child, consuming the builder.
    ///
    /// # Errors
    ///
    /// [`Error::CommandUnavailable`] with status 127 when the program is not
    /// found and 126 when it cannot be executed.
    pub fn spawn(self) -> Result<std::process::Child> {
        let Self {
            mut command,
            program,
        } = self;
        command.spawn().map_err(|cause| {
            let (reason, status) = if cause.kind() == std::io::ErrorKind::NotFound {
                ("not found".to_owned(), 127)
            } else if cause.kind() == std::io::ErrorKind::PermissionDenied {
                ("not executable".to_owned(), 126)
            } else {
                (cause.to_string(), 126)
            };
            Error::CommandUnavailable {
                command: program.to_string_lossy().into_owned(),
                reason,
                status,
            }
        })
    }
}

/// The status a run exits with for its child's: the child's code, or
/// `128 + n` for a child ended by signal `n`.
#[must_use]
pub fn exit_status(status: ExitStatus) -> i32 {
    use std::os::unix::process::ExitStatusExt as _;
    status
        .code()
        .or_else(|| status.signal().map(|signal| signal.saturating_add(128)))
        .unwrap_or(1)
}

#[cfg(test)]
mod tests {
    use std::os::unix::process::ExitStatusExt as _;

    use super::*;

    #[test]
    fn a_signal_death_is_reported_as_the_shell_reports_it() {
        assert_eq!(exit_status(ExitStatus::from_raw(9)), 137);
        assert_eq!(exit_status(ExitStatus::from_raw(3 << 8)), 3);
    }
}
