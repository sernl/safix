//! The pinned tools the typed generators drive, and how they are run.
//!
//! Each is resolved as safix already resolves it — the environment variable
//! naming it, else its name on `PATH`, which in the packaged command is the
//! wrapper's pinned copy — and run outside the envelope with an argument vector
//! safix owns. No argument is a value: private material travels a pipe or sits
//! in a file inside the staging root. Standard error is inherited, so a tool's
//! own diagnostic reaches the operator above the refusal that names it.

use std::ffi::OsStr;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use zeroize::Zeroizing;

use crate::error::{Error, Result};

/// One tool, by the name a refusal gives it and the variable that replaces it.
#[derive(Debug, Clone)]
pub(crate) struct Tool {
    name: &'static str,
    variable: &'static str,
    program: PathBuf,
}

impl Tool {
    fn resolve(name: &'static str, variable: &'static str) -> Self {
        let program = std::env::var_os(variable)
            .filter(|value| !value.is_empty())
            .map_or_else(|| PathBuf::from(name), PathBuf::from);
        Self {
            name,
            variable,
            program,
        }
    }

    /// `age-keygen`, through `SAFIX_AGE_KEYGEN`.
    pub(crate) fn age_keygen() -> Self {
        Self::resolve("age-keygen", crate::keygen::KEYGEN_BINARY_VARIABLE)
    }

    /// `ssh-keygen`, through `SAFIX_SSH_KEYGEN`.
    pub(crate) fn ssh_keygen() -> Self {
        Self::resolve("ssh-keygen", "SAFIX_SSH_KEYGEN")
    }

    /// `gpg`, through `SAFIX_GPG`.
    pub(crate) fn gpg() -> Self {
        Self::resolve("gpg", "SAFIX_GPG")
    }

    /// `openssl`, through `SAFIX_OPENSSL`.
    pub(crate) fn openssl() -> Self {
        Self::resolve("openssl", "SAFIX_OPENSSL")
    }

    pub(crate) fn failed(&self, generator: &str, outcome: String) -> Error {
        Error::GeneratorToolFailed {
            generator: generator.to_owned(),
            tool: self.name,
            variable: self.variable,
            outcome,
        }
    }

    /// Where the tool is, as a path that names it inside the envelope too:
    /// found on `PATH` where it is a bare name, and with every link resolved,
    /// because what a profile links to is in the store and the profile is not.
    pub(crate) fn located(&self) -> Option<PathBuf> {
        crate::sandbox::locate(&self.program)?.canonicalize().ok()
    }

    /// Run with these arguments, feed `input` to standard input when given,
    /// and return standard output in a buffer zeroed on drop.
    ///
    /// # Errors
    ///
    /// [`Error::GeneratorToolFailed`] when the tool cannot be started, its
    /// streams fail, or it exits other than zero.
    pub(crate) fn run<I, S>(
        &self,
        generator: &str,
        arguments: I,
        input: Option<&[u8]>,
        directory: Option<&Path>,
    ) -> Result<Zeroizing<Vec<u8>>>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<OsStr>,
    {
        let mut command = Command::new(&self.program);
        command
            .args(arguments)
            .stdin(if input.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit());
        if let Some(directory) = directory {
            command.current_dir(directory);
        }
        if crate::scratch::interrupted().is_some() {
            return Err(self.failed(generator, "was stopped by a signal".to_owned()));
        }
        let child = command
            .spawn()
            .map_err(|cause| self.failed(generator, format!("could not be started ({cause})")))?;
        let (status, output) = finish(child, input, |reason| self.failed(generator, reason))?;
        if !status.success() {
            return Err(self.failed(
                generator,
                status.code().map_or_else(
                    || "was killed by a signal".to_owned(),
                    |code| format!("exited {code}"),
                ),
            ));
        }
        Ok(output)
    }
}

/// A short write or failed read must not let a tool outlive its staging guard.
pub(super) fn finish(
    mut child: std::process::Child,
    input: Option<&[u8]>,
    failed: impl Fn(String) -> Error,
) -> Result<(std::process::ExitStatus, Zeroizing<Vec<u8>>)> {
    let output = (|| {
        if let (Some(bytes), Some(mut stdin)) = (input, child.stdin.take()) {
            stdin
                .write_all(bytes)
                .map_err(|cause| failed(format!("refused its input ({cause})")))?;
        }
        let Some(mut stdout) = child.stdout.take() else {
            return Ok(Zeroizing::new(Vec::new()));
        };
        let (mut buffer, filled) = crate::secret::read_zeroizing(&mut stdout)
            .map_err(|cause| failed(format!("could not be read ({cause})")))?;
        buffer.truncate(filled);
        Ok::<_, Error>(buffer)
    })();
    if output.is_err() {
        let _ = child.kill();
    }
    let status = child
        .wait()
        .map_err(|cause| failed(format!("could not be waited on ({cause})")))?;
    Ok((status, output?))
}

/// A file a tool wrote, in a buffer zeroed on drop.
///
/// # Errors
///
/// [`Error::StagingUnusable`] when it cannot be read.
pub(crate) fn read_file(path: &Path) -> Result<Zeroizing<Vec<u8>>> {
    let unusable = |cause| Error::StagingUnusable {
        path: path.display().to_string(),
        cause,
    };
    let mut file = std::fs::File::open(path).map_err(unusable)?;
    let (mut buffer, filled) = crate::secret::read_zeroizing(&mut file).map_err(unusable)?;
    buffer.truncate(filled);
    Ok(buffer)
}
