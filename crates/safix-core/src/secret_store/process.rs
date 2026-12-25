//! One run of a store's client: arguments that carry no value, an optional
//! body on standard input, and the answer held where it can be zeroed.

use std::io::Write as _;
use std::path::Path;
use std::process::{Command, Stdio};

use zeroize::Zeroizing;

use crate::error::{Error, Result};

/// What one run of a client returned.
pub(crate) struct Answer {
    /// Whether it exited zero.
    pub(crate) success: bool,
    /// Its standard output, which may hold a value.
    pub(crate) stdout: Zeroizing<Vec<u8>>,
    /// Its standard error, trimmed. Clients print refusals here and never a
    /// value.
    pub(crate) stderr: String,
}

/// Run `program` with `arguments`, `body` on standard input when given, and
/// `environment` added to the inherited one.
///
/// `environment` carries locations and switches, never a value or a
/// credential: a store's credential is the operator's, in the operator's own
/// environment or the client's own configuration, and safix neither reads nor
/// sets it.
///
/// # Errors
///
/// [`Error::SecretStoreUnavailable`] when the program cannot be started, and
/// [`Error::SecretStoreCommandFailed`] when the body could not be written.
pub(crate) fn run(
    target: &'static str,
    variable: &'static str,
    program: &Path,
    arguments: &[String],
    environment: &[(&str, &str)],
    body: Option<&[u8]>,
) -> Result<Answer> {
    let mut command = Command::new(program);
    command
        .args(arguments)
        .stdin(if body.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (name, value) in environment {
        command.env(name, value);
    }
    let unavailable = |cause| Error::SecretStoreUnavailable {
        target,
        program: program.display().to_string(),
        variable,
        cause,
    };
    let mut child = command.spawn().map_err(unavailable)?;
    if let Some(body) = body {
        let Some(mut stdin) = child.stdin.take() else {
            return Err(Error::SecretStoreCommandFailed {
                target,
                address: String::from("<the store>"),
                arguments: arguments.join(" "),
                output: String::from("the client was started without the pipe its value travels"),
            });
        };
        // A client that ends before reading says why on its own standard error,
        // which is the refusal worth showing.
        match stdin.write_all(body) {
            Err(cause) if cause.kind() != std::io::ErrorKind::BrokenPipe => {
                return Err(Error::SecretRead { cause });
            }
            _ => {}
        }
    }
    let finished = child.wait_with_output().map_err(unavailable)?;
    Ok(Answer {
        success: finished.status.success(),
        stdout: Zeroizing::new(finished.stdout),
        stderr: String::from_utf8_lossy(&finished.stderr)
            .trim_end()
            .to_owned(),
    })
}
