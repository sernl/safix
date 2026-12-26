//! What every password-manager target reached through its vendor's own command
//! shares: one way to start that command, one way to hold a value it prints in
//! JSON, and one way to put a value or a field on its standard input.
//!
//! Each store's own module decides its argument vectors, its record layout and
//! its refusals; nothing here knows a store. What is here is the part that has
//! one right answer for all of them:
//!
//! - standard input is a pipe carrying exactly the bytes a write hands over, or
//!   closed, and never this process's own, so a command that prompts reads
//!   end-of-file rather than an operator's terminal or a value meant for
//!   another question;
//! - a value parsed out of a command's JSON is a [`Secret`] from the first
//!   byte, never an owned `String` some caller could keep;
//! - the buffer a value is assembled in for a pipe is zeroized when the write
//!   returns.

use std::ffi::OsStr;
use std::io::{self, Write as _};
use std::path::Path;
use std::process::{Command, Output, Stdio};

use serde::{Deserialize, Deserializer};
use zeroize::Zeroizing;

use crate::endpoint::Field;
use crate::secret::Secret;

/// One invocation of a store's own command.
///
/// `environment` is added to what this process carries, never a replacement
/// for it: a session a store keeps in the operator's environment is the
/// operator's, and safix passes it on rather than reading it.
///
/// # Errors
///
/// The operating system's refusal to start the program, or a pipe that broke
/// while the payload was written.
pub(crate) fn run<A: AsRef<OsStr>>(
    program: &Path,
    arguments: &[A],
    environment: &[(&str, &OsStr)],
    payload: Option<&[u8]>,
) -> io::Result<Output> {
    spawned(Command::new(program), arguments, environment, payload)
}

/// One invocation in `directory`, for a command that would otherwise take the
/// files it finds in this process's own directory for its script or its
/// configuration.
///
/// # Errors
///
/// Those of [`run`], and the failure to resolve a relative `program` against
/// this process's own directory.
pub(crate) fn run_in<A: AsRef<OsStr>>(
    directory: &Path,
    program: &Path,
    arguments: &[A],
) -> io::Result<Output> {
    // A bare name is looked up on `PATH`; a path with a directory in it would
    // otherwise be read from `directory`.
    let mut command = if program.components().count() > 1 {
        Command::new(std::path::absolute(program)?)
    } else {
        Command::new(program)
    };
    command.current_dir(directory);
    spawned(command, arguments, &[], None)
}

fn spawned<A: AsRef<OsStr>>(
    mut command: Command,
    arguments: &[A],
    environment: &[(&str, &OsStr)],
    payload: Option<&[u8]>,
) -> io::Result<Output> {
    command
        .args(arguments)
        .stdin(if payload.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (name, value) in environment {
        command.env(name, value);
    }
    let mut child = command.spawn()?;
    let written = match (payload, child.stdin.take()) {
        (Some(bytes), Some(mut stdin)) => stdin.write_all(bytes).and_then(|()| stdin.flush()),
        (Some(_), None) => Err(io::Error::other("the command's input pipe is unavailable")),
        (None, _) => Ok(()),
    };
    let output = child.wait_with_output()?;
    written?;
    Ok(output)
}

/// A value's bytes, followed by one newline, in a buffer that is wiped when it
/// goes away.
///
/// For a command that reads its input to end of stream and drops exactly one
/// trailing newline: adding one makes the stored value the value's own bytes,
/// a trailing newline of its own included.
pub(crate) fn terminated(value: &Secret) -> io::Result<Zeroizing<Vec<u8>>> {
    let mut bytes = Zeroizing::new(Vec::new());
    value.write_to(&mut *bytes)?;
    bytes.push(b'\n');
    Ok(bytes)
}

/// A declared field's bytes, followed by one newline, for the same commands
/// [`terminated`] serves.
pub(crate) fn field_terminated(field: &Field) -> io::Result<Zeroizing<Vec<u8>>> {
    match field {
        Field::Literal(text) => {
            let mut bytes = Zeroizing::new(text.as_bytes().to_vec());
            bytes.push(b'\n');
            Ok(bytes)
        }
        Field::Resolved(secret) => terminated(secret),
    }
}

/// A command's complaint without the newline its own prints end with.
pub(crate) fn trimmed(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).trim_end().to_owned()
}

/// A value inside a command's JSON, held as a [`Secret`] from the moment it is
/// parsed.
pub(crate) struct Concealed(pub(crate) Secret);

impl<'de> Deserialize<'de> for Concealed {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_str(ConcealedVisitor)
    }
}

/// The visitor that turns one JSON string into a [`Concealed`] without an owned
/// `String` in between.
struct ConcealedVisitor;

impl serde::de::Visitor<'_> for ConcealedVisitor {
    type Value = Concealed;

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("a value as a JSON string")
    }

    fn visit_str<E>(self, held: &str) -> std::result::Result<Concealed, E>
    where
        E: serde::de::Error,
    {
        Secret::read_from(&mut held.as_bytes())
            .map(Concealed)
            .map_err(E::custom)
    }
}

/// A held field, or none where the store holds an empty one.
///
/// An empty string is how every store here prints a field nobody set, and a
/// declared field compared against it has to read as unset rather than as a
/// value of zero bytes the declaration could never name.
pub(crate) fn held(value: Option<Concealed>) -> Option<Field> {
    value
        .map(|Concealed(secret)| secret)
        .filter(|secret| !secret.is_empty())
        .map(Field::Resolved)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_terminated_value_keeps_its_own_trailing_newline() {
        let value = Secret::read_from(&mut "line one\nline two\n".as_bytes()).unwrap();
        assert_eq!(
            terminated(&value).unwrap().as_slice(),
            b"line one\nline two\n\n"
        );
    }

    #[test]
    fn an_empty_held_field_reads_as_unset() {
        let parsed: Option<Concealed> = serde_json::from_str("\"\"").unwrap();
        assert!(held(parsed).is_none());
        let parsed: Option<Concealed> = serde_json::from_str("\"alice\"").unwrap();
        assert!(held(parsed).is_some());
    }
}
