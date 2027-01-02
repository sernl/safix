//! Deliver a public status report to a local program.

use crate::{Error, Result};
use serde::Serialize;
use std::path::Path;
use std::process::{Command, Stdio};

/// Check the notification program before scheduling any work.
///
/// # Errors
/// Rejects an empty vector, a relative executable or a NUL in any argument.
pub fn validate(argv: &[String]) -> Result<()> {
    if argv.first().is_some_and(|exe| Path::new(exe).is_absolute())
        && argv.iter().all(|arg| !arg.contains('\0'))
    {
        Ok(())
    } else {
        Err(Error::InvalidNotification)
    }
}

/// Send one JSON document without forwarding credentials or child output.
/// Report false separately; never replace the scheduled command's result.
#[must_use]
pub fn send(argv: &[String], report: &impl Serialize) -> bool {
    let Some((exe, arguments)) = argv.split_first() else {
        return false;
    };
    if validate(argv).is_err() {
        return false;
    }
    let Ok(mut child) = Command::new(exe)
        .args(arguments)
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    else {
        return false;
    };
    let delivered = child
        .stdin
        .take()
        .is_some_and(|pipe| serde_json::to_writer(pipe, report).is_ok());
    child.wait().is_ok_and(|status| status.success()) && delivered
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sends_json_and_preserves_argument_boundaries() {
        let argv = [
            "/bin/sh".into(),
            "-c".into(),
            r#"IFS= read -r doc || :; test "$1" = '$(false) x' && test "$doc" = '{"state":"manual"}'"#.into(),
            "notify".into(),
            "$(false) x".into(),
        ];
        assert!(send(&argv, &serde_json::json!({"state": "manual"})));
        assert!(!send(&argv, &serde_json::json!({"state": "failed"})));
        assert!(validate(&["notify".into()]).is_err());
        assert!(validate(&["/bin/sh".into(), "a\0b".into()]).is_err());
    }
}
