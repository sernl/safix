//! Deliver a public status report to a local program.

use crate::{Error, Result};
use serde::Serialize;
use std::io::Write as _;
use std::os::unix::process::CommandExt as _;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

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
    bounded(argv, report, Duration::from_secs(30))
}

fn bounded(argv: &[String], report: &impl Serialize, timeout: Duration) -> bool {
    use rustix::process::{Pid, Signal, WaitId, WaitIdOptions, kill_process_group, waitid};

    let Some((exe, arguments)) = argv.split_first() else {
        return false;
    };
    if validate(argv).is_err() {
        return false;
    }
    let Ok(bytes) = serde_json::to_vec(report) else {
        return false;
    };
    let environment = ["PATH", "HOME", "USER", "LANG", "XDG_RUNTIME_DIR"]
        .into_iter()
        .filter_map(|key| std::env::var_os(key).map(|value| (key, value)));
    let Ok(mut child) = Command::new(exe)
        .args(arguments)
        .env_clear()
        .envs(environment)
        .process_group(0)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    else {
        return false;
    };
    let start = Instant::now();
    let group = Pid::from_child(&child);
    let delivered = child
        .stdin
        .take()
        .is_some_and(|pipe| write_report(pipe, &bytes, start, timeout).is_ok());
    let flags = WaitIdOptions::EXITED | WaitIdOptions::NOWAIT | WaitIdOptions::NOHANG;
    let mut finished = false;
    while delivered && start.elapsed() < timeout {
        match waitid(WaitId::Pid(group), flags) {
            Ok(Some(_)) => {
                finished = true;
                break;
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(10)),
            Err(rustix::io::Errno::INTR) => {}
            Err(_) => break,
        }
    }
    // Leave the leader unreaped until we have signalled its descendants.
    let _ = kill_process_group(group, Signal::KILL);
    child.wait().is_ok_and(|status| status.success()) && finished
}

fn write_report(
    mut pipe: std::process::ChildStdin,
    mut bytes: &[u8],
    start: Instant,
    timeout: Duration,
) -> std::io::Result<()> {
    use rustix::fs::{OFlags, fcntl_getfl, fcntl_setfl};
    use std::io::ErrorKind;

    fcntl_setfl(&pipe, fcntl_getfl(&pipe)? | OFlags::NONBLOCK)?;
    while !bytes.is_empty() {
        if start.elapsed() >= timeout {
            return Err(ErrorKind::TimedOut.into());
        }
        match pipe.write(bytes) {
            Ok(0) => return Err(ErrorKind::WriteZero.into()),
            Ok(n) => bytes = bytes.get(n..).ok_or(ErrorKind::InvalidData)?,
            Err(e) if e.kind() == ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn blocked_readers_and_hanging_commands_are_bounded() {
        let argv = ["/bin/sh".into(), "-c".into(), "sleep 10 & wait".into()];
        let start = Instant::now();
        for size in [1, 2_000_000] {
            assert!(!bounded(
                &argv,
                &"x".repeat(size),
                Duration::from_millis(100)
            ));
        }
        assert!(start.elapsed() < Duration::from_secs(5));
    }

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
