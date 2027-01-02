//! The payload goes to SSH on stdin; only single-target sessions can ask on the terminal.
use super::{Progress, Status, messages};
use std::{
    io::{self, BufRead as _, BufReader, Read as _, Write as _},
    os::unix::process::CommandExt as _,
    process::{Command, ExitStatus, Stdio},
    thread,
};

pub(super) struct Outcome {
    pub status: Status,
    pub reason: Option<&'static str>,
    pub text: String,
}

type Foreground<'a> = Option<(&'a str, &'a dyn Progress)>;

pub(super) fn send(
    address: &str,
    user: bool,
    rollback: bool,
    files: &[Vec<u8>],
    foreground: Foreground<'_>,
) -> Outcome {
    let (exit, sent, bytes) = match transfer(address, user, rollback, files, foreground) {
        Ok(result) => result,
        Err(error) => {
            return Outcome {
                status: Status::Failed,
                reason: Some("check the SSH client and host status before retrying"),
                text: format!("ssh: {error}"),
            };
        }
    };
    let message = String::from_utf8_lossy(&bytes);
    let (status, reason) = classify(exit, sent, &message, foreground.is_none());
    Outcome {
        status,
        reason,
        text: if foreground.is_some() {
            String::new()
        } else {
            message.into_owned()
        },
    }
}

pub(in crate::host) fn query(
    address: &str,
    user: bool,
    deadline: std::time::Instant,
) -> Result<Vec<u8>, crate::host::ObservationError> {
    use crate::host::ObservationError::{Unknown, Unreachable};
    let remote = if user {
        "safix host status --user --json"
    } else if address.starts_with("root@") {
        "safix host status --json"
    } else {
        "sudo -n safix host status --json"
    };
    if std::time::Instant::now() >= deadline {
        return Err(Unreachable);
    }
    let mut child = connection(address, remote, true)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| Unreachable)?;
    match read_status(&mut child, deadline) {
        Ok((status, bytes)) => match status.code() {
            Some(0) => Ok(bytes),
            Some(255) | None => Err(Unreachable),
            _ => Err(Unknown),
        },
        Err(error) => {
            let _ = child.kill();
            let _ = child.wait();
            Err(error)
        }
    }
}

fn read_status(
    child: &mut std::process::Child,
    deadline: std::time::Instant,
) -> Result<(ExitStatus, Vec<u8>), crate::host::ObservationError> {
    use crate::host::ObservationError::{Unknown, Unreachable};
    use rustix::event::{PollFd, PollFlags, Timespec, poll};
    use std::time::{Duration, Instant};

    let remaining = || {
        deadline
            .checked_duration_since(Instant::now())
            .ok_or(Unreachable)
    };
    let mut stdout = child.stdout.take().ok_or(Unknown)?;
    let mut bytes = Vec::new();
    let mut buffer = [0; 8192];
    loop {
        let timeout = Timespec::try_from(remaining()?).map_err(|_| Unknown)?;
        match poll(&mut [PollFd::new(&stdout, PollFlags::IN)], Some(&timeout)) {
            Ok(0) => return Err(Unreachable),
            Ok(_) => (),
            Err(rustix::io::Errno::INTR) => continue,
            Err(_) => return Err(Unknown),
        }
        let n = stdout.read(&mut buffer).map_err(|_| Unknown)?;
        if n == 0 {
            break;
        }
        if bytes.len().saturating_add(n) > 4 * 1024 * 1024 {
            return Err(Unknown);
        }
        bytes.extend_from_slice(buffer.get(..n).ok_or(Unknown)?);
    }
    loop {
        if let Some(status) = child.try_wait().map_err(|_| Unreachable)? {
            return Ok((status, bytes));
        }
        thread::sleep(remaining()?.min(Duration::from_millis(10)));
    }
}

fn connection(address: &str, remote: &str, batch: bool) -> Command {
    let mut ssh = Command::new("ssh");
    if batch {
        ssh.args(["-o", "BatchMode=yes"]).process_group(0);
    }
    ssh.args([
        "-T",
        "-o",
        "StrictHostKeyChecking=yes",
        "-o",
        "ConnectTimeout=15",
        "-o",
        "ControlMaster=no",
        "-o",
        "ServerAliveInterval=15",
        "-o",
        "ServerAliveCountMax=4",
        "--",
        address,
        remote,
    ])
    .env("LC_ALL", "C");
    ssh
}

fn transfer(
    address: &str,
    user: bool,
    rollback: bool,
    files: &[Vec<u8>],
    foreground: Foreground<'_>,
) -> io::Result<(ExitStatus, bool, Vec<u8>)> {
    let remote = if user {
        "safix host receive --user"
    } else if address.starts_with("root@") {
        "safix host receive"
    } else {
        "sudo -n safix host receive"
    };
    let remote = if rollback {
        format!("{remote} --rollback-on-failure")
    } else {
        remote.to_owned()
    };
    let (mut reader, writer) = io::pipe()?;
    let mut ssh = connection(address, &remote, foreground.is_none());
    let mut child = ssh
        .stdin(Stdio::piped())
        .stdout(writer.try_clone()?)
        .stderr(writer)
        .spawn()?;
    // Command retains the pipe writers, which would keep the reader waiting for EOF.
    drop(ssh);
    let mut text = Vec::new();
    let mut sent = false;
    thread::scope(|scope| {
        scope.spawn(|| {
            if let Some(mut input) = child.stdin.take() {
                sent = files.iter().all(|bytes| {
                    input.write_all(&(bytes.len() as u64).to_be_bytes()).is_ok()
                        && input.write_all(bytes).is_ok()
                });
            }
        });
        // Drain both channels even if the display limit has been reached.
        let mut lines = BufReader::new(reader.by_ref().take(64 * 1024));
        let mut start = 0;
        while let Ok(1..) = lines.read_until(b'\n', &mut text) {
            if let Some((name, progress)) = foreground {
                let (_, line) = text.split_at(start);
                messages(progress, name, &String::from_utf8_lossy(line));
            }
            start = text.len();
        }
        let _ = io::copy(&mut reader, &mut io::sink());
    });
    Ok((child.wait()?, sent, text))
}

fn classify(
    exit: ExitStatus,
    sent: bool,
    message: &str,
    batch: bool,
) -> (Status, Option<&'static str>) {
    if sent && exit.success() {
        return (Status::Installed, None);
    }
    // SSH also uses 255 when the reply is lost. Only a connection that never
    // opened can safely be skipped in favour of a new first machine.
    if exit.code() == Some(255) {
        if message.starts_with("ssh: connect to host ")
            || message.starts_with("ssh: Could not resolve hostname ")
        {
            return (
                Status::Unreachable,
                Some("check the SSH address and network"),
            );
        }
        if message.contains("Host key verification failed") {
            return (
                Status::Failed,
                Some("verify the SSH host key before retrying"),
            );
        }
        if message.contains("Permission denied") {
            return (
                Status::Failed,
                Some(if batch {
                    "SSH cannot prompt for several machines; load the key in an SSH agent or open a shared connection first"
                } else {
                    "check SSH login permissions"
                }),
            );
        }
    } else if exit.code().is_some() && !exit.success() {
        return (
            Status::Failed,
            Some("check the receiver and safix host status"),
        );
    }
    (
        Status::NotAcknowledged,
        Some("check safix host status on this machine before retrying"),
    )
}
