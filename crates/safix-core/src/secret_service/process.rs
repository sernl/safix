//! Each call gets a deadline covering its prompt and pipe I/O. The first
//! timeout ends contact with the keyring for the rest of this run.
use std::cell::Cell;
use std::io::{self, IsTerminal as _};
use std::os::unix::process::CommandExt as _;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};

use rustix::io::Errno;
use rustix::process::{Pid, Signal, WaitId, WaitIdOptions, kill_process_group, waitid};
use zeroize::Zeroizing;

use crate::{Secret, scratch, terminal};

pub(super) struct Reply {
    pub status: ExitStatus,
    pub stdout: Zeroizing<Vec<u8>>,
    pub stderr: Zeroizing<Vec<u8>>,
}

pub(super) struct Budget {
    pub interactive: bool,
    pub limit: Duration,
    timed_out: Cell<bool>,
}

impl Budget {
    pub fn new() -> Self {
        let interactive = io::stderr().is_terminal();
        let limit = if interactive {
            Duration::from_secs(120)
        } else {
            super::PREFLIGHT_DEADLINE
        };
        Self {
            interactive,
            limit,
            timed_out: Cell::new(false),
        }
    }

    pub fn run(&self, command: &mut Command, input: Option<&Secret>) -> io::Result<Reply> {
        if self.timed_out.get() || scratch::interrupted().is_some() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        let start = Instant::now();
        let mut child = command
            .process_group(0)
            .stdin(if input.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()?;
        let stdout = child.stdout.take();
        let stderr = child.stderr.take();
        let stdin = child.stdin.take();
        let result = std::thread::scope(|scope| {
            let out = scope.spawn(move || drain(stdout));
            let err = scope.spawn(move || drain(stderr));
            let feed = input.map(|value| {
                scope.spawn(move || {
                    value.write_to(
                        &mut stdin.ok_or_else(|| io::Error::other("missing keyring input"))?,
                    )
                })
            });
            let status = wait(&mut child, start, self.limit, self.interactive)?;
            if let Some(writer) = feed
                && status.success()
            {
                writer
                    .join()
                    .map_err(|_| io::Error::other("keyring input failed"))??;
            }
            Ok(Reply {
                status,
                stdout: out
                    .join()
                    .map_err(|_| io::Error::other("keyring output failed"))??,
                stderr: err
                    .join()
                    .map_err(|_| io::Error::other("keyring diagnostics failed"))??,
            })
        });
        if result
            .as_ref()
            .is_err_and(|cause: &io::Error| cause.kind() == io::ErrorKind::TimedOut)
        {
            self.timed_out.set(true);
        }
        result
    }
}

fn drain(stream: Option<impl io::Read>) -> io::Result<Zeroizing<Vec<u8>>> {
    let mut bytes = Zeroizing::new(Vec::new());
    stream
        .ok_or_else(|| io::Error::other("missing keyring output"))?
        .read_to_end(&mut bytes)?;
    Ok(bytes)
}

fn wait(
    child: &mut Child,
    start: Instant,
    limit: Duration,
    mut announce: bool,
) -> io::Result<ExitStatus> {
    // Keep the leader unreaped until the group has gone: the kernel must not
    // recycle its id while a descendant could still hold one of our pipes.
    let group = Pid::from_child(child);
    let options = WaitIdOptions::EXITED | WaitIdOptions::NOWAIT | WaitIdOptions::NOHANG;
    let observed = loop {
        if start.elapsed() >= limit || scratch::interrupted().is_some() {
            break Err(io::ErrorKind::TimedOut.into());
        }
        if announce && start.elapsed() >= Duration::from_secs(1) {
            terminal::say!(
                "safix: waiting for the keyring. Check your desktop for a prompt or press Ctrl-C to stop."
            );
            announce = false;
        }
        match waitid(WaitId::Pid(group), options) {
            Ok(Some(_)) => break Ok::<(), io::Error>(()),
            Ok(None) => std::thread::sleep(Duration::from_millis(5)),
            Err(Errno::INTR) => (),
            Err(error) => break Err(error.into()),
        }
    };
    let ended = kill_process_group(group, Signal::KILL);
    let waited = child.wait();
    observed?;
    if let Err(error) = ended
        && !matches!(error, Errno::SRCH | Errno::PERM)
    {
        return Err(error.into());
    }
    waited
}
