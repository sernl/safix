//! Each call gets a deadline covering its prompt and pipe I/O. The first
//! timeout ends contact with this store for the rest of the run.
use std::cell::Cell;
use std::io::{self, IsTerminal as _, Write as _};
use std::os::unix::process::CommandExt as _;
use std::process::{Child, Command, ExitStatus, Output, Stdio};
use std::time::{Duration, Instant};

use rustix::io::Errno;
use rustix::process::{Pid, Signal, WaitId, WaitIdOptions, kill_process_group, waitid};
use zeroize::Zeroizing;

use crate::{Error, Result, scratch, terminal};

pub(crate) const BACKGROUND: Duration = Duration::from_secs(5);

pub(super) struct Reply {
    pub status: ExitStatus,
    pub stdout: Zeroizing<Vec<u8>>,
    pub stderr: Zeroizing<Vec<u8>>,
}

pub(super) struct Budget {
    target: &'static str,
    pub interactive: bool,
    pub limit: Duration,
    timed_out: Cell<bool>,
}

impl Budget {
    pub fn new(target: &'static str) -> Self {
        let interactive = io::stderr().is_terminal();
        let limit = if interactive {
            Duration::from_secs(120)
        } else if matches!(target, "keepassxc" | "bitwarden" | "1password") {
            Duration::from_secs(30)
        } else {
            BACKGROUND
        };
        Self {
            target,
            interactive,
            limit,
            timed_out: Cell::new(false),
        }
    }

    pub fn tool(
        &self,
        variable: &'static str,
        command: &mut Command,
        body: Option<&[u8]>,
    ) -> Result<Output> {
        let mut reply = self.run(command, body.as_slice()).map_err(|cause| {
            self.failure(cause, body.is_some(), |cause| Error::StoreToolUnavailable {
                target: self.target,
                program: command.get_program().to_string_lossy().into_owned(),
                variable,
                cause,
            })
        })?;
        Ok(Output {
            status: reply.status,
            stdout: std::mem::take(&mut reply.stdout),
            stderr: std::mem::take(&mut reply.stderr),
        })
    }

    pub fn failure(
        &self,
        cause: io::Error,
        writing: bool,
        unavailable: impl FnOnce(io::Error) -> Error,
    ) -> Error {
        if cause.kind() != io::ErrorKind::TimedOut {
            return unavailable(cause);
        }
        let mut remedy = if self.target == "pass" && !has_getopt() {
            String::from("getopt is missing from PATH. On Fedora install util-linux.")
        } else {
            String::from("Check the client and any outstanding prompt.")
        };
        if writing {
            remedy.push_str(" The value may have been written. Run safix audit before retrying.");
        }
        Error::StoreUnusable {
            target: self.target,
            place: String::from("the store client"),
            reason: format!("it did not answer within {} seconds", self.limit.as_secs()),
            remedy,
        }
    }

    pub fn timed_out(&self) -> bool {
        self.timed_out.get()
    }

    pub fn run(&self, command: &mut Command, input: &[&[u8]]) -> io::Result<Reply> {
        self.pipes(command, input, Stdio::piped())
    }

    pub fn filter(&self, command: &mut Command, input: &[&[u8]]) -> io::Result<Reply> {
        self.pipes(command, input, Stdio::null())
    }

    fn pipes(&self, command: &mut Command, input: &[&[u8]], stderr: Stdio) -> io::Result<Reply> {
        if self.timed_out.get() || scratch::interrupted().is_some() {
            return Err(io::ErrorKind::TimedOut.into());
        }
        let start = Instant::now();
        let mut child = command
            .process_group(0)
            .stdin(if input.is_empty() {
                Stdio::null()
            } else {
                Stdio::piped()
            })
            .stdout(Stdio::piped())
            .stderr(stderr)
            .spawn()?;
        let stdout = child.stdout.take();
        let stderr = child.stderr.take();
        let stdin = child.stdin.take();
        let result = std::thread::scope(|scope| {
            let out = scope.spawn(move || drain(stdout));
            let err = stderr
                .map(|pipe| scope.spawn(move || crate::ciphertext::drain_private(pipe, None)));
            let feed = stdin.map(|mut pipe| {
                scope.spawn(move || input.iter().try_for_each(|chunk| pipe.write_all(chunk)))
            });
            let status = wait(
                &mut child,
                start,
                self.limit,
                self.interactive.then_some(self.target),
            )?;
            if let Some(writer) = feed
                && status.success()
            {
                writer
                    .join()
                    .map_err(|_| io::Error::other("client input failed"))??;
            }
            Ok(Reply {
                status,
                stdout: out
                    .join()
                    .map_err(|_| io::Error::other("client output failed"))??,
                stderr: match err {
                    Some(thread) => thread
                        .join()
                        .map_err(|_| io::Error::other("client diagnostics failed"))??,
                    None => Zeroizing::default(),
                },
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
    crate::ciphertext::drain_private(
        stream.ok_or_else(|| io::Error::other("missing client output"))?,
        None,
    )
}

fn has_getopt() -> bool {
    std::env::var_os("PATH").is_some_and(|paths| {
        std::env::split_paths(&paths).any(|dir| {
            let path = dir.join("getopt");
            path.is_file() && rustix::fs::access(path, rustix::fs::Access::EXEC_OK).is_ok()
        })
    })
}

fn wait(
    child: &mut Child,
    start: Instant,
    limit: Duration,
    mut announce: Option<&str>,
) -> io::Result<ExitStatus> {
    // Keep the leader unreaped until the group has gone: the kernel must not
    // recycle its id while a descendant could still hold one of our pipes.
    let group = Pid::from_child(child);
    let options = WaitIdOptions::EXITED | WaitIdOptions::NOWAIT | WaitIdOptions::NOHANG;
    let observed = loop {
        if start.elapsed() >= limit || scratch::interrupted().is_some() {
            break Err(io::ErrorKind::TimedOut.into());
        }
        if let Some(target) = announce
            && start.elapsed() >= Duration::from_secs(1)
        {
            terminal::say!(
                "safix: waiting for {target}. Check for a prompt or press Ctrl-C to stop."
            );
            announce = None;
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
