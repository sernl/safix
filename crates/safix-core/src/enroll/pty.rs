//! One command on a pseudo-terminal, answered prompt by prompt.
//!
//! Two tools on this path read a credential from a terminal and from nowhere
//! else, and neither has a flag that takes one off a pipe.
//! `age-plugin-yubikey --generate` prompts through `dialoguer`, which returns the
//! empty string when the stream it would prompt on is not a terminal. `ykman piv
//! access` prompts through `click` when its credential options are omitted — and
//! omitting them is the point, because the alternative is a PIN in an argument
//! vector, which is a channel any process on the machine can read. A
//! pseudo-terminal is therefore not a convenience here; it is the only channel
//! that is both programmatic and private, and this module is the whole of it.
//!
//! # How a prompt is recognised
//!
//! By shape, not by text. A password prompt is a program turning the terminal's
//! echo off, and the pseudo-terminal's attributes are readable from the master
//! end, so an echo that is off is a prompt — whatever wording is in front of it,
//! in whatever language the tool's translations are loaded in. A tool upgrade
//! that rewords a prompt still gets its answer.
//!
//! # One value, a bounded number of times
//!
//! Every prompt of one invocation gets the same value, and at most `limit` of
//! them are answered. That is deliberately not a sequence of different answers,
//! and the reason is that a sequence cannot be paced soundly. Both tools set and
//! restore the terminal with `TCSAFLUSH`, which discards input that has arrived
//! and not been read, so answers cannot be written ahead of the prompts they
//! belong to; and nothing observable separates one prompt from the next, because
//! a hidden read restores the terminal the instant the answer arrives and the
//! following read turns it off again, both far faster than any polling interval.
//! A wrapper that guessed at those boundaries would put the wrong value in the
//! wrong prompt, occasionally, under load.
//!
//! Every prompt this drives asks for the same thing, so the boundaries do not
//! have to be found. The generator asks for the PIN once. `change-management-key
//! --protect` asks for the PIN once. `change-pin` and `change-puk` ask for the new
//! credential and then for it again as a confirmation — one value, twice — because
//! the *current* credential is supplied as a flag, and on the only card this ever
//! runs against that current credential is the published factory default rather
//! than anything safix generated.
//!
//! # Where a retry is actually spent, and what the bound protects
//!
//! A retry is spent by submitting a wrong value to the card, not by being
//! prompted and not by declining to answer. In `change-pin` and `change-puk` the
//! submitted-to-the-card value is the *current* one, which the tool takes from
//! its flag and submits exactly once; the prompted value is the new credential,
//! which no counter judges. In `change-management-key --protect` and in the
//! generator the prompted value *is* the submitted one, and there the bound is
//! one: a second prompt means the card refused what it was given, and the run
//! stops with the counter one below where it started rather than walking it to
//! zero.
//!
//! A prompt arriving past the bound is not answered at all, which is also what
//! covers a tool that asks more questions than the caller expected: the run
//! aborts having submitted only what it was told to, which for a provisioning
//! drive means a card that was not provisioned rather than a card whose retries
//! were spent finding out.
//!
//! # Why the wrapper waits for a prompt's text before answering
//!
//! A prompt's text can arrive after echo is disabled, with an arbitrary
//! scheduling delay between the two, and a tool usually says something before
//! it asks. The wrapper therefore answers only when the line the command has
//! not finished yet holds non-whitespace output, and that output arrived after
//! the previous answer. A prompt is text left waiting at the end of a line;
//! commentary is a line the command already ended. Merely disabling echo cannot
//! spend an answer, commentary printed before the echo went off cannot stand in
//! for the prompt that has not been drawn yet, and the newline closing a hidden
//! read cannot be mistaken for another prompt.
//!
//! The master must also be drained and quiet for a polling interval. Answering
//! while prompt bytes are still arriving can queue a duplicate behind the
//! first answer. A tool that is slow to restore echo is left alone until it
//! writes fresh prompt text.
//!
//! # Which stream gets the terminal
//!
//! Standard input and standard error, and not standard output. Both halves of
//! that split are needed. `dialoguer` writes its prompt to standard
//! error and reads the answer from standard input, and it gives up without
//! reading when standard error is not a terminal — so both of those must be the
//! pseudo-terminal. The plugin also asks whether standard *output* is a terminal
//! and prints the recipient to standard error when it is not, and the identity
//! block it prints is a document rather than commentary — so standard output is
//! a pipe, which keeps the block out of the interleaved prompt stream and makes
//! it readable as bytes.
//!
//! # What the operator sees
//!
//! Everything on the terminal side, as it arrives, including the instruction to
//! touch the card. That is the point of draining the master while the child
//! runs rather than after it: a touch instruction delivered after the touch has
//! timed out is not an instruction.
//!
//! # Whose terminal the tool prompts on
//!
//! The wrapper's, and no other. `ykman` hides its prompts through Python's
//! `getpass`, which prompts on `/dev/tty` — the terminal controlling the tool's
//! session — whenever that opens, and on its standard streams only when it does
//! not. A tool spawned into the operator's session would therefore ask the
//! operator's own terminal for a PIN this run generated and means to supply:
//! the generated PIN would never be delivered, and the operator would be asked
//! for one they have never seen. So the tool is not spawned directly. A
//! [`SessionLeader`] starts a session, makes the wrapper's pseudo-terminal that
//! session's controlling terminal and only then executes the tool, or refuses
//! and executes nothing; there is no fallback to the operator's session. The
//! leader is a program rather than code run between fork and exec because the
//! latter is unsafe code, which this crate forbids.

use std::ffi::{OsStr, OsString};
use std::io::{Read as _, Write as _};
use std::os::fd::{AsFd as _, OwnedFd};
use std::os::unix::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use rustix::fs::{OFlags, fcntl_getfl, fcntl_setfl};
use rustix::termios::{LocalModes, tcgetattr};

use crate::error::{Error, Result};
use crate::progress::Progress;
use crate::secret::Secret;

/// How long the run waits with nothing happening before giving up.
///
/// Generous, because the interaction it covers is a person finding a card and
/// touching it. It exists so that a child which has stopped talking and will
/// never talk again ends the run rather than holding a terminal forever.
pub const DEFAULT_IDLE_LIMIT: Duration = Duration::from_secs(90);

/// How long each turn of the drain loop sleeps when the master has nothing.
const POLL_INTERVAL: Duration = Duration::from_millis(20);

/// The word that runs a program as a [`SessionLeader`]: the first argument of
/// `<executable> __card-session -- <absolute program> <arguments>`.
pub const SESSION_WORD: &str = "__card-session";

/// What a session leader exits with when it could not make the wrapper's
/// terminal its session's controlling terminal, having executed nothing.
pub const SESSION_REFUSED: u8 = 125;

/// What a session leader exits with when its session was made and the tool
/// itself could not be executed.
pub const TOOL_NOT_EXECUTED: u8 = 126;

/// The words a session leader begins its one line of explanation with, on the
/// wrapper's terminal, when it exits with [`SESSION_REFUSED`] or
/// [`TOOL_NOT_EXECUTED`].
pub const SESSION_MARK: &str = "safix card session:";

/// The program that runs a card tool as the leader of a session whose
/// controlling terminal is the wrapper's pseudo-terminal.
///
/// Passed in rather than found, because this library cannot know which
/// executable embeds it. The `safix` command passes itself, and its
/// [`SESSION_WORD`] entry point is [`lead_session`].
#[derive(Debug, Clone)]
pub struct SessionLeader {
    /// The program spawned in the tool's place.
    pub program: PathBuf,
    /// The words that precede the tool's absolute path and arguments.
    pub arguments: Vec<OsString>,
}

impl SessionLeader {
    /// A `safix` executable, reached through its [`SESSION_WORD`] entry point.
    #[must_use]
    pub fn safix(executable: PathBuf) -> Self {
        Self {
            program: executable,
            arguments: vec![OsString::from(SESSION_WORD), OsString::from("--")],
        }
    }
}

/// Make the calling process the leader of a new session whose controlling
/// terminal is its standard input, then execute `-- <absolute program>
/// <arguments>` in its place.
///
/// The whole of the [`SESSION_WORD`] entry point, and nothing else: it reads no
/// declaration, writes no log and stages nothing, and the program receives the
/// environment it was given unchanged. Returns only when it did not execute the
/// program: [`SESSION_REFUSED`] when the arguments are malformed or the session
/// could not be made — including when standard input is not a terminal — and
/// [`TOOL_NOT_EXECUTED`] when the session was made and the program would not
/// run. Either way one line beginning [`SESSION_MARK`] says why on standard
/// error.
#[must_use]
pub fn lead_session(arguments: &[OsString]) -> u8 {
    let refuse = |status: u8, why: &dyn std::fmt::Display| {
        let mut stderr = std::io::stderr().lock();
        let _ = writeln!(stderr, "{SESSION_MARK} {why}");
        status
    };
    let Some((separator, rest)) = arguments.split_first() else {
        return refuse(SESSION_REFUSED, &"no program was named");
    };
    let Some((program, tool_arguments)) = rest.split_first() else {
        return refuse(SESSION_REFUSED, &"no program was named");
    };
    if separator != "--" || !Path::new(program).is_absolute() {
        return refuse(
            SESSION_REFUSED,
            &"the program must follow `--` as an absolute path",
        );
    }
    if let Err(cause) = rustix::process::setsid() {
        return refuse(
            SESSION_REFUSED,
            &format_args!("could not start a session: {cause}"),
        );
    }
    if let Err(cause) = rustix::process::ioctl_tiocsctty(std::io::stdin()) {
        return refuse(
            SESSION_REFUSED,
            &format_args!("could not make standard input the session's terminal: {cause}"),
        );
    }
    let cause = Command::new(program).args(tool_arguments).exec();
    refuse(
        TOOL_NOT_EXECUTED,
        &format_args!("could not run {}: {cause}", Path::new(program).display()),
    )
}

/// `command`'s program as an absolute path, so the session leader executes
/// exactly what this process chose and searches nothing itself.
fn resolved(command: &Command) -> std::io::Result<PathBuf> {
    let program = Path::new(command.get_program());
    if program.is_absolute() {
        return Ok(program.to_path_buf());
    }
    if program.components().count() > 1 {
        let base = match command.get_current_dir() {
            Some(directory) if directory.is_absolute() => directory.to_path_buf(),
            Some(directory) => std::env::current_dir()?.join(directory),
            None => std::env::current_dir()?,
        };
        return Ok(base.join(program));
    }
    let search = command
        .get_envs()
        .find(|(name, _)| *name == "PATH")
        .map_or_else(
            || std::env::var_os("PATH"),
            |(_, value)| value.map(OsStr::to_owned),
        )
        .unwrap_or_default();
    std::env::split_paths(&search)
        .filter(|directory| directory.is_absolute())
        .map(|directory| directory.join(program))
        .find(|candidate| executable(candidate))
        .ok_or_else(|| std::io::Error::from(std::io::ErrorKind::NotFound))
}

/// Whether `path` is a regular file someone may execute.
fn executable(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt as _;

    std::fs::metadata(path)
        .is_ok_and(|metadata| metadata.is_file() && metadata.permissions().mode() & 0o111 != 0)
}

/// `command`, to be run through `leader`: the same arguments, environment and
/// directory, with the program resolved to an absolute path first.
fn led_by(leader: &SessionLeader, command: &Command, program: &Path) -> Command {
    let mut led = Command::new(&leader.program);
    led.args(&leader.arguments)
        .arg(program)
        .args(command.get_args());
    for (name, value) in command.get_envs() {
        match value {
            Some(value) => led.env(name, value),
            None => led.env_remove(name),
        };
    }
    if let Some(directory) = command.get_current_dir() {
        led.current_dir(directory);
    }
    led
}

/// What a run on a pseudo-terminal produced.
///
/// No `Debug`: `stdout` is a document the plugin printed and `terminal` is a
/// transcript of a session in which a PIN was typed, and while neither should
/// carry the PIN itself — the echo was off — a derived rendering of both is a
/// rendering of a credential exchange.
pub struct Session {
    /// Everything the child wrote to its standard output, which is a pipe.
    pub stdout: Vec<u8>,
    /// Everything that crossed the terminal, in arrival order.
    pub terminal: String,
    /// What the child exited with, or one when a signal ended it.
    pub status: i32,
    /// How many prompts were seen and answered.
    pub answered: usize,
}

/// Run one command with a pseudo-terminal on its input and its commentary,
/// answering up to `limit` password prompts with `answer` and none beyond them.
///
/// The command runs through `leader`, as the leader of a session whose
/// controlling terminal is the pseudo-terminal, so a prompt it makes on
/// `/dev/tty` reaches this wrapper and not the operator's terminal.
///
/// # Errors
///
/// [`Error::CardSessionUnavailable`] when no leader is given, or the leader
/// could not be run or could not make that session — the command is then not
/// run at all,
/// [`Error::PtyUnusable`] when a pseudo-terminal cannot be opened or read,
/// [`Error::PluginUnavailable`] when the command cannot be run,
/// [`Error::CardPinRejected`] when a prompt arrives past `limit`, and
/// [`Error::PluginStalled`] when the run says nothing for `idle_limit`.
pub fn answering(
    command: &Command,
    leader: Option<&SessionLeader>,
    answer: &Secret,
    limit: usize,
    serial: &str,
    progress: &dyn Progress,
    idle_limit: Duration,
) -> Result<Session> {
    let leader = leader.ok_or_else(|| Error::CardSessionUnavailable {
        detail: "no program was given to lead the card tool's session".to_owned(),
    })?;
    let program = resolved(command).map_err(|cause| Error::PluginUnavailable {
        program: program_of(command),
        cause,
    })?;
    let pair = Pair::open()?;

    let mut led = led_by(leader, command, &program);
    led.stdin(Stdio::from(pair.slave_copy()?))
        .stdout(Stdio::piped())
        .stderr(Stdio::from(pair.slave_copy()?));

    let mut child = led.spawn().map_err(|cause| Error::CardSessionUnavailable {
        detail: format!("could not run {}: {cause}", leader.program.display()),
    })?;

    // Dropped before the drain begins, so the only descriptions of the slave
    // left open belong to the child: a read of the master then reports the
    // child's exit rather than blocking on a description this process is holding.
    drop(pair.slave);

    let outcome = drain(
        &pair.master,
        &mut child,
        answer,
        limit,
        serial,
        progress,
        idle_limit,
    );

    let stdout = {
        let mut collected = Vec::new();
        if let Some(mut pipe) = child.stdout.take() {
            let _ = pipe.read_to_end(&mut collected);
        }
        collected
    };

    let status = child.wait().map_or(1, |status| status.code().unwrap_or(1));

    let drained = outcome?;
    if let Some(refusal) = leader_refusal(status, &drained.text, command) {
        return Err(refusal);
    }
    Ok(Session {
        stdout,
        terminal: drained.text,
        status,
        answered: drained.answered,
    })
}

/// The refusal a session leader's own exit stands for, when it exited without
/// the tool having run.
///
/// Both its status and its line on the terminal, because a tool may exit 125 or
/// 126 itself and must not be mistaken for the leader.
fn leader_refusal(status: i32, transcript: &str, command: &Command) -> Option<Error> {
    let line = transcript
        .lines()
        .find_map(|line| line.trim().strip_prefix(SESSION_MARK))?
        .trim()
        .to_owned();
    if status == i32::from(SESSION_REFUSED) {
        return Some(Error::CardSessionUnavailable { detail: line });
    }
    (status == i32::from(TOOL_NOT_EXECUTED)).then(|| Error::PluginUnavailable {
        program: program_of(command),
        cause: std::io::Error::other(line),
    })
}

/// What the drain loop saw.
struct Drained {
    text: String,
    answered: usize,
}

/// Read the master until the child is done, answering the prompts it makes.
fn drain(
    master: &OwnedFd,
    child: &mut Child,
    answer: &Secret,
    limit: usize,
    serial: &str,
    progress: &dyn Progress,
    idle_limit: Duration,
) -> Result<Drained> {
    let mut text = String::new();
    let mut answered: usize = 0;
    let mut last_byte = Instant::now();
    let mut prompt_drawn = false;
    let mut last_movement = Instant::now();
    let mut buffer = [0_u8; 4096];

    loop {
        match rustix::io::read(master, &mut buffer) {
            Ok(read) if read > 0 => {
                last_byte = Instant::now();
                last_movement = last_byte;
                if let Some(bytes) = buffer.get(..read) {
                    for byte in bytes {
                        if *byte == b'\n' {
                            prompt_drawn = false;
                        } else if !byte.is_ascii_whitespace() {
                            prompt_drawn = true;
                        }
                    }
                    let shown = String::from_utf8_lossy(bytes);
                    progress.write(&shown);
                    text.push_str(&shown);
                }
            }
            // Zero bytes is end of stream, and `IO` is what a Linux master reports
            // once no description of the slave is left. Either way there is nothing
            // more to drain.
            Ok(_) | Err(rustix::io::Errno::IO) => break,
            // A signal arrived mid-read; the next turn reads again.
            Err(rustix::io::Errno::INTR) => (),
            Err(rustix::io::Errno::AGAIN) => {
                // Echo alone does not distinguish a pending prompt from a
                // tool that has not printed it or has not restored echo yet,
                // and a line the tool already ended is not a prompt.
                let waiting =
                    prompt_drawn && echo_is_off(master) && last_byte.elapsed() >= POLL_INTERVAL;
                if waiting {
                    if answered >= limit {
                        // Not answered, and that is the whole of the protection: a
                        // retry is spent by submitting a value, so declining to
                        // submit one costs nothing and stops the run one below
                        // where it started.
                        let _ = child.kill();
                        return Err(Error::CardPinRejected {
                            serial: serial.to_owned(),
                        });
                    }
                    write_answer(master, answer)?;
                    answered = answered.saturating_add(1);
                    prompt_drawn = false;
                    last_movement = Instant::now();
                    continue;
                }
                // The child's exit is what ends the drain, and it is asked about
                // rather than inferred from the master reporting `IO`. That report
                // only comes once every description of the slave is closed, and
                // this process holds two of them for as long as the `Command` that
                // was spawned is alive — `spawn` borrows it rather than consuming
                // it, so the streams it was configured with outlive the run. With
                // nothing queued and the child gone there is nothing further to
                // read, which is exactly this branch plus that answer.
                if child.try_wait().ok().flatten().is_some() {
                    break;
                }
                if last_movement.elapsed() >= idle_limit {
                    let _ = child.kill();
                    return Err(Error::PluginStalled {
                        seconds: idle_limit.as_secs(),
                    });
                }
                std::thread::sleep(POLL_INTERVAL);
            }
            Err(cause) => {
                let _ = child.kill();
                return Err(Error::PtyUnusable {
                    cause: std::io::Error::from(cause),
                });
            }
        }
    }

    Ok(Drained { text, answered })
}

/// Whether the pseudo-terminal currently has echo turned off.
///
/// A terminal whose attributes cannot be read is reported as echoing, which is
/// the safe answer: the run then waits rather than writing a PIN at a moment
/// nothing asked for one.
fn echo_is_off(master: &OwnedFd) -> bool {
    tcgetattr(master.as_fd())
        .is_ok_and(|attributes| !attributes.local_modes.contains(LocalModes::ECHO))
}

/// The answer and the newline that submits it, down the terminal.
fn write_answer(master: &OwnedFd, answer: &Secret) -> Result<()> {
    let mut sink = std::fs::File::from(
        master
            .try_clone()
            .map_err(|cause| Error::PtyUnusable { cause })?,
    );
    answer
        .write_to(&mut sink)
        .and_then(|()| sink.write_all(b"\n"))
        .and_then(|()| sink.flush())
        .map_err(|cause| Error::PtyUnusable { cause })
}

/// A pseudo-terminal pair, master held here and slave handed to the child.
struct Pair {
    master: OwnedFd,
    slave: OwnedFd,
}

impl Pair {
    /// Open one pair, with the master non-blocking so the drain loop can look at
    /// the terminal's attributes between reads.
    fn open() -> Result<Self> {
        use rustix::pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt};

        // Close-on-exec, so that only this process holds the master: inherited
        // by the card tool, it would stay open in anything the tool leaves
        // running. On Linux the flag is set as the master is opened; `openpt`
        // takes no such flag elsewhere, so it is set just after.
        let open = OpenptFlags::RDWR | OpenptFlags::NOCTTY;
        #[cfg(target_os = "linux")]
        let open = open | OpenptFlags::CLOEXEC;
        let master = openpt(open).map_err(unusable)?;
        #[cfg(not(target_os = "linux"))]
        rustix::io::fcntl_setfd(&master, rustix::io::FdFlags::CLOEXEC).map_err(unusable)?;
        // Non-blocking after the fact rather than at open: `OpenptFlags` has no
        // bit for it, and the drain loop has to be able to look at the terminal's
        // attributes between reads rather than block inside one.
        let flags = fcntl_getfl(&master).map_err(unusable)?;
        fcntl_setfl(&master, flags | OFlags::NONBLOCK).map_err(unusable)?;
        grantpt(&master).map_err(unusable)?;
        unlockpt(&master).map_err(unusable)?;

        let name = ptsname(&master, Vec::new()).map_err(unusable)?;
        // `NOCTTY` on the slave as well as the master. A run that leads its own
        // session and has no controlling terminal — started by `setsid`, a
        // service manager or a CI runner — would otherwise take this terminal
        // as its own, and closing the pair at the end of the drive would hang
        // it up: `SIGHUP`, and a run ended between one card drive and the next.
        let slave = rustix::fs::open(
            name.as_c_str(),
            OFlags::RDWR | OFlags::NOCTTY | OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        )
        .map_err(unusable)?;

        Ok(Self { master, slave })
    }

    /// A second description of the slave, for one of the child's streams.
    fn slave_copy(&self) -> Result<OwnedFd> {
        self.slave
            .try_clone()
            .map_err(|cause| Error::PtyUnusable { cause })
    }
}

fn unusable(cause: rustix::io::Errno) -> Error {
    Error::PtyUnusable {
        cause: std::io::Error::from(cause),
    }
}

/// The program a command will run, for a refusal that has to name it.
fn program_of(command: &Command) -> String {
    command.get_program().to_string_lossy().into_owned()
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;
    use crate::progress::Recorded;

    /// A shell that turns echo off, prompts, reads a line and reports it.
    ///
    /// `stty -echo` is the shape the wrapper answers on, spelled by the tool
    /// every unix has rather than by a program this suite would have to build,
    /// so the claim is about the shape and not about a stand-in that agrees with
    /// it.
    fn asking(script: &str) -> Command {
        let mut command = Command::new("sh");
        command.arg("-c").arg(script);
        command
    }

    /// A leader that executes the tool in place, in this test's own session.
    ///
    /// The drain loop is what these tests hold, and it reads the terminal's
    /// shape whichever session the tool is in. Whether a leader isolates the
    /// session is held by the integration suite, which runs the real one.
    fn in_place() -> SessionLeader {
        SessionLeader {
            program: PathBuf::from("sh"),
            arguments: ["-c", "shift; exec \"$@\"", "sh", "--"]
                .map(OsString::from)
                .to_vec(),
        }
    }

    fn secret(text: &str) -> Secret {
        Secret::read_from(&mut Cursor::new(text.as_bytes().to_vec())).expect("a cursor can be read")
    }

    /// The idle limit for every command here that is not meant to stall.
    ///
    /// Generous, because it is a cap on a stall and not a pace: on a starved
    /// machine a shell can go many seconds between two lines without anything
    /// being wrong, and a run that is refused as stalled there fails for the
    /// load rather than for what the test asserts.
    const PATIENT: Duration = Duration::from_secs(120);

    #[test]
    fn the_prompt_is_answered_once_and_the_answer_reaches_the_command() {
        let recorded = Recorded::default();
        let session = answering(
            &asking(
                "printf 'about to ask\\n' >&2; \
                 stty -echo; printf 'PIN: ' >&2; read -r answer; stty echo; \
                 printf '\\n' >&2; printf 'got=%s\\n' \"$answer\"",
            ),
            Some(&in_place()),
            &secret("87654321"),
            1,
            "12345678",
            &recorded,
            PATIENT,
        )
        .expect("the wrapper answers a prompt");

        assert_eq!(session.status, 0);
        assert_eq!(session.answered, 1, "the one prompt was not answered once");
        assert_eq!(
            String::from_utf8_lossy(&session.stdout).trim_end(),
            "got=87654321",
            "the answer did not reach the command"
        );
        assert!(
            session.terminal.contains("about to ask"),
            "the command's commentary did not cross the terminal"
        );
        assert!(
            recorded.written().contains("PIN: "),
            "the prompt did not reach the operator"
        );
    }

    /// The card tool is given the slave and never the master.
    ///
    /// Read from the tool's own descriptors, so it holds whatever opened the
    /// master. Drill: opening it without close-on-exec turns this red with
    /// `/dev/ptmx` in the list.
    #[test]
    #[cfg(target_os = "linux")]
    fn the_command_does_not_inherit_the_master() {
        let session = answering(
            &asking("for fd in /proc/$$/fd/*; do readlink \"$fd\" || :; done"),
            Some(&in_place()),
            &secret("87654321"),
            1,
            "12345678",
            &Recorded::default(),
            PATIENT,
        )
        .expect("the command runs");

        let held = String::from_utf8_lossy(&session.stdout).into_owned();
        assert_eq!(session.status, 0);
        assert!(held.contains("/dev/pts/"), "the slave is missing: {held}");
        assert!(!held.contains("ptmx"), "the master was inherited: {held}");
    }

    #[test]
    fn echo_disabled_before_the_prompt_is_printed_does_not_spend_an_answer() {
        let session = answering(
            &asking(
                "stty -echo; sleep 0.2; printf 'PIN: ' >&2; read -r answer; \
                 sleep 0.2; stty echo; printf 'got=%s\\n' \"$answer\"",
            ),
            Some(&in_place()),
            &secret("87654321"),
            1,
            "12345678",
            &Recorded::default(),
            PATIENT,
        )
        .expect("a delayed first prompt is not a retry");

        assert_eq!(session.status, 0);
        assert_eq!(session.stdout, b"got=87654321\n");
    }

    /// Commentary the command ended before turning echo off is not the prompt.
    ///
    /// The shape the generator has: a line of chatter, then echo off, then the
    /// prompt. The first pause holds open the window in which echo is off and
    /// the only text on the terminal is a finished line; answering in it writes
    /// the PIN before anything asked for it. The second holds echo off after the
    /// read, so the prompt drawn after that early answer is in view long enough
    /// to be judged a second one, which is a PIN refusal the card never made.
    #[test]
    fn commentary_before_echo_goes_off_does_not_stand_in_for_the_prompt() {
        let session = answering(
            &asking(
                "printf 'about to ask\\n' >&2; stty -echo; sleep 0.2; \
                 printf 'PIN: ' >&2; read -r answer; sleep 0.2; stty echo; \
                 printf '\\n' >&2; printf 'got=%s\\n' \"$answer\"",
            ),
            Some(&in_place()),
            &secret("87654321"),
            1,
            "12345678",
            &Recorded::default(),
            PATIENT,
        )
        .expect("commentary before the prompt is not a prompt");

        assert_eq!(session.status, 0);
        assert_eq!(session.answered, 1, "the one prompt was not answered once");
        assert_eq!(session.stdout, b"got=87654321\n");
    }

    #[test]
    fn a_closing_newline_with_echo_still_disabled_is_not_another_prompt() {
        let session = answering(
            &asking(
                "stty -echo; printf 'PIN: ' >&2; read -r answer; \
                 printf '\\n' >&2; sleep 0.2; stty echo; printf 'got=%s\\n' \"$answer\"",
            ),
            Some(&in_place()),
            &secret("87654321"),
            1,
            "12345678",
            &Recorded::default(),
            PATIENT,
        )
        .expect("closing a prompt does not open another one");

        assert_eq!(session.status, 0);
        assert_eq!(session.stdout, b"got=87654321\n");
    }

    /// A value and its confirmation, which is the shape `change-pin` asks in.
    ///
    /// Two prompts, one value, and the terminal set and restored around each read
    /// the way `click` does it — so the run has no observable gap between one
    /// prompt and the next, which is the case this wrapper is built not to need.
    #[test]
    fn a_value_and_its_confirmation_are_both_answered_with_the_one_value() {
        let recorded = Recorded::default();
        let session = answering(
            &asking(
                "for label in new again; do \
                   stty -echo; printf '%s: ' \"$label\" >&2; read -r answer; stty echo; \
                   printf '\\n' >&2; printf '%s=%s\\n' \"$label\" \"$answer\"; \
                 done",
            ),
            Some(&in_place()),
            &secret("22222222"),
            2,
            "12345678",
            &recorded,
            PATIENT,
        )
        .expect("the wrapper answers a value and its confirmation");

        assert_eq!(session.status, 0);
        assert_eq!(session.answered, 2, "not every prompt was answered");
        assert_eq!(
            String::from_utf8_lossy(&session.stdout).trim_end(),
            "new=22222222\nagain=22222222",
            "the value did not reach both prompts"
        );
    }

    /// A tool that asks one more question than the bound allows is not answered.
    #[test]
    fn a_prompt_past_the_bound_aborts_with_nothing_further_submitted() {
        let recorded = Recorded::default();
        let refusal = answering(
            &asking(
                "for label in one two; do \
                   stty -echo; printf '%s: ' \"$label\" >&2; read -r answer; stty echo; \
                   printf '\\n' >&2; printf '%s=%s\\n' \"$label\" \"$answer\"; \
                 done; printf 'never reached\\n'",
            ),
            Some(&in_place()),
            &secret("111111"),
            1,
            "12345678",
            &recorded,
            PATIENT,
        );

        assert!(
            matches!(
                refusal,
                Err(Error::CardPinRejected { ref serial }) if serial == "12345678"
            ),
            "a prompt past the bound was answered anyway"
        );
    }

    #[test]
    fn a_second_prompt_aborts_rather_than_spending_another_retry() {
        let recorded = Recorded::default();
        let refusal = answering(
            &asking(
                "stty -echo; printf 'PIN: ' >&2; read -r one; stty echo; printf '\\n' >&2; \
                 stty -echo; printf 'PIN again: ' >&2; read -r two; stty echo; \
                 printf 'never reached\\n'",
            ),
            Some(&in_place()),
            &secret("87654321"),
            1,
            "12345678",
            &recorded,
            PATIENT,
        );

        assert!(
            matches!(
                refusal,
                Err(Error::CardPinRejected { ref serial }) if serial == "12345678"
            ),
            "a second prompt is not a rejected first answer"
        );
    }

    #[test]
    fn a_command_that_never_asks_runs_to_completion_unanswered() {
        let recorded = Recorded::default();
        let session = answering(
            &asking("printf 'no prompt here\\n' >&2; printf 'done\\n'"),
            Some(&in_place()),
            &secret("87654321"),
            1,
            "12345678",
            &recorded,
            PATIENT,
        )
        .expect("a command that asks nothing is not a failure");

        assert_eq!(session.status, 0);
        assert_eq!(session.answered, 0);
        assert_eq!(String::from_utf8_lossy(&session.stdout).trim_end(), "done");
    }

    #[test]
    fn standard_output_is_a_pipe_and_standard_error_is_the_terminal() {
        let recorded = Recorded::default();
        let session = answering(
            &asking(
                "if [ -t 1 ]; then printf 'stdout=terminal\\n'; else printf 'stdout=pipe\\n'; fi; \
                 if [ -t 2 ]; then printf 'stderr=terminal\\n'; else printf 'stderr=pipe\\n'; fi; \
                 if [ -t 0 ]; then printf 'stdin=terminal\\n'; else printf 'stdin=pipe\\n'; fi",
            ),
            Some(&in_place()),
            &secret("87654321"),
            1,
            "12345678",
            &recorded,
            PATIENT,
        )
        .expect("a command that only asks questions of its streams");

        let reported = String::from_utf8_lossy(&session.stdout).into_owned();
        assert!(reported.contains("stdout=pipe"), "{reported}");
        assert!(reported.contains("stderr=terminal"), "{reported}");
        assert!(reported.contains("stdin=terminal"), "{reported}");
    }

    #[test]
    fn a_command_that_stalls_ends_the_run_rather_than_holding_the_terminal() {
        let recorded = Recorded::default();
        let refusal = answering(
            &asking("read -r nothing"),
            Some(&in_place()),
            &secret("87654321"),
            1,
            "12345678",
            &recorded,
            Duration::from_millis(300),
        );

        assert!(
            matches!(refusal, Err(Error::PluginStalled { .. })),
            "a command that waits forever was not refused"
        );
    }

    #[test]
    fn a_command_that_cannot_be_run_is_refused_by_name() {
        let recorded = Recorded::default();
        let refusal = answering(
            &Command::new("safix-no-such-plugin-command"),
            Some(&in_place()),
            &secret("87654321"),
            1,
            "12345678",
            &recorded,
            Duration::from_secs(1),
        );

        assert!(
            matches!(refusal, Err(Error::PluginUnavailable { .. })),
            "a program that does not exist was not refused by name"
        );
    }

    /// Without a leader the command is refused and not run, rather than run in
    /// this process's session, where a prompt on `/dev/tty` would reach the
    /// operator's terminal.
    #[test]
    fn without_a_session_leader_the_command_is_not_run() {
        let witness =
            std::env::temp_dir().join(format!("safix-pty-without-a-leader-{}", std::process::id()));
        let _ = std::fs::remove_file(&witness);
        let recorded = Recorded::default();
        let refusal = answering(
            &asking(&format!("touch '{}'", witness.display())),
            None,
            &secret("87654321"),
            1,
            "12345678",
            &recorded,
            PATIENT,
        );

        assert!(
            matches!(refusal, Err(Error::CardSessionUnavailable { .. })),
            "a run with no session leader was not refused as one"
        );
        assert!(
            !witness.exists(),
            "the command ran without a session leader"
        );
    }

    /// A leader's refusal is read from its status and its line together, so a
    /// tool that exits 125 by itself is not taken for a leader that refused.
    #[test]
    fn a_leaders_refusal_needs_both_its_status_and_its_line() {
        let command = asking("true");
        let line = format!("{SESSION_MARK} could not start a session\n");

        assert!(matches!(
            leader_refusal(i32::from(SESSION_REFUSED), &line, &command),
            Some(Error::CardSessionUnavailable { .. })
        ));
        assert!(matches!(
            leader_refusal(i32::from(TOOL_NOT_EXECUTED), &line, &command),
            Some(Error::PluginUnavailable { .. })
        ));
        assert!(leader_refusal(i32::from(SESSION_REFUSED), "PIN: \n", &command).is_none());
        assert!(leader_refusal(1, &line, &command).is_none());
    }
}
