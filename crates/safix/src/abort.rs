//! What an interrupted run leaves behind, and how it comes not to.
//!
//! A write prepares a candidate document beside its target and renames it into
//! place. Between those two moments the tree holds a file the operator did not
//! ask for, and the two ways a run ends there are a refusal — which
//! [`scratch::Guard`](safix_core::scratch::Guard) covers, because it is a return
//! — and a signal, which nothing in the language covers, because the process is
//! killed rather than unwound.
//!
//! So `SIGINT`, `SIGTERM`, `SIGHUP` and `SIGQUIT` are caught. The handler
//! sweeps the scratch registry and exits 130, 143, 129 or 131, which are the
//! codes a shell reports for a process ended by those signals and therefore the
//! codes an operator already reads for an interrupted `safix`. Catching
//! `SIGQUIT` also means no core image is written of a process that may hold
//! decrypted values.
//!
//! While `safix run` waits on its child, a caught signal is the child's: the
//! handler forwards it and neither sweeps nor exits, and the run sweeps and
//! exits with the child's status once the child has been waited on. That
//! starts before the spawn returns, since the child is already running by
//! then: a signal caught while the child is being started waits until the start
//! names the child, or fails and leaves the signal the run's own. `SIGTERM`
//! is always forwarded. The three signals a terminal generates are forwarded
//! only when safix is not in the terminal's foreground process group: when it
//! is, the terminal already delivered them to the child, which shares the
//! group, and forwarding would deliver them twice.
//!
//! The sweep runs on an ordinary thread rather than inside a signal handler:
//! `signal-hook`'s iterator delivers through a self-pipe, so what runs here is
//! not restricted to async-signal-safe calls and may open files, take a lock and
//! exit. The cost is that a signal arriving in the microseconds between a path
//! being registered and the file at it being created finds nothing to sweep,
//! which is why the registration happens first and the creation second.
//!
//! The same signals are also recorded inside the signal handler itself, in
//! [`safix_core::scratch::signal_record`], which `scratch::interrupted` reads.
//! A keyboard interrupt reaches the whole foreground group, so a subprocess the
//! run is waiting on dies of it, and the run's own thread can find that failed
//! child and reach its exit before the handler thread has been scheduled at
//! all. A signal sent to the run alone while `sops` writes a candidate is the
//! same race from the other side: `sops` can finish and the run's thread can
//! reach the rename first. Without the record the operator's Ctrl-C would be
//! reported as the subprocess failing, or a candidate renamed into place under
//! an interrupt, on whichever runs the thread scheduler happened to favour.

use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use signal_hook::consts::{SIGHUP, SIGINT, SIGQUIT, SIGTERM};
use signal_hook::iterator::Signals;

// SSH runs in separate process groups. The coordinator owns the wait and exit status.
static DRAINING: AtomicBool = AtomicBool::new(false);

pub(super) fn drain_transfers() {
    DRAINING.store(true, Ordering::SeqCst);
}

/// What the process exits with when interrupted at the keyboard.
pub const INTERRUPTED: i32 = 130;

/// What the process exits with when asked to terminate.
pub const TERMINATED: i32 = 143;

/// What the process exits with when its terminal hangs up.
pub const HUNG_UP: i32 = 129;

/// What the process exits with when asked to quit.
pub const QUIT: i32 = 131;

/// Whether standard output was in blocking mode when the secretspec endpoint
/// took it.
///
/// The endpoint writes it in non-blocking mode and puts it back when it stops
/// serving, but the exit below runs no destructor. The mode belongs to the open
/// file description, which a terminal-launched shell or a parent may share, so
/// the handler puts it back as it puts back the terminal's attributes.
static STDOUT_WAS_BLOCKING: AtomicBool = AtomicBool::new(false);

/// Record standard output's mode for [`catch_signals`] to put back.
pub fn note_blocking_stdout() {
    if let Ok(flags) = rustix::fs::fcntl_getfl(std::io::stdout()) {
        STDOUT_WAS_BLOCKING.store(
            !flags.contains(rustix::fs::OFlags::NONBLOCK),
            Ordering::SeqCst,
        );
    }
}

/// Turn standard output's non-blocking flag off if [`note_blocking_stdout`]
/// found it off.
fn restore_blocking_stdout() {
    if STDOUT_WAS_BLOCKING.load(Ordering::SeqCst)
        && let Ok(flags) = rustix::fs::fcntl_getfl(std::io::stdout())
    {
        let _ = rustix::fs::fcntl_setfl(
            std::io::stdout(),
            flags.difference(rustix::fs::OFlags::NONBLOCK),
        );
    }
}

/// The status a signal ends a run with.
const fn status_for(signal: i32) -> i32 {
    match signal {
        SIGINT => INTERRUPTED,
        SIGHUP => HUNG_UP,
        SIGQUIT => QUIT,
        _ => TERMINATED,
    }
}

/// Whether a signal caught while a delivery child runs is forwarded to it.
///
/// `SIGTERM` always: it is what a supervisor sends to the process it started.
/// `SIGINT`, `SIGQUIT` and `SIGHUP` only when safix is not in the terminal's
/// foreground process group, since otherwise the terminal already delivered
/// them to the child.
// Drill: returning true for every signal turns
// `a_foreground_interrupt_is_not_forwarded` red.
pub(crate) const fn forward(signal: i32, foreground: bool) -> bool {
    match signal {
        SIGTERM => true,
        SIGINT | SIGQUIT | SIGHUP => !foreground,
        _ => false,
    }
}

/// Whether this process's group is the foreground group of its controlling
/// terminal.
fn foreground() -> bool {
    let ours = rustix::process::getpgrp();
    let terminal = std::fs::File::open("/dev/tty")
        .ok()
        .and_then(|tty| rustix::termios::tcgetpgrp(&tty).ok())
        .or_else(|| rustix::termios::tcgetpgrp(std::io::stdin()).ok());
    terminal == Some(ours)
}

/// Send `signal` to the delivery child.
fn relay(pid: u32, signal: i32) {
    let target = i32::try_from(pid)
        .ok()
        .and_then(rustix::process::Pid::from_raw);
    let named = rustix::process::Signal::from_named_raw(signal);
    if let (Some(target), Some(named)) = (target, named) {
        let _ = rustix::process::kill_process(target, named);
    }
}

/// Catch the signals a write has to be swept up after.
///
/// Installed for every subcommand rather than only the writing ones: the
/// registry is empty on a read path, so the sweep is a no-op there, and a
/// handler installed conditionally is one that is absent exactly when a future
/// subcommand forgets to ask for it.
///
/// A failure to install is not fatal. The signals keep their default
/// dispositions, which means an interrupted write can leave its candidate
/// document behind — the same outcome as a `SIGKILL`, which nothing can catch.
///
/// The terminal is put back before the sweep and not after. This handler ends
/// the process with [`std::process::exit`], so no `Drop` runs and neither the
/// picker's raw-mode guard nor a prompt's echo guard restores anything on this
/// path; and the sweep waits on whatever `sops` subprocess is in flight, which
/// is a wait the operator must not sit through looking at a terminal with no
/// echo and no `^C`.
pub fn catch_signals() {
    let Ok(mut signals) = Signals::new([SIGINT, SIGTERM, SIGHUP, SIGQUIT]) else {
        return;
    };
    for signal in [SIGINT, SIGTERM, SIGHUP, SIGQUIT] {
        if let Ok(status) = usize::try_from(status_for(signal)) {
            let _ = signal_hook::flag::register_usize(
                signal,
                Arc::clone(safix_core::scratch::signal_record()),
                status,
            );
        }
    }
    std::thread::spawn(move || {
        let mut caught = signals.forever();
        let signal = loop {
            let Some(signal) = caught.next() else {
                return;
            };
            if DRAINING.load(Ordering::SeqCst) {
                safix_core::scratch::interrupt(status_for(signal));
                continue;
            }
            // A delivery child is reading what a sweep would remove, so its
            // run sweeps once it has been waited on; the signal is the child's.
            if let Some(pid) = claimed_by_child(
                safix_core::scratch::signal_record(),
                safix_core::scratch::delivered(),
            ) {
                if forward(signal, foreground()) {
                    relay(pid, signal);
                }
                continue;
            }
            break signal;
        };
        let status = status_for(signal);
        // Before anything that can block: a picker's raw mode, a prompt's echo
        // and the endpoint's non-blocking output are this thread's to undo,
        // because the exit below runs no destructor.
        crate::tty::restore();
        restore_blocking_stdout();
        // Announced before the sweep, because the sweep waits for whatever
        // subprocess is in flight and the run's own thread checks this the
        // moment that subprocess is waited on. Whichever of the two reaches the
        // exit first, the status and the swept state are the same.
        safix_core::scratch::interrupt(status);
        safix_core::add::cancel();
        safix_core::scratch::cleanup();
        std::process::exit(status);
    });
}

/// The delivery child a caught signal belongs to, if one is running, with the
/// record the handler wrote at delivery cleared: the signal is the child's, so
/// no check the run makes afterwards may read it as the run's own.
fn claimed_by_child(record: &AtomicUsize, child: Option<u32>) -> Option<u32> {
    if child.is_some() {
        record.store(0, Ordering::SeqCst);
    }
    child
}

/// A status from the runtime as this process's own.
///
/// `sops` exits with codes above 255 for nothing, but a status that does not fit
/// is reported as a plain failure rather than truncated to whatever its low
/// eight bits happen to be — a truncation that landed on zero would report a
/// refusal as a success.
#[must_use]
pub fn exit_code(status: i32) -> ExitCode {
    ExitCode::from(u8::try_from(status).unwrap_or(1))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A signal that belongs to a delivery child is cleared from the record, so
    /// it cannot stop the run that forwarded it; with no child it stays.
    ///
    /// Drill: dropping the clear turns the first assertion red.
    #[test]
    fn a_signal_claimed_by_a_delivery_child_is_cleared_from_the_record() {
        let record = AtomicUsize::new(130);
        assert_eq!(claimed_by_child(&record, Some(42)), Some(42));
        assert_eq!(record.load(Ordering::SeqCst), 0);

        let record = AtomicUsize::new(130);
        assert_eq!(claimed_by_child(&record, None), None);
        assert_eq!(record.load(Ordering::SeqCst), 130);
    }

    #[test]
    fn a_foreground_interrupt_is_not_forwarded() {
        for signal in [SIGINT, SIGQUIT, SIGHUP] {
            assert!(!forward(signal, true));
            assert!(forward(signal, false));
        }
        assert!(forward(SIGTERM, true));
        assert!(forward(SIGTERM, false));
    }

    #[test]
    fn each_signal_ends_a_run_as_a_shell_reports_it() {
        assert_eq!(status_for(SIGINT), 130);
        assert_eq!(status_for(SIGHUP), 129);
        assert_eq!(status_for(SIGQUIT), 131);
        assert_eq!(status_for(SIGTERM), 143);
    }
}
