//! The controlling terminal's attributes: the mode a full-screen picker puts it
//! in, the echo a run that will read a hidden value takes off before its slow
//! work, and the one record of what to put back.
//!
//! Every change this command makes to a terminal's attributes is recorded here
//! through [`remember`] before it is made, by whichever change came first, so
//! the paths that end the process without running a destructor — a caught
//! signal in [`abort`](crate::abort), a stream that cannot be written in
//! [`output`](crate::output) — put the terminal back through [`restore`]. The
//! guards' own [`Drop`] covers a return, a refusal and a panic.
//!
//! A picker refuses where `prompt` degrades. `prompt` falls back to standard
//! input when `/dev/tty` does not open, because a value read from a pipe is
//! still the value the operator sent; a picker with no terminal has nothing to
//! draw on and no keystrokes to read, so degrading is not a lesser mode but an
//! unusable one, and the refusal is
//! [`Error::PickerNeedsTerminal`](safix_core::Error::PickerNeedsTerminal).

use std::fs::File;
use std::sync::Mutex;

use rustix::termios::{
    InputModes, LocalModes, OptionalActions, SpecialCodeIndex, Termios, tcgetattr, tcsetattr,
};

/// The terminal both this module and [`prompt`](crate::prompt) open.
///
/// One constant and two openers, so the two cannot come to disagree about what
/// they open.
pub(crate) const DEVICE: &str = "/dev/tty";

/// How long the highlight has to rest before the value under it is decrypted.
///
/// Tenths of a second, because that is the unit `VTIME` counts in: the read
/// below returns after this long with nothing rather than blocking, which is
/// what lets one loop serve both keystrokes and a quiet period without a poll.
const READ_DECISECONDS: u8 = 1;

/// The attributes the terminal had before this run first changed them, for
/// the paths that run no destructor to put back.
///
/// The first change records them and the later ones, made while it holds,
/// leave them alone: what a signal must restore is the operator's own
/// terminal, not the state an inner change found.
static SAVED: Mutex<Option<Termios>> = Mutex::new(None);

/// The terminal, opened for reading and writing, when there is one.
///
/// Write-opened first and then re-opened read-write, mirroring
/// [`prompt`](crate::prompt)'s own probe, which mirrors the retired shell
/// runtime's `{ : >/dev/tty; } 2>/dev/null`: a controlling terminal that has
/// gone away is a `/dev/tty` that exists as a path and fails to open.
pub(crate) fn probe() -> Option<File> {
    if File::options().write(true).open(DEVICE).is_err() {
        return None;
    }
    File::options().read(true).write(true).open(DEVICE).ok()
}

/// Record `original` as what to put back, unless an earlier change already
/// recorded the terminal's own attributes.
///
/// True when this call recorded them, which makes the caller the one to
/// [`forget`] them once it has put them back.
pub(crate) fn remember(original: &Termios) -> bool {
    let Ok(mut saved) = SAVED.lock() else {
        return false;
    };
    if saved.is_some() {
        return false;
    }
    *saved = Some(original.clone());
    true
}

/// Drop the record, once the change that made it has been undone.
pub(crate) fn forget() {
    if let Ok(mut saved) = SAVED.lock() {
        *saved = None;
    }
}

/// Put back whatever was recorded, or do nothing when nothing was.
///
/// Called from the signal handler's thread and from a failed write, where no
/// [`Drop`] runs.
pub(crate) fn restore() {
    let Ok(saved) = SAVED.lock() else {
        return;
    };
    let Some(attributes) = saved.as_ref() else {
        return;
    };
    if let Ok(terminal) = File::options().write(true).open(DEVICE) {
        let _ = tcsetattr(&terminal, OptionalActions::Now, attributes);
    }
}

/// Echo off on the controlling terminal for as long as this lives.
///
/// Taken by a run that will read a hidden value at the terminal, before its
/// slow work, so a value typed while the declarations evaluate is never echoed
/// onto the operator's screen. Line editing and the signal characters stay as
/// they were: `^C` still interrupts the evaluation, and the prompt that reads
/// the value discards what was typed before it was shown, so the line
/// discipline's buffer is never read as a value.
pub(crate) struct Hushed {
    /// The terminal whose echo was turned off.
    terminal: File,
    /// Its attributes before.
    restore: Termios,
    /// Whether this guard recorded them, and so is the one to drop the record.
    recorded: bool,
}

/// Echo off on the controlling terminal, or nothing when there is no terminal
/// or its attributes will not read or change.
pub(crate) fn hush() -> Option<Hushed> {
    let terminal = probe()?;
    let restore = tcgetattr(&terminal).ok()?;
    let mut quiet = restore.clone();
    quiet.local_modes.remove(LocalModes::ECHO);
    let recorded = remember(&restore);
    let guard = Hushed {
        terminal,
        restore,
        recorded,
    };
    tcsetattr(&guard.terminal, OptionalActions::Now, &quiet).ok()?;
    Some(guard)
}

impl Drop for Hushed {
    fn drop(&mut self) {
        let _ = tcsetattr(&self.terminal, OptionalActions::Now, &self.restore);
        if self.recorded {
            forget();
        }
    }
}

/// The terminal a picker draws on, out of the line discipline's hands for as
/// long as this lives.
///
/// Taken in two steps, because the picker is reached only after the
/// declarations have been evaluated, and that evaluation is the slow part of a
/// run. [`Raw::early`] is the first thing a run that may draw a picker does to
/// the terminal, before anything slow: it clears `ECHO` and `ICANON`, so keys
/// typed while the evaluation runs are neither echoed onto the operator's
/// screen nor edited by the line discipline, and wait byte for byte to be read
/// as the picker's query. `ISIG` stays set until then, so `^C` still
/// interrupts an evaluation, through the signal path that puts these
/// attributes back. [`Raw::engage`] clears the rest when the picker starts.
///
/// [`Silenced`](crate::prompt)'s shape, with one difference: a terminal whose
/// attributes cannot be read is a refusal here where a prompt proceeds. A
/// picker that could not clear `ICANON` would read nothing until the operator
/// pressed return, and a picker that could not clear `ECHO` would draw the
/// query twice.
pub(crate) struct Raw {
    /// The terminal whose attributes were changed.
    terminal: File,
    /// What they were.
    restore: Termios,
    /// Whether this guard recorded them, and so is the one to drop the record.
    recorded: bool,
}

impl Raw {
    /// The controlling terminal with echo and line editing off, or nothing when
    /// there is none or its attributes will not read.
    pub(crate) fn early() -> Option<Self> {
        Self::over(probe()?)
    }

    /// Echo and line editing off over this terminal.
    ///
    /// The attributes are recorded for the signal path before they are
    /// changed, so no signal can arrive between the change and the record of
    /// what to put back.
    fn over(terminal: File) -> Option<Self> {
        let restore = tcgetattr(&terminal).ok()?;
        let mut quiet = restore.clone();
        quiet
            .local_modes
            .remove(LocalModes::ECHO | LocalModes::ICANON);
        let recorded = remember(&restore);
        let guard = Self {
            terminal,
            restore,
            recorded,
        };
        tcsetattr(&guard.terminal, OptionalActions::Now, &quiet).ok()?;
        Some(guard)
    }

    /// Raw mode: signals, extensions and flow control off as well, and a read
    /// that times out. False when the terminal refused the change.
    pub(crate) fn engage(&self) -> bool {
        let mut raw = self.restore.clone();
        raw.local_modes
            .remove(LocalModes::ECHO | LocalModes::ICANON | LocalModes::ISIG | LocalModes::IEXTEN);
        raw.input_modes.remove(InputModes::IXON);
        // A read that returns after a tenth of a second with nothing, rather
        // than blocking until a key arrives. It is what makes the quiet period
        // the preview waits for observable from inside a blocking read loop.
        raw.special_codes[SpecialCodeIndex::VMIN] = 0;
        raw.special_codes[SpecialCodeIndex::VTIME] = READ_DECISECONDS;
        tcsetattr(&self.terminal, OptionalActions::Now, &raw).is_ok()
    }

    /// The terminal the picker draws on and reads keystrokes from.
    pub(crate) const fn terminal(&self) -> &File {
        &self.terminal
    }
}

impl Drop for Raw {
    fn drop(&mut self) {
        let _ = tcsetattr(&self.terminal, OptionalActions::Now, &self.restore);
        if self.recorded {
            forget();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{DEVICE, Raw};
    use rustix::termios::{InputModes, LocalModes, SpecialCodeIndex, tcgetattr};

    /// The device constant is the device the prompt opens.
    ///
    /// Held by reading `prompt.rs` itself rather than by calling into it: the
    /// claim is that there is one spelling of the path in this crate, and a
    /// second literal is exactly the drift the constant exists to prevent.
    #[test]
    fn the_prompt_opens_the_device_this_module_names() {
        let prompt = include_str!("prompt.rs");
        assert!(
            prompt.contains("tty::DEVICE"),
            "prompt.rs no longer opens the device this module names"
        );
        assert_eq!(
            prompt.matches("\"/dev/tty\"").count(),
            0,
            "prompt.rs carries a second /dev/tty literal beside tty::DEVICE"
        );
        assert_eq!(DEVICE, "/dev/tty");
    }

    /// The early step clears echo and line editing and leaves signals on; the
    /// engaged guard clears each of the five bits; and dropping it puts every
    /// one of them back.
    ///
    /// Per bit rather than in aggregate, so that dropping one of them from the
    /// cleared set reddens that bit alone.
    #[test]
    fn raw_mode_clears_five_bits_and_restores_them() {
        use rustix::pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt};

        let Ok(master) = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY) else {
            return;
        };
        assert!(
            grantpt(&master).is_ok(),
            "the pseudoterminal is not granted"
        );
        assert!(
            unlockpt(&master).is_ok(),
            "the pseudoterminal is not unlocked"
        );
        let Ok(name) = ptsname(&master, Vec::new()) else {
            return;
        };
        let Ok(terminal) = std::fs::File::options()
            .read(true)
            .write(true)
            .open(String::from_utf8_lossy(name.as_bytes()).into_owned())
        else {
            return;
        };

        let Ok(before) = tcgetattr(&terminal) else {
            return;
        };
        {
            let Ok(taken) = terminal.try_clone() else {
                return;
            };
            let guard = Raw::over(taken);
            assert!(guard.is_some(), "the terminal was not taken");
            let Ok(early) = tcgetattr(&terminal) else {
                return;
            };
            for bit in [LocalModes::ECHO, LocalModes::ICANON] {
                assert!(
                    !early.local_modes.contains(bit),
                    "the early step left {bit:?} set"
                );
            }
            // A ^C typed while the declarations evaluate still interrupts the
            // run, so the early step leaves the signal characters alone.
            assert!(
                early.local_modes.contains(LocalModes::ISIG),
                "the early step cleared ISIG"
            );
            assert!(
                guard.as_ref().is_some_and(Raw::engage),
                "raw mode was not entered"
            );
            let Ok(during) = tcgetattr(&terminal) else {
                return;
            };
            for bit in [
                LocalModes::ECHO,
                LocalModes::ICANON,
                LocalModes::ISIG,
                LocalModes::IEXTEN,
            ] {
                assert!(
                    !during.local_modes.contains(bit),
                    "raw mode left {bit:?} set"
                );
            }
            assert!(
                !during.input_modes.contains(InputModes::IXON),
                "raw mode left IXON set"
            );
            // The timed read the picker's quiet period is measured with: a read
            // that returns with nothing after a tenth of a second rather than
            // blocking until a key arrives.
            assert_eq!(
                during.special_codes[SpecialCodeIndex::VMIN],
                0,
                "raw mode left a minimum byte count on the read"
            );
            assert_eq!(
                during.special_codes[SpecialCodeIndex::VTIME],
                1,
                "raw mode left the read untimed"
            );
        }

        let Ok(after) = tcgetattr(&terminal) else {
            return;
        };
        // `PENDIN` and `FLUSHO` are the kernel's own transient state — "retype
        // the pending input" and "output is being flushed" — set and cleared by
        // the line discipline rather than by any `tcsetattr`. darwin reports a
        // fresh pseudoterminal with `PENDIN` raised and drops it on the first
        // attribute write, so a byte-for-byte comparison would fail there on
        // a bit no restore could put back. What the restore owes is the bits
        // it cleared, and those are compared with the transient two masked.
        let transient = LocalModes::PENDIN | LocalModes::FLUSHO;
        assert_eq!(
            after.local_modes.difference(transient),
            before.local_modes.difference(transient),
            "the local modes were not restored"
        );
        assert_eq!(
            after.input_modes, before.input_modes,
            "the input modes were not restored"
        );
        for code in [SpecialCodeIndex::VMIN, SpecialCodeIndex::VTIME] {
            assert_eq!(
                after.special_codes[code], before.special_codes[code],
                "{code:?} was not restored"
            );
        }
    }
}
