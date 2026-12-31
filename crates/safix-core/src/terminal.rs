//! The terminal an embedding program may be holding, as this library sees it.
//!
//! The command holds the controlling terminal with echo off for the whole of a
//! run that may ask for a hidden value, so keys typed while the run works are
//! never shown. A child this library starts with the terminal as its standard
//! input reads it in whatever mode it finds it, so such a child must find the
//! terminal as the operator left it rather than as the run holds it. That is the
//! one thing this module is for: the program installs a [`Lender`], and the
//! library lends the terminal back for the lifetime of each such child.
//!
//! A child that sets the modes it needs itself — `sops` and the age plugins it
//! starts, a `pinentry`, `ykman` and `age-plugin-yubikey` on the pseudo-terminal
//! [`enroll::pty`](crate::enroll::pty) gives them — is not lent the terminal:
//! each of them turns echo on or off for its own read and puts back what it
//! found, and lending would show what the operator typed during the run's slow
//! work, which the hold exists to prevent.
//!
//! With no lender installed, which is every embedder that holds nothing, lending
//! does nothing.
//!
//! It is also the only place this library writes text of its own to a terminal:
//! names, paths and descriptions come from a repository others can push to, so
//! [`say`] and [`ask`] write them through [`inert`]. The build check
//! `safix-signed-storage` refuses another route to a stream or a terminal.

use std::borrow::Cow;
use std::io::{BufRead as _, IsTerminal as _, Write as _};
use std::sync::OnceLock;

/// `text` with each character a terminal acts on written as `\u{…}`: every
/// control character but a line feed and a tab, the line and paragraph
/// separators, and the marks that reorder the text around them.
#[must_use]
pub fn inert(text: &str) -> Cow<'_, str> {
    if !text.chars().any(acted_on) {
        return Cow::Borrowed(text);
    }
    let mut shown = String::with_capacity(text.len());
    for character in text.chars() {
        if acted_on(character) {
            shown.extend(character.escape_unicode());
        } else {
            shown.push(character);
        }
    }
    Cow::Owned(shown)
}

/// `text` as [`inert`] shows it and on one line: declared prose shown beside
/// something else on its line, which a line break in it could forge.
#[must_use]
pub fn inline(text: &str) -> String {
    inert(&text.split_whitespace().collect::<Vec<_>>().join(" ")).into_owned()
}

/// Whether unescaped output could change what the terminal shows.
#[must_use]
pub const fn acted_on(character: char) -> bool {
    match character {
        '\n' | '\t' => false,
        '\u{61c}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}' => {
            true
        }
        _ => character.is_control(),
    }
}

/// Write one line to standard error through [`inert`].
pub(crate) fn line(text: std::fmt::Arguments<'_>) {
    let text = format!("{text}\n");
    let _ = std::io::stderr().write_all(inert(&text).as_bytes());
}

/// [`line`] with formatting.
macro_rules! say {
    ($($arg:tt)*) => { $crate::terminal::line(format_args!($($arg)*)) };
}
pub(crate) use say;

/// Ask on the controlling terminal, where a script's input cannot answer.
///
/// `shown` is what the answer approves. It has already been written to
/// standard error, and is repeated where that is not a terminal, so nobody
/// approves what they were not shown. `None` when no terminal opens.
pub(crate) fn ask(shown: &str, question: &str) -> Option<bool> {
    let tty = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
        .ok()?;
    ask_on(tty, shown, question)
}

fn ask_on(mut tty: std::fs::File, shown: &str, question: &str) -> Option<bool> {
    rustix::termios::tcflush(&tty, rustix::termios::QueueSelector::IFlush).ok()?;
    if !std::io::stderr().is_terminal() {
        tty.write_all(inert(shown).as_bytes()).ok()?;
    }
    tty.write_all(inert(question).as_bytes()).ok()?;
    let mut answer = String::new();
    std::io::BufReader::new(tty).read_line(&mut answer).ok()?;
    Some(matches!(answer.trim(), "y" | "yes"))
}

/// How an embedding program gives its terminal back for a child's lifetime and
/// takes it again afterwards.
///
/// Two plain functions, because the state they act on is the program's own
/// process-wide terminal record and not anything this library holds.
#[derive(Debug, Clone, Copy)]
pub struct Lender {
    /// Put the terminal in the state the operator had it in.
    pub lend: fn(),
    /// Put back the state the program holds it in.
    pub reclaim: fn(),
}

static LENDER: OnceLock<Lender> = OnceLock::new();

/// Install the program's lender, once per process.
///
/// False when one was already installed, which is then the one in force.
pub fn install(lender: Lender) -> bool {
    LENDER.set(lender).is_ok()
}

/// The terminal lent to a child for as long as this lives.
pub(crate) struct Lent(Option<Lender>);

/// Lend the terminal, if a lender is installed, until the guard is dropped.
pub(crate) fn lent() -> Lent {
    let lender = LENDER.get().copied();
    if let Some(lender) = lender {
        (lender.lend)();
    }
    Lent(lender)
}

impl Drop for Lent {
    fn drop(&mut self) {
        if let Some(lender) = self.0 {
            (lender.reclaim)();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{inert, inline};

    #[test]
    fn a_queued_yes_cannot_approve_the_next_question() {
        use rustix::fs::{Mode, OFlags, open};
        use rustix::pty::{OpenptFlags, grantpt, openpt, ptsname, unlockpt};
        let control = openpt(OpenptFlags::RDWR | OpenptFlags::NOCTTY).unwrap();
        grantpt(&control).unwrap();
        unlockpt(&control).unwrap();
        let slave = open(
            ptsname(&control, Vec::new()).unwrap(),
            OFlags::RDWR | OFlags::NOCTTY | OFlags::NONBLOCK,
            Mode::empty(),
        )
        .unwrap();
        rustix::io::write(&control, b"yes\n").unwrap();
        let mut echo = [0; 8];
        rustix::io::read(&control, &mut echo).unwrap();
        assert_ne!(super::ask_on(slave.into(), "", "Approve? "), Some(true));
    }

    #[test]
    fn what_a_terminal_acts_on_is_spelled_out() {
        assert_eq!(
            inert("a\u{1b}[2K\rb\n\tc\u{9b}\u{202e}"),
            "a\\u{1b}[2K\\u{d}b\n\tc\\u{9b}\\u{202e}"
        );
        assert_eq!(inert("clé 鍵 🔑"), "clé 鍵 🔑");
        assert_eq!(inline("one\n  two\u{1b}c\n"), "one two\\u{1b}c");
    }
}
