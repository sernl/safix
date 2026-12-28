//! Standard output and standard error, and what a stream that cannot be
//! written ends.
//!
//! Every byte the command writes to either stream goes through [`Stdout`] or
//! [`Stderr`], directly or through the [`out!`], [`outln!`], [`err!`] and
//! [`errln!`] macros. A write that fails ends the run through [`ended`], which
//! does what a caught interrupting signal does: put the terminal back, sweep
//! the scratch registry, and exit. A reader that closed the pipe early, as
//! `safix list | head -1` does, therefore leaves the repository as an interrupt
//! at the same point would, and the run stops at the write rather than going on
//! to change things whose report nobody can read.
//!
//! The standard library's `print!` family panics instead. The panic unwinds,
//! so the scratch guards still run, but it writes a panic message where a
//! refusal belongs and exits 101, and nothing stops a panic from being caught
//! and the run carrying on.
//!
//! Restoring the default `SIGPIPE` disposition would end the process at the
//! write too, but by the kernel: no sweep would run, so a candidate document
//! or a staging directory being prepared at that moment would be left behind.
//! The signal stays ignored, as the Rust runtime leaves it, and the write's
//! `EPIPE` is handled here.

use std::borrow::Cow;
use std::io::{self, Write};

/// The status a run whose reader closed its pipe ends with: the one a shell
/// reports for a process killed by `SIGPIPE`, so a pipeline reads it the same
/// way it would read any other command's.
pub const CLOSED: i32 = 141;

/// The status a run ends with when a stream fails for any other reason, such as
/// a full disk under a redirection: the status of a refusal, since there is no
/// stream left to say more on.
pub const FAILED: i32 = 1;

/// End the run because one of its streams cannot be written.
///
/// The same sequence as [`crate::abort::catch_signals`]'s handler, for the
/// same reason: [`std::process::exit`] runs no destructor.
pub fn ended(cause: &io::Error) -> ! {
    let status = if cause.kind() == io::ErrorKind::BrokenPipe {
        CLOSED
    } else {
        FAILED
    };
    crate::tty::restore();
    safix_core::scratch::interrupt(status);
    safix_core::scratch::cleanup();
    std::process::exit(status)
}

/// What a write returned, with every failure but an interrupted system call
/// ending the run. `write_all` retries an interrupted call itself.
fn settled<T>(result: io::Result<T>) -> io::Result<T> {
    match result {
        Err(cause) if cause.kind() != io::ErrorKind::Interrupted => ended(&cause),
        settled => settled,
    }
}

/// Standard output, ending the run when it cannot be written.
pub struct Stdout;

impl Write for Stdout {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        settled(io::stdout().lock().write(bytes))
    }

    fn write_all(&mut self, bytes: &[u8]) -> io::Result<()> {
        settled(io::stdout().lock().write_all(bytes))
    }

    fn flush(&mut self) -> io::Result<()> {
        settled(io::stdout().lock().flush())
    }
}

/// Standard error, ending the run when it cannot be written.
pub struct Stderr;

impl Write for Stderr {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        settled(io::stderr().lock().write(bytes))
    }

    fn write_all(&mut self, bytes: &[u8]) -> io::Result<()> {
        settled(io::stderr().lock().write_all(bytes))
    }

    fn flush(&mut self) -> io::Result<()> {
        settled(io::stderr().lock().flush())
    }
}

/// Write formatted text to standard output and flush it.
pub fn to_stdout(text: std::fmt::Arguments<'_>) {
    // Neither result can be an error: [`Stdout`] ends the run on one.
    let _ = Stdout.write_fmt(text);
    let _ = Stdout.flush();
}

/// Write formatted text to standard error, with every character a terminal
/// would act on spelled out.
///
/// Commentary and refusals quote what declarations and repositories say, so an
/// escape sequence in one would otherwise reach the terminal as a command.
pub fn to_stderr(text: std::fmt::Arguments<'_>) {
    let _ = Stderr.write_all(inert(&text.to_string()).as_bytes());
}

/// `text` with each character a terminal acts on written as `\u{…}`: every
/// control character but a line feed and a tab, the line and paragraph
/// separators, and the marks that reorder the text around them.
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
pub fn inline(text: &str) -> String {
    inert(&text.split_whitespace().collect::<Vec<_>>().join(" ")).into_owned()
}

const fn acted_on(character: char) -> bool {
    match character {
        '\n' | '\t' => false,
        '\u{61c}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}' => {
            true
        }
        _ => character.is_control(),
    }
}

/// `print!` through [`Stdout`].
macro_rules! out {
    ($($arg:tt)*) => { $crate::output::to_stdout(format_args!($($arg)*)) };
}

/// `println!` through [`Stdout`].
macro_rules! outln {
    () => { $crate::output::to_stdout(format_args!("\n")) };
    ($($arg:tt)*) => { $crate::output::to_stdout(format_args!("{}\n", format_args!($($arg)*))) };
}

/// `eprint!` through [`Stderr`].
macro_rules! err {
    ($($arg:tt)*) => { $crate::output::to_stderr(format_args!($($arg)*)) };
}

/// `eprintln!` through [`Stderr`].
macro_rules! errln {
    () => { $crate::output::to_stderr(format_args!("\n")) };
    ($($arg:tt)*) => { $crate::output::to_stderr(format_args!("{}\n", format_args!($($arg)*))) };
}

pub(crate) use {err, errln, out, outln};

#[cfg(test)]
mod tests {
    use super::{inert, inline};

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
