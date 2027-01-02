//! Reading a value the operator types, twice, without echoing it.
//!
//! This is the one place a value is read from a terminal, and it is in the
//! command rather than in the library for that reason. What it produces is a
//! [`Secret`]: the bytes go from the terminal into the
//! buffer that type owns and out of it only down a pipe, so there is no
//! intermediate `String` for a panic message or a log line to pick up.
//!
//! # Where the value is read from
//!
//! `/dev/tty` when it opens, this process's standard input when it does not.
//! The terminal is preferred so that a redirected standard input does not
//! silently swallow the prompt; when there is none — a hermetic check, a
//! pipeline — the same reads run against standard input and say so, rather than
//! failing on a machine with no controlling terminal.
//!
//! # Why the prompt is conditional and the blank line is not
//!
//! `bash`'s `read -p` writes its prompt only when the input is a terminal, and
//! writes the newline after it unconditionally, because the script writes that
//! newline itself. Both halves are reproduced: on a pipe the two prompts are
//! absent and the two blank lines are present, which is what the integration
//! suite reads and what the differential harness compared before it.
//!
//! # What was typed before the prompt
//!
//! Every answer read from a terminal is read only from what is typed after its
//! prompt is shown. The terminal's pending input is discarded as the first
//! prompt of a value appears, and as every visible question appears — a yes/no
//! confirmation, a visible line, a visible multi-line value — so keys meant for
//! the shell, a stray return, or an answer typed while the run was still
//! working can never be stored as a value, or taken as the answer to a
//! question, nobody saw asked. The second entry of a value is not discarded:
//! it is typed after the first prompt was seen, so it was entered knowingly.
//!
//! A run that may ask for a hidden value holds echo off from its start (see
//! [`tty::Hold`](crate::tty::Hold)), so what is typed early is not echoed
//! either; a visible prompt has the operator's echo back for exactly as long
//! as it reads (see [`tty::show`](crate::tty::show)). Echo the terminal
//! performed before this process started is beyond its reach.

use std::fs::File;
use std::io::{self, Write as _};

use rustix::termios::{
    LocalModes, OptionalActions, QueueSelector, Termios, tcflush, tcgetattr, tcsetattr,
};
use safix_core::adduser::Confirm;
use safix_core::enroll::Operator;
use safix_core::enroll::custody::DatabasePassword;
use safix_core::generate::Interaction;
use safix_core::model::PromptKind;
use safix_core::set::ValueSource;
use safix_core::{Error, Result, Secret};

/// The line that ends a multi-line prompt, and a `multiline-hidden` answer on
/// a stream.
const END_OF_INPUT: &str = "EOF";

/// The terminal this process can reach, or the absence of one.
enum Source {
    /// `/dev/tty`, opened for reading. Echo is turned off while a value is being
    /// read and restored however the read ends.
    Terminal(File),
    /// This process's standard input, which echoes nothing of its own.
    Stdin,
}

/// Reads the value twice from a terminal, or from standard input when there is
/// none.
pub struct Prompted;

impl ValueSource for Prompted {
    fn read(&mut self, user: &str, name: &str) -> Result<Secret> {
        let mut source = open_source(
            "safix: no terminal; reading the value from stdin (it will not be echoed anyway).",
        );
        crate::output::errln!("safix: setting {name} for {user}. The value is not echoed.");

        let value =
            one_line(&mut source, "  value: ", Fresh::Discard)?.ok_or(Error::NoValueRead)?;
        let again =
            one_line(&mut source, "  again: ", Fresh::Keep)?.ok_or(Error::NoConfirmationRead)?;

        if value.is_empty() {
            return Err(Error::EmptyValue);
        }
        if !value.equals(&again) {
            return Err(Error::EntriesDiffer);
        }
        Ok(value)
    }
}

impl Interaction for Prompted {
    fn prompt(&mut self, kind: PromptKind, name: &str, description: &str) -> Result<Secret> {
        let description = &crate::output::inline(description);
        let mut source = open_source(&format!(
            "safix: no terminal; reading '{name}' from stdin (it will not be echoed anyway)."
        ));
        let unanswered = || Error::NoValueForPrompt {
            name: name.to_owned(),
        };
        // By the kind's two properties rather than its variants: the kinds are
        // open to more, and these two are what decide how a terminal is read.
        match (kind.multiline(), kind.echoes()) {
            (false, false) => {
                let asked = format!("  {name} ({description}): ");
                let value =
                    unechoed_line(&mut source, &asked, Fresh::Discard)?.ok_or_else(unanswered)?;
                crate::output::errln!();
                Ok(value)
            }
            (false, true) => echoed_line(&mut source, &format!("  {name} ({description}): "))?
                .ok_or_else(unanswered),
            (true, true) => {
                // Written with `printf` rather than as a `read` prompt, so it
                // appears whether or not the input is a terminal: it is the only
                // place the operator is told how to end the value.
                let asked =
                    format!("  {name} ({description}), ending with a line reading {END_OF_INPUT}:");
                match &mut source {
                    Source::Terminal(terminal) => {
                        let _shown = crate::tty::show(terminal);
                        crate::output::errln!("{asked}");
                        let mut handle: &File = terminal;
                        Secret::read_until_marker(&mut handle, END_OF_INPUT)
                    }
                    Source::Stdin => {
                        crate::output::errln!("{asked}");
                        Secret::read_until_marker(&mut io::stdin().lock(), END_OF_INPUT)
                    }
                }
            }
            (true, false) => hidden_lines(&mut source, name, description),
        }
    }

    fn confirm(&mut self, question: &str) -> Result<bool> {
        let mut source = open_source("safix: no terminal; reading the confirmation from stdin.");
        Ok(affirmative(plain_line(&mut source, question).as_deref()))
    }
}

/// A `multiline-hidden` answer: several lines, unechoed, entered twice on a
/// terminal and once on a stream.
///
/// On a terminal each entry ends with `^D`, which is clan's spelling, and the
/// value is the lines joined by newlines: a `^D` on a line of its own does not
/// add the newline before it, so an empty line before the `^D` is how a value
/// ending in a newline is entered. Echo is off and the pending input is
/// discarded before the first entry is asked, as for a hidden line; the second
/// entry, typed after the first was seen, is not discarded.
///
/// On a stream there is no `^D` and no second entry to type, as `set` asks
/// once on a pipe: the answer is every line up to one reading
/// [`END_OF_INPUT`], with the newline ending the last of them left out, so the
/// lines piped are the value typed — and a later prompt can still be answered
/// from the same stream.
fn hidden_lines(source: &mut Source, name: &str, description: &str) -> Result<Secret> {
    match source {
        Source::Terminal(terminal) => {
            let terminal: &File = terminal;
            let first = {
                let _silenced = Silenced::over(terminal);
                let _ = tcflush(terminal, QueueSelector::IFlush);
                crate::output::errln!(
                    "  {name} ({description}): several lines, not echoed, entered twice; \
                     end each entry with Ctrl-D:"
                );
                let mut handle = terminal;
                Secret::read_until_end_of_input(&mut handle)?
            };
            let again = {
                let _silenced = Silenced::over(terminal);
                crate::output::errln!("  {name} again, to confirm; end it with Ctrl-D:");
                let mut handle = terminal;
                Secret::read_until_end_of_input(&mut handle)?
            };
            if !first.equals(&again) {
                return Err(Error::EntriesDiffer);
            }
            Ok(first)
        }
        Source::Stdin => {
            crate::output::errln!(
                "  {name} ({description}), not echoed, ending with a line reading {END_OF_INPUT}:"
            );
            Secret::read_joined_until_marker(&mut io::stdin().lock(), END_OF_INPUT)
        }
    }
}

impl Confirm for Prompted {
    /// Standard input rather than a terminal, and the question is written
    /// whatever standard input is: the shell runtime writes it with `printf`
    /// and reads the answer with a bare `read`, so it appears on a pipe as well
    /// as on a terminal.
    ///
    /// A standard input that is a terminal is flushed before the question is
    /// written, so a return or a `y` typed while the run was working answers
    /// nothing. A pipe has nothing to discard: what it carries was written to
    /// answer exactly this question.
    fn scaffold(&mut self, question: &str) -> Result<bool> {
        if crate::stream::stdin_is_a_terminal() {
            let _ = tcflush(io::stdin(), QueueSelector::IFlush);
        }
        crate::output::err!("{question}");
        let _ = io::stderr().flush();
        let mut source = Source::Stdin;
        Ok(affirmative(plain_line(&mut source, "").as_deref()))
    }
}

impl safix_core::set::Prompt for Prompted {
    /// Twice and unechoed, as `set` reads one value; an empty first answer
    /// leaves the entry for later rather than refusing the sitting.
    fn value(&mut self, user: &str, name: &str) -> Result<Option<Secret>> {
        let mut source = open_source("safix: no terminal; reading the value from stdin.");
        crate::output::errln!("safix: setting {name} for {user}. The value is not echoed.");
        let value =
            one_line(&mut source, "  value: ", Fresh::Discard)?.ok_or(Error::NoValueRead)?;
        if value.is_empty() {
            return Ok(None);
        }
        let again =
            one_line(&mut source, "  again: ", Fresh::Keep)?.ok_or(Error::NoConfirmationRead)?;
        if !value.equals(&again) {
            return Err(Error::EntriesDiffer);
        }
        Ok(Some(value))
    }
}

impl safix_core::import::Confirm for Prompted {
    /// Asked on the terminal only: the command passes no confirmation at all
    /// when there is none, and the source is then kept.
    fn delete(&mut self, file: &str, keys: usize) -> Result<bool> {
        let mut source = open_source("safix: no terminal; reading the confirmation from stdin.");
        Ok(affirmative(
            plain_line(
                &mut source,
                &format!("  every one of its {keys} key(s) is in custody; delete {file}? [y/N] "),
            )
            .as_deref(),
        ))
    }
}

impl Operator for Prompted {
    /// The PIN of a card safix did not provision, read once and unechoed.
    ///
    /// Once rather than twice, which is the one place this differs from `set`'s
    /// two entries, and the difference is what the value is: `set` reads a value
    /// nothing can check, so the confirmation is the only guard against a typo,
    /// where a PIN the card refuses is caught by the card — at the cost of one of
    /// its three retries, which the refusal names.
    fn card_pin(&mut self, serial: &str) -> Result<Secret> {
        let mut source = open_source(
            "safix: no terminal; reading the card's PIN from stdin (it will not be echoed anyway).",
        );
        crate::output::errln!("safix: {serial} is already provisioned. Its PIN is not echoed.");
        let pin = one_line(&mut source, "  PIN: ", Fresh::Discard)?.ok_or(Error::NoValueRead)?;
        if pin.is_empty() {
            return Err(Error::EmptyValue);
        }
        Ok(pin)
    }
}

impl DatabasePassword for Prompted {
    /// The one password prompt the store's own command path has.
    ///
    /// It is asked here rather than left to `keepassxc-cli` because that command
    /// reads the database password and then the entry password from the same
    /// standard input, and safix has to write the second one — a stream cannot be
    /// both a pipe and a keyboard.
    ///
    /// Asked once per run and not once per entry, which is what `safix sync`
    /// needs: every mapping of a run is read and written through invocations of
    /// that one command, and prompting per invocation would ask a person for the
    /// same password a dozen times.
    ///
    /// The sentence names the database and nothing about why, because two verbs
    /// reach it now — enrollment mirroring a card's credentials, and sync
    /// converging declared mappings — and a prompt that named one of them would
    /// be wrong under the other.
    fn database_password(&mut self, database: &std::path::Path) -> Result<Secret> {
        let mut source = open_source(
            "safix: no terminal; reading the database password from stdin (it will not be \
             echoed anyway).",
        );
        crate::output::errln!(
            "safix: unlocking {}. The password is not echoed.",
            database.display()
        );
        let password =
            one_line(&mut source, "  password: ", Fresh::Discard)?.ok_or(Error::NoValueRead)?;
        if password.is_empty() {
            return Err(Error::EmptyValue);
        }
        Ok(password)
    }
}

/// Reads the passphrase of a passphrase-encrypted age identity file, from a
/// terminal and nowhere else.
///
/// Standard input is not a fallback here, because it can carry a value being
/// set and because a passphrase arriving on a pipe has been written down
/// somewhere. The question is written to the terminal too rather than to
/// standard error, which a program running safix, such as secretspec running
/// the provider, may have redirected. Asked once per run: the identities it
/// unlocks are kept in memory for the rest of the process.
pub struct IdentityPassphrase;

impl safix_core::passphrase::PassphrasePrompt for IdentityPassphrase {
    fn passphrase(&self, file: &std::path::Path) -> Result<Secret> {
        let Ok(terminal) = File::options()
            .read(true)
            .write(true)
            .open(crate::tty::DEVICE)
        else {
            return Err(Error::IdentityPassphraseNeedsTerminal {
                file: file.display().to_string(),
            });
        };
        let mut handle = &terminal;
        let read = {
            let _silenced = Silenced::over(&terminal);
            let _ = tcflush(&terminal, QueueSelector::IFlush);
            let _ = write!(
                handle,
                "safix: unlocking {}. The passphrase is not echoed.\n  passphrase: ",
                file.display()
            );
            Secret::read_line_from(&mut handle)
        };
        let passphrase = read?.ok_or(Error::NoValueRead)?;
        let _ = writeln!(handle);
        if passphrase.is_empty() {
            return Err(Error::EmptyValue);
        }
        Ok(passphrase)
    }
}

/// `/dev/tty` opened for reading, when it can be opened for writing too.
fn terminal() -> Option<File> {
    File::options()
        .write(true)
        .open(crate::tty::DEVICE)
        .ok()
        .and_then(|_| File::options().read(true).open(crate::tty::DEVICE).ok())
}

/// Whether a prompt would be read from the terminal rather than from standard
/// input.
pub fn terminal_reachable() -> bool {
    terminal().is_some()
}

pub(crate) fn question(prompt: &str) -> Result<String> {
    let mut source = Source::Terminal(terminal().ok_or(Error::NoValueRead)?);
    plain_line(&mut source, prompt).ok_or(Error::NoValueRead)
}

/// Which answers mean yes, which is the shell runtime's own list.
fn affirmative(answer: Option<&str>) -> bool {
    matches!(answer, Some("y" | "Y" | "yes" | "YES"))
}

/// `/dev/tty` when it can be opened, standard input otherwise.
///
/// Probed by opening it for writing, which is what the shell runtime's
/// `{ : >/dev/tty; } 2>/dev/null` does, and then opened again for reading — the
/// two are separate descriptions and the write probe is discarded.
fn open_source(announcement: &str) -> Source {
    if let Some(terminal) = terminal() {
        return Source::Terminal(terminal);
    }
    crate::output::errln!("{announcement}");
    Source::Stdin
}

/// One line with the terminal echoing it, which is what a prompt whose answer is
/// not itself a secret is read with.
///
/// Shown with [`tty::show`](crate::tty::show): echo as the operator had it, and
/// nothing typed before the prompt appeared taken as the answer.
fn echoed_line(source: &mut Source, prompt: &str) -> Result<Option<Secret>> {
    match source {
        Source::Terminal(terminal) => {
            let _shown = crate::tty::show(terminal);
            crate::output::err!("{prompt}");
            let _ = io::stderr().flush();
            let mut handle: &File = terminal;
            Secret::read_line_from(&mut handle)
        }
        Source::Stdin => Secret::read_line_from(&mut io::stdin().lock()),
    }
}

/// Whether a hidden read discards what was typed before its prompt appeared.
#[derive(Clone, Copy)]
enum Fresh {
    /// The first prompt of a value: nothing typed before it can be the answer.
    Discard,
    /// A confirmation, typed after the first prompt was seen.
    Keep,
}

/// One line with the echo off, and no blank line after it.
///
/// Echo goes off and, for a first prompt, the pending input is discarded
/// before the prompt is written, so nothing typed after the prompt appears is
/// echoed or lost.
fn unechoed_line(source: &mut Source, prompt: &str, fresh: Fresh) -> Result<Option<Secret>> {
    match source {
        Source::Terminal(terminal) => {
            let terminal: &File = terminal;
            let _silenced = Silenced::over(terminal);
            if matches!(fresh, Fresh::Discard) {
                let _ = tcflush(terminal, QueueSelector::IFlush);
            }
            crate::output::err!("{prompt}");
            let _ = io::stderr().flush();
            let mut handle = terminal;
            Secret::read_line_from(&mut handle)
        }
        Source::Stdin => Secret::read_line_from(&mut io::stdin().lock()),
    }
}

/// One line that is not a secret, so it may be an ordinary string.
///
/// A confirmation is an answer to a question this program asked, not a value it
/// is about to store, and reading it as a [`Secret`] would put it through a type
/// whose whole point is that it cannot be compared against a literal.
///
/// On the terminal, what was typed before the question appeared is discarded
/// through [`tty::show`](crate::tty::show) before the question is written, so a
/// return pressed while the run was working, or a `y` typed ahead, answers
/// nothing. On standard input the prompt is not written, which is `read -p`'s
/// rule, and a caller that writes its own question discards first.
fn plain_line(source: &mut Source, prompt: &str) -> Option<String> {
    let mut line = Vec::new();
    let mut byte = [0_u8; 1];
    let mut _shown = None;
    let read: &mut dyn io::Read = match source {
        Source::Terminal(terminal) => {
            _shown = Some(crate::tty::show(terminal));
            crate::output::err!("{prompt}");
            let _ = io::stderr().flush();
            terminal
        }
        Source::Stdin => &mut io::stdin().lock(),
    };
    loop {
        match read.read(&mut byte) {
            Ok(0) => return None,
            Ok(_) if byte.first() == Some(&b'\n') => {
                return String::from_utf8(line).ok();
            }
            Ok(_) => line.extend_from_slice(&byte),
            Err(cause) if cause.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => return None,
        }
    }
}

/// One line, prompted and unechoed on a terminal, silent on anything else.
///
/// The blank line after it is written whether or not there was a prompt, and
/// only when a line arrived. The shell runtime spells that as
/// `read ... || die "no value read"` with the `printf` on the line after, so a
/// stream that ended mid-value ends the run before the newline is reached.
fn one_line(source: &mut Source, prompt: &str, fresh: Fresh) -> Result<Option<Secret>> {
    // `&File` is the reader inside `unechoed_line`, so the guard's borrow of the
    // same terminal stays immutable and the restore still runs after the read.
    let read = unechoed_line(source, prompt, fresh);
    if matches!(read, Ok(Some(_))) {
        crate::output::errln!();
    }
    read
}

/// Echo turned off for as long as this lives.
///
/// Restored on the way out however the read ended, including through a panic,
/// and recorded with [`tty::remember`](crate::tty::remember) before the change,
/// so a signal or a failed write that ends the process without unwinding puts
/// it back too; a terminal left with echo off is one an operator has to type
/// `stty sane` into blind. A terminal whose attributes cannot be read is left
/// alone and the value is read anyway — refusing to read would be a worse
/// answer than reading with the echo the operator can see.
struct Silenced<'a> {
    terminal: &'a File,
    restore: Option<Termios>,
    /// Whether this guard recorded the attributes, and so drops the record.
    recorded: bool,
}

impl<'a> Silenced<'a> {
    fn over(terminal: &'a File) -> Self {
        let restore = tcgetattr(terminal).ok();
        let mut recorded = false;
        if let Some(attributes) = restore.clone() {
            recorded = crate::tty::remember(&attributes);
            let mut silent = attributes;
            silent.local_modes.remove(LocalModes::ECHO);
            let _ = tcsetattr(terminal, OptionalActions::Now, &silent);
        }
        Self {
            terminal,
            restore,
            recorded,
        }
    }
}

impl Drop for Silenced<'_> {
    fn drop(&mut self) {
        if let Some(attributes) = &self.restore {
            let _ = tcsetattr(self.terminal, OptionalActions::Now, attributes);
        }
        if self.recorded {
            crate::tty::forget();
        }
    }
}
