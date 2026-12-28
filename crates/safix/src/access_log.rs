//! `safix log`: the access log, read back.
//!
//! It reads the path the user config names, both generations oldest first, and
//! writes no record of its own: reading the log reveals no value.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use safix_core::access::config;
use safix_core::access::log::{self, Record};

use crate::grammar;
use crate::reporter::Refusal;

/// What the operator asked to see.
#[derive(Default)]
struct Filter {
    name: Option<String>,
    verb: Option<String>,
    tail: Option<usize>,
}

impl Filter {
    fn admits(&self, record: &Record) -> bool {
        let named = self.name.as_ref().is_none_or(|name| {
            record.entry.as_ref() == Some(name)
                || record
                    .entries
                    .as_ref()
                    .is_some_and(|entries| entries.contains(name))
        });
        let verb = self.verb.as_ref().is_none_or(|verb| record.verb == *verb);
        named && verb
    }
}

/// Run `safix log` with the arguments after its name.
pub(crate) fn command(arguments: &[String]) -> Result<ExitCode, Refusal> {
    let mut filter = Filter::default();
    let mut rest = arguments;
    while let Some((flag, tail)) = rest.split_first() {
        let known = [grammar::LOG_NAME, grammar::LOG_VERB, grammar::TAIL]
            .iter()
            .any(|known| known.spelling == flag);
        if !known {
            return Err(if flag.starts_with('-') {
                Refusal::UnknownOption {
                    option: flag.clone(),
                }
            } else {
                Refusal::Usage {
                    form: grammar::LOG.form,
                }
            });
        }
        let (value, after) = tail
            .split_first()
            .ok_or_else(|| Refusal::OptionNeedsValue {
                option: flag.clone(),
            })?;
        match flag.as_str() {
            word if word == grammar::LOG_NAME.spelling => filter.name = Some(value.clone()),
            word if word == grammar::LOG_VERB.spelling => filter.verb = Some(value.clone()),
            _ => {
                filter.tail = Some(value.parse().map_err(|_| Refusal::NotACount {
                    option: flag.clone(),
                    value: value.clone(),
                })?);
            }
        }
        rest = after;
    }

    let repository = safix_core::Workspace::discover().ok();
    let settings = config::load(repository.as_ref().map(safix_core::Workspace::root))?;
    let Some(path) = settings.log_path() else {
        crate::output::errln!(
            "safix: nothing has been recorded: neither XDG_STATE_HOME nor HOME names a state directory."
        );
        return Ok(ExitCode::SUCCESS);
    };

    let mut shown: Vec<(Record, String)> = Vec::new();
    let mut unreadable = false;
    let mut found = false;
    for file in [log::previous(&path), path.clone()] {
        let Some(text) = read(&file)? else {
            continue;
        };
        found = true;
        let lines = text.lines().filter(|line| !line.is_empty());
        for (parsed, line) in log::records(&text).into_iter().zip(lines) {
            match parsed {
                Ok(record) if filter.admits(&record) => shown.push((record, line.to_owned())),
                Ok(_) => {}
                Err(problem) => {
                    unreadable = true;
                    crate::output::errln!(
                        "safix: {}:{} is not a record this version reads: {}",
                        file.display(),
                        problem.line,
                        problem.problem
                    );
                }
            }
        }
    }
    if !found {
        crate::output::errln!("safix: nothing has been recorded in {}.", path.display());
        return Ok(ExitCode::SUCCESS);
    }

    let skip = filter
        .tail
        .map_or(0, |tail| shown.len().saturating_sub(tail));
    let shown = shown.get(skip..).unwrap_or_default();
    if crate::json::requested() {
        for (_, line) in shown {
            crate::output::outln!("{line}");
        }
    } else if !shown.is_empty() {
        let rows: Vec<Vec<String>> = std::iter::once(header())
            .chain(shown.iter().map(|(record, _)| row(record)))
            .collect();
        crate::output::out!("{}", crate::table::aligned(&rows));
    }
    Ok(if unreadable {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    })
}

/// A file's text, or nothing when there is no such file.
fn read(path: &Path) -> Result<Option<String>, Refusal> {
    match std::fs::read_to_string(path) {
        Ok(text) => Ok(Some(text)),
        Err(cause) if cause.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(cause) => Err(safix_core::Error::FileUnreadable {
            path: PathBuf::from(path).display().to_string(),
            cause,
        }
        .into()),
    }
}

fn header() -> Vec<String> {
    [
        "TIME", "VERB", "MODE", "HOLDER", "ENTRY", "OUTCOME", "AGENT", "REASON",
    ]
    .map(str::to_owned)
    .to_vec()
}

/// One record as a row, every cell inert on a terminal.
fn row(record: &Record) -> Vec<String> {
    let entry = record
        .entry
        .clone()
        .or_else(|| record.entries.as_ref().map(|entries| entries.join(",")))
        .unwrap_or_else(|| "-".to_owned());
    // Beside the entries rather than in a column of its own, so a log without
    // one prints as it always has.
    let entry = match &record.fallback {
        Some(stores) => format!(
            "{entry} ({})",
            stores
                .iter()
                .map(|(entry, store)| format!("{entry} from {store}"))
                .collect::<Vec<_>>()
                .join(", ")
        ),
        None => entry,
    };
    let outcome = record.code.as_ref().map_or_else(
        || record.outcome.clone(),
        |code| format!("{} ({code})", record.outcome),
    );
    [
        record.time.as_str(),
        record.verb.as_str(),
        record.mode.as_str(),
        record.holder.as_str(),
        entry.as_str(),
        outcome.as_str(),
        record.actor.agent.as_deref().unwrap_or("-"),
        record.reason.as_deref().unwrap_or("-"),
    ]
    .map(inert)
    .to_vec()
}

/// Text a terminal shows rather than interprets: a C0 control becomes its
/// control picture, DEL becomes U+2421, and any other control becomes U+FFFD.
fn inert(text: &str) -> String {
    text.chars()
        .map(|c| match u32::from(c) {
            code @ 0..=0x1f => char::from_u32(code.saturating_add(0x2400)).unwrap_or('\u{fffd}'),
            0x7f => '\u{2421}',
            _ if c.is_control() => '\u{fffd}',
            _ => c,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{command, inert, row};
    use crate::reporter::Refusal;

    /// An option `log` does not take is named as one, as every other verb
    /// names it, and a stray word is the form; neither reads the log.
    #[test]
    fn an_unknown_option_is_refused_by_name() {
        let refused = command(&["--nmae".to_owned(), "api-token".to_owned()]).unwrap_err();
        assert!(
            matches!(&refused, Refusal::UnknownOption { option } if option == "--nmae"),
            "{refused:?}"
        );
        let refused = command(&["api-token".to_owned()]).unwrap_err();
        assert!(matches!(refused, Refusal::Usage { .. }), "{refused:?}");
    }

    #[test]
    fn a_reason_is_printed_inertly() {
        assert_eq!(
            inert("ok\u{1b}[2J\n\u{7f}\u{9b}"),
            "ok\u{241b}[2J\u{240a}\u{2421}\u{fffd}"
        );
        assert_eq!(inert("plain text"), "plain text");
        // A log is the user's own file and can be edited; what a record says
        // reaches the terminal as text, whichever cell it is in.
        let record: safix_core::access::log::Record = serde_json::from_value(serde_json::json!({
            "schema": "access-log-record/1",
            "time": "2026-12-01T00:00:00Z",
            "run": "r",
            "seq": 0,
            "verb": "get",
            "mode": "named",
            "holder": "alice\u{1b}]0;x\u{7}",
            "entry": "api-token",
            "outcome": "allowed",
            "reason": "clear\u{1b}[2J",
            "reason_source": "flag",
            "actor": { "uid": 1, "user": null, "agent": null, "agent_variable": null },
            "ppid": 1,
            "repository": "/repo"
        }))
        .unwrap();
        let cells = row(&record);
        assert!(
            cells.iter().all(|cell| !cell.chars().any(char::is_control)),
            "{cells:?}"
        );
    }
}
