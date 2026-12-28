//! [`crate::access::log`]: the reader of the user's access log.

use crate::access::log::records;

/// Run the oracle on one input.
///
/// The reader gives one result per non-empty line, in order, each refusal
/// naming its own line; so a torn line never hides the records around it.
///
/// # Panics
///
/// When the reader gives a wrong answer.
pub fn oracle(input: &[u8]) {
    let Ok(text) = std::str::from_utf8(input) else {
        return;
    };
    let lines: Vec<usize> = text
        .lines()
        .enumerate()
        .filter(|(_, line)| !line.is_empty())
        .map(|(index, _)| index.saturating_add(1))
        .collect();
    let read = records(text);
    assert_eq!(read.len(), lines.len(), "one result per non-empty line");
    for (result, line) in read.iter().zip(&lines) {
        if let Err(unreadable) = result {
            assert_eq!(unreadable.line, *line);
        }
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::oracle;
    use crate::access::log::{Actor, Record, SCHEMA, records};
    use crate::fuzzing::{bytes, config};

    fn record() -> impl Strategy<Value = Record> {
        (
            "[a-z]{1,6}",
            any::<u32>(),
            proptest::option::of("[ -~]{0,12}"),
            proptest::option::of(proptest::collection::vec("[A-Z_]{1,4}", 0..3)),
            proptest::option::of(proptest::collection::vec("[A-Z_]{1,4}", 0..3)),
            any::<i32>(),
        )
            .prop_map(|(verb, seq, reason, entries, asked, ppid)| Record {
                schema: SCHEMA.to_owned(),
                time: "2026-12-13T00:00:00Z".to_owned(),
                run: "run".to_owned(),
                seq,
                verb,
                mode: "read".to_owned(),
                holder: "alice".to_owned(),
                entry: None,
                entries,
                fallback: None,
                asked,
                command: None,
                outcome: "ok".to_owned(),
                code: None,
                reason,
                reason_source: None,
                actor: Actor {
                    uid: 1000,
                    user: Some("alice".to_owned()),
                    agent: None,
                    agent_variable: None,
                },
                ppid,
                repository: "/r".to_owned(),
            })
    }

    proptest! {
        #![proptest_config(config("access_log"))]

        #[test]
        fn any_bytes_hold(input in bytes()) {
            oracle(&input);
        }

        #[test]
        fn a_written_log_with_a_torn_line_reads_around_it(
            written in proptest::collection::vec(record(), 1..4),
            torn_at in any::<prop::sample::Index>(),
            cut in 1_usize..20,
        ) {
            let mut lines: Vec<String> = written
                .iter()
                .map(|record| record.line().expect("a record encodes"))
                .collect();
            let torn = torn_at.index(lines.len());
            if let Some(line) = lines.get_mut(torn) {
                line.truncate(line.len().saturating_sub(cut));
            }
            let text = lines.join("\n");
            oracle(text.as_bytes());
            let read = records(&text);
            prop_assert_eq!(read.len(), written.len());
            for (index, (result, record)) in read.iter().zip(&written).enumerate() {
                if index == torn {
                    prop_assert!(result.is_err());
                } else {
                    prop_assert_eq!(result.as_ref().ok(), Some(record));
                }
            }
        }
    }
}
