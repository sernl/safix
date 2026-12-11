//! [`crate::import::dotenv`]: the dotenv file reader `safix import` reads.

use crate::fuzzing::{CANARY, assert_clean, exposed, holds_canary};
use crate::import::dotenv::parse;

/// One assignment as dotenv text: single-quoted when the value holds no
/// single quote, double-quoted with only `\"` and `\\` escapes when it holds
/// neither `$` nor a backtick, and nothing otherwise.
fn encode(key: &str, value: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(value.len().saturating_add(key.len()).saturating_add(4));
    out.extend_from_slice(key.as_bytes());
    out.push(b'=');
    if !value.contains(&b'\'') {
        out.push(b'\'');
        out.extend_from_slice(value);
        out.push(b'\'');
    } else if !value.iter().any(|byte| matches!(byte, b'$' | b'`')) {
        out.push(b'"');
        for &byte in value {
            if matches!(byte, b'"' | b'\\') {
                out.push(b'\\');
            }
            out.push(byte);
        }
        out.push(b'"');
    } else {
        return None;
    }
    out.push(b'\n');
    Some(out)
}

/// Run the oracle on one input.
///
/// With the canary leading a value, unquoted, single-quoted or
/// double-quoted, and the input after it: no refusal carries the canary. As
/// a file: what the reader accepts, written back by the encoder, reads as the
/// same keys, lines and values.
///
/// # Panics
///
/// When the reader gives a wrong answer or a refusal carries a value.
pub fn oracle(input: &[u8]) {
    if holds_canary(input) {
        return;
    }
    for prefix in ["A=", "A='", "A=\""] {
        let mut planted = prefix.as_bytes().to_vec();
        planted.extend_from_slice(CANARY.as_bytes());
        planted.extend_from_slice(input);
        if let Err(refusal) = parse(&planted) {
            assert_clean(&refusal);
        }
    }

    let Ok(assignments) = parse(input) else {
        return;
    };
    let mut written = Vec::new();
    let mut expected = Vec::new();
    for (index, assignment) in assignments.iter().enumerate() {
        let value = exposed(&assignment.value);
        let Some(line) = encode(&assignment.key, &value) else {
            return;
        };
        expected.push((assignment.key.clone(), index, value));
        written.extend_from_slice(&line);
    }
    let read = parse(&written).map(|again| {
        again
            .iter()
            .enumerate()
            .map(|(index, assignment)| (assignment.key.clone(), index, exposed(&assignment.value)))
            .collect::<Vec<_>>()
    });
    assert_eq!(
        read.ok(),
        Some(expected),
        "an accepted file written back reads differently"
    );
    assert!(
        assignments
            .iter()
            .all(|assignment| assignment.line.is_some())
    );
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::fmt::Write as _;

    use proptest::prelude::*;

    use super::oracle;
    use crate::fuzzing::{bytes, config, exposed, spawning};
    use crate::import::dotenv::parse;

    /// A value as dotenv source: unquoted, single-quoted, or double-quoted
    /// with escapes a reader might disagree on.
    fn source() -> impl Strategy<Value = String> {
        prop_oneof![
            "[a-z0-9_.:/-]{0,8}",
            "[a-z !\"#\\\\\n]{0,8}".prop_map(|body| format!("'{body}'")),
            "([a-z !'#\n]|\\\\[\"\\\\n])*".prop_map(|body| format!("\"{body}\"")),
        ]
    }

    /// What `bash` makes of the file: the value of each of `keys` it sets
    /// after sourcing it with `set -a` in an environment holding only `PATH`,
    /// printed by a builtin.
    fn bash(file: &[u8], keys: &[String]) -> BTreeMap<String, Vec<u8>> {
        static RUN: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let run = RUN.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("safix-fuzz-dotenv-{}-{run}", std::process::id()));
        std::fs::write(&path, file).expect("the file is written");
        let output = std::process::Command::new("env")
            .arg("-i")
            .arg(format!("PATH={}", std::env::var("PATH").unwrap_or_default()))
            .args([
                "bash",
                "--noprofile",
                "--norc",
                "-c",
                "set -a; . \"$1\"; shift; for key; do [ -n \"${!key+set}\" ] && printf '%s=%s\\0' \"$key\" \"${!key}\"; done; true",
                "bash",
            ])
            .arg(&path)
            .args(keys)
            .output();
        std::fs::remove_file(&path).expect("the file is removed");
        let output = output.expect("bash runs");
        assert!(
            output.status.success(),
            "bash refused the file ({}): {}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        );
        output
            .stdout
            .split(|&byte| byte == 0)
            .filter_map(|pair| {
                let at = pair.iter().position(|&byte| byte == b'=')?;
                let (key, value) = pair.split_at(at);
                Some((
                    String::from_utf8_lossy(key).into_owned(),
                    value.get(1..)?.to_vec(),
                ))
            })
            .collect()
    }

    proptest! {
        #![proptest_config(config("dotenv_import"))]

        #[test]
        fn any_bytes_hold(input in bytes()) {
            oracle(&input);
        }

        #[test]
        fn any_dotenv_shaped_text_holds(
            lines in proptest::collection::vec(("(export )?[A-Z_]{1,3}", " ?= ?", source(), "( #c)?"), 0..4),
        ) {
            let mut text = String::new();
            for (key, equals, value, comment) in lines {
                writeln!(text, "{key}{equals}{value}{comment}").expect("writes to a string");
            }
            oracle(text.as_bytes());
        }
    }

    proptest! {
        #![proptest_config(spawning("dotenv_import"))]

        #[test]
        fn an_accepted_file_reads_as_bash_reads_it(values in proptest::collection::vec(source(), 1..4)) {
            let mut text = String::new();
            for (index, value) in values.iter().enumerate() {
                writeln!(text, "K{index}={value}").expect("writes to a string");
            }
            if let Ok(assignments) = parse(text.as_bytes()) {
                let keys: Vec<String> = assignments.iter().map(|assignment| assignment.key.clone()).collect();
                let shell = bash(text.as_bytes(), &keys);
                for assignment in assignments {
                    prop_assert_eq!(
                        shell.get(&assignment.key),
                        Some(&exposed(&assignment.value)),
                        "{}", text
                    );
                }
            }
        }
    }
}
