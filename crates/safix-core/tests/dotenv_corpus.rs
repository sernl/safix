//! The dotenv reader against its committed corpus, and against bash.
//!
//! Each case under `tests/corpus/dotenv/` is a `.env` file beside a
//! `.expected` file. An accepted case's expected file lists `KEY=<hex>` per
//! assignment in source order; a refused case's holds one line,
//! `refused <line> <key or -> <words the reason contains>`. A `#` line in an
//! expected file excludes the case from the differential and says why.
//!
//! The differential sources every other accepted case in `bash` with `set -a`
//! and compares the variables it adds with the reader's output byte for byte.
//! The shell is the oracle for the subset on which every dotenv convention
//! agrees, which is exactly the subset the reader accepts less unquoted blanks
//! and carriage returns.
//!
//! `SAFIX_DOTENV_CORPUS` names the corpus directory for a run of the compiled
//! binary outside the tree it was compiled in, which is how
//! `checks.safix-import-dotenv-differential` runs it; the floor on the number
//! of cases holds wherever the corpus is read from.

// A test's failure is the point, as in the command's integration suite.
#![allow(clippy::expect_used)]

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::Command;

use safix_core::Error;
use safix_core::import::dotenv::parse;

fn corpus() -> Vec<PathBuf> {
    let directory = std::env::var_os("SAFIX_DOTENV_CORPUS").map_or_else(
        || Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/corpus/dotenv"),
        PathBuf::from,
    );
    let mut cases: Vec<PathBuf> = std::fs::read_dir(&directory)
        .expect("the corpus directory exists")
        .map(|entry| entry.expect("a directory entry").path())
        .filter(|path| path.extension().is_some_and(|extension| extension == "env"))
        .collect();
    cases.sort();
    assert!(cases.len() >= 20, "the corpus lost cases: {cases:?}");
    cases
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut text, byte| {
        let _ = write!(text, "{byte:02x}");
        text
    })
}

fn expected(case: &Path) -> String {
    std::fs::read_to_string(case.with_extension("expected")).expect("every case has an expectation")
}

fn read(case: &Path) -> Vec<(String, Vec<u8>)> {
    parse(&std::fs::read(case).expect("the case reads"))
        .expect("an accepted case is accepted")
        .iter()
        .map(|assignment| {
            let mut bytes = Vec::new();
            assignment.value.write_to(&mut bytes).expect("memory");
            (assignment.key.clone(), bytes)
        })
        .collect()
}

#[test]
fn every_case_reads_as_expected() {
    for case in corpus() {
        let expected = expected(&case);
        let name = case.display();
        if let Some(refusal) = expected.strip_prefix("refused ") {
            let mut words = refusal.trim().splitn(3, ' ');
            let line: usize = words.next().and_then(|w| w.parse().ok()).expect("a line");
            let key = words.next().filter(|key| *key != "-");
            let reason = words.next().expect("reason words");
            let bytes = std::fs::read(&case).expect("the case reads");
            let refusal = parse(&bytes).err().expect("a refused case is refused");
            let Error::ImportSourceUnparsable {
                line: got_line,
                key: got_key,
                reason: got_reason,
            } = &refusal
            else {
                unreachable!("{name}: refused for another reason: {refusal}");
            };
            assert_eq!(*got_line, Some(line), "{name}");
            assert_eq!(got_key.as_deref(), key, "{name}");
            assert!(got_reason.contains(reason), "{name}: {got_reason}");
        } else {
            let lines: Vec<String> = expected
                .lines()
                .filter(|line| !line.starts_with('#'))
                .map(str::to_owned)
                .collect();
            let got: Vec<String> = read(&case)
                .iter()
                .map(|(key, value)| format!("{key}={}", hex(value)))
                .collect();
            assert_eq!(got, lines, "{name}");
        }
    }
}

fn sourced(file: &Path) -> BTreeMap<Vec<u8>, Vec<u8>> {
    let output = Command::new("env")
        .arg("-i")
        .arg(format!(
            "PATH={}",
            std::env::var("PATH").unwrap_or_default()
        ))
        .args(["bash", "--noprofile", "--norc", "-c"])
        .arg("set -a; . \"$1\"; env -0")
        .arg("bash")
        .arg(file)
        .output()
        .expect("bash runs");
    assert!(output.status.success(), "bash refused {}", file.display());
    output
        .stdout
        .split(|&byte| byte == 0)
        .filter(|entry| !entry.is_empty())
        .filter_map(|entry| {
            let at = entry.iter().position(|&byte| byte == b'=')?;
            let (key, value) = entry.split_at(at);
            Some((key.to_vec(), value.get(1..).unwrap_or_default().to_vec()))
        })
        .collect()
}

#[test]
fn bash_reads_every_accepted_case_the_same_way() {
    let empty = std::env::temp_dir().join(format!("safix-dotenv-empty-{}", std::process::id()));
    std::fs::write(&empty, "").expect("write");
    let baseline = sourced(&empty);
    std::fs::remove_file(&empty).expect("cleanup");
    let mut compared = 0;
    for case in corpus() {
        let expected = expected(&case);
        if expected.starts_with("refused ") || expected.lines().any(|line| line.starts_with('#')) {
            continue;
        }
        let added: BTreeMap<Vec<u8>, Vec<u8>> = sourced(&case)
            .into_iter()
            .filter(|(key, value)| baseline.get(key) != Some(value) || key == b"_")
            .filter(|(key, _)| key != b"_")
            .collect();
        let read: BTreeMap<Vec<u8>, Vec<u8>> = read(&case)
            .into_iter()
            .map(|(key, value)| (key.into_bytes(), value))
            .collect();
        assert_eq!(added, read, "{}", case.display());
        compared += 1;
    }
    assert!(
        compared >= 6,
        "the differential compared only {compared} cases"
    );
}
