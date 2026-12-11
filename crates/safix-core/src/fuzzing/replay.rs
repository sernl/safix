//! Every committed input, through its target's oracle.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use super::{INVENTORY, holds_canary};

/// The repository's `fuzz/` directory, which the check's source keeps.
fn fuzz_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fuzz")
}

/// The regular files directly under a directory, sorted, or none when it does
/// not exist.
fn files_in(directory: &Path) -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir(directory) else {
        return Vec::new();
    };
    let mut files: Vec<PathBuf> = entries
        .map(|entry| entry.expect("a directory entry reads").path())
        .filter(|path| path.is_file())
        .collect();
    files.sort();
    files
}

/// The subdirectory names under one of the two input roots.
fn targets_under(root: &Path) -> BTreeSet<String> {
    let Ok(entries) = std::fs::read_dir(root) else {
        return BTreeSet::new();
    };
    entries
        .map(|entry| entry.expect("a directory entry reads"))
        .filter(|entry| entry.path().is_dir())
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .collect()
}

#[test]
fn every_replayed_target_has_seed_inputs() {
    let corpus = fuzz_root().join("corpus");
    for row in INVENTORY.iter().filter(|row| row.replayed) {
        assert!(
            !files_in(&corpus.join(row.name)).is_empty(),
            "fuzz/corpus/{} holds no seed input",
            row.name
        );
    }
}

#[test]
fn every_input_directory_names_a_replayed_row() {
    let named: BTreeSet<&str> = INVENTORY
        .iter()
        .filter(|row| row.replayed)
        .map(|row| row.name)
        .collect();
    for root in ["corpus", "regressions"] {
        for target in targets_under(&fuzz_root().join(root)) {
            assert!(
                named.contains(target.as_str()),
                "fuzz/{root}/{target} names no replayed inventory row"
            );
        }
    }
}

#[test]
fn every_committed_input_holds() {
    for row in INVENTORY {
        let Some(oracle) = row.oracle else {
            continue;
        };
        for root in ["corpus", "regressions"] {
            for file in files_in(&fuzz_root().join(root).join(row.name)) {
                let input = std::fs::read(&file).expect("a committed input reads");
                oracle(&input);
            }
        }
    }
}

#[test]
fn no_committed_input_holds_the_canary() {
    for root in ["corpus", "regressions"] {
        for target in targets_under(&fuzz_root().join(root)) {
            for file in files_in(&fuzz_root().join(root).join(&target)) {
                let input = std::fs::read(&file).expect("a committed input reads");
                assert!(!holds_canary(&input), "{} holds the canary", file.display());
            }
        }
    }
}
