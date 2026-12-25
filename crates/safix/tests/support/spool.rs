//! What every store stand-in beside this file shares: a scratch directory a
//! test names, holding the records it reads and the switches it sets.
//!
//! - `argv`: every argument vector, one per line.
//! - `forbidden`: words a test wrote; an argument vector or an environment
//!   carrying one of them ends the stand-in with status 2.
//! - `mutations`: every write, one per line.

use std::io::Write as _;
use std::path::PathBuf;

pub fn path(name: &str) -> PathBuf {
    let Some(spool) = std::env::var_os("SAFIX_STORE_STUB_SPOOL") else {
        fail(2, "SAFIX_STORE_STUB_SPOOL is unset");
    };
    PathBuf::from(spool).join(name)
}

/// The argument vector, recorded, once nothing in it or the environment is
/// forbidden.
pub fn arguments() -> Vec<String> {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    append("argv", &arguments.join(" "));
    let forbidden = std::fs::read_to_string(path("forbidden")).unwrap_or_default();
    let environment: Vec<String> = std::env::vars()
        .map(|(name, value)| format!("{name}={value}"))
        .collect();
    for word in forbidden.lines().filter(|word| !word.is_empty()) {
        if arguments
            .iter()
            .chain(&environment)
            .any(|held| held.contains(word))
        {
            fail(
                2,
                "an argument vector or the environment carries a fixture value",
            );
        }
    }
    arguments
}

pub fn switched(name: &str) -> bool {
    path(name).exists()
}

pub fn append(name: &str, line: &str) {
    let file = path(name);
    if let Some(spool) = file.parent() {
        let _ = std::fs::create_dir_all(spool);
    }
    if let Ok(mut file) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(file)
    {
        let _ = writeln!(file, "{line}");
    }
}

pub fn fail(code: i32, message: &str) -> ! {
    eprintln!("{message}");
    std::process::exit(code);
}
