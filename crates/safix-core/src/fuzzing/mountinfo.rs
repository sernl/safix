//! [`crate::install`]'s reader of `/proc/self/mountinfo`.
//!
//! linux only, as the reader is: a darwin host recognises its store through
//! `statfs` and has no mount table to read, so there the oracle has nothing to
//! run.

use std::fmt::Write as _;

/// A mount point spelled as the kernel spells it in the table: space, tab,
/// newline and backslash as three-digit octal escapes (proc(5)), and here every
/// other byte outside printable ASCII too, so any path is a line of text.
#[must_use]
pub fn escaped(path: &[u8]) -> String {
    let mut out = String::new();
    for byte in path {
        if byte.is_ascii_graphic() && *byte != b'\\' {
            out.push(char::from(*byte));
        } else {
            let _ = write!(out, "\\{byte:03o}");
        }
    }
    out
}

/// One table line, with the optional fields given before the lone `-`.
#[must_use]
pub fn line(
    mount_point: &[u8],
    optional: &[&str],
    filesystem: &str,
    super_options: &str,
) -> String {
    let mut fields = vec!["36", "35", "98:0", "/"];
    let point = escaped(mount_point);
    fields.push(&point);
    fields.push("rw,noatime");
    fields.extend_from_slice(optional);
    fields.extend_from_slice(&["-", filesystem, "none", super_options]);
    fields.join(" ")
}

/// Run the oracle on one input.
///
/// Any bytes as a mount point read back from the line written for them; of two
/// entries stacked at one path the later is found; and the store is taken as
/// already mounted exactly for ramfs, or tmpfs with `noswap` on a tmpfs
/// request. As a table: every line that reads is found again at its own
/// unescaped mount point, unless a later line names the same point.
///
/// # Panics
///
/// When the reader gives a wrong answer.
#[cfg(target_os = "linux")]
pub fn oracle(input: &[u8]) {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt as _;
    use std::path::Path;

    use crate::install::{
        mount_entry_at, parse_mount_entry, store_already_mounted, unescape_octal,
    };

    let written = line(input, &["shared:1"], "tmpfs", "rw,noswap");
    let entry = parse_mount_entry(&written);
    assert!(entry.is_some(), "a written line does not read");
    if let Some(entry) = entry {
        assert_eq!(
            unescape_octal(entry.mount_point).collect::<Vec<u8>>(),
            input
        );
        assert_eq!(
            (entry.filesystem, entry.super_options),
            ("tmpfs", "rw,noswap")
        );
    }

    let path = Path::new(OsStr::from_bytes(input));
    let table = format!(
        "{}\n{}\n",
        line(input, &[], "ramfs", "rw"),
        line(input, &["master:2", "shared:3"], "tmpfs", "rw,size=1m"),
    );
    if !input.is_empty() {
        assert_eq!(
            mount_entry_at(&table, path).map(|entry| entry.filesystem),
            Some("tmpfs")
        );
    }

    for filesystem in ["ramfs", "tmpfs", "ext4"] {
        for options in ["rw,noswap", "rw", "noswap2"] {
            let text = line(b"/run/s", &[], filesystem, options);
            let entry = parse_mount_entry(&text);
            for use_tmpfs in [true, false] {
                let expected = filesystem == "ramfs"
                    || (filesystem == "tmpfs" && use_tmpfs && options == "rw,noswap");
                assert_eq!(store_already_mounted(use_tmpfs, entry.as_ref()), expected);
            }
        }
    }

    let table = String::from_utf8_lossy(input);
    let lines: Vec<&str> = table.lines().collect();
    for (at, text) in lines.iter().enumerate() {
        let Some(entry) = parse_mount_entry(text) else {
            continue;
        };
        let point: Vec<u8> = unescape_octal(entry.mount_point).collect();
        let restacked = lines
            .iter()
            .skip(at.saturating_add(1))
            .filter_map(|later| parse_mount_entry(later))
            .any(|later| unescape_octal(later.mount_point).eq(point.iter().copied()));
        if !restacked {
            assert_eq!(
                mount_entry_at(&table, Path::new(OsStr::from_bytes(&point))),
                Some(entry)
            );
        }
    }
}

/// See the module note: there is no mount table reader on this platform.
#[cfg(not(target_os = "linux"))]
pub fn oracle(_input: &[u8]) {}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::oracle;
    use crate::fuzzing::{bytes, config};

    proptest! {
        #![proptest_config(config("mountinfo"))]

        #[test]
        fn any_bytes_hold(input in bytes()) {
            oracle(&input);
        }

        #[test]
        fn any_path_with_escapes_holds(path in "[/a \t\n\\\\0-7]{1,16}") {
            oracle(path.as_bytes());
        }
    }
}
