//! The local note of a generation in progress, for a card whose PIN custody
//! does not hold.
//!
//! A card provisioned by safix has a custody record, and the slot a generation
//! is about to use is noted there. A card provisioned by somebody else has no
//! record, so the note is kept in safix's per-user state directory instead:
//! `<state>/enroll/<serial>`, mode `0600` in a directory of mode `0700`,
//! holding the serial and the slot and nothing else. It is written before the
//! plugin runs and removed once the identity file holds the block, so a run
//! stopped in between leaves it for the next run to read.

use std::io::Write as _;
use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
use std::path::PathBuf;

use crate::error::{Error, Result};

/// Where the note for `serial` lives, or `None` when neither
/// `XDG_STATE_HOME` nor `HOME` names an absolute directory.
#[must_use]
pub fn path(serial: &str) -> Option<PathBuf> {
    crate::access::config::state_root().map(|root| root.join("enroll").join(serial))
}

/// The note's text.
fn text(serial: &str, slot: u8) -> String {
    format!("SERIAL={serial}\nSLOT={slot}\n")
}

/// The slot a note for `serial` names, when its text is a note for that serial.
fn slot_in(serial: &str, text: &str) -> Option<u8> {
    let mut named = None;
    let mut slot = None;
    for line in text.lines() {
        if let Some(value) = line.strip_prefix("SERIAL=") {
            named = Some(value);
        } else if let Some(value) = line.strip_prefix("SLOT=") {
            slot = value
                .parse::<u8>()
                .ok()
                .filter(|slot| (1..=20).contains(slot));
        }
    }
    slot.filter(|_| named == Some(serial))
}

/// Note that a generation in `slot` is about to start.
///
/// # Errors
///
/// [`Error::FileUnwritable`] when there is no state directory or the note
/// cannot be written.
pub fn write(serial: &str, slot: u8) -> Result<()> {
    let unwritable = |path: String, cause| Error::FileUnwritable { path, cause };
    let path = path(serial).ok_or_else(|| {
        unwritable(
            String::from("$XDG_STATE_HOME/safix/enroll"),
            std::io::Error::other("neither XDG_STATE_HOME nor HOME names an absolute path"),
        )
    })?;
    if let Some(directory) = path.parent() {
        std::fs::create_dir_all(directory)
            .and_then(|()| {
                std::fs::set_permissions(directory, std::fs::Permissions::from_mode(0o700))
            })
            .map_err(|cause| unwritable(directory.display().to_string(), cause))?;
    }
    std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&path)
        .and_then(|mut file| {
            file.write_all(text(serial, slot).as_bytes())?;
            file.sync_all()
        })
        .map_err(|cause| unwritable(path.display().to_string(), cause))
}

/// The slot a note for `serial` names, if there is one.
///
/// # Errors
///
/// [`Error::FileUnreadable`] when a note is there and cannot be read.
pub fn read(serial: &str) -> Result<Option<u8>> {
    let Some(path) = path(serial) else {
        return Ok(None);
    };
    match std::fs::read_to_string(&path) {
        Ok(text) => Ok(slot_in(serial, &text)),
        Err(cause) if cause.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(cause) => Err(Error::FileUnreadable {
            path: path.display().to_string(),
            cause,
        }),
    }
}

/// Remove the note for `serial`, if there is one.
///
/// # Errors
///
/// [`Error::FileUnwritable`] when a note is there and cannot be removed.
pub fn clear(serial: &str) -> Result<()> {
    let Some(path) = path(serial) else {
        return Ok(());
    };
    match std::fs::remove_file(&path) {
        Ok(()) => Ok(()),
        Err(cause) if cause.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(cause) => Err(Error::FileUnwritable {
            path: path.display().to_string(),
            cause,
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_note_holds_the_serial_and_the_slot_and_reads_back_only_for_its_serial() {
        let written = text("12345678", 3);
        assert_eq!(written, "SERIAL=12345678\nSLOT=3\n");
        assert_eq!(slot_in("12345678", &written), Some(3));
        assert_eq!(slot_in("87654321", &written), None);
        assert_eq!(slot_in("12345678", "SERIAL=12345678\nSLOT=21\n"), None);
    }
}
