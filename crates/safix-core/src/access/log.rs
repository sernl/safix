//! The access log: one JSON line per access, never a value.
//!
//! Appends and rotation happen under an exclusive lock on `access.lock` beside
//! the log, not on the log itself, because a lock held on the log would be
//! held on the renamed generation after a rotation. At the cap the log is
//! renamed to `<log>.1`, replacing any earlier one, so the newest records are
//! never the ones dropped.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// The value of every record's `schema` field this version writes and reads.
pub const SCHEMA: &str = "access-log-record/1";

/// The mode of the log, its previous generation, and the lock.
const PRIVATE: u32 = 0o600;

/// The mode of the directory holding them.
const PRIVATE_DIRECTORY: u32 = 0o700;

/// Who asked, as far as the environment says.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Actor {
    /// The real uid.
    pub uid: u32,
    /// `USER`, unauthenticated, or null.
    pub user: Option<String>,
    /// The coding agent detected, or null.
    pub agent: Option<String>,
    /// The variable that showed it, or null.
    pub agent_variable: Option<String>,
}

/// One access: who asked for which entry, when, through which verb, and why.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Record {
    /// Always [`SCHEMA`].
    pub schema: String,
    /// RFC 3339, UTC, to the second.
    pub time: String,
    /// Shared by every record of one invocation.
    pub run: String,
    /// The record's position within its invocation.
    pub seq: u32,
    /// The verb that revealed the value.
    pub verb: String,
    /// `named`, `preview` or `chosen`.
    pub mode: String,
    /// The declared holder whose entry it is.
    pub holder: String,
    /// The entry, for a verb that reveals one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry: Option<String>,
    /// The entries, for a verb that delivers several.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entries: Option<Vec<String>>,
    /// The store each value came from that safix did not hold, by entry;
    /// absent when safix held every one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fallback: Option<BTreeMap<String, String>>,
    /// The entries `run` asked its operator for and kept nowhere.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asked: Option<Vec<String>>,
    /// The first word of the command `run` started, and nothing after it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    /// `allowed` or `refused`.
    pub outcome: String,
    /// The refusal's code, when the outcome is `refused`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    /// The reason supplied, or null.
    pub reason: Option<String>,
    /// `flag`, `environment` or `protocol`, or null.
    pub reason_source: Option<String>,
    /// Who asked.
    pub actor: Actor,
    /// The process that started safix.
    pub ppid: i32,
    /// The repository the run resolved against.
    pub repository: String,
}

impl Record {
    /// The record as one line, without its newline.
    ///
    /// # Errors
    ///
    /// Only what `serde_json` refuses, which no field of this type can cause.
    pub fn line(&self) -> serde_json::Result<String> {
        serde_json::to_string(self)
    }
}

/// A line of the log that is not a record this version reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LineUnreadable {
    /// The line's number in its file, from 1.
    pub line: usize,
    /// What is wrong with it.
    pub problem: String,
}

/// Every line of a log file's text, as a record or as why it is not one.
///
/// A blank final line is not a line. A torn or foreign line is reported in its
/// place and does not stop the lines after it.
#[must_use]
pub fn records(text: &str) -> Vec<Result<Record, LineUnreadable>> {
    text.lines()
        .enumerate()
        .filter(|(_, line)| !line.is_empty())
        .map(|(index, line)| {
            let number = index.saturating_add(1);
            let record: Record = serde_json::from_str(line).map_err(|cause| LineUnreadable {
                line: number,
                problem: format!("{cause}; if a newer release wrote it, upgrade safix"),
            })?;
            if record.schema != SCHEMA {
                return Err(LineUnreadable {
                    line: number,
                    problem: format!(
                        "schema {} is not one this version reads; upgrade safix",
                        record.schema
                    ),
                });
            }
            Ok(record)
        })
        .collect()
}

/// The previous generation of `log`: its name with `.1` appended.
#[must_use]
pub fn previous(log: &Path) -> PathBuf {
    let mut name = OsString::from(log.as_os_str());
    name.push(".1");
    PathBuf::from(name)
}

/// What an append did beyond appending.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Appended {
    /// No log and no previous generation existed before these records.
    pub first: bool,
}

/// Append `lines` to the log at `path`, in order, rotating at `max_size`.
///
/// Each line is written with one write, under one hold of the lock, and all of
/// them are flushed to disk before this returns: one flush for the lot, so
/// recording the entries of one document costs one wait on the disk rather
/// than one per entry. A generation rotated away mid-way is flushed before it
/// is renamed.
///
/// # Errors
///
/// The reason, as text, when the directory cannot be made, the lock cannot be
/// taken, the log is a symbolic link or not a regular file of this user's, or
/// a write or the flush fails.
pub fn append(path: &Path, max_size: u64, lines: &[&str]) -> Result<Appended, String> {
    append_flushing(path, max_size, lines, File::sync_data)
}

/// [`append`], with each generation it wrote to handed to `flush`.
fn append_flushing(
    path: &Path,
    max_size: u64,
    lines: &[&str],
    mut flush: impl FnMut(&File) -> std::io::Result<()>,
) -> Result<Appended, String> {
    let directory = path
        .parent()
        .ok_or_else(|| "the log path has no directory".to_owned())?;
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(PRIVATE_DIRECTORY)
        .create(directory)
        .map_err(|cause| format!("its directory cannot be created: {cause}"))?;
    let lock = private(
        OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false),
    )
    .open(directory.join("access.lock"))
    .map_err(|cause| format!("its lock cannot be opened: {cause}"))?;
    rustix::fs::flock(&lock, rustix::fs::FlockOperation::LockExclusive)
        .map_err(|cause| format!("its lock cannot be taken: {cause}"))?;

    let rotated = previous(path);
    let mut size = match std::fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            return Err("it is a symbolic link, which is not followed".to_owned());
        }
        Ok(metadata) => Some(metadata.len()),
        Err(cause) if cause.kind() == std::io::ErrorKind::NotFound => None,
        Err(cause) => return Err(format!("it cannot be inspected: {cause}")),
    };
    let first = size.is_none() && std::fs::symlink_metadata(&rotated).is_err();

    let mut open: Option<File> = None;
    for line in lines {
        let mut bytes = Vec::with_capacity(line.len().saturating_add(1));
        bytes.extend_from_slice(line.as_bytes());
        bytes.push(b'\n');
        let len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        if let Some(current) = size
            && current > 0
            && current.saturating_add(len) > max_size
        {
            if let Some(file) = open.take() {
                flush(&file).map_err(|cause| format!("the record cannot be written: {cause}"))?;
            }
            std::fs::rename(path, &rotated).map_err(|cause| {
                format!("it cannot be rotated to {}: {cause}", rotated.display())
            })?;
            size = None;
        }
        let file = if let Some(file) = open.take() {
            file
        } else {
            let file = private(OpenOptions::new().append(true).create(true))
                .open(path)
                .map_err(|cause| format!("it cannot be opened: {cause}"))?;
            owned_regular(&file)?;
            file
        };
        let file = open.insert(file);
        file.write_all(&bytes)
            .map_err(|cause| format!("the record cannot be written: {cause}"))?;
        size = Some(size.unwrap_or(0).saturating_add(len));
    }
    if let Some(file) = open {
        flush(&file).map_err(|cause| format!("the record cannot be written: {cause}"))?;
    }
    drop(lock);
    Ok(Appended { first })
}

/// Options that create with mode 0600 and never follow a final symbolic link.
fn private(options: &mut OpenOptions) -> &mut OpenOptions {
    options.mode(PRIVATE).custom_flags(i32::from_ne_bytes(
        rustix::fs::OFlags::NOFOLLOW.bits().to_ne_bytes(),
    ))
}

/// Hold an open log to a regular file of this user's, tightened to 0600.
fn owned_regular(file: &File) -> Result<(), String> {
    let metadata = file
        .metadata()
        .map_err(|cause| format!("it cannot be inspected: {cause}"))?;
    if !metadata.is_file() {
        return Err("it is not a regular file".to_owned());
    }
    if metadata.uid() != rustix::process::geteuid().as_raw() {
        return Err(format!("it is owned by uid {}", metadata.uid()));
    }
    if metadata.mode() & 0o7777 != PRIVATE {
        file.set_permissions(std::fs::Permissions::from_mode(PRIVATE))
            .map_err(|cause| format!("its mode cannot be tightened to 0600: {cause}"))?;
    }
    Ok(())
}

/// Seconds since the epoch as RFC 3339 UTC, to the second.
///
/// Howard Hinnant's `civil_from_days`, as the picker renders its stamps: the
/// era is shifted to start on 1st March so a leap day ends a year.
#[must_use]
pub fn rfc3339(seconds: u64) -> String {
    let days = i64::try_from(seconds.div_euclid(86_400)).unwrap_or(i64::MAX);
    let in_day = seconds.rem_euclid(86_400);
    let shifted = days.saturating_add(719_468);
    let era = shifted.div_euclid(146_097);
    let day_of_era = shifted.rem_euclid(146_097);
    let year_of_era = day_of_era
        .saturating_sub(day_of_era.div_euclid(1_460))
        .saturating_add(day_of_era.div_euclid(36_524))
        .saturating_sub(day_of_era.div_euclid(146_096))
        .div_euclid(365);
    let day_of_year = day_of_era.saturating_sub(
        year_of_era
            .saturating_mul(365)
            .saturating_add(year_of_era.div_euclid(4))
            .saturating_sub(year_of_era.div_euclid(100)),
    );
    let shifted_month = day_of_year
        .saturating_mul(5)
        .saturating_add(2)
        .div_euclid(153);
    let day = day_of_year
        .saturating_sub(
            shifted_month
                .saturating_mul(153)
                .saturating_add(2)
                .div_euclid(5),
        )
        .saturating_add(1);
    let month = if shifted_month < 10 {
        shifted_month.saturating_add(3)
    } else {
        shifted_month.saturating_sub(9)
    };
    let year = year_of_era
        .saturating_add(era.saturating_mul(400))
        .saturating_add(i64::from(month <= 2));
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        in_day.div_euclid(3_600),
        in_day.rem_euclid(3_600).div_euclid(60),
        in_day.rem_euclid(60)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let root =
            std::env::temp_dir().join(format!("safix-access-log-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        root
    }

    fn record(seq: u32) -> Record {
        Record {
            schema: SCHEMA.to_owned(),
            time: rfc3339(0),
            run: "1-1".to_owned(),
            seq,
            verb: "get".to_owned(),
            mode: "named".to_owned(),
            holder: "alice".to_owned(),
            entry: Some("api-token".to_owned()),
            entries: None,
            fallback: None,
            asked: None,
            command: None,
            outcome: "allowed".to_owned(),
            code: None,
            reason: Some("deploy".to_owned()),
            reason_source: Some("flag".to_owned()),
            actor: Actor {
                uid: 1000,
                user: Some("alice".to_owned()),
                agent: None,
                agent_variable: None,
            },
            ppid: 1,
            repository: "/repo".to_owned(),
        }
    }

    #[test]
    fn dates_render_as_rfc3339() {
        assert_eq!(rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(rfc3339(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(rfc3339(1_765_444_443), "2025-12-11T09:14:03Z");
        assert_eq!(rfc3339(1_798_761_599), "2026-12-31T23:59:59Z");
    }

    #[test]
    fn a_first_write_creates_an_owner_only_file() {
        let root = scratch("modes");
        let log = root.join("state/safix/access.jsonl");
        let appended = append(&log, 4096, &[&record(0).line().unwrap()]).unwrap();
        assert!(appended.first);
        let mode = |path: &Path| std::fs::metadata(path).unwrap().mode() & 0o7777;
        assert_eq!(mode(&log), 0o600);
        assert_eq!(mode(log.parent().unwrap()), 0o700);
        assert!(
            !append(&log, 4096, &[&record(1).line().unwrap()])
                .unwrap()
                .first
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn a_wider_mode_is_tightened() {
        let root = scratch("tighten");
        let log = root.join("access.jsonl");
        std::fs::write(&log, "").unwrap();
        std::fs::set_permissions(&log, std::fs::Permissions::from_mode(0o644)).unwrap();
        append(&log, 4096, &[&record(0).line().unwrap()]).unwrap();
        assert_eq!(std::fs::metadata(&log).unwrap().mode() & 0o7777, 0o600);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn a_symlinked_log_is_not_followed() {
        let root = scratch("symlink");
        let target = root.join("elsewhere");
        std::fs::write(&target, "").unwrap();
        let log = root.join("access.jsonl");
        std::os::unix::fs::symlink(&target, &log).unwrap();
        assert!(append(&log, 4096, &[&record(0).line().unwrap()]).is_err());
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "");
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn rotation_keeps_the_previous_generation() {
        let root = scratch("rotate");
        let log = root.join("access.jsonl");
        let line = record(0).line().unwrap();
        let per_file = 4096_usize.div_euclid(line.len().saturating_add(1));
        let total = per_file.saturating_add(3);
        for seq in 0..total {
            let mut next = record(u32::try_from(seq).unwrap());
            next.seq = u32::try_from(seq).unwrap();
            append(&log, 4096, &[&next.line().unwrap()]).unwrap();
        }
        let current = std::fs::read_to_string(&log).unwrap();
        let earlier = std::fs::read_to_string(previous(&log)).unwrap();
        assert!(u64::try_from(current.len()).unwrap() <= 4096);
        assert!(u64::try_from(earlier.len()).unwrap() <= 4096);
        let newest = records(&current).pop().unwrap().unwrap();
        assert_eq!(newest.seq, u32::try_from(total.saturating_sub(1)).unwrap());
        let first_current = records(&current).into_iter().next().unwrap().unwrap();
        let last_earlier = records(&earlier).pop().unwrap().unwrap();
        assert_eq!(last_earlier.seq.saturating_add(1), first_current.seq);
        assert_eq!(
            std::fs::metadata(previous(&log)).unwrap().mode() & 0o7777,
            0o600
        );
        std::fs::remove_dir_all(root).unwrap();
    }

    /// One call that crosses the cap rotates between two of its lines, so the
    /// generations still meet with no record lost or repeated.
    #[test]
    fn one_append_crossing_the_cap_rotates_mid_way() {
        let root = scratch("rotate-batch");
        let log = root.join("access.jsonl");
        let line = record(0).line().unwrap();
        let per_file = 4096_usize.div_euclid(line.len().saturating_add(1));
        let total = per_file.saturating_add(3);
        let lines: Vec<String> = (0..total)
            .map(|seq| {
                let mut next = record(u32::try_from(seq).unwrap());
                next.seq = u32::try_from(seq).unwrap();
                next.line().unwrap()
            })
            .collect();
        let borrowed: Vec<&str> = lines.iter().map(String::as_str).collect();
        assert!(append(&log, 4096, &borrowed).unwrap().first);
        let current = std::fs::read_to_string(&log).unwrap();
        let earlier = std::fs::read_to_string(previous(&log)).unwrap();
        assert!(u64::try_from(current.len()).unwrap() <= 4096);
        assert!(u64::try_from(earlier.len()).unwrap() <= 4096);
        let seqs: Vec<u32> = records(&earlier)
            .into_iter()
            .chain(records(&current))
            .map(|record| record.unwrap().seq)
            .collect();
        let expected: Vec<u32> = (0..u32::try_from(total).unwrap()).collect();
        assert_eq!(seqs, expected);
        std::fs::remove_dir_all(root).unwrap();
    }

    /// A batch flushes each generation it wrote to once: a batch within the
    /// cap flushes the log once, and one that crosses the cap flushes the
    /// generation it rotates away before the rename, while it is still the
    /// log, and then the new log. No record is lost or repeated.
    #[test]
    fn a_batch_flushes_once_per_generation_it_touches() {
        let root = scratch("flush-count");
        let log = root.join("access.jsonl");
        let line = |seq: usize| {
            let mut next = record(u32::try_from(seq).unwrap());
            next.seq = u32::try_from(seq).unwrap();
            next.line().unwrap()
        };
        let per_file = 4096_usize.div_euclid(line(0).len().saturating_add(1));
        let head = per_file.div_euclid(2);
        let total = per_file.saturating_add(head);
        let lines: Vec<String> = (0..total).map(line).collect();
        let borrowed: Vec<&str> = lines.iter().map(String::as_str).collect();

        // (inode flushed, inode at the log's path when it was flushed)
        let flushed: std::cell::RefCell<Vec<(u64, u64)>> = std::cell::RefCell::default();
        let counting = |file: &File| {
            let at_path = std::fs::symlink_metadata(&log)?.ino();
            flushed.borrow_mut().push((file.metadata()?.ino(), at_path));
            file.sync_data()
        };
        let (within, crossing) = borrowed.split_at(head);
        append_flushing(&log, 4096, within, counting).unwrap();
        let first = std::fs::metadata(&log).unwrap().ino();
        assert_eq!(flushed.take(), vec![(first, first)]);

        append_flushing(&log, 4096, crossing, counting).unwrap();
        let rotated = std::fs::metadata(previous(&log)).unwrap().ino();
        let current = std::fs::metadata(&log).unwrap().ino();
        assert_eq!(rotated, first);
        assert_ne!(current, first);
        assert_eq!(flushed.take(), vec![(first, first), (current, current)]);

        let seqs: Vec<u32> = records(&std::fs::read_to_string(previous(&log)).unwrap())
            .into_iter()
            .chain(records(&std::fs::read_to_string(&log).unwrap()))
            .map(|record| record.unwrap().seq)
            .collect();
        let expected: Vec<u32> = (0..u32::try_from(total).unwrap()).collect();
        assert_eq!(seqs, expected);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn records_report_a_foreign_line_and_keep_reading() {
        let good = record(0).line().unwrap();
        let text = format!("{good}\nnot json\n{{\"schema\":\"access-log-record/9\"}}\n{good}\n");
        let read = records(&text);
        assert_eq!(read.len(), 4);
        assert!(read.first().unwrap().is_ok());
        assert_eq!(read.get(1).unwrap().as_ref().unwrap_err().line, 2);
        assert!(read.get(2).unwrap().is_err());
        assert!(read.get(3).unwrap().is_ok());
    }

    #[test]
    fn a_record_round_trips() {
        let line = record(3).line().unwrap();
        assert!(!line.contains('\n'));
        assert_eq!(records(&line), vec![Ok(record(3))]);
    }

    /// Writers racing across rotations lose nothing but whole generations
    /// older than the previous one: every line of both files is a record, and
    /// each writer's surviving records are an unbroken run ending at its last.
    ///
    /// Threads stand in for processes: each append opens its own descriptions
    /// of the lock and the log, and `flock` excludes per open description.
    #[test]
    fn concurrent_appends_neither_tear_nor_drop_a_line() {
        const WRITERS: u32 = 16;
        const EACH: u32 = 300;
        let root = scratch("concurrent");
        let log = root.join("access.jsonl");
        let handles: Vec<_> = (0..WRITERS)
            .map(|writer| {
                let log = log.clone();
                std::thread::spawn(move || {
                    for seq in 0..EACH {
                        let mut next = record(seq);
                        next.run = format!("writer-{writer}");
                        next.seq = seq;
                        append(&log, 65_536, &[&next.line().unwrap()]).unwrap();
                    }
                })
            })
            .collect();
        for handle in handles {
            handle.join().unwrap();
        }
        let earlier = std::fs::read_to_string(previous(&log)).unwrap();
        let current = std::fs::read_to_string(&log).unwrap();
        let mut seen: std::collections::BTreeMap<String, Vec<u32>> =
            std::collections::BTreeMap::new();
        for text in [earlier, current] {
            for read in records(&text) {
                let read = read.unwrap();
                seen.entry(read.run).or_default().push(read.seq);
            }
        }
        for (writer, seqs) in seen {
            let first = *seqs.first().unwrap();
            let expected: Vec<u32> = (first..EACH).collect();
            assert_eq!(seqs, expected, "{writer} lost a record");
        }
        std::fs::remove_dir_all(root).unwrap();
    }
}
