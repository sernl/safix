//! Where plaintext is allowed to be while a run is in progress.
//!
//! safix 0.1 held an absolute: a generated value travelled a pipe and was never
//! a file. The clan-compatible generator contract is a filesystem contract —
//! `$out/<name>`, `$in/<generator>/<file>` and `$prompts/<key>` are paths, and
//! an editor edits a file — so that absolute cannot survive it. What replaces it
//! is this module, and the replacement is materially weaker rather than
//! equivalent.
//!
//! # The rule
//!
//! Plaintext materialized during generation or editing lives inside a directory
//! created mode `0700` for one run, on a filesystem this module has asked the
//! kernel about rather than inferred from a path. Every file inside it is
//! owner-only. The root is registered for cleanup while the sweep is locked
//! out, then overwritten and removed on return, error, panic or a caught signal.
//!
//! There is no disk-backed fallback. `/tmp` is not tried, and the reason is
//! concrete rather than stylistic: this fleet's `/tmp` is ext4, so a silent
//! fallback to it would be the exact failure this rule exists to prevent,
//! occurring under a code path that looks like it succeeded. When no
//! memory-backed mount can be found the run refuses, and proceeds only when the
//! operator passes `--allow-disk-staging`, whose name states what is being
//! accepted. Under that acknowledgement the root goes on the first candidate
//! that exists, and where none does, in `$TMPDIR`: darwin has no `/dev/shm` and
//! usually no `XDG_RUNTIME_DIR`, so without that answer the acknowledgement
//! would be accepted and then fail.
//!
//! # Delivery
//!
//! `safix run` stages an entry delivered as a file with
//! [`Staging::write_read_only`], mode `0400`, so the child it is handed to can
//! read it and cannot change it; the sweep restores owner write before
//! overwriting. The root lives until the child has been waited on.
//!
//! A run killed with `SIGKILL` runs no handler and leaves its root. Each root's
//! name carries its process id, and establishing a root first removes every
//! root on the same mount that this user owns and whose process no longer
//! exists. Such a root is therefore left until the next run on that mount, a
//! logout that clears the runtime directory, or a reboot.
//!
//! # What this achieves, and what it does not
//!
//! Two residual exposures are recorded here rather than smoothed over, in the
//! voice `types.nix` already uses for the equivalent 0.1 limit.
//!
//! Overwriting a page of a memory-backed filesystem does not reach a copy of
//! that page written to swap before the overwrite. tmpfs bounds plaintext to
//! memory and swap, not to memory alone, and closing the swap half is an
//! encrypted-swap decision on the host, outside safix.
//!
//! A mode-`0700` directory is reachable by every process running as its owner
//! for the run's duration, which on a workstation includes the operator's shell,
//! their editor and any agent process they are running. The pipe this replaces
//! was reachable by neither a third process nor a shell. That is a real
//! reduction, and the two are not equivalent.
//!
//! Beyond those: what a generator script or an editor does with a value it has
//! been handed is the author's to get right. This module removes the whole
//! staging root, including whatever a script or an editor left beside the file
//! it was given — but a script redirecting `$in/dep/file` elsewhere has put
//! plaintext where safix does not look. vim and nvim are opened with their swap,
//! undo, backup and history writes switched off for the staged buffer; every
//! other editor configured to write undo history or backups to a directory of
//! its own, and vim or nvim configuration or plugins that write or send the
//! buffer's contents elsewhere, have likewise put plaintext where safix does not
//! look.

use std::ffi::OsStr;
use std::fs::{DirBuilder, File, OpenOptions};
use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::error::{Error, Result};
use crate::scratch;
use crate::secret::Secret;

/// The environment variable naming the staging location, replacing the
/// conventional ones rather than being tried ahead of them.
///
/// Replacing rather than preceding, and that is the decision rather than an
/// implementation detail. An operator who sets this has said where plaintext is
/// to go; a runtime that tried it, found it disk-backed and quietly staged in
/// `/dev/shm` instead would have looked like it honoured the setting and done
/// something else — which is the same class of failure as falling back to a
/// disk-backed `/tmp`, in the other direction.
///
/// It also makes the refusal reachable. With a fallback behind it, no drill
/// could ever produce the disk-backed refusal on a host that has a tmpfs, so
/// the rule this module exists for would be asserted only by reading the code.
///
/// It weakens nothing: what it names is verified exactly as the conventional
/// candidates are, so an operator who points it at ext4 gets the refusal and
/// not a silent disk write.
pub const OVERRIDE_VARIABLE: &str = "SAFIX_STAGING_DIR";

/// The flag that accepts disk-backed staging, spelled once.
pub const ACKNOWLEDGEMENT: &str = "--allow-disk-staging";

/// `statfs`'s answer for tmpfs, from `linux/magic.h`.
#[cfg(not(target_os = "macos"))]
const TMPFS_MAGIC: i128 = 0x0102_1994;

/// `statfs`'s answer for ramfs, from `linux/magic.h`.
///
/// Accepted alongside tmpfs because ramfs is the stronger of the two — it cannot
/// be swapped at all — so refusing it would refuse the better filesystem.
#[cfg(not(target_os = "macos"))]
const RAMFS_MAGIC: i128 = 0x8584_58f6;

/// Distinguishes two staging roots made by one process.
static SEQUENCE: AtomicU64 = AtomicU64::new(0);

/// Whether the filesystem mounted at this path is memory-backed.
///
/// Asks the kernel with `statfs` and reads the filesystem's type. Nothing here
/// looks at the path's name: `/dev/shm` being a tmpfs is the overwhelmingly
/// common case and is not the case this check exists for. The case it exists for
/// is a container or a hardened host where `/dev/shm` has been remounted or
/// replaced, where the name still reads as shared memory and the bytes land on a
/// disk.
///
/// `None` when the path cannot be interrogated at all, which is not the same
/// answer as "not memory-backed" and is not treated as one: a candidate that
/// cannot be stat'd is skipped rather than refused, and running out of
/// candidates is what raises the refusal.
///
/// On macOS only the administrator-provisioned tmpfs for this uid qualifies.
/// An APFS or HFS volume on a RAM disk is indistinguishable from disk.
#[must_use]
pub fn memory_backed(path: &Path) -> Option<bool> {
    #[cfg(target_os = "macos")]
    {
        rustix::fs::statfs(path).ok()?;
        let Ok(dir) = crate::host::darwin::directory() else {
            return Some(false);
        };
        crate::install::darwin_store_at(path, Path::new(&dir)).ok()
    }
    #[cfg(not(target_os = "macos"))]
    {
        let answer = rustix::fs::statfs(path).ok()?;
        let kind = i128::from(answer.f_type);
        Some(kind == TMPFS_MAGIC || kind == RAMFS_MAGIC)
    }
}

/// The mounts a staging root is looked for in, in order.
///
/// The override alone when it is set — see [`OVERRIDE_VARIABLE`] for why it
/// replaces rather than precedes. Otherwise the conventional shared-memory
/// mount, then the per-user runtime directory, which is a tmpfs on a systemd
/// host and is already mode `0700`. Every one of them is verified; the order
/// decides which is tried first and nothing else.
fn candidates() -> Vec<PathBuf> {
    let named = |variable: &str| {
        std::env::var_os(variable)
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
    };
    if let Some(chosen) = named(OVERRIDE_VARIABLE) {
        return vec![chosen];
    }
    #[cfg(target_os = "macos")]
    if let Ok(dir) = crate::host::darwin::directory() {
        return vec![PathBuf::from(dir)];
    }
    let mut found = vec![PathBuf::from("/dev/shm")];
    found.extend(named("XDG_RUNTIME_DIR"));
    found
}

/// Where an acknowledged disk-backed root goes: the first candidate that
/// exists and is a directory, else the per-user temporary directory.
///
/// darwin has no `/dev/shm` and usually no `XDG_RUNTIME_DIR`, so without the
/// second answer the acknowledgement would be accepted and then fail.
fn disk_location(candidates: &[PathBuf], temporary: Option<PathBuf>) -> Option<PathBuf> {
    candidates
        .iter()
        .find(|candidate| candidate.is_dir())
        .cloned()
        .or_else(|| temporary.filter(|path| path.is_dir()))
}

/// The prefix every staging root's name begins with.
const ROOT_PREFIX: &str = "safix-stage-";

/// Remove every staging root on `mount` that this user's safix left behind
/// when it was killed.
///
/// A root's name carries the creating process's id. A root owned by this user
/// whose process no longer exists was left by a run ended with `SIGKILL`, which
/// no handler sees; it is swept here, by the next run on the same mount. A root
/// whose process exists, or whose process cannot be asked about, is left alone,
/// so a live run's files are never removed and a reused id errs toward leaving
/// a root rather than removing one.
fn sweep_orphans(mount: &Path) {
    let Ok(entries) = std::fs::read_dir(mount) else {
        return;
    };
    let me = rustix::process::geteuid().as_raw();
    let this = std::process::id();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let Some(pid) = orphan_pid(&name.to_string_lossy()) else {
            continue;
        };
        if pid == this {
            continue;
        }
        let path = entry.path();
        let Ok(metadata) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if !metadata.is_dir() || metadata.uid() != me {
            continue;
        }
        let gone = i32::try_from(pid)
            .ok()
            .and_then(rustix::process::Pid::from_raw)
            .is_some_and(|pid| {
                rustix::process::test_kill_process(pid) == Err(rustix::io::Errno::SRCH)
            });
        if gone {
            scratch::sweep_tree(&path);
        }
    }
}

/// The process id in a staging root's name, `safix-stage-<pid>-<n>`.
fn orphan_pid(name: &str) -> Option<u32> {
    let (pid, sequence) = name.strip_prefix(ROOT_PREFIX)?.split_once('-')?;
    sequence.parse::<u64>().ok()?;
    pid.parse().ok()
}

/// One run's private directory for plaintext, and the guard that removes it.
///
/// Dropping this overwrites and removes the whole tree, whether the drop comes
/// from a return, from an early error, or from a panic unwinding through it.
/// Registration and creation share the lock the signal handler needs to sweep.
pub struct Staging {
    root: PathBuf,
}

impl std::fmt::Debug for Staging {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Staging")
            .field("root", &self.root)
            .finish()
    }
}

pub(crate) fn interrupted(path: &Path) -> Error {
    Error::StagingUnusable {
        path: path.display().to_string(),
        cause: std::io::ErrorKind::Interrupted.into(),
    }
}

pub(crate) fn writing(path: &Path) -> Result<scratch::Quiet> {
    scratch::writing().ok_or_else(|| interrupted(path))
}

impl Staging {
    /// Establish a private staging root on a verified memory-backed mount.
    ///
    /// Verified twice, and the second time is the one that matters. The
    /// candidate mount is interrogated before anything is created, which is what
    /// makes the refusal cheap and its message able to name every candidate that
    /// was tried. The created root is then interrogated through its own opened
    /// descriptor, which is what closes the window between the two: a mount
    /// swapped underneath the first answer does not survive the second.
    ///
    /// # Errors
    ///
    /// [`Error::StagingNotMemoryBacked`] when no candidate is memory-backed and
    /// the acknowledgement was not given, and [`Error::StagingUnusable`] when a
    /// mount that is memory-backed cannot be written into.
    pub fn establish(allow_disk_staging: bool) -> Result<Self> {
        let tried = candidates();
        let mut refusals: Vec<String> = Vec::new();

        for mount in &tried {
            match memory_backed(mount) {
                Some(true) => {
                    sweep_orphans(mount);
                    return Self::create_in(mount, true);
                }
                Some(false) => refusals.push(mount.display().to_string()),
                None => {}
            }
        }

        if allow_disk_staging {
            let temporary = std::env::var_os("TMPDIR")
                .filter(|value| !value.is_empty())
                .map(PathBuf::from);
            let Some(mount) = disk_location(&tried, temporary) else {
                return Err(Error::StagingUnusable {
                    path: tried
                        .first()
                        .map_or_else(|| "TMPDIR".to_owned(), |path| path.display().to_string()),
                    cause: std::io::Error::from(std::io::ErrorKind::NotFound),
                });
            };
            sweep_orphans(&mount);
            return Self::create_in(&mount, false);
        }

        Err(Error::StagingNotMemoryBacked {
            candidates: tried
                .iter()
                .map(|path| path.display().to_string())
                .collect(),
            disk_backed: refusals,
        })
    }

    /// Register only a root we actually created, before releasing the sweep lock.
    fn create_in(mount: &Path, verify: bool) -> Result<Self> {
        // Seatbelt compares physical paths. Use the same spelling in the
        // profile, working directory, environment and cleanup registry.
        #[cfg(target_os = "macos")]
        let mount = mount
            .canonicalize()
            .map_err(|cause| Error::StagingUnusable {
                path: mount.display().to_string(),
                cause,
            })?;
        let sequence = SEQUENCE.fetch_add(1, Ordering::SeqCst);
        let root = mount.join(format!("{ROOT_PREFIX}{}-{sequence}", std::process::id()));

        let guard = writing(&root)?;
        DirBuilder::new()
            .mode(0o700)
            .create(&root)
            .map_err(|cause| Error::StagingUnusable {
                path: root.display().to_string(),
                cause,
            })?;
        scratch::register_tree(&root);
        drop(guard);

        let staging = Self { root };

        // The mount was interrogated by path a moment ago; this asks the same
        // question of the directory that now exists, so a mount replaced between
        // the two answers is caught rather than staged into.
        if verify && memory_backed(&staging.root) != Some(true) {
            return Err(Error::StagingNotMemoryBacked {
                candidates: vec![mount.display().to_string()],
                disk_backed: vec![mount.display().to_string()],
            });
        }
        Ok(staging)
    }

    /// The directory every staged path is under.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Make a directory inside the root, and every missing parent under it.
    ///
    /// # Errors
    ///
    /// [`Error::StagingUnusable`] when it cannot be made.
    pub fn directory(&self, relative: &Path) -> Result<PathBuf> {
        let path = self.root.join(relative);
        let _writing = writing(&path)?;
        // Recursive creation must never replace a root already swept.
        if !self.root.is_dir() {
            return Err(Error::StagingUnusable {
                path: self.root.display().to_string(),
                cause: std::io::ErrorKind::NotFound.into(),
            });
        }
        DirBuilder::new()
            .mode(0o700)
            .recursive(true)
            .create(&path)
            .map_err(|cause| Error::StagingUnusable {
                path: path.display().to_string(),
                cause,
            })?;
        Ok(path)
    }

    /// Write one value into the root, owner-readable and nothing more.
    ///
    /// Exactly the bytes given: nothing is appended and nothing is stripped.
    /// This is clan's behaviour for a prompt's answer — `write_text(value)` — and
    /// matching it is required rather than incidental, because a newline
    /// convention on either side of this boundary silently corrupts a key whose
    /// last byte matters.
    ///
    /// # Errors
    ///
    /// [`Error::StagingUnusable`] when the file cannot be created or written.
    pub fn write(&self, relative: &Path, value: &Secret) -> Result<PathBuf> {
        self.write_with_mode(relative, value, 0o600)
    }

    /// Write one value into the root readable by its owner and by nothing
    /// else, writable by nobody: a file handed to a child to read, which the
    /// child cannot change.
    ///
    /// # Errors
    ///
    /// [`Error::StagingUnusable`] when the file cannot be created or written.
    pub fn write_read_only(&self, relative: &Path, value: &Secret) -> Result<PathBuf> {
        self.write_with_mode(relative, value, 0o400)
    }

    /// [`Staging::write`] at a chosen mode, which the file has from creation.
    fn write_with_mode(&self, relative: &Path, value: &Secret, mode: u32) -> Result<PathBuf> {
        let path = self.root.join(relative);
        if let Some(parent) = path.parent()
            && !parent.is_dir()
        {
            let inside = parent.strip_prefix(&self.root).unwrap_or(Path::new(""));
            self.directory(inside)?;
        }

        let unusable = |cause: std::io::Error| Error::StagingUnusable {
            path: path.display().to_string(),
            cause,
        };
        let _writing = writing(&path)?;
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(&path)
            .map_err(unusable)?;
        value.write_to(&mut file).map_err(unusable)?;
        Ok(path)
    }

    /// Read one staged file back, as a value that zeroes itself.
    ///
    /// Exactly the bytes on disk. The symmetry with [`Staging::write`] is the
    /// contract: what a generator wrote to `$out/<name>` is what is stored.
    ///
    /// # Errors
    ///
    /// [`Error::StagingUnusable`] when the file cannot be opened, and whatever
    /// reading it failed with otherwise.
    pub fn read(&self, path: &Path) -> Result<Secret> {
        let mut file = File::open(path).map_err(|cause| Error::StagingUnusable {
            path: path.display().to_string(),
            cause,
        })?;
        Secret::read_from(&mut file)
    }
}

/// The names directly inside a staged directory, sorted, for a refusal that has
/// to say what *was* produced.
///
/// Copied from clan, which lists the output directory's contents in the message
/// it raises for a missing output. A refusal naming only what is absent leaves
/// the operator to guess whether the script wrote nothing, wrote to the wrong
/// place, or misspelled one name; listing what is there answers all three.
#[must_use]
pub fn names_in(directory: &Path) -> Vec<String> {
    let Ok(entries) = std::fs::read_dir(directory) else {
        return Vec::new();
    };
    let mut found: Vec<String> = entries
        .flatten()
        .map(|entry| {
            entry.file_name().to_str().map_or_else(
                || entry.file_name().to_string_lossy().into_owned(),
                str::to_owned,
            )
        })
        .collect();
    found.sort();
    found
}

/// Whether a staged output is present, by clan's own test.
///
/// clan asks `Path.is_file()`, which follows a symlink and answers for its
/// target, and which answers false for a directory. Both are matched rather than
/// tightened, because the executor interface is clan's and a divergence here is a
/// generator that behaves differently under the two systems.
///
/// The reason recorded for the first of those before the envelope landed no
/// longer holds, and its replacement is weaker rather than absent. It used to be
/// that a fragment had the caller's filesystem either way, so a generator wanting
/// `/etc/passwd` in an output could copy it as easily as link to it, and refusing
/// the link would move the hazard rather than remove it. Since
/// [`crate::sandbox`] the copy fails: the target does not exist inside the
/// envelope. The link still resolves *here*, outside it, where this call and
/// [`Staging::read`] run — so a symlink out of the staging root is a read the
/// envelope would otherwise have refused. Whether to diverge from clan and
/// answer this from `symlink_metadata` is an open question: it is a change to
/// what the shared interface admits, not a tightening this module can make on
/// its own.
#[must_use]
pub fn is_output(path: &Path) -> bool {
    std::fs::metadata(path).is_ok_and(|metadata| metadata.is_file())
}

/// One path component, refused if it is anything else.
///
/// Every name reaching a staged path comes from the resolver, which admits
/// `[a-z0-9][a-z0-9_-]*` and nothing else, so this can never fire on a declared
/// name. It is here because "can never fire" is a claim about a file two
/// modules away, and a staged path is the one place where a name containing `/`
/// or `..` would write outside the root.
#[must_use]
pub fn is_one_component(name: &str) -> bool {
    !name.is_empty()
        && Path::new(name).components().count() == 1
        && Path::new(name).file_name() == Some(OsStr::new(name))
}

impl Drop for Staging {
    fn drop(&mut self) {
        let _quiet = scratch::quiet();
        scratch::sweep_tree(&self.root);
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    fn value(bytes: &[u8]) -> Secret {
        Secret::read_from(&mut Cursor::new(bytes.to_vec())).unwrap_or_else(|_| {
            unreachable!("a cursor over a literal reads to its end");
        })
    }

    #[test]
    fn a_root_is_private_and_its_files_are_owner_only() {
        use std::os::unix::fs::PermissionsExt as _;

        let _exclusive = crate::scratch::exclusive();
        let Ok(staging) = Staging::establish(false) else {
            return;
        };
        let staged = staging
            .write(Path::new("out/api-token"), &value(b"fixture"))
            .unwrap_or_else(|_| unreachable!("a fresh staging root accepts a write"));

        let root_mode = std::fs::metadata(staging.root())
            .map(|metadata| metadata.permissions().mode() & 0o777)
            .unwrap_or_default();
        let file_mode = std::fs::metadata(&staged)
            .map(|metadata| metadata.permissions().mode() & 0o777)
            .unwrap_or_default();

        // The directory the file was staged in, not only the root above it.
        // `inputs.rs` records `$in` and `$out` being `0700` here rather than at
        // the process umask as a deliberate departure from clan, and a
        // departure recorded and not asserted is a sentence rather than a
        // property: a `create_dir_all` that lost its mode would leave both
        // world-readable on a host with the common `0022` umask and nothing
        // would have said so.
        let staged_dir_mode = staged
            .parent()
            .and_then(|parent| std::fs::metadata(parent).ok())
            .map(|metadata| metadata.permissions().mode() & 0o777)
            .unwrap_or_default();

        assert_eq!(root_mode, 0o700, "the staging root is not owner-only");
        assert_eq!(file_mode, 0o600, "a staged file is not owner-only");
        assert_eq!(
            staged_dir_mode, 0o700,
            "a directory inside the staging root is not owner-only"
        );
    }

    #[test]
    fn two_roots_do_not_collide() {
        let _exclusive = crate::scratch::exclusive();
        let (Ok(first), Ok(second)) = (Staging::establish(false), Staging::establish(false)) else {
            return;
        };
        assert_ne!(first.root(), second.root(), "two runs share one root");
    }

    #[test]
    fn dropping_the_guard_removes_the_tree() {
        let _exclusive = crate::scratch::exclusive();
        let Ok(staging) = Staging::establish(false) else {
            return;
        };
        let root = staging.root().to_path_buf();
        let _ = staging.write(Path::new("in/base/base"), &value(b"fixture"));
        drop(staging);
        assert!(!root.exists(), "the staging root survived its guard's drop");
    }

    /// The panic path, proved rather than argued.
    ///
    /// [`Staging`]'s removal is a `Drop`, so the claim that a panic removes the
    /// tree is a claim about unwinding, and the only severe way to test it is to
    /// panic. The panic is caught so the test process survives to make the
    /// assertion, and the root's path is carried out of the unwinding closure
    /// through a channel rather than through the caught payload, because a
    /// payload is what a panic hook could render.
    ///
    /// The `panic` lint is denied across this workspace because a panic can end
    /// a process while it holds a decrypted value, and every failure is a
    /// returned error instead. This is the one place the construction is the
    /// subject rather than a defect: the claim under test is that unwinding
    /// through the guard shreds the tree, and it cannot be made without one.
    #[test]
    #[expect(
        clippy::panic,
        reason = "the panic is the behaviour under test, not a failure path"
    )]
    fn a_panic_unwinding_through_the_guard_removes_the_tree() {
        // Asked before the closure, because inside it a machine with no
        // memory-backed mount returns early and an early return is
        // indistinguishable from a panic that did not happen — which is how this
        // test read as a failure on darwin while asserting nothing. There is no
        // guard to unwind through where there is no staging root, and what the
        // platform does instead is the subject of
        // `establishment_answers_the_mounts_it_found`. The lock is scoped so the
        // closure can take it again.
        {
            let _exclusive = crate::scratch::exclusive();
            if Staging::establish(false).is_err() {
                return;
            }
        }

        let (announce, root) = std::sync::mpsc::channel();
        let previous = std::panic::take_hook();
        std::panic::set_hook(Box::new(|_| {}));
        let outcome = std::panic::catch_unwind(move || {
            let _exclusive = crate::scratch::exclusive();
            let Ok(staging) = Staging::establish(false) else {
                return;
            };
            let _ = announce.send(staging.root().to_path_buf());
            let _ = staging.write(Path::new("out/api-token"), &value(b"fixture"));
            panic!("the generator's own failure, mid-run");
        });
        std::panic::set_hook(previous);

        assert!(outcome.is_err(), "the deliberate panic did not happen");
        if let Ok(path) = root.try_recv() {
            assert!(!path.exists(), "the staging root survived a panic");
        }
    }

    #[test]
    fn a_name_that_is_not_one_component_is_refused() {
        assert!(is_one_component("api-token"));
        assert!(!is_one_component("../escape"));
        assert!(!is_one_component("nested/name"));
        assert!(!is_one_component(""));
        assert!(!is_one_component("."));
    }

    /// Establishment agrees with the probe, in both directions.
    ///
    /// Written as one claim over both outcomes rather than as a linux test and a
    /// darwin test, because either half alone is vacuous on the other platform
    /// and a vacuous half is what stops a claim being made without anybody
    /// deciding to stop making it. Where some candidate answers memory-backed a
    /// root is established; where none does the run is refused and the refusal
    /// names the acknowledgement, which is the whole of what safix offers on a
    /// platform with no tmpfs.
    ///
    /// This is the test a darwin heuristic in [`memory_backed`] would have to get
    /// past. A fabricated "yes" makes the probe claim a mount the establishment
    /// cannot use, and the mismatch fails here rather than surfacing as plaintext
    /// on a disk.
    #[test]
    fn establishment_answers_the_mounts_it_found() {
        let _exclusive = crate::scratch::exclusive();
        let found = candidates();
        let any_memory_backed = found.iter().any(|mount| memory_backed(mount) == Some(true));

        match Staging::establish(false) {
            Ok(staging) => assert!(
                any_memory_backed,
                "a root was established at {} with no candidate answering memory-backed",
                staging.root().display()
            ),
            Err(refusal) => {
                assert!(
                    !any_memory_backed,
                    "establishment refused while a candidate answered memory-backed: {refusal}"
                );
                let said = refusal.to_string();
                assert!(
                    said.contains(ACKNOWLEDGEMENT),
                    "the refusal does not name {ACKNOWLEDGEMENT}: {said}"
                );
            }
        }
    }

    #[test]
    fn a_disk_backed_candidate_is_not_memory_backed() {
        // The repository this test runs from is on whatever the checkout is on,
        // and the assertion is about the answer being *some* answer rather than
        // about which: a tmpfs checkout would make the literal false.
        assert!(memory_backed(Path::new("/")).is_some());
        assert_eq!(memory_backed(Path::new("/nonexistent-mount-point")), None);
    }

    /// A directory standing in for a mount, unique to one test.
    fn mount(test: &str) -> PathBuf {
        let mount = std::env::temp_dir().join(format!("safix-mount-{test}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&mount);
        std::fs::create_dir_all(&mount).unwrap_or_else(|_| unreachable!("a temporary directory"));
        mount
    }

    /// The id of a process that has exited and been reaped.
    fn exited_pid() -> u32 {
        let mut child = std::process::Command::new("true")
            .spawn()
            .unwrap_or_else(|_| unreachable!("`true` starts"));
        let pid = child.id();
        let _ = child.wait();
        pid
    }

    #[test]
    fn an_orphaned_root_is_swept() {
        let mount = mount("orphan");
        let orphan = mount.join(format!("{ROOT_PREFIX}{}-0", exited_pid()));
        std::fs::create_dir_all(orphan.join("in")).unwrap_or_else(|_| unreachable!("made"));
        std::fs::write(orphan.join("in/value"), b"left by a killed run")
            .unwrap_or_else(|_| unreachable!("written"));
        let unrelated = mount.join("safix-stage-notes");
        std::fs::create_dir_all(&unrelated).unwrap_or_else(|_| unreachable!("made"));

        sweep_orphans(&mount);

        assert!(
            !orphan.exists(),
            "a root whose process is gone survived the sweep"
        );
        assert!(
            unrelated.exists(),
            "a directory not named as a root was swept"
        );
        let _ = std::fs::remove_dir_all(&mount);
    }

    // Drill: deleting the `test_kill_process` liveness test from
    // `sweep_orphans`, so every root found is swept, turns this test red.
    #[test]
    fn a_live_runs_root_is_left_alone() {
        let mount = mount("live");
        let parent = rustix::process::getppid().map_or(1, |pid| {
            u32::try_from(pid.as_raw_nonzero().get()).unwrap_or(1)
        });
        let live = mount.join(format!("{ROOT_PREFIX}{parent}-0"));
        std::fs::create_dir_all(&live).unwrap_or_else(|_| unreachable!("made"));

        sweep_orphans(&mount);

        assert!(live.exists(), "a live process's root was swept");
        let _ = std::fs::remove_dir_all(&mount);
    }

    #[test]
    fn the_acknowledged_location_falls_back_to_tmpdir() {
        let temporary = std::env::temp_dir();
        let candidates = [PathBuf::from("/nonexistent/safix/shm")];
        assert_eq!(
            disk_location(&candidates, Some(temporary.clone())),
            Some(temporary.clone())
        );
        assert_eq!(
            disk_location(
                std::slice::from_ref(&temporary),
                Some(PathBuf::from("/nonexistent"))
            ),
            Some(temporary)
        );
        assert_eq!(disk_location(&candidates, None), None);
    }

    #[test]
    fn a_read_only_staged_file_is_mode_0400() {
        use std::os::unix::fs::PermissionsExt as _;

        let _exclusive = crate::scratch::exclusive();
        let Ok(staging) = Staging::establish(false) else {
            return;
        };
        let staged = staging
            .write_read_only(Path::new("tls_key"), &value(b"fixture"))
            .unwrap_or_else(|_| unreachable!("a fresh staging root accepts a write"));
        let mode = std::fs::metadata(&staged)
            .map(|metadata| metadata.permissions().mode() & 0o777)
            .unwrap_or_default();
        assert_eq!(mode, 0o400);
        let root = staging.root().to_path_buf();
        drop(staging);
        assert!(!root.exists(), "a read-only file kept its root alive");
    }
}
