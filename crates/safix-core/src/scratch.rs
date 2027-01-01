//! What an aborted write must not leave behind.
//!
//! A write lands through a rename from a scratch file beside the target, so an
//! abort leaves either the previous file or no file and never a truncated one.
//! The scratch file holds ciphertext rather than plaintext, and is shredded all
//! the same: a stray `secrets.yaml.safix-tmp.4213.yaml` beside the real one is a
//! file an operator could mistake for it.
//!
//! The registry is process-wide and the removal is driven from one place, for
//! the reason the retired shell runtime gave for its single `EXIT` trap: a
//! cleanup scoped to a function does not run when the process dies between the
//! write and the return, which is the abort a file actually survives. [`Guard`]
//! covers every return and every panic; a signal is the command's to catch, and
//! `safix` catches `SIGINT` and `SIGTERM` and calls [`cleanup`] from the handler
//! before exiting 130 or 143 — the same two codes the shell runtime exits with.
//!
//! A path is registered *before* the file at it is created, never after. The
//! window a registration after creation would open is exactly the one a signal
//! arrives in.

use std::fs::OpenOptions;
use std::io::Write as _;
use std::os::unix::fs::PermissionsExt as _;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI32, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, LazyLock, Mutex, OnceLock, PoisonError};

/// How much is written at a time when overwriting a scratch file.
const SHRED_CHUNK: usize = 4096;

#[derive(Default)]
struct Registry {
    files: Vec<PathBuf>,
    dirs: Vec<PathBuf>,
    trees: Vec<PathBuf>,
    floors: Vec<PathBuf>,
}

fn registry() -> &'static Mutex<Registry> {
    static REGISTRY: OnceLock<Mutex<Registry>> = OnceLock::new();
    REGISTRY.get_or_init(|| Mutex::new(Registry::default()))
}

fn with_registry<T>(act: impl FnOnce(&mut Registry) -> T) -> T {
    let mut held = registry().lock().unwrap_or_else(PoisonError::into_inner);
    act(&mut held)
}

/// Register a file to be shredded, before creating it.
pub fn register_file(path: &Path) {
    with_registry(|registry| registry.files.push(path.to_path_buf()));
}

/// Register a directory this run created, before creating it.
///
/// Removed only while still empty, so an aborted first write into a new audience
/// directory leaves no evidence and a populated one is never at risk.
pub fn register_dir(path: &Path) {
    with_registry(|registry| registry.dirs.push(path.to_path_buf()));
}

/// Register a whole tree to be overwritten and removed, before creating it.
///
/// Where [`register_dir`] removes a directory only while it is still empty —
/// which is what an aborted first write into a new audience directory needs —
/// this removes the directory and everything under it, shredding each file on
/// the way. It is what a plaintext staging root is registered through, and the
/// difference is that a staging root's whole point is to be populated: leaving
/// it alone because something is in it would leave exactly the plaintext the
/// sweep exists to remove.
///
/// Registered before creation, for the reason the module note gives: a
/// registration after creation opens exactly the window a signal arrives in.
pub fn register_tree(path: &Path) {
    with_registry(|registry| registry.trees.push(path.to_path_buf()));
}

/// The directories the upward sweep stops at — the repository root, and the
/// vault root when the two differ.
///
/// `rmdir -p` stops at the first ancestor that is not empty, and every floor
/// registered always holds a `.git`, so this is belt and braces — but the
/// sweep walks toward `/` and the cost of the belt is one comparison per
/// floor. Appending de-duplicated rather than replacing is what lets a
/// cross-root operation register both floors without one silently
/// overwriting the other.
pub fn set_floor(path: &Path) {
    with_registry(|registry| {
        if !registry.floors.iter().any(|floor| floor == path) {
            registry.floors.push(path.to_path_buf());
        }
    });
}

/// Forget the registered directories, keeping them.
///
/// Called once a write has landed: the directory now holds the file it was made
/// for, and is no longer this run's to remove.
pub fn keep_dirs() {
    with_registry(|registry| registry.dirs.clear());
}

/// The lock a sweep must hold, and that an in-flight subprocess holds against
/// it.
fn quiescent() -> &'static Mutex<()> {
    static QUIESCENT: OnceLock<Mutex<()>> = OnceLock::new();
    QUIESCENT.get_or_init(|| Mutex::new(()))
}

/// The status an interrupted run is to end with, once one has been asked for.
static INTERRUPTED_WITH: AtomicI32 = AtomicI32::new(0);

/// Nothing is swept while this is held.
///
/// Held across each `sops` invocation, and it is what makes an interruption
/// mean the same thing here as it did in the retired shell runtime. Bash
/// runs a trap between commands, so a `SIGINT` arriving while `sops` is writing
/// the candidate document is acted on only once `sops` has been waited on —
/// never while it still has the file open. A sweep from a handler thread has no
/// such discipline of its own, so it borrows this one.
#[must_use]
pub fn quiet() -> Quiet {
    Quiet(Some(
        quiescent().lock().unwrap_or_else(PoisonError::into_inner),
    ))
}

/// A sweep can finish before a waiting writer gets the lock. Check for the
/// interrupt *inside* the critical section, before creating any more files.
pub(crate) fn writing() -> Option<Quiet> {
    let guard = quiet();
    interrupted().is_none().then_some(guard)
}

/// The guard [`quiet`] returns.
pub struct Quiet(Option<std::sync::MutexGuard<'static, ()>>);

impl std::fmt::Debug for Quiet {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("Quiet")
    }
}

impl Drop for Quiet {
    fn drop(&mut self) {
        self.0.take();
    }
}

/// Whom a caught signal belongs to while `safix run` starts and waits on its
/// child.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Delivery {
    /// No child: a caught signal is the run's own.
    Idle,
    /// The child is being started. It may already be running before the
    /// start returns its process, so a caught signal waits for the start to
    /// settle rather than being taken as the run's own.
    Starting,
    /// The child is running and the run is waiting on it.
    Child(u32),
}

/// The one [`Delivery`] a run is in, and the wakeup a waiting signal gets when
/// a start settles.
struct Handoff {
    state: Mutex<Delivery>,
    settled: Condvar,
}

impl Handoff {
    const fn new() -> Self {
        Self {
            state: Mutex::new(Delivery::Idle),
            settled: Condvar::new(),
        }
    }

    fn set(&self, delivery: Delivery) {
        *self.state.lock().unwrap_or_else(PoisonError::into_inner) = delivery;
        self.settled.notify_all();
    }

    fn starting(&self) -> Starting<'_> {
        self.set(Delivery::Starting);
        Starting {
            handoff: self,
            settled: false,
        }
    }

    /// The child, once no start is in flight.
    fn child(&self) -> Option<u32> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        while *state == Delivery::Starting {
            state = self
                .settled
                .wait(state)
                .unwrap_or_else(PoisonError::into_inner);
        }
        match *state {
            Delivery::Child(pid) => Some(pid),
            Delivery::Idle | Delivery::Starting => None,
        }
    }

    #[cfg(test)]
    fn now(&self) -> Delivery {
        *self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

static DELIVERY: Handoff = Handoff::new();

/// A delivery child being started, from before its process exists until the
/// start returns it.
///
/// The child runs from the moment it is spawned, which is before the spawn
/// returns its process to be recorded, and a signal sent then — by a
/// supervisor stopping what it has just started, or by anything that has
/// already heard from the child — is the child's as much as one sent a moment
/// later. Recorded as the run's own, it swept the staged files the child had
/// been handed, exited, and left the child running unsignalled. So the start
/// is announced before the spawn, and a caught signal waits for
/// [`Starting::started`] to name the child, or for this to be dropped because
/// the spawn failed and there is none.
#[must_use]
pub struct Starting<'a> {
    handoff: &'a Handoff,
    settled: bool,
}

impl std::fmt::Debug for Starting<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("Starting")
    }
}

impl Starting<'_> {
    /// The child the run now waits on, recorded as [`deliver_to`] records it.
    pub fn started(mut self, pid: u32) {
        self.settled = true;
        self.handoff.set(Delivery::Child(pid));
    }
}

impl Drop for Starting<'_> {
    fn drop(&mut self) {
        if !self.settled {
            self.handoff.set(Delivery::Idle);
        }
    }
}

/// Record that the run is waiting on a delivery child.
///
/// While one is recorded, a caught signal is the child's to act on: the
/// handler forwards it rather than sweeping and exiting, because the child is
/// still reading what the sweep would remove. The run sweeps once the child has
/// been waited on. Zero records no child.
///
/// Called once the child's process is known, this leaves the moment between
/// its spawn and this call to the run; [`delivering`] covers that moment too.
pub fn deliver_to(pid: u32) {
    DELIVERY.set(match pid {
        0 => Delivery::Idle,
        pid => Delivery::Child(pid),
    });
}

/// Announce that the run is about to start a delivery child; see [`Starting`].
pub fn delivering() -> Starting<'static> {
    DELIVERY.starting()
}

/// The delivery child the run is waiting on, if it is waiting on one.
///
/// Blocks while a child is being started, until the start settles: the spawn
/// is one `fork` and `exec` and returns promptly.
#[must_use]
pub fn delivered() -> Option<u32> {
    DELIVERY.child()
}

/// Record that the delivery child has been waited on.
pub fn delivery_done() {
    DELIVERY.set(Delivery::Idle);
}

/// Record that this run has been asked to stop, and with which status.
///
/// The first request wins: a second signal arriving while the first is waiting
/// for a subprocess does not change what the run will exit with.
pub fn interrupt(status: i32) {
    let _ = INTERRUPTED_WITH.compare_exchange(0, status, Ordering::SeqCst, Ordering::Relaxed);
}

/// The status a run has been asked to stop with, if it has.
///
/// A write checks this immediately after every subprocess it waits on, which is
/// where bash's own trap would have run. Reaching it means the run stops before
/// it renames anything into place, so an interruption during encryption leaves
/// the target file as it was and nothing in the history.
///
/// Either the handler thread's request or the status [`signal_record`] holds,
/// which is written inside the signal handler itself, at delivery. The second
/// is what makes the check sound on a loaded machine: a signal sent to this
/// process while it waits on a subprocess is delivered to the waiting thread,
/// whose handler runs before its wait returns, whereas the handler thread may
/// not have been scheduled yet when the subprocess finishes.
#[must_use]
pub fn interrupted() -> Option<i32> {
    stop_status(
        INTERRUPTED_WITH.load(Ordering::SeqCst),
        signal_record().load(Ordering::SeqCst),
    )
}

/// The status a run stops with, from what the handler thread `requested` and
/// what the signal handler `recorded` at delivery; zero is neither.
fn stop_status(requested: i32, recorded: usize) -> Option<i32> {
    match requested {
        0 => match recorded {
            0 => None,
            status => i32::try_from(status).ok(),
        },
        status => Some(status),
    }
}

/// Where a signal handler records the status an interrupting signal ends the
/// run with, zero until one has.
///
/// Shared so the handler can be registered with it directly: the record has to
/// be written inside the handler, not by a thread that runs when it is
/// scheduled. A caller that forwards a signal to a delivery child instead
/// clears it, because that signal is the child's.
#[must_use]
pub fn signal_record() -> &'static Arc<AtomicUsize> {
    static RECORD: LazyLock<Arc<AtomicUsize>> = LazyLock::new(|| Arc::new(AtomicUsize::new(0)));
    &RECORD
}

/// Shred every registered file and remove every registered directory that is
/// still empty.
///
/// Waits for any in-flight subprocess first — see [`quiet`] — so a sweep never
/// removes a file something else still holds open and is about to write to.
///
/// Best-effort throughout: a file that is already gone, a directory that has
/// since been filled, and a path that cannot be opened are all left alone. This
/// runs on the way out of a failed run and from a signal handler, and a failure
/// here must not mask the failure that led to it.
pub fn cleanup() {
    let _quiet = quiet();
    let (files, dirs, trees, floors) = with_registry(|registry| {
        (
            std::mem::take(&mut registry.files),
            std::mem::take(&mut registry.dirs),
            std::mem::take(&mut registry.trees),
            registry.floors.clone(),
        )
    });

    for file in &files {
        shred(file);
    }
    for tree in &trees {
        sweep_tree(tree);
    }
    for dir in &dirs {
        remove_empty_upwards(dir, &floors);
    }
}

/// Overwrite every file under a directory, then remove the directory.
///
/// Depth-first over an explicit stack rather than by recursion, and reading each
/// entry with `symlink_metadata` so a link inside the tree is unlinked rather
/// than followed — a staging root a generator dropped a symlink into must not
/// become a way to overwrite whatever it points at.
///
/// Best-effort, like the rest of this module: it runs on the way out of a failed
/// run and from a signal handler, and a failure here must not mask the failure
/// that led to it.
pub fn sweep_tree(root: &Path) {
    let mut pending = vec![root.to_path_buf()];
    let mut directories: Vec<PathBuf> = Vec::new();

    while let Some(current) = pending.pop() {
        let Ok(metadata) = std::fs::symlink_metadata(&current) else {
            continue;
        };
        if metadata.is_dir() {
            directories.push(current.clone());
            if let Ok(entries) = std::fs::read_dir(&current) {
                pending.extend(entries.flatten().map(|entry| entry.path()));
            }
        } else if metadata.is_file() {
            shred(&current);
        } else {
            let _ = std::fs::remove_file(&current);
        }
    }

    // A directory is recorded before its children are visited, so a child always
    // sits later in the list than its parent and removing from the back removes
    // depth-first.
    while let Some(directory) = directories.pop() {
        let _ = std::fs::remove_dir(&directory);
    }
}

/// Overwrite a file's bytes, then remove it.
///
/// Not a guarantee that the bytes are unrecoverable: a copy-on-write or
/// log-structured filesystem writes the zeroes elsewhere and leaves the original
/// blocks intact, and this makes no claim about them. It is the same best effort
/// the shell runtime makes with `shred -u`, and its value is that the file is
/// gone from the tree rather than that the medium is clean.
fn shred(path: &Path) {
    if let Ok(metadata) = std::fs::symlink_metadata(path)
        && metadata.is_file()
    {
        // A file staged for a child to read is mode 0400, which its owner
        // cannot open for writing; restoring owner write first is what lets it
        // be overwritten rather than only unlinked.
        let mut permissions = metadata.permissions();
        if permissions.mode() & 0o200 == 0 {
            permissions.set_mode(permissions.mode() | 0o200);
            let _ = std::fs::set_permissions(path, permissions);
        }
    }
    if let Ok(metadata) = std::fs::symlink_metadata(path)
        && metadata.is_file()
        && let Ok(mut file) = OpenOptions::new().write(true).open(path)
    {
        let zeroes = [0_u8; SHRED_CHUNK];
        let mut remaining = metadata.len();
        while remaining > 0 {
            let take = usize::try_from(remaining)
                .unwrap_or(SHRED_CHUNK)
                .min(SHRED_CHUNK);
            let Some(chunk) = zeroes.get(..take) else {
                break;
            };
            if file.write_all(chunk).is_err() {
                break;
            }
            remaining = remaining.saturating_sub(take as u64);
        }
        let _ = file.sync_all();
    }
    let _ = std::fs::remove_file(path);
}

/// `rmdir -p`: remove this directory and each empty ancestor, stopping at the
/// first that is not empty and at any registered floor.
fn remove_empty_upwards(leaf: &Path, floors: &[PathBuf]) {
    let mut current = leaf.to_path_buf();
    loop {
        if floors.iter().any(|floor| floor == current.as_path()) {
            return;
        }
        if std::fs::remove_dir(&current).is_err() {
            return;
        }
        match current.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => current = parent.to_path_buf(),
            _ => return,
        }
    }
}

/// Runs [`cleanup`] when it goes out of scope, however it goes out of scope.
///
/// Held across a write so that an early return, a refusal and a panic all leave
/// the tree as they found it.
#[derive(Debug, Default)]
pub struct Guard;

impl Drop for Guard {
    fn drop(&mut self) {
        cleanup();
    }
}

/// The lock a test holds while it depends on the registry's contents.
///
/// [`cleanup`] drains a process-wide registry and sweeps everything in it, so a
/// test that calls it removes the live staging root of any test running beside
/// it. That is the correct behaviour — a signal handler must reach every
/// registered path, whichever code path made it — and it is why the registry is
/// process-wide in the first place. What it costs is that the tests which
/// depend on the registry's contents cannot run concurrently, so they take this
/// rather than the module being made thread-local for their sake.
#[cfg(test)]
pub(crate) fn exclusive() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A signal recorded at delivery stops a write at its next check even when
    /// the handler thread has requested nothing yet; the first request wins.
    ///
    /// Drill: ignoring the record turns the first assertion red.
    #[test]
    fn a_signal_recorded_at_delivery_stops_the_next_check() {
        assert_eq!(stop_status(0, 143), Some(143));
        assert_eq!(stop_status(0, 0), None);
        assert_eq!(stop_status(130, 143), Some(130));
        assert_eq!(stop_status(130, 0), Some(130));
    }

    /// A signal caught while a child is being started is held until the start
    /// says whether there is a child, rather than read as the run's own.
    ///
    /// Drill: dropping the `Starting` state from `Handoff::starting`, as the
    /// run did by recording the child only once its spawn had returned, turns
    /// the second assertion red.
    #[test]
    fn a_signal_during_a_start_belongs_to_the_child_it_starts() {
        let handoff = Handoff::new();
        assert_eq!(handoff.now(), Delivery::Idle);
        let starting = handoff.starting();
        assert_eq!(handoff.now(), Delivery::Starting);
        std::thread::scope(|scope| {
            let waiting = scope.spawn(|| handoff.child());
            starting.started(42);
            assert_eq!(waiting.join().unwrap(), Some(42));
        });

        handoff.set(Delivery::Idle);
        drop(handoff.starting());
        assert_eq!(
            handoff.child(),
            None,
            "a start that failed left the signal waiting or gave it a child"
        );
    }

    /// One test per behaviour would race: the registry is process-wide and
    /// `cargo test` runs a module's tests on several threads, so the whole
    /// lifecycle is exercised in one test rather than being made thread-local
    /// for the tests' sake — the process-wide registry is the thing under test.
    #[test]
    fn the_lifecycle_shreds_files_and_removes_only_the_directories_it_made() {
        let _exclusive = exclusive();
        let root = std::env::temp_dir().join(format!("safix-scratch-{}", std::process::id()));
        let made = root.join("deep").join("audience");
        let kept = root.join("kept");
        std::fs::create_dir_all(&kept).expect("a temporary directory can be made");

        set_floor(&root);

        let doomed = made.join("secrets.yaml.safix-tmp.yaml");
        register_file(&doomed);
        register_dir(&made);
        std::fs::create_dir_all(&made).expect("a temporary directory can be made");
        std::fs::write(&doomed, b"ciphertext").expect("a temporary file can be written");

        let survivor = kept.join("keep-me");
        register_dir(&kept);
        std::fs::write(&survivor, b"not ours").expect("a temporary file can be written");

        cleanup();

        assert!(!doomed.exists(), "the scratch file survived the cleanup");
        assert!(!made.exists(), "the directory this run made survived");
        assert!(
            !root.join("deep").exists(),
            "the empty ancestor survived, so the sweep did not walk up"
        );
        assert!(root.exists(), "the sweep walked past its floor");
        assert!(survivor.exists(), "a populated directory was emptied");

        std::fs::remove_dir_all(&root).expect("the fixture can be removed");
    }

    /// A cross-root operation registers a floor per root, and the two are
    /// swept independently: emptying one root's leaf never disturbs the
    /// other's, and neither sweep walks past its own floor.
    #[test]
    fn two_floors_are_swept_independently() {
        let _exclusive = exclusive();
        let root =
            std::env::temp_dir().join(format!("safix-scratch-floors-{}", std::process::id()));
        let first = root.join("declaration");
        let second = root.join("vault");
        let first_leaf = first.join("deep").join("audience");
        let second_leaf = second.join("deep").join("audience");
        std::fs::create_dir_all(&first_leaf).expect("a temporary directory can be made");
        std::fs::create_dir_all(&second_leaf).expect("a temporary directory can be made");

        set_floor(&first);
        set_floor(&second);
        // A duplicate registration of an already-registered floor must not
        // grow the list: the point of appending de-duplicated is that a
        // caller floors at the same root twice — once per write path — and
        // still sweeps to exactly the same place.
        set_floor(&first);

        register_dir(&first_leaf);
        register_dir(&second_leaf);

        cleanup();

        assert!(!first_leaf.exists(), "the first root's leaf survived");
        assert!(
            !first.join("deep").exists(),
            "the first root's empty ancestor survived, so its sweep did not walk up"
        );
        assert!(first.exists(), "the sweep walked past the first floor");

        assert!(!second_leaf.exists(), "the second root's leaf survived");
        assert!(
            !second.join("deep").exists(),
            "the second root's empty ancestor survived, so its sweep did not walk up"
        );
        assert!(second.exists(), "the sweep walked past the second floor");

        std::fs::remove_dir_all(&root).expect("the fixture can be removed");
    }

    // Drill: deleting the `set_permissions` call in `shred` turns this test
    // red, because a mode-0400 file then cannot be opened for writing and is
    // only unlinked, its bytes intact behind the link.
    #[test]
    fn a_read_only_file_is_overwritten_before_removal() {
        use std::os::unix::fs::PermissionsExt as _;

        let root = std::env::temp_dir().join(format!("safix-shred-{}", std::process::id()));
        let tree = root.join("tree");
        std::fs::create_dir_all(&tree).expect("a temporary directory can be made");
        let staged = tree.join("value");
        std::fs::write(&staged, b"read-only canary").expect("a temporary file can be written");
        std::fs::set_permissions(&staged, std::fs::Permissions::from_mode(0o400))
            .expect("the mode can be set");
        let witness = root.join("witness");
        std::fs::hard_link(&staged, &witness).expect("a hard link can be taken");

        sweep_tree(&tree);

        assert!(!staged.exists(), "the staged file survived the sweep");
        let left = std::fs::read(&witness).expect("the link still reads");
        assert_eq!(left, vec![0_u8; b"read-only canary".len()]);
        std::fs::remove_dir_all(&root).expect("the fixture can be removed");
    }
}
