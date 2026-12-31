//! The envelope a generator fragment runs inside.
//!
//! This is clan's envelope, adopted rather than invented, read off
//! `pkgs/clan-cli/clan_lib/sandbox_exec/__init__.py` at the revision this fleet
//! pins. Interop is the reason it is adopted: a fragment written against the
//! shared executor interface — see [`crate::inputs`] — meets the same
//! confinement under either system's default executor, so one that runs here
//! runs there and one that is refused here is refused there.
//!
//! Inside the envelope the staging root is the only writable path, the nix store
//! is readable, and there is no network. What that buys is the gap
//! [`crate::staging`] states it cannot close on its own: a fragment holding
//! plaintext can no longer copy it somewhere safix does not look and cannot
//! shred, because there is nowhere else to write.
//!
//! # The two backends
//!
//! On linux, bubblewrap: a tmpfs root, the store bound read-only, `/dev` and
//! `/proc` provided, a tmpfs `/tmp`, the staging root bound read-write, every
//! namespace unshared, and a session of its own with no controlling terminal.
//! On darwin, the system `sandbox-exec` running
//! clan's deny-by-default profile, which is itself derived from nix's own
//! `sandbox-defaults.sb`. Every other platform has no envelope and is refused;
//! see [`Envelope::probe`].
//!
//! # Where the deviations are
//!
//! Four, all deliberate:
//!
//! - clan passes `--uid 1000 --gid 1000`; this omits the pair and keeps the
//!   caller's uid mapped, because the staging root is created mode 0700 and
//!   owned by the caller before the fragment starts, so a synthetic uid inside
//!   the namespace could not write `$out` without loosening that root.
//! - clan chdirs to `/` and lets the fragment address its directories by
//!   absolute path; here the working directory is the staging root, because
//!   `secret-generators` requires it and a fragment written against it would
//!   otherwise find itself somewhere else.
//! - the darwin profile is handed to `sandbox-exec` with `-p` rather than
//!   written to a file and passed with `-f`. The profile is a function of the
//!   staging root and the store, so a file would be one more thing to create,
//!   register for the sweep and remove on every exit path, for no property the
//!   argument does not already have.
//! - the fragment gets `--new-session` and `--die-with-parent`, which clan's
//!   vector does not carry. Without the first a fragment stays in the caller's
//!   session, so `/dev/tty` opens the operator's terminal: it can read what is
//!   typed, write past the output safix relays, and on a kernel that still
//!   allows `TIOCSTI` push input into it. The second follows from the first: a
//!   fragment in a session of its own is outside the terminal's foreground
//!   process group, so an interrupt reaches bubblewrap and not the fragment, and
//!   the fragment has to end when bubblewrap does rather than run on unseen.
//!   The other half of the terminal's absence, that no descriptor a fragment
//!   holds is a terminal, is the caller's: see `generate.rs`, which gives a
//!   fragment pipes for its output. Darwin starts no new session, because
//!   `setsid` is reachable from this crate only through unsafe code or an
//!   unstable standard-library method; there the profile's default denial is
//!   what keeps `/dev/tty` shut.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::error::{Error, Result};
use crate::nix::Nix;

mod native;
pub(crate) use native::NativeShell;

/// The store directory a fragment reads its declared tools out of.
pub const STORE: &str = "/nix/store";

/// The darwin backend, at the path the system puts it.
pub const SANDBOX_EXEC: &str = "/usr/bin/sandbox-exec";

/// The bubblewrap program, as the argument vector names it.
const BWRAP: &str = "bwrap";

/// The two platforms with an envelope, as the compiler names them.
const LINUX: &str = "linux";
const DARWIN: &str = "macos";

/// The mount point a fragment's own temporary files go to, as a tmpfs inside the
/// envelope rather than the caller's.
const TMP: &str = "/tmp";

/// The shell that runs a fragment, and the one the probe runs nothing in.
///
/// Resolved from nixpkgs beside the backend rather than taken off the caller's
/// `PATH`, because the caller's `bash` is reachable through a path — `/bin/bash`,
/// a profile's symlink tree — that a tmpfs root removes. clan resolves it the
/// same way and for the same reason.
pub const SHELL: &str = "bash";

/// Which confinement this platform supplies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Backend {
    /// bubblewrap, resolved from nixpkgs the way a generator's own tools are.
    Bubblewrap,
    /// The system `sandbox-exec`, which nix itself and clan both run on darwin.
    SandboxExec,
}

impl Backend {
    /// The program a refusal names when this backend is the one that was looked
    /// for.
    #[must_use]
    pub const fn program(self) -> &'static str {
        match self {
            Self::Bubblewrap => BWRAP,
            Self::SandboxExec => SANDBOX_EXEC,
        }
    }

    /// Where this backend comes from, as the refusal has to say when it is not
    /// there.
    ///
    /// The two answers are different in kind rather than in wording, which is why
    /// the refusal carries this rather than deriving it from the program's name:
    /// one backend is resolved out of nixpkgs at spawn time and the other belongs
    /// to the operating system, so "install it" is wrong advice for both and
    /// wrong in two different directions.
    #[must_use]
    pub const fn supplied_by(self) -> &'static str {
        match self {
            Self::Bubblewrap => {
                "safix resolves it out of nixpkgs at spawn time, the way it resolves a\n\
                 generator's runtimeInputs, so this is not a package to install: it is a\n\
                 machine that will not run it. An unprivileged user namespace being\n\
                 disabled is what that usually is."
            }
            Self::SandboxExec => {
                "It is the system's, at that path, and is what nix itself and clan run on\n\
                 darwin, so a darwin without it is a system missing a component rather\n\
                 than a safix that needs configuring."
            }
        }
    }

    /// The nixpkgs attributes this backend's words are resolved from.
    ///
    /// `bash` is in both, because the fragment's shell has to come out of the
    /// store for the same reason the backend does. `bubblewrap` joins it on
    /// linux; darwin's backend is the system's and is acquired from nowhere.
    #[must_use]
    pub const fn tools(self) -> &'static [&'static str] {
        match self {
            Self::Bubblewrap => &[SHELL, "bubblewrap"],
            Self::SandboxExec => &[SHELL],
        }
    }
}

/// What one fragment's spawn needs to be inside the envelope.
#[derive(Debug)]
pub struct Confinement {
    /// The words the fragment's own command is appended to.
    pub words: Vec<OsString>,
    /// The nixpkgs attributes those words are resolved from.
    pub tools: &'static [&'static str],
}

/// The envelope one generation run puts every fragment inside.
///
/// Held for the length of a run rather than constructed per fragment, because
/// what it carries is the answer to a question asked once — see
/// [`Envelope::probe`].
#[derive(Debug, Clone, Copy)]
pub struct Envelope {
    backend: Backend,
}

impl Envelope {
    /// Which backend this platform supplies, asked once before the first
    /// fragment runs.
    ///
    /// The question is whether the platform's backend puts a command inside
    /// the envelope a fragment gets, and it is answered by doing exactly that
    /// to a command that does nothing, so a machine that refuses is a refusal
    /// here rather than a failure inside generator three. Every other platform
    /// has no envelope, which is a refusal and not a fallback.
    ///
    /// Asked once because availability does not change mid-run, and a refusal
    /// after a generator has committed is worse than the same refusal before any
    /// generator started.
    ///
    /// # Errors
    ///
    /// [`Error::SandboxUnavailable`] when the platform's backend is there to be
    /// looked for and does not run, and [`Error::SandboxUnsupported`] on a
    /// platform that has no backend to look for.
    pub fn probe(nix: &Nix, root: &Path) -> Result<Self> {
        let platform = std::env::consts::OS;
        let answers = match platform {
            LINUX => envelope_runs(nix, root, Backend::Bubblewrap),
            DARWIN => envelope_runs(nix, root, Backend::SandboxExec),
            // A platform with no backend is not asked anything: there is nothing
            // to ask, which is what [`backend_of`] turns into its own refusal.
            _ => false,
        };
        backend_of(platform, answers).map(|backend| Self { backend })
    }

    /// The envelope a caller has already established, for the two callers that
    /// know the backend without probing: this module's own tests, and a check
    /// driving one platform's construction from another.
    #[must_use]
    pub const fn of(backend: Backend) -> Self {
        Self { backend }
    }

    /// Which backend this envelope is.
    #[must_use]
    pub const fn backend(self) -> Backend {
        self.backend
    }

    /// The words that put one fragment inside the envelope.
    ///
    /// `staging` is the run's staging root, which becomes the only writable path
    /// and the working directory. It is absent for a validation fragment: by the
    /// time a candidate is judged the staging root has already been shredded, so
    /// that fragment gets the same envelope with nothing on the host writable at
    /// all, which is the envelope's own tmpfs and nothing else.
    ///
    /// `network` is the generator's own grant, and it re-shares the network and
    /// nothing else: the filesystem confinement is the same either way.
    #[must_use]
    pub fn confine(self, staging: Option<&Path>, network: bool) -> Confinement {
        self.confine_reading(staging, &[Path::new(STORE)], network)
    }
    pub(crate) fn service(self, network: bool) -> Confinement {
        let mut confinement = self.confine(None, network);
        match self.backend {
            Backend::Bubblewrap => {
                // A private /proc/self/fd backs bash process substitution.
                let index = confinement.words.iter().position(|word| word == "--bind");
                if let Some(index) = index {
                    confinement.words.splice(
                        index..index.saturating_add(3),
                        [OsString::from("--proc"), OsString::from("/proc")],
                    );
                }
            }
            Backend::SandboxExec if !network => {
                if let Some(profile) = confinement.words.last_mut() {
                    profile.push("\n(deny network*)\n");
                }
            }
            Backend::SandboxExec => {}
        }
        confinement
    }

    /// [`Envelope::confine`] over other readable paths than the store alone.
    fn confine_reading(
        self,
        staging: Option<&Path>,
        stores: &[&Path],
        network: bool,
    ) -> Confinement {
        let words = match self.backend {
            Backend::Bubblewrap => {
                let mut words = vec![OsString::from(BWRAP)];
                words.extend(bubblewrap_arguments(staging, stores, network));
                words
            }
            Backend::SandboxExec => vec![
                OsString::from(SANDBOX_EXEC),
                OsString::from("-p"),
                OsString::from(sandbox_exec_profile(staging, stores, network)),
            ],
        };
        Confinement {
            words,
            tools: self.backend.tools(),
        }
    }
}

/// The variable naming the bubblewrap a [`ToolEnvelope`] runs.
const BWRAP_VARIABLE: &str = "SAFIX_BWRAP";

/// Where the backend of a [`ToolEnvelope`] comes from, on linux.
const BWRAP_SUPPLIED_BY: &str = "safix runs the one SAFIX_BWRAP names, or `bwrap` on PATH; the packaged command\n\
     carries its own. Install bubblewrap where there is none. Where there is one,\n\
     this machine will not run it, and an unprivileged user namespace being\n\
     disabled is what that usually is.";

/// Where a program outside the nix store finds its libraries.
const SYSTEM_LIBRARIES: [&str; 6] = [
    "/usr",
    "/lib",
    "/lib64",
    "/System/Library",
    "/opt/homebrew",
    "/nix/store",
];

/// One program inside the envelope a fragment gets, resolved without nix.
///
/// A conversion needs only the backend and the program safix already resolved.
/// The staging root is the one writable path, there is no network, and the
/// environment is empty. What is readable is the store, or, for a program
/// that is not in it, the directories a system keeps its libraries in.
#[derive(Debug, Clone)]
pub(crate) struct ToolEnvelope {
    envelope: Envelope,
    backend: PathBuf,
    program: PathBuf,
    readable: Vec<PathBuf>,
}

impl ToolEnvelope {
    /// Run `program` with one argument inside the envelope, and return the
    /// envelope with what it printed, or what the program did instead.
    ///
    /// # Errors
    ///
    /// [`Error::SandboxUnavailable`] when the backend is absent or does not
    /// apply the envelope, and [`Error::SandboxUnsupported`] on a platform
    /// with no backend.
    pub(crate) fn probe(
        program: PathBuf,
        argument: &str,
    ) -> Result<std::result::Result<(Self, String), String>> {
        let backend = backend_of(std::env::consts::OS, true)?;
        let unavailable = || Error::SandboxUnavailable {
            backend: backend.program(),
            supplied_by: match backend {
                Backend::Bubblewrap => BWRAP_SUPPLIED_BY,
                Backend::SandboxExec => backend.supplied_by(),
            },
        };
        let named = match backend {
            Backend::Bubblewrap => std::env::var_os(BWRAP_VARIABLE)
                .filter(|value| !value.is_empty())
                .map_or_else(|| PathBuf::from(BWRAP), PathBuf::from),
            Backend::SandboxExec => PathBuf::from(SANDBOX_EXEC),
        };
        let this = Self {
            envelope: Envelope::of(backend),
            backend: locate(&named).ok_or_else(unavailable)?,
            readable: readable_for(&program, &|path| path.exists()),
            program,
        };
        let answer = this
            .command(None)
            .arg(argument)
            .stdin(Stdio::null())
            .output()
            .map_err(|_| unavailable())?;
        if answer.status.success() {
            let text = String::from_utf8_lossy(&answer.stdout).into_owned();
            return Ok(Ok((this, text)));
        }
        // The backend speaks under its own name, and says `execvp` only once
        // the envelope is up and the program will not start in it.
        let said = String::from_utf8_lossy(&answer.stderr);
        let own = match backend {
            Backend::Bubblewrap => said.starts_with("bwrap: ") && !said.contains("execvp"),
            Backend::SandboxExec => said.starts_with("sandbox-exec: ") && !said.contains("execvp"),
        };
        if own {
            Err(unavailable())
        } else {
            Ok(Err("does not run inside the sandbox".to_owned()))
        }
    }

    /// The program inside the envelope, ready for its arguments.
    pub(crate) fn command(&self, staging: Option<&Path>) -> Command {
        let readable: Vec<&Path> = self.readable.iter().map(PathBuf::as_path).collect();
        let confinement = self.envelope.confine_reading(staging, &readable, false);
        let mut command = Command::new(&self.backend);
        command
            .args(confinement.words.iter().skip(1))
            .arg(&self.program)
            .env_clear()
            // OpenSSL reads its built-in configuration file otherwise, which
            // can load a provider or move a default.
            .env("OPENSSL_CONF", "/dev/null");
        command
    }
}

/// The paths `program` is given to read, of those that exist.
fn readable_for(program: &Path, exists: &dyn Fn(&Path) -> bool) -> Vec<PathBuf> {
    if program.starts_with(STORE) {
        return vec![PathBuf::from(STORE)];
    }
    let mut readable: Vec<PathBuf> = SYSTEM_LIBRARIES
        .iter()
        .map(PathBuf::from)
        .filter(|path| exists(path))
        .collect();
    if !readable.iter().any(|path| program.starts_with(path)) {
        readable.push(program.to_path_buf());
    }
    readable
}

/// The file a program name runs: the name itself where it is a path, and the
/// first executable of that name on `PATH` otherwise.
pub(crate) fn locate(program: &Path) -> Option<PathBuf> {
    use std::os::unix::fs::PermissionsExt as _;
    let runs = |path: &Path| {
        path.metadata()
            .is_ok_and(|found| found.is_file() && found.permissions().mode() & 0o111 != 0)
    };
    if program.components().count() > 1 {
        let path = std::path::absolute(program).ok()?;
        return runs(&path).then_some(path);
    }
    std::env::split_paths(&std::env::var_os("PATH")?)
        .filter(|directory| directory.is_absolute())
        .map(|directory| directory.join(program))
        .find(|path| runs(path))
}

/// Which backend a platform supplies, given whether the one it should have
/// answers when it is asked.
///
/// Split out of [`Envelope::probe`] so that all three answers are reachable from
/// every platform. What a machine can do is a fact about that machine and is
/// asked there; what each platform's answer *means* is a claim this repository
/// makes, and a claim only one platform can read is one the other two platforms'
/// checks cannot hold to anything.
///
/// # Errors
///
/// [`Error::SandboxUnavailable`] for a platform whose backend did not answer, and
/// [`Error::SandboxUnsupported`] for a platform that has none.
pub fn backend_of(platform: &'static str, answers: bool) -> Result<Backend> {
    let expected = match platform {
        LINUX => Backend::Bubblewrap,
        DARWIN => Backend::SandboxExec,
        other => return Err(Error::SandboxUnsupported { platform: other }),
    };
    if answers {
        Ok(expected)
    } else {
        Err(Error::SandboxUnavailable {
            backend: expected.program(),
            supplied_by: expected.supplied_by(),
        })
    }
}

/// The bubblewrap arguments that hold a fragment to its staging root, up to and
/// including the `--` the fragment's own command follows.
///
/// clan's argument vector at the pinned revision, with the deviations this
/// module's header records. The order is clan's too, because a mount sequence is
/// order-dependent and reordering it would be a second design rather than an
/// adoption.
///
/// No `staging` means nothing on the host is writable and the fragment starts at
/// the envelope's own tmpfs root. That is what a validation fragment gets, and
/// what the availability probe asks its question inside.
#[must_use]
pub fn bubblewrap_arguments(
    staging: Option<&Path>,
    stores: &[&Path],
    network: bool,
) -> Vec<OsString> {
    let mut arguments = shared_arguments(stores, network);
    match staging {
        // The bind before the chdir, so the directory the fragment starts in is
        // one the envelope has already established.
        Some(staging) => {
            push(&mut arguments, ["--bind"], [staging, staging]);
            push(&mut arguments, ["--chdir"], [staging]);
        }
        None => push(&mut arguments, ["--chdir"], [Path::new("/")]),
    }
    arguments.push(OsString::from("--"));
    arguments
}

/// The `sandbox-exec` profile that holds a fragment to its staging root.
///
/// clan's profile, which is itself derived from nix's `sandbox-defaults.sb`: it
/// denies by default, reads the store, grants the staging root, and allows
/// localhost networking alone. The store is named from `stores` rather than
/// written in, so the profile and the bubblewrap argument vector read the store
/// out of one place. No `staging` grants no writable path at all, which is what
/// a validation fragment gets — see [`Envelope::confine`].
///
/// The localhost allowance is clan's and is kept. It is the one place the two
/// platforms differ in what "no network" means, and adopting the profile means
/// adopting that: a darwin fragment can reach a listener on the machine running
/// it, where a linux fragment gets a network namespace holding nothing but its
/// own loopback.
#[must_use]
pub fn sandbox_exec_profile(staging: Option<&Path>, stores: &[&Path], network: bool) -> String {
    let mut profile = String::from(
        "(version 1)\n\
         \n\
         (deny default)\n\
         \n\
         ; Disallow creating setuid/setgid binaries, since that\n\
         ; would allow breaking build user isolation.\n\
         (deny file-write-setugid)\n\
         \n\
         ; Allow forking.\n\
         (allow process-fork)\n\
         \n\
         ; Allow reading system information like #CPUs, etc.\n\
         (allow sysctl-read)\n\
         \n\
         ; Allow POSIX semaphores and shared memory.\n\
         (allow ipc-posix*)\n\
         \n\
         ; Allow SYSV semaphores and shared memory.\n\
         (allow ipc-sysv*)\n\
         \n\
         ; Allow socket creation.\n\
         (allow system-socket)\n\
         \n\
         ; Allow sending signals within the sandbox.\n\
         (allow signal (target same-sandbox))\n\
         \n\
         ; Allow getpwuid.\n\
         (allow mach-lookup (global-name \"com.apple.system.opendirectoryd.libinfo\"))\n\
         \n\
         ; Allow read access to the nix store\n",
    );
    for store in stores {
        profile.push_str(&subpath("allow file-read*", store));
    }
    profile.push_str(
        "\n\
         ; Allow reading directory structure for getcwd\n\
         (allow file-read-metadata (subpath \"/\"))\n\
         (allow file-read-metadata (subpath \"/private\"))\n\
         \n\
         ; Some packages like to read the system version.\n\
         (allow file-read*\n\
         \x20(literal \"/System/Library/CoreServices/SystemVersion.plist\")\n\
         \x20(literal \"/System/Library/CoreServices/SystemVersionCompat.plist\"))\n\
         \n\
         ; Without this line clang cannot write to /dev/null, breaking some configure tests.\n\
         (allow file-read-metadata (literal \"/dev\"))\n\
         \n\
         ; Allow read and write access to /dev/null\n\
         (allow file-read* file-write* (literal \"/dev/null\"))\n\
         (allow file-read* (literal \"/dev/random\"))\n\
         (allow file-read* (literal \"/dev/urandom\"))\n\
         \n\
         ; The fragment's own descriptors, read-only: /dev/fd lists the calling\n\
         ; process's open descriptors alone, and /dev/fd/N duplicates N with no\n\
         ; more access than N carries, so nothing new is exposed. nix's own\n\
         ; sandbox-defaults.sb grants /dev/fd to every darwin build.\n\
         (allow file-read* (literal \"/dev/fd\") (subpath \"/dev/fd\"))\n\
         \n\
         ; Allow local networking (localhost only)\n\
         (allow network* (remote ip \"localhost:*\"))\n\
         (allow network-inbound (local ip \"*:*\"))\n\
         \n\
         ; Allow access to /etc/resolv.conf for DNS resolution\n\
         (allow file-read* (literal \"/etc/resolv.conf\"))\n\
         (allow file-read* (literal \"/private/etc/resolv.conf\"))\n\
         \n\
         ; Allow reading from common system paths that scripts might need\n\
         (allow file-read* (literal \"/\"))\n\
         (allow file-read* (literal \"/usr\"))\n\
         (allow file-read* (literal \"/bin\"))\n\
         (allow file-read* (literal \"/sbin\"))\n\
         \n\
         ; Allow execution of binaries from Nix store and system paths\n",
    );
    for store in stores {
        profile.push_str(&subpath("allow process-exec", store));
    }
    profile.push_str(
        "(allow process-exec (literal \"/bin/bash\"))\n\
         (allow process-exec (literal \"/bin/sh\"))\n\
         (allow process-exec (literal \"/usr/bin/env\"))\n",
    );
    if let Some(staging) = staging {
        profile.push_str("\n; The staging root, which is the only path a fragment may write\n");
        profile.push_str(&subpath(
            "allow file* process-exec network-outbound network-inbound",
            staging,
        ));
    }
    if network {
        profile.push_str(
            "\n\
             ; The generator's own network grant\n\
             (allow network-outbound)\n\
             (allow network-bind)\n",
        );
    }
    profile
}

/// One profile rule over a subpath.
fn subpath(rule: &str, path: &Path) -> String {
    format!("({rule} (subpath \"{}\"))\n", path.display())
}

/// The arguments both the fragment's envelope and the probe's are made of.
///
/// Everything but where the fragment starts and what it may write, which is the
/// whole of the difference between confining a fragment and asking whether the
/// backend runs at all.
fn shared_arguments(stores: &[&Path], network: bool) -> Vec<OsString> {
    let mut arguments = vec![OsString::from("--unshare-all")];
    // Beside `--unshare-all` rather than instead of it: bubblewrap's own
    // spelling for re-sharing one namespace out of the set, which is what makes
    // the grant the network and nothing else.
    if network {
        arguments.push(OsString::from("--share-net"));
    }
    // A session of its own, so the fragment has no controlling terminal and
    // `/dev/tty` does not open, and an end tied to bubblewrap's, because outside
    // the terminal's process group an interrupt no longer reaches the fragment
    // directly. The module header records both as a deviation from clan.
    arguments.push(OsString::from("--new-session"));
    arguments.push(OsString::from("--die-with-parent"));
    push(&mut arguments, ["--tmpfs"], [Path::new("/")]);
    for store in stores {
        push(&mut arguments, ["--ro-bind"], [*store, *store]);
    }
    // `-try` because a host without `/bin/sh` is a host where binding it is not
    // a failure: a fragment's shell comes from the store either way.
    let shell = Path::new("/bin/sh");
    push(&mut arguments, ["--ro-bind-try"], [shell, shell]);
    push(&mut arguments, ["--dev"], [Path::new("/dev")]);
    let proc = Path::new("/proc");
    push(&mut arguments, ["--bind"], [proc, proc]);
    push(&mut arguments, ["--tmpfs"], [Path::new(TMP)]);
    arguments
}

/// One bubblewrap operation: its flag, then its paths.
fn push<const FLAGS: usize, const PATHS: usize>(
    arguments: &mut Vec<OsString>,
    flags: [&str; FLAGS],
    paths: [&Path; PATHS],
) {
    arguments.extend(flags.into_iter().map(OsString::from));
    arguments.extend(
        paths
            .into_iter()
            .map(|path| path.as_os_str().to_os_string()),
    );
}

/// Whether `backend` puts a command inside the envelope here, asked by doing
/// it.
///
/// The words are the ones [`Envelope::confine`] gives a validation fragment —
/// no staging root and no grant — spawned through nix exactly as a fragment
/// is, over a shell that does nothing. Nothing smaller is the same question.
/// A rented macOS runner ships `/usr/bin/sandbox-exec`, applies the profile
/// `(allow default)` and refuses the fragment's own deny-by-default profile
/// with `sandbox_apply: Operation not permitted`, so a probe asking anything
/// less answered yes there and moved the refusal inside the first fragment,
/// the late arrival this probe exists to prevent. On linux this is
/// `sandbox_works()` in clan, which asks the same question the same way.
///
/// Both streams are discarded. The backend's own complaint is not the refusal
/// an operator needs; [`Error::SandboxUnavailable`] is, and it says what to do.
fn envelope_runs(nix: &Nix, root: &Path, backend: Backend) -> bool {
    let confinement = Envelope::of(backend).confine(None, false);
    let mut command = nix.shell(root, confinement.tools);
    command
        .args(&confinement.words)
        .arg(SHELL)
        .arg("-c")
        .arg(":")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|status| status.success())
}

#[cfg(test)]
mod tests {
    use std::ffi::OsStr;

    use super::*;

    #[test]
    fn a_program_in_the_store_reads_the_store_alone() {
        let store = Path::new("/nix/store/x-openssl/bin/openssl");
        assert_eq!(readable_for(store, &|_| true), [Path::new(STORE)]);
        let system = Path::new("/usr/bin/openssl");
        assert_eq!(
            readable_for(system, &|path| path.starts_with("/usr")
                || path.starts_with("/lib")),
            [Path::new("/usr"), Path::new("/lib")]
        );
        let own = Path::new("/opt/ssl/openssl");
        assert_eq!(
            readable_for(own, &|path| path.starts_with("/usr")),
            [Path::new("/usr"), own]
        );
    }

    /// The arguments as text, which is how a reader of a failure sees them.
    fn text(arguments: &[OsString]) -> Vec<String> {
        arguments
            .iter()
            .map(|argument| argument.to_string_lossy().into_owned())
            .collect()
    }

    #[test]
    fn the_default_envelope_binds_the_staging_root_and_shares_no_namespace() {
        let arguments = text(&bubblewrap_arguments(
            Some(Path::new("/dev/shm/safix-stage-1")),
            &[Path::new(STORE)],
            false,
        ));

        assert_eq!(
            arguments,
            [
                "--unshare-all",
                "--new-session",
                "--die-with-parent",
                "--tmpfs",
                "/",
                "--ro-bind",
                "/nix/store",
                "/nix/store",
                "--ro-bind-try",
                "/bin/sh",
                "/bin/sh",
                "--dev",
                "/dev",
                "--bind",
                "/proc",
                "/proc",
                "--tmpfs",
                "/tmp",
                "--bind",
                "/dev/shm/safix-stage-1",
                "/dev/shm/safix-stage-1",
                "--chdir",
                "/dev/shm/safix-stage-1",
                "--",
            ],
            "the envelope is no longer clan's argument vector with the deviations the header records"
        );
    }

    #[test]
    fn the_network_variant_adds_the_one_flag_and_moves_nothing_else() {
        let staging = Path::new("/dev/shm/safix-stage-2");
        let store = [Path::new(STORE)];
        let default = text(&bubblewrap_arguments(Some(staging), &store, false));
        let granted = text(&bubblewrap_arguments(Some(staging), &store, true));

        assert_eq!(
            granted.iter().filter(|word| *word == "--share-net").count(),
            1,
            "the grant did not re-share the network"
        );
        let without: Vec<&String> = granted
            .iter()
            .filter(|word| *word != "--share-net")
            .collect();
        assert_eq!(
            without,
            default.iter().collect::<Vec<&String>>(),
            "the grant changed something besides the network"
        );
        assert!(
            granted.contains(&"--bind".to_owned())
                && granted.windows(3).any(|window| window
                    == [
                        "--bind".to_owned(),
                        staging.display().to_string(),
                        staging.display().to_string()
                    ]),
            "the grant loosened the filesystem confinement"
        );
    }

    #[test]
    fn every_store_in_the_set_is_bound_read_only() {
        let arguments = text(&bubblewrap_arguments(
            Some(Path::new("/dev/shm/safix-stage-3")),
            &[Path::new(STORE), Path::new("/build/store/nix/store")],
            false,
        ));

        assert_eq!(
            arguments.iter().filter(|word| *word == "--ro-bind").count(),
            2,
            "a store in the set was not bound"
        );
        assert!(arguments.contains(&"/build/store/nix/store".to_owned()));
    }

    #[test]
    fn without_a_staging_root_nothing_on_the_host_is_writable() {
        let arguments = text(&bubblewrap_arguments(None, &[Path::new(STORE)], false));

        assert_eq!(
            arguments.last().map(String::as_str),
            Some("--"),
            "the arguments do not end where the fragment's own command begins"
        );
        // `/proc` is the one writable bind the envelope keeps, and it is clan's.
        // Anything else bound here would be a path on the host a fragment with no
        // staging root could still write into.
        let bound: Vec<&String> = arguments
            .windows(2)
            .filter(|window| window.first().is_some_and(|flag| flag == "--bind"))
            .filter_map(|window| window.get(1))
            .collect();
        assert_eq!(
            bound,
            ["/proc"],
            "something other than /proc was bound writable"
        );
        assert_eq!(
            arguments
                .windows(2)
                .filter(|window| *window == ["--chdir".to_owned(), "/".to_owned()])
                .count(),
            1,
            "the fragment starts somewhere other than the envelope's own root"
        );
    }

    #[test]
    fn the_darwin_profile_denies_by_default_and_grants_the_staging_root_alone() {
        let profile = sandbox_exec_profile(
            Some(Path::new("/private/var/folders/safix-stage-4")),
            &[Path::new(STORE)],
            false,
        );

        assert!(profile.starts_with("(version 1)\n"));
        assert!(profile.contains("(deny default)"));
        assert!(profile.contains("(allow file-read* (subpath \"/nix/store\"))"));
        assert!(profile.contains(
            "(allow file* process-exec network-outbound network-inbound \
             (subpath \"/private/var/folders/safix-stage-4\"))"
        ));
        assert!(
            !profile.contains("(allow network-outbound)"),
            "the default profile allows outbound traffic"
        );
        assert!(
            profile.contains("(allow file-read* (literal \"/dev/fd\") (subpath \"/dev/fd\"))"),
            "a fragment cannot list its own descriptors"
        );
        assert_eq!(
            profile
                .lines()
                .filter(|line| !line.trim_start().starts_with(';') && line.contains("/dev/fd"))
                .count(),
            1,
            "/dev/fd is named by a rule other than the read-only one"
        );
    }

    /// The darwin profile names no terminal device, so `(deny default)` is what
    /// a fragment's open of `/dev/tty` or `/dev/console` meets. darwin starts no
    /// session of its own for a fragment, so this denial is the whole of what
    /// keeps the operator's terminal shut there.
    #[test]
    fn the_darwin_profile_grants_no_terminal_device() {
        for network in [false, true] {
            let profile = sandbox_exec_profile(
                Some(Path::new("/private/var/folders/safix-stage-7")),
                &[Path::new(STORE)],
                network,
            );
            let rules: Vec<&str> = profile
                .lines()
                .filter(|line| !line.trim_start().starts_with(';'))
                .collect();
            for device in ["/dev/tty", "/dev/console", "/dev/pty", "/dev/ptmx"] {
                assert!(
                    !rules.iter().any(|rule| rule.contains(device)),
                    "the profile names {device}"
                );
            }
            assert!(
                !rules.iter().any(|rule| rule.contains("(subpath \"/dev\")")),
                "the profile grants the whole of /dev"
            );
        }
    }

    #[test]
    fn the_darwin_network_variant_adds_the_outbound_allowance_and_nothing_else() {
        let staging = Some(Path::new("/private/var/folders/safix-stage-5"));
        let store = [Path::new(STORE)];
        let default = sandbox_exec_profile(staging, &store, false);
        let granted = sandbox_exec_profile(staging, &store, true);

        assert!(
            granted.starts_with(&default),
            "the grant rewrote the profile"
        );
        assert!(granted.contains("(allow network-outbound)"));
        assert!(
            granted.contains("(deny default)"),
            "the grant stopped the profile denying by default"
        );
    }

    #[test]
    fn each_platform_gets_its_own_backend_or_its_own_refusal() {
        assert_eq!(backend_of(LINUX, true).ok(), Some(Backend::Bubblewrap));
        assert_eq!(backend_of(DARWIN, true).ok(), Some(Backend::SandboxExec));

        let Err(Error::SandboxUnavailable { backend, .. }) = backend_of(LINUX, false) else {
            unreachable!("a linux without bubblewrap is refused as having no backend running");
        };
        assert_eq!(backend, BWRAP);

        let Err(Error::SandboxUnavailable { backend, .. }) = backend_of(DARWIN, false) else {
            unreachable!("a darwin without sandbox-exec is refused as having no backend running");
        };
        assert_eq!(backend, SANDBOX_EXEC);

        let Err(Error::SandboxUnsupported { platform }) = backend_of("freebsd", true) else {
            unreachable!("a platform with no backend is refused as having no envelope");
        };
        assert_eq!(
            platform, "freebsd",
            "the refusal does not name the platform that has no envelope"
        );
    }

    #[test]
    fn the_backend_names_what_supplies_it() {
        assert_eq!(Backend::Bubblewrap.program(), "bwrap");
        assert_eq!(Backend::SandboxExec.program(), "/usr/bin/sandbox-exec");
        assert!(Backend::Bubblewrap.tools().contains(&"bubblewrap"));
        assert!(Backend::Bubblewrap.tools().contains(&SHELL));
        assert_eq!(
            Backend::SandboxExec.tools(),
            [SHELL],
            "darwin acquires a backend it is handed by the system"
        );

        // The remedy differs in kind between the two, and the refusal carries
        // this rather than deriving it, so both halves are read here: the darwin
        // one is otherwise unreachable from a linux check.
        assert!(Backend::Bubblewrap.supplied_by().contains("nixpkgs"));
        assert!(
            Backend::SandboxExec.supplied_by().contains("the system's"),
            "the darwin refusal does not say the backend belongs to the system"
        );
        assert!(
            !Backend::SandboxExec.supplied_by().contains("nixpkgs"),
            "the darwin refusal offers a nixpkgs remedy for a system component"
        );
    }

    #[test]
    fn each_backend_confines_a_fragment_with_its_own_words() {
        let staging = Some(Path::new("/dev/shm/safix-stage-6"));

        let linux = Envelope::of(Backend::Bubblewrap).confine(staging, false);
        assert_eq!(
            linux.words.first().map(OsString::as_os_str),
            Some(OsStr::new(BWRAP))
        );
        assert_eq!(
            linux.words.last().map(OsString::as_os_str),
            Some(OsStr::new("--"))
        );
        assert_eq!(linux.tools, Backend::Bubblewrap.tools());

        let darwin = Envelope::of(Backend::SandboxExec).confine(staging, true);
        let words = text(&darwin.words);
        assert_eq!(
            words.first().map(String::as_str),
            Some(SANDBOX_EXEC),
            "the darwin envelope does not run the system's backend"
        );
        assert_eq!(words.get(1).map(String::as_str), Some("-p"));
        assert!(
            words
                .get(2)
                .is_some_and(|profile| profile.contains("(deny default)")
                    && profile.contains("(allow network-outbound)")),
            "the profile does not travel as the argument it is passed as"
        );
    }
}
