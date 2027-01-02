//! A declaration-file fragment uses the host's commands, never `nix shell`.

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use super::{BWRAP_VARIABLE, Backend, SHELL, STORE, backend_of, locate};
use crate::error::{Error, Result};
use crate::model::{Generator, TypedKind};
use crate::secret::Secret;
use crate::staging::Staging;

#[cfg(target_os = "macos")]
mod homebrew;

const PROGRAMS: &[&str] = &[
    "/bin",
    "/sbin",
    "/usr/bin",
    "/usr/sbin",
    "/usr/local/bin",
    "/usr/local/sbin",
];
const LIBRARIES: &[&str] = &[
    "/lib",
    "/lib64",
    "/usr/lib",
    "/usr/lib64",
    "/usr/local/lib",
    "/usr/local/lib64",
];
const SUPPORT: &[&str] = &[
    "/usr/share/perl",
    "/usr/share/perl5",
    "/usr/local/share/perl",
    "/etc/alternatives",
    "/etc/ld.so.cache",
];
const NETWORK: &[&str] = &[
    "/etc/hosts",
    "/etc/resolv.conf",
    "/etc/nsswitch.conf",
    "/etc/ssl/cert.pem",
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ca-certificates/extracted/tls-ca-bundle.pem",
];

fn system_program(path: &Path) -> bool {
    path.starts_with(STORE)
        || PROGRAMS.iter().any(|dir| path.starts_with(dir))
        || (cfg!(target_os = "macos")
            && ["/opt/homebrew", "/usr/local"].iter().any(|prefix| {
                let Ok(relative) = path.strip_prefix(prefix) else {
                    return false;
                };
                let mut parts = relative.iter();
                match parts.next().and_then(|s| s.to_str()) {
                    Some("bin" | "sbin") => true,
                    Some("Cellar") => parts.nth(2).is_some_and(|p| p == "bin" || p == "sbin"),
                    _ => false,
                }
            }))
}

fn unavailable(generator: &str, command: &str, reason: &'static str) -> Error {
    Error::GeneratorCommandUnavailable {
        generator: generator.to_owned(),
        command: command.to_owned(),
        reason,
    }
}

fn resolve(generator: &str, name: &str) -> Result<PathBuf> {
    let path = Path::new(name);
    if path.file_name().is_none_or(|file| file != name) {
        return Err(unavailable(generator, name, "expected a command name"));
    }
    let missing = || unavailable(generator, name, "not executable on PATH");
    let found = locate(path).ok_or_else(missing)?;
    let real = found.canonicalize().map_err(|_| missing())?;
    let parent = found
        .parent()
        .ok_or_else(missing)?
        .canonicalize()
        .map_err(|_| missing())?;
    // A system command can link into a library directory, as Ubuntu's
    // coreutils do. Those directories need not become PATH entries.
    let library_target =
        cfg!(target_os = "linux") && LIBRARIES.iter().any(|dir| real.starts_with(dir));
    if !(system_program(&parent) && (system_program(&real) || library_target)) {
        return Err(unavailable(
            generator,
            name,
            "outside system program directories",
        ));
    }
    Ok(real)
}

// Do not run Debian's cluster selector or mount Alpine's libexec tree.
const CLIENT_BIN: &str = "/run/safix-client";

fn trusted_client(client: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    client.ancestors().all(|path| {
        path.symlink_metadata().is_ok_and(|m| {
            m.uid() == 0
                && m.mode() & 0o022 == 0
                && if path == client {
                    m.is_file() && m.mode() & 1 != 0
                } else {
                    m.is_dir()
                }
        })
    })
}

fn postgresql_client(generator: &str) -> Result<Option<PathBuf>> {
    let Some(path) = locate(Path::new("psql")) else {
        return Ok(None);
    };
    if path.parent().and_then(|p| p.canonicalize().ok()).as_deref() != Some(Path::new("/usr/bin")) {
        return Ok(None);
    }
    let Ok(real) = path.canonicalize() else {
        return Ok(None);
    };
    if real == Path::new("/usr/bin/psql") {
        return Ok(None);
    }
    let layouts = [
        ("/usr/lib/postgresql", "", "bin/psql"),
        ("/usr/libexec", "postgresql", "psql"),
    ];
    let mut known = real == Path::new("/usr/share/postgresql-common/pg_wrapper");
    let mut best = None;
    for (root, prefix, program) in layouts {
        let Ok(entries) = std::fs::read_dir(root) else {
            continue;
        };
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(number) = name.to_str().and_then(|s| s.strip_prefix(prefix)) else {
                continue;
            };
            let Ok(version) = number.parse::<u32>() else {
                continue;
            };
            if number != version.to_string() {
                continue;
            }
            let client = entry.path().join(program);
            known |= real == client;
            if trusted_client(&client) && best.as_ref().is_none_or(|(v, _)| version > *v) {
                best = Some((version, client));
            }
        }
    }
    if !known {
        return Err(unavailable(
            generator,
            &real.to_string_lossy(),
            "unknown psql layout; report the distribution and this path",
        ));
    }
    let (_, client) = best.ok_or_else(|| {
        unavailable(
            generator,
            "psql",
            "install postgresql-client with a root-owned versioned psql executable",
        )
    })?;
    Ok(Some(client))
}

fn commands(record: &Generator) -> impl Iterator<Item = &str> {
    // `coreutils` is the shared default, not an executable on BSD or BusyBox.
    let extra: &[&str] = if record.kind == Some(TypedKind::X509Identity) {
        &["mkdir", "cp"]
    } else {
        &[]
    };
    record
        .runtime_inputs
        .iter()
        .map(String::as_str)
        .filter(|name| *name != "coreutils")
        .chain(extra.iter().copied())
}

pub(crate) struct NativeShell {
    backend: Backend,
    launcher: PathBuf,
    shell: PathBuf,
    path: OsString,
    network: bool,
    private_proc: bool,
    store: bool,
    database_client: Option<PathBuf>,
    #[cfg(target_os = "macos")]
    client_metadata: String,
}

impl NativeShell {
    /// Programs such as `ssh-keygen` look up their uid before they start.
    /// Never bind the host account database or give these files to a script to write.
    pub(crate) fn accounts(allow_disk_staging: bool) -> Result<Staging> {
        let files = Staging::establish(allow_disk_staging)?;
        let uid = rustix::process::geteuid().as_raw();
        let gid = rustix::process::getegid().as_raw();
        let passwd = format!("safix:x:{uid}:{gid}::/nonexistent:/bin/sh\n");
        let group = format!("safix:x:{gid}:\n");
        for (name, line) in [("passwd", passwd), ("group", group)] {
            files.write_read_only(Path::new(name), &Secret::read_from(&mut line.as_bytes())?)?;
        }
        Ok(files)
    }

    pub(crate) fn probe(
        generator: &str,
        record: &Generator,
        accounts: Option<&Staging>,
    ) -> Result<Self> {
        let shell = resolve(generator, SHELL)?;
        let mut store = shell.starts_with(STORE);
        let mut database_client = None;
        #[cfg(target_os = "macos")]
        let mut client_metadata = String::new();
        for name in commands(record) {
            if cfg!(target_os = "linux")
                && name == "psql"
                && record.service.as_ref().and_then(|s| s.client)
                    == Some(crate::model::Client::Postgresql)
                && let Some(client) = postgresql_client(generator)?
            {
                database_client = Some(client);
                continue;
            }
            let executable = resolve(generator, name)?;
            store |= executable.starts_with(STORE);
            #[cfg(target_os = "macos")]
            if record
                .service
                .as_ref()
                .is_some_and(|s| s.database.is_some())
                && matches!(name, "psql" | "mariadb" | "openssl")
            {
                client_metadata.push_str(&homebrew::metadata(generator, name, &executable)?);
            }
        }
        // Preserve PATH order and aliases: BusyBox selects its applet by argv[0].
        let search = std::env::var_os("PATH").unwrap_or_default();
        let directories = std::env::split_paths(&search)
            .filter(|dir| dir.is_absolute())
            .filter_map(|dir| dir.canonicalize().ok())
            .filter(|dir| system_program(dir));
        let path = std::env::join_paths(
            database_client
                .as_ref()
                .map(|_| PathBuf::from(CLIENT_BIN))
                .into_iter()
                .chain(directories),
        )
        .map_err(|_| {
            unavailable(
                generator,
                SHELL,
                "a resolved PATH directory contains a colon",
            )
        })?;
        let backend = backend_of(std::env::consts::OS, true)?;
        let program = match backend {
            Backend::Bubblewrap => std::env::var_os(BWRAP_VARIABLE).filter(|s| !s.is_empty()),
            Backend::SandboxExec => None,
        };
        let launcher = locate(Path::new(
            program
                .as_deref()
                .unwrap_or_else(|| backend.program().as_ref()),
        ))
        .and_then(|path| path.canonicalize().ok())
        .ok_or_else(|| sandbox_unavailable(backend))?;
        let this = Self {
            backend,
            launcher,
            shell,
            path,
            network: record.network,
            private_proc: record.service.is_some(),
            store,
            database_client,
            #[cfg(target_os = "macos")]
            client_metadata,
        };
        this.check_commands(generator, record, accounts)?;
        Ok(this)
    }

    fn check_commands(
        &self,
        generator: &str,
        record: &Generator,
        accounts: Option<&Staging>,
    ) -> Result<()> {
        let result = self
            .command(
                None,
                accounts,
                r#"for cmd; do type -P -- "$cmd" >/dev/null || { printf '%s' "$cmd"; exit 70; }; done"#,
            )
            .arg(SHELL)
            .args(commands(record))
            .stdin(Stdio::null())
            .stderr(Stdio::null())
            .output()
            .map_err(|_| sandbox_unavailable(self.backend))?;
        if result.status.code() == Some(70)
            && let Some(name) = commands(record).find(|name| name.as_bytes() == result.stdout)
        {
            return Err(unavailable(
                generator,
                name,
                "not executable inside the sandbox",
            ));
        }
        if !result.status.success() {
            return Err(sandbox_unavailable(self.backend));
        }
        if record.kind == Some(TypedKind::X509Identity)
            && !self
                .command(None, accounts, "openssl version")
                .stdin(Stdio::null())
                .output()
                .is_ok_and(|output| {
                    output.status.success()
                        && (output.stdout.starts_with(b"OpenSSL 3.")
                            || output.stdout.starts_with(b"OpenSSL 4."))
                })
        {
            return Err(unavailable(
                generator,
                "openssl",
                "install OpenSSL 3 or 4 (brew install openssl@3 on macOS) and put its bin directory first on PATH",
            ));
        }
        Ok(())
    }

    pub(crate) fn command(
        &self,
        staging: Option<&Path>,
        accounts: Option<&Staging>,
        script: &str,
    ) -> Command {
        let mut command = Command::new(&self.launcher);
        command
            .env_clear()
            .env("PATH", &self.path)
            .env("OPENSSL_CONF", "/dev/null");
        if let Some(root) = staging {
            command.env("TMPDIR", root);
        }
        match self.backend {
            Backend::Bubblewrap => self.bubblewrap(&mut command, staging, accounts),
            Backend::SandboxExec => self.sandbox_exec(&mut command, staging),
        }
        command
            .arg(&self.shell)
            .args(["-euo", "pipefail", "-c", script]);
        command
    }

    fn bubblewrap(
        &self,
        command: &mut Command,
        staging: Option<&Path>,
        accounts: Option<&Staging>,
    ) {
        command.arg("--unshare-all");
        if self.network {
            command.arg("--share-net");
        }
        command.args(["--new-session", "--die-with-parent", "--tmpfs", "/"]);
        // Bind each spelling independently: /bin and /lib can be directories or
        // symlinks into /usr. Never bind /usr itself or the parent's procfs.
        for dir in PROGRAMS.iter().chain(LIBRARIES).chain(SUPPORT) {
            command.args(["--ro-bind-try", dir, dir]);
        }
        if let Some(client) = &self.database_client {
            command
                .arg("--ro-bind")
                .arg(client)
                .arg(Path::new(CLIENT_BIN).join("psql"));
        }
        if self.store {
            command.args(["--ro-bind", STORE, STORE]);
        }
        if self.network {
            for path in NETWORK {
                command.args(["--ro-bind-try", path, path]);
            }
        }
        if let Some(files) = accounts {
            for name in ["passwd", "group"] {
                command
                    .arg("--ro-bind")
                    .arg(files.root().join(name))
                    .arg(Path::new("/etc").join(name));
            }
        }
        // Containers may prohibit mounting another procfs even in an isolated PID namespace.
        command.args(["--dev", "/dev"]);
        command.args([if self.private_proc { "--proc" } else { "--dir" }, "/proc"]);
        if let Some(root) = staging {
            command.arg("--bind").arg(root).arg(root);
        }
        command
            .args(["--remount-ro", "/dev", "--remount-ro", "/", "--chdir"])
            .arg(staging.unwrap_or(Path::new("/")))
            .arg("--");
    }

    fn sandbox_exec(&self, command: &mut Command, staging: Option<&Path>) {
        let mut profile = String::from(DARWIN);
        #[cfg(target_os = "macos")]
        profile.push_str(&self.client_metadata);
        if self.store {
            profile.push_str("(allow file-read* process-exec (subpath \"/nix/store\"))\n");
        }
        if self.network {
            profile.push_str(DARWIN_NETWORK);
            if self.private_proc {
                // Apple's curl loads LibreSSL's system configuration even for HTTP.
                profile.push_str("(allow file-read* (literal \"/private/etc/ssl/openssl.cnf\"))\n");
            }
        }
        if let Some(root) = staging {
            // getcwd may require access to parents the profile cannot read.
            command.env("PWD", root);
            let mut parameter = OsString::from("ROOT=");
            parameter.push(root);
            command.arg("-D").arg(parameter);
            profile.push_str(
                "(allow file-read* file-write* process-exec (subpath (param \"ROOT\")))\n",
            );
        }
        command
            .current_dir(staging.unwrap_or(Path::new("/")))
            .arg("-p")
            .arg(profile);
    }
}

fn sandbox_unavailable(backend: Backend) -> Error {
    Error::SandboxUnavailable {
        backend: backend.program(),
        supplied_by: match backend {
            Backend::Bubblewrap => {
                "Install bubblewrap (bwrap on PATH or SAFIX_BWRAP). On Ubuntu, AppArmor can restrict user namespaces. See docs/guides/generators.md under Ubuntu and bubblewrap for the /usr/bin/bwrap profile. Containers can block nested namespaces, mounts or pivot_root. Run safix on the host or in a VM."
            }
            Backend::SandboxExec => {
                "Run on a Mac that permits /usr/bin/sandbox-exec outside a build sandbox."
            }
        },
    }
}

// The native profile has no localhost exception. Even a grant permits IP
// traffic only, not connections to arbitrary Unix-domain sockets.
const DARWIN: &str = r#"(version 1)
(deny default)
(deny file-write-setugid)
(allow process-fork sysctl-read)
(allow signal (target same-sandbox))
(allow file-read* process-exec
    (subpath "/bin") (subpath "/sbin") (subpath "/usr/bin") (subpath "/usr/sbin")
    (regex #"^/(opt/homebrew|usr/local)/(Cellar/[^/]+/[^/]+/)?(bin|sbin)(/|$)"))
(allow file-read*
    (subpath "/usr/lib") (subpath "/System/Library/Frameworks")
    (subpath "/System/Library/PrivateFrameworks")
    (literal "/System/Library/CoreServices/SystemVersion.plist")
    (regex #"^/(opt/homebrew|usr/local)/(Cellar/[^/]+/[^/]+/)?lib(/|$)")
    (literal "/dev/random") (literal "/dev/urandom") (subpath "/dev/fd"))
; The shell opens its working directory at startup, including / for probes.
(allow file-read* (literal "/"))
(allow file-read-metadata (literal "/usr") (literal "/dev") (literal "/private"))
(allow file-read* file-write* (literal "/dev/null"))
"#;

const DARWIN_NETWORK: &str = r#"(allow system-socket)
(allow network-outbound (remote ip "*:*"))
(allow network-bind network-inbound (local ip "*:*"))
(allow network-outbound (literal "/private/var/run/mDNSResponder"))
(allow file-read* (literal "/private/etc/hosts") (literal "/private/etc/resolv.conf")
    (literal "/private/etc/ssl/cert.pem") (literal "/opt/homebrew/etc/ca-certificates/cert.pem")
    (literal "/usr/local/etc/ca-certificates/cert.pem"))
"#;
