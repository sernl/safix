//! Files owned by a single service manager and attested by the local setup record.

use super::{Result, fail, home, io, require, run, write_new};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

pub(super) type Files = BTreeMap<PathBuf, String>;

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq)]
pub(super) enum Manager {
    Systemd,
    OpenRc,
    Launchd,
}

pub(super) fn program() -> Result<String> {
    let path = std::env::current_exe().map_err(io(Path::new("safix")))?;
    safe(&path)
}

pub(super) fn safe(path: &Path) -> Result<String> {
    path.to_str().filter(|s| s.starts_with('/') && s.bytes().all(|b| b.is_ascii_alphanumeric() || b"_/-+ .@".contains(&b)))
        .map(str::to_owned).ok_or_else(|| fail("use an absolute executable or repository path without shell or service-manager metacharacters"))
}

fn domain(user: bool) -> String {
    if user {
        format!("gui/{}", rustix::process::geteuid().as_raw())
    } else {
        "system".into()
    }
}

fn plist(user: bool, label: &str) -> Result<PathBuf> {
    let base = if user {
        home()?.join("Library/LaunchAgents")
    } else {
        PathBuf::from("/Library/LaunchDaemons")
    };
    Ok(base.join(format!("{label}.plist")))
}

fn launchd(user: bool, rotation: Option<&Path>, disk: bool, notify: &str) -> Result<Files> {
    let exe = program()?;
    let search = if user {
        "/opt/homebrew/bin:/private/var/db/safix-tools/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"
    } else {
        super::tools::PATH
    };
    let mut files = Files::new();
    for (label, repo) in [("org.safix.install", None), ("org.safix.rotate", rotation)] {
        if label == "org.safix.rotate" && repo.is_none() {
            continue;
        }
        let (arguments, schedule) = if let Some(path) = repo {
            let flag = if disk {
                "<string>--allow-disk-staging</string>"
            } else {
                ""
            };
            (
                format!(
                    "<string>rotate</string><string>--due</string><string>--yes</string>{flag}{notify}"
                ),
                format!(
                    "<key>WorkingDirectory</key><string>{}</string><key>StartInterval</key><integer>86400</integer>",
                    safe(path)?
                ),
            )
        } else {
            let flag = if user { "<string>--user</string>" } else { "" };
            (
                format!("<string>host</string><string>boot</string>{flag}"),
                "<key>RunAtLoad</key><true/>".into(),
            )
        };
        files.insert(
            plist(user, label)?,
            format!(
                r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>Label</key><string>{label}</string>
<key>ProgramArguments</key><array><string>{exe}</string>{arguments}</array>
<key>EnvironmentVariables</key><dict><key>PATH</key><string>{search}</string></dict>
{schedule}
</dict></plist>
"#
            ),
        );
    }
    Ok(files)
}

fn systemd(user: bool, rotation: Option<&Path>, disk: bool, notify: &str) -> Result<Files> {
    let exe = program()?;
    let dir = if user {
        home()?.join(".config/systemd/user")
    } else {
        PathBuf::from("/etc/systemd/system")
    };
    let (ordering, target, flag) = if user {
        ("Before=default.target", "default.target", " --user")
    } else {
        (
            "DefaultDependencies=no\nRequiresMountsFor=/var/lib/safix /usr/local\nAfter=local-fs.target\nBefore=sysinit.target shutdown.target\nConflicts=shutdown.target",
            "sysinit.target",
            "",
        )
    };
    let mut files = Files::new();
    files.insert(dir.join("safix.service"), format!("[Unit]\nDescription=Install safix values\n{ordering}\n\n[Service]\nType=oneshot\nRemainAfterExit=yes\nExecStart=\"{exe}\" host boot{flag}\nLimitCORE=0\nUMask=0077\n\n[Install]\nWantedBy={target}\n"));
    if let Some(repo) = rotation {
        let flag = if disk { " --allow-disk-staging" } else { "" };
        files.insert(dir.join("safix-rotate.service"), format!("[Unit]\nDescription=Rotate due safix values\n\n[Service]\nType=oneshot\nWorkingDirectory={}\nExecStart=\"{exe}\" rotate --due --yes{flag}{notify}\nLimitCORE=0\n", safe(repo)?));
        files.insert(dir.join("safix-rotate.timer"), "[Unit]\nDescription=Check safix rotation each day\n\n[Timer]\nOnCalendar=daily\nPersistent=true\n\n[Install]\nWantedBy=timers.target\n".into());
    }
    Ok(files)
}

fn systemctl(user: bool) -> Command {
    let mut command = Command::new("systemctl");
    if user {
        command.arg("--user");
    }
    command
}

impl Manager {
    pub(super) fn starting(self, user: bool) -> bool {
        match self {
            Self::Systemd => systemctl(user)
                .arg("is-system-running")
                .output()
                .is_ok_and(|out| {
                    matches!(out.stdout.as_slice(), b"initializing\n" | b"starting\n")
                }),
            Self::OpenRc => fs::read_to_string("/run/openrc/softlevel")
                .is_ok_and(|level| matches!(level.trim(), "sysinit" | "boot")),
            Self::Launchd => false,
        }
    }

    pub(super) fn detect(user: bool) -> Result<Self> {
        if cfg!(target_os = "macos") {
            require("launchctl")?;
            return Ok(Self::Launchd);
        }
        if Path::new("/run/systemd/system").exists()
            || (user && crate::install::available(Path::new("systemctl")))
        {
            require("systemctl")?;
            return Ok(Self::Systemd);
        }
        if user && Path::new("/sbin/openrc-run").exists() {
            require("crontab")?;
            run(Command::new("rc-service").args(["crond", "status"]))?;
            return Ok(Self::OpenRc);
        }
        if user {
            return Err(fail(
                "no systemd user manager or launchd agent is available",
            ));
        }
        if Path::new("/sbin/openrc-run").exists() {
            require("rc-update")?;
            require("rc-service")?;
            return Ok(Self::OpenRc);
        }
        Err(fail("this machine has neither systemd, OpenRC nor launchd"))
    }

    fn notification(self, argv: Option<&[String]>) -> Result<String> {
        let Some(argv) = argv else {
            return Ok(String::new());
        };
        let json = serde_json::to_string(argv).map_err(|_| crate::Error::InvalidNotification)?;
        Ok(match self {
            Self::Systemd => format!(
                " --notify \"{}\"",
                json.replace('\\', "\\\\")
                    .replace('"', "\\\"")
                    .replace('%', "%%")
                    .replace('$', "$$")
            ),
            Self::Launchd => format!(
                "<string>--notify</string><string>{}</string>",
                json.replace('&', "&amp;")
                    .replace('<', "&lt;")
                    .replace('>', "&gt;")
            ),
            Self::OpenRc => format!(" --notify '{}'", json.replace('\'', "'\\''")),
        })
    }

    pub(super) fn files(
        self,
        user: bool,
        rotation: Option<&Path>,
        disk: bool,
        argv: Option<&[String]>,
    ) -> Result<Files> {
        let notify = self.notification(argv)?;
        match self {
            Self::Systemd => systemd(user, rotation, disk, &notify),
            Self::Launchd => launchd(user, rotation, disk, &notify),
            Self::OpenRc if user => {
                let repo =
                    rotation.ok_or_else(|| fail("OpenRC user setup requires --rotate DIR"))?;
                let flag = if disk { " --allow-disk-staging" } else { "" };
                super::cron::files(repo, flag, &notify)
            }
            Self::OpenRc => Ok(Files::from([(
                PathBuf::from("/etc/init.d/safix"),
                format!(
                    "#!/sbin/openrc-run\ndescription='Install safix values'\ndepend() {{\n    need localmount\n    before net\n}}\nstart() {{\n    '{}' host boot\n}}\n",
                    program()?
                ),
            )])),
        }
    }

    pub(super) fn register(self, user: bool, rotation: bool) -> Result<()> {
        match self {
            Self::Systemd => {
                run(systemctl(user).arg("daemon-reload"))?;
                run(systemctl(user).args(["enable", "safix.service"]))?;
                if rotation {
                    run(systemctl(user).args(["enable", "--now", "safix-rotate.timer"]))?;
                }
            }
            Self::Launchd => {
                for label in labels(rotation) {
                    run(Command::new("launchctl")
                        .arg("bootstrap")
                        .arg(domain(user))
                        .arg(plist(user, label)?))?;
                }
            }
            Self::OpenRc if user => super::cron::register(true)?,
            Self::OpenRc => run(Command::new("rc-update").args(["add", "safix", "boot"]))?,
        }
        Ok(())
    }

    pub(super) fn start_registered(self, user: bool) -> Result<()> {
        match self {
            Self::Systemd if !user => run(systemctl(false).args(["start", "safix.service"])),
            Self::OpenRc if !user && Path::new("/run/openrc/softlevel").exists() => {
                run(Command::new("rc-service").args(["safix", "start"]))
            }
            _ => Ok(()),
        }
    }

    pub(super) fn unregister(self, user: bool, rotation: bool) -> Result<()> {
        match self {
            Self::Systemd => {
                let directory = if user {
                    home()?.join(".config/systemd/user")
                } else {
                    PathBuf::from("/etc/systemd/system")
                };
                if rotation && directory.join("safix-rotate.timer").exists() {
                    run(systemctl(user).args(["disable", "--now", "safix-rotate.timer"]))?;
                }
                if directory.join("safix.service").exists() {
                    run(systemctl(user).args(["disable", "safix.service"]))?;
                }
            }
            Self::Launchd => {
                for label in labels(rotation) {
                    let target = format!("{}/{label}", domain(user));
                    if run(Command::new("launchctl").arg("print").arg(&target)).is_ok() {
                        run(Command::new("launchctl").arg("bootout").arg(target))?;
                    }
                }
            }
            Self::OpenRc if user => super::cron::register(false)?,
            Self::OpenRc => {
                if Path::new("/etc/runlevels/boot/safix").is_symlink() {
                    run(Command::new("rc-update").args(["del", "safix", "boot"]))?;
                }
            }
        }
        Ok(())
    }

    pub(super) fn perform(self, action: &super::UnitAction, user: bool) -> Result<()> {
        let verb = action.action.as_str();
        let unit = action.unit.as_str();
        match self {
            Self::OpenRc => {
                run(Command::new("rc-service").args([unit, verb]))?;
                run(Command::new("rc-service").args([unit, "status"]))
            }
            Self::Systemd => {
                run(systemctl(user).args([verb, "--", unit]))?;
                run(systemctl(user).args(["is-active", "--quiet", "--", unit]))
            }
            Self::Launchd => {
                let target = format!("{}/{unit}", domain(user));
                run(Command::new("launchctl").args(["kickstart", "-k", &target]))?;
                run(Command::new("launchctl").args(["print", &target]))
            }
        }
    }
}

fn labels(rotation: bool) -> impl Iterator<Item = &'static str> {
    std::iter::once("org.safix.install").chain(rotation.then_some("org.safix.rotate"))
}

pub(super) fn check(files: &Files, removing: bool) -> Result<()> {
    for (path, hash) in files {
        match path.symlink_metadata() {
            Err(error) if removing && error.kind() == std::io::ErrorKind::NotFound => {}
            Ok(meta)
                if meta.is_file()
                    && crate::digest::sha256_hex(&fs::read(path).map_err(io(path))?) == *hash => {}
            _ => {
                return Err(fail(format!(
                    "{} is missing or has been edited; restore it before continuing",
                    path.display()
                )));
            }
        }
    }
    Ok(())
}

pub(super) fn pending(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(".safix-pending");
    name.into()
}

pub(super) fn place(files: &Files) -> Result<()> {
    for (path, contents) in files {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(io(parent))?;
        }
        // Never expose a partial service file: removal protects files with changed hashes.
        let temporary = pending(path);
        write_new(
            &temporary,
            contents.as_bytes(),
            if contents.starts_with("#!") {
                0o755
            } else {
                0o644
            },
        )?;
        fs::hard_link(&temporary, path).map_err(io(path))?;
        super::unlink(&temporary)?;
        if let Some(parent) = path.parent() {
            super::sync(parent)?;
        }
        if Path::new("/sys/fs/selinux/enforce").exists() {
            run(Command::new("restorecon").arg(path))?;
        }
    }
    Ok(())
}
