//! Managers wake a short-lived, lock-protected due check. No URL or credential in unit files.
use super::super::{
    Result, run,
    units::{Files, Manager, program},
};
use std::{path::Path, process::Command};

const PLIST: &str = "/Library/LaunchDaemons/org.safix.fetch.plist";
const TIMER: &str = "safix-fetch.timer";

impl Manager {
    pub(in crate::host) fn fetch_files(self, files: &mut Files) -> Result<()> {
        let exe = program()?;
        match self {
            Self::Systemd => {
                files.insert("/etc/systemd/system/safix-fetch.service".into(), format!(
                    "[Unit]\nDescription=Fetch signed safix updates\nAfter=safix.service network-online.target\n\n[Service]\nType=oneshot\nExecStart={exe} host fetch --due\nTimeoutStartSec=5min\n"
                ));
                files.insert(format!("/etc/systemd/system/{TIMER}").into(),
                    "[Unit]\nDescription=Check for safix updates\n\n[Timer]\nOnBootSec=30s\nOnUnitInactiveSec=30s\nAccuracySec=1s\nRandomizedDelaySec=10s\n\n[Install]\nWantedBy=timers.target\n".into());
            }
            Self::Launchd => {
                files.insert(PLIST.into(), format!(r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>Label</key><string>org.safix.fetch</string>
<key>ProgramArguments</key><array><string>{exe}</string><string>host</string><string>fetch</string><string>--due</string></array>
<key>StartInterval</key><integer>30</integer>
<key>RunAtLoad</key><true/>
</dict></plist>
"#));
            }
            Self::OpenRc => {
                files.insert(
                    "/etc/init.d/safix-fetch".into(),
                    format!(
                        r"#!/sbin/openrc-run
description='Fetch signed safix updates'
supervisor=supervise-daemon
command='{exe}'
command_args='host fetch --due'
respawn_delay=30
respawn_max=0
depend() {{
    need safix
    after net
}}
"
                    ),
                );
            }
        }
        Ok(())
    }

    pub(in crate::host) fn start_fetch(self) -> Result<()> {
        match self {
            Self::Systemd => run(Command::new("systemctl").args(["enable", "--now", TIMER])),
            Self::Launchd => run(Command::new("launchctl").args(["bootstrap", "system", PLIST])),
            Self::OpenRc => {
                run(Command::new("rc-update").args(["add", "safix-fetch", "default"]))?;
                run(Command::new("rc-service").args(["safix-fetch", "start"]))
            }
        }
    }

    pub(in crate::host) fn stop_fetch(self) -> Result<()> {
        match self {
            Self::Systemd if Path::new("/etc/systemd/system/safix-fetch.timer").exists() => {
                run(Command::new("systemctl").args(["disable", "--now", TIMER]))?;
            }
            Self::Launchd => {
                let label = "system/org.safix.fetch";
                if run(Command::new("launchctl").args(["print", label])).is_ok() {
                    run(Command::new("launchctl").args(["bootout", label]))?;
                }
            }
            Self::OpenRc if Path::new("/etc/runlevels/default/safix-fetch").is_symlink() => {
                run(Command::new("rc-service").args(["safix-fetch", "stop"]))?;
                run(Command::new("rc-update").args(["del", "safix-fetch", "default"]))?;
            }
            _ => {}
        }
        Ok(())
    }
}
