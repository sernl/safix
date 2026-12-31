//! A launch daemon mounts one local account's runtime before it logs in.

use std::fs::{self, File};
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};
use std::process::Command;

use super::{Result, UserStore, fail, io, mkdir, run, units, unlink, write_new};
use crate::install;
use crate::progress::{Progress, log};

fn path(uid: u32) -> PathBuf {
    PathBuf::from(format!("/private/var/run/safix-user-{uid}"))
}

fn valid(dir: &Path, uid: u32) -> Result<bool> {
    let Ok(meta) = dir.symlink_metadata() else {
        return Ok(false);
    };
    Ok(meta.is_dir()
        && meta.uid() == uid
        && meta.mode() & 0o777 == 0o700
        && install::darwin_store_at(dir, dir)?)
}

pub(crate) fn directory() -> Result<String> {
    let uid = rustix::process::geteuid().as_raw();
    let dir = path(uid);
    if !valid(&dir, uid)? {
        return Err(fail(
            "missing private user tmpfs; ask an administrator to run sudo safix host setup --user-store <name> for this local account",
        ));
    }
    Ok(dir.display().to_string())
}

fn mount(uid: u32) -> Result<()> {
    let dir = path(uid);
    if valid(&dir, uid)? {
        return Ok(());
    }
    mkdir(&dir)?;
    install::mount_user_store(&dir, uid)?;
    if !valid(&dir, uid)? {
        return Err(fail("the new user store is not a private tmpfs"));
    }
    Ok(())
}

fn daemon(name: &str, label: &str) -> Result<String> {
    let exe = units::program()?;
    Ok(format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>Label</key><string>{label}</string>
<key>ProgramArguments</key><array><string>{exe}</string><string>host</string><string>mount</string><string>--user-store</string><string>{name}</string></array>
<key>RunAtLoad</key><true/>
</dict></plist>
"#
    ))
}

pub(super) fn manage(
    name: &str,
    action: &UserStore,
    progress: &dyn Progress,
    confirm: impl FnOnce(&str) -> Result<bool>,
) -> Result<()> {
    if !rustix::process::geteuid().is_root() {
        return Err(fail("--user-store requires root"));
    }
    if name.is_empty()
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
    {
        return Err(fail("expected a local account name"));
    }
    let uid = install::local_user(name)
        .filter(|&uid| uid != 0)
        .ok_or_else(|| fail("expected a non-root local account"))?;
    let label = format!("org.safix.store.{uid}");
    let plist = PathBuf::from(format!("/Library/LaunchDaemons/{label}.plist"));
    let state = Path::new("/var/db/safix-users");
    mkdir(state)?;
    let lock = File::open(state).map_err(io(state))?;
    lock.lock()
        .map_err(|cause| fail(format!("cannot lock user store setup: {cause}")))?;
    let record = state.join(&label);
    let dir = path(uid);
    if matches!(action, UserStore::Setup) {
        if plist.symlink_metadata().is_ok() || record.exists() || dir.symlink_metadata().is_ok() {
            return Err(fail("user store or daemon already exists"));
        }
        let contents = daemon(name, &label)?;
        log(
            progress,
            &format!(
                "Create {} and mount {} for {name} at every boot.",
                plist.display(),
                dir.display()
            ),
        );
        if !confirm("Set up the user store? [y/N] ")? {
            return Err(fail("setup cancelled"));
        }
        write_new(
            &record,
            crate::digest::sha256_hex(contents.as_bytes()).as_bytes(),
            0o600,
        )?;
        write_new(&plist, contents.as_bytes(), 0o644)?;
        mount(uid)?;
        return run(Command::new("/bin/launchctl")
            .args(["bootstrap", "system"])
            .arg(&plist));
    }
    let hash = fs::read_to_string(&record).map_err(io(&record))?;
    units::check(
        &units::Files::from([(plist.clone(), hash)]),
        matches!(action, UserStore::Remove),
    )?;
    if matches!(action, UserStore::Boot) {
        return mount(uid);
    }
    log(
        progress,
        &format!(
            "Remove {} and unmount {}. Stop consumers first; open files can prevent unmounting.",
            plist.display(),
            dir.display()
        ),
    );
    if !confirm("Remove the user store? [y/N] ")? {
        return Err(fail("removal cancelled"));
    }
    let target = format!("system/{label}");
    if run(Command::new("/bin/launchctl").args(["print", &target])).is_ok() {
        run(Command::new("/bin/launchctl").args(["bootout", &target]))?;
    }
    if dir.try_exists().map_err(io(&dir))? {
        if install::darwin_store_at(&dir, &dir)? {
            run(Command::new("/sbin/umount").arg(&dir))?;
        }
        fs::remove_dir(&dir).map_err(io(&dir))?;
    }
    unlink(&plist)?;
    unlink(&record)
}
