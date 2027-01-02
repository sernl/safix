//! `BusyBox` owns the spool. Edit only the invoking user's marked daily line.
use super::{Result, fail, home, units};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const MARK: &str = "# safix: daily rotation";

fn path() -> Result<PathBuf> {
    Ok(home()?.join(".config/safix/rotate-daily"))
}

fn line() -> Result<String> {
    Ok(format!("17 3 * * * '{}' {MARK}", units::safe(&path()?)?))
}

pub(super) fn files(repo: &Path, flag: &str, notify: &str) -> Result<units::Files> {
    if table()?.lines().any(|row| row.ends_with(MARK)) {
        return Err(fail("a safix rotation job already exists in your crontab"));
    }
    line()?;
    let script = format!(
        "#!/bin/sh\nset -eu\numask 077\nulimit -c 0\ncd '{}'\nexec '{}' rotate --due --yes{flag}{notify}\n",
        units::safe(repo)?,
        units::program()?,
    );
    Ok(units::Files::from([(path()?, script)]))
}

fn table() -> Result<String> {
    let output = Command::new("crontab")
        .arg("-l")
        .env("LC_ALL", "C")
        .output()
        .map_err(|_| fail("cannot read the user crontab"))?;
    if output.status.success() {
        return String::from_utf8(output.stdout).map_err(|_| fail("the crontab is not UTF-8"));
    }
    let error = String::from_utf8_lossy(&output.stderr);
    let error = error.trim_end();
    if error.starts_with("no crontab for ")
        || error.starts_with("crontab: no crontab for ")
        || (error.starts_with("crontab: can't open '")
            && error.ends_with("': No such file or directory"))
    {
        return Ok(String::new());
    }
    Err(fail(
        "cannot read the user crontab; check crontab -l as the scheduling user",
    ))
}

pub(super) fn check() -> Result<()> {
    let current = table()?;
    let expected = line()?;
    if current
        .lines()
        .filter(|s| s.ends_with(MARK))
        .eq([expected.as_str()])
    {
        return Ok(());
    }
    Err(fail(
        "daily safix rotation is missing or changed in the user crontab",
    ))
}

pub(super) fn register(add: bool) -> Result<()> {
    let mut current = table()?;
    let expected = line()?;
    if add {
        if current.lines().any(|s| s.ends_with(MARK)) {
            return Err(fail("the user crontab already schedules safix rotation"));
        }
        if !current.is_empty() && !current.ends_with('\n') {
            current.push('\n');
        }
        current.push_str(&expected);
        current.push('\n');
    } else {
        if !current.lines().any(|s| s.ends_with(MARK)) {
            return Ok(());
        }
        if !current
            .lines()
            .filter(|s| s.ends_with(MARK))
            .eq([expected.as_str()])
        {
            return Err(fail("restore the edited safix job before removing it"));
        }
        current = current
            .split_inclusive('\n')
            .filter(|row| row.trim_end() != expected)
            .collect();
    }
    let error = || fail("cannot update the user crontab");
    let mut child = Command::new("crontab")
        .arg("-")
        .stdin(Stdio::piped())
        .spawn()
        .map_err(|_| error())?;
    let sent = child
        .stdin
        .take()
        .is_some_and(|mut pipe| pipe.write_all(current.as_bytes()).is_ok());
    if child.wait().is_ok_and(|s| s.success()) && sent {
        Ok(())
    } else {
        Err(error())
    }
}
