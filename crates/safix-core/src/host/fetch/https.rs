//! Only the unprivileged child speaks HTTP. Its entire output is untrusted.
use super::{Fetch, Result, refused};
use crate::host::{Bundle, bundle, tools};
use std::fs::OpenOptions;
use std::io::{Read, Write};
use std::os::unix::{
    fs::{MetadataExt as _, OpenOptionsExt as _},
    process::CommandExt as _,
};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

fn transfer() -> crate::Error {
    refused("HTTPS download failed; check the server, certificate, access and response limits")
}

fn credential(path: &Path) -> Result<Zeroizing<Vec<u8>>> {
    let invalid = || refused("use an absolute root-only regular file containing one bearer token");
    if !path.is_absolute() {
        return Err(invalid());
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(
            i32::try_from((rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK).bits())
                .map_err(|_| invalid())?,
        )
        .open(path)
        .map_err(|_| invalid())?;
    let meta = file.metadata().map_err(|_| invalid())?;
    if !meta.is_file() || meta.uid() != 0 || meta.mode() & 0o077 != 0 {
        return Err(invalid());
    }
    let mut bytes = Zeroizing::new(Vec::with_capacity(4097));
    file.take(4097)
        .read_to_end(&mut bytes)
        .map_err(|_| invalid())?;
    if bytes.len() > 4096 {
        return Err(invalid());
    }
    if bytes.last() == Some(&b'\n') {
        bytes.pop();
    }
    if bytes.is_empty()
        || !bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || b"-._~+/=".contains(b))
    {
        return Err(invalid());
    }
    Ok(bytes)
}

fn nobody(flag: &str) -> Result<u32> {
    let invalid = || refused("fetch requires an unprivileged nobody account");
    let output = Command::new("id")
        .args([flag, "nobody"])
        .output()
        .map_err(|_| invalid())?;
    let text = std::str::from_utf8(&output.stdout)
        .map_err(|_| invalid())?
        .trim();
    let id = match text {
        "-2" => u32::MAX - 1,
        _ => text.parse::<u32>().map_err(|_| invalid())?,
    };
    if !output.status.success() || id == 0 || id == u32::MAX {
        return Err(invalid());
    }
    Ok(id)
}

struct Session {
    curl: std::path::PathBuf,
    uid: u32,
    gid: u32,
    token: Option<Zeroizing<Vec<u8>>>,
    start: Instant,
    remaining: u64,
}

impl Session {
    fn open(fetch: &Fetch) -> Result<Self> {
        Ok(Self {
            curl: tools::lookup("curl")?
                .ok_or_else(|| refused("install curl before enabling fetch"))?,
            uid: nobody("-u")?,
            gid: nobody("-g")?,
            token: fetch.credential.as_deref().map(credential).transpose()?,
            start: Instant::now(),
            remaining: bundle::LIMIT,
        })
    }

    fn get(&mut self, url: &str) -> Result<Vec<u8>> {
        let timeout = Duration::from_secs(60)
            .saturating_sub(self.start.elapsed())
            .as_secs()
            .min(20);
        if timeout == 0 || self.remaining == 0 {
            return Err(transfer());
        }
        let mut command = Command::new(&self.curl);
        command
            .env_clear()
            .current_dir("/")
            .gid(self.gid)
            .uid(self.uid)
            .args([
                "-q",
                "--silent",
                "--fail",
                "--globoff",
                "--proto",
                "=https",
                "--max-redirs",
                "0",
                "--connect-timeout",
                "8",
                "--max-time",
                &timeout.to_string(),
                "--max-filesize",
                &self.remaining.to_string(),
                "--write-out",
                "%{response_code}",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        if self.token.is_some() {
            command.args(["--header", "@-"]).stdin(Stdio::piped());
        }
        let mut child = command
            .args(["--url", url])
            .spawn()
            .map_err(|_| transfer())?;
        let result = (|| {
            if let Some(token) = &self.token {
                let mut pipe = child.stdin.take().ok_or_else(transfer)?;
                pipe.write_all(b"Authorization: Bearer ")
                    .and_then(|()| pipe.write_all(token))
                    .and_then(|()| pipe.write_all(b"\n"))
                    .map_err(|_| transfer())?;
            }
            let mut bytes = Vec::new();
            child
                .stdout
                .take()
                .ok_or_else(transfer)?
                .take(self.remaining.saturating_add(4))
                .read_to_end(&mut bytes)
                .map_err(|_| transfer())?;
            if !bytes.ends_with(b"200") {
                return Err(transfer());
            }
            bytes.truncate(bytes.len().saturating_sub(3));
            self.remaining = self
                .remaining
                .checked_sub(bytes.len() as u64)
                .ok_or_else(transfer)?;
            Ok(bytes)
        })();
        if result.is_err() {
            let _ = child.kill();
        }
        if !child.wait().map_err(|_| transfer())?.success() {
            return Err(transfer());
        }
        result
    }
}

pub(super) fn check(fetch: &Fetch) -> Result<()> {
    Session::open(fetch).map(drop)
}

pub(super) fn download(fetch: &Fetch, machine: &str) -> Result<Bundle> {
    let mut session = Session::open(fetch)?;
    let root = format!("{}/{machine}", fetch.url);
    Bundle::download(|name| session.get(&format!("{root}/{name}")))
}
