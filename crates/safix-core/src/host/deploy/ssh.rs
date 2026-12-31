//! Only the address varies on the SSH command line. The payload goes to stdin.
use super::Status;
use std::{
    io::{self, Read as _, Write as _},
    os::unix::process::CommandExt as _,
    process::{Command, Stdio},
    thread,
};

pub(super) fn send(address: &str, user: bool, files: &[Vec<u8>]) -> (Status, String) {
    transfer(address, user, files).unwrap_or_else(|error| (Status::Failed, format!("ssh: {error}")))
}

fn transfer(address: &str, user: bool, files: &[Vec<u8>]) -> io::Result<(Status, String)> {
    let remote = if user {
        "safix host receive --user"
    } else if address.starts_with("root@") {
        "safix host receive"
    } else {
        "sudo -n safix host receive"
    };
    let (mut reader, writer) = io::pipe()?;
    let mut child = Command::new("ssh")
        .args([
            "-T",
            "-o",
            "BatchMode=yes",
            "-o",
            "StrictHostKeyChecking=yes",
            "-o",
            "ConnectTimeout=15",
            "-S",
            "none",
            "--",
            address,
            remote,
        ])
        .env("LC_ALL", "C")
        .process_group(0)
        .stdin(Stdio::piped())
        .stdout(writer.try_clone()?)
        .stderr(writer)
        .spawn()?;
    let mut text = Vec::new();
    let sent = thread::scope(|scope| {
        // A talkative receiver must not block its own input. Drain even after the display limit.
        scope.spawn(|| {
            let _ = reader.by_ref().take(64 * 1024).read_to_end(&mut text);
            let _ = io::copy(&mut reader, &mut io::sink());
        });
        let Some(mut input) = child.stdin.take() else {
            return false;
        };
        files.iter().all(|bytes| {
            input.write_all(&(bytes.len() as u64).to_be_bytes()).is_ok()
                && input.write_all(bytes).is_ok()
        })
    });
    let exit = child.wait()?;
    let message = String::from_utf8_lossy(&text).into_owned();
    // 255 also covers host-key and authentication failures, lost acknowledgements
    // and remote exit codes. Only a connection that never opened can be skipped.
    let status = if sent && exit.success() {
        Status::Installed
    } else if exit.code() == Some(255)
        && (message.starts_with("ssh: connect to host ")
            || message.starts_with("ssh: Could not resolve hostname "))
    {
        Status::Unreachable
    } else {
        Status::Failed
    };
    Ok((status, message))
}
