//! Loopback token issuer for service rotation and manual retirement reports.
use super::harness::{Fixture, Run};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::Stdio;
use std::time::{Duration, Instant};

pub(super) const ROTATE: &[&str] = &["rotate", "alice", "token"];

pub(super) fn http(endpoint: &str, overlap: bool, network: bool) -> String {
    let request = |op: &str| {
        format!(
            r#"{{ cat "$old"; printf '\n'; cat "$new"; }} | curl -fsS --max-time 5 --data-binary @- http://{endpoint}/{op}"#
        )
    };
    let retire = if overlap {
        format!("retire = '''{}'''", request("retire"))
    } else {
        String::new()
    };
    format!(
        r#"type = "hex"
[profiles.default.TOKEN.generate]
bytes = 32
[profiles.default.TOKEN.generate.service]
network = {network}
unattended = true
runtime_inputs = ["curl", "coreutils"]
verify = '''{}'''
change = '''{}'''
{retire}
"#,
        request("verify"),
        request("change")
    )
}

pub(super) struct Api {
    pub socket: TcpListener,
    pub active: Vec<String>,
    pub overlap: bool,
    pub changes: usize,
    pub retirements: usize,
    pub refuse_retirement: bool,
}

impl Api {
    pub fn new(overlap: bool) -> Self {
        let socket = TcpListener::bind("127.0.0.1:0").unwrap();
        socket.set_nonblocking(true).unwrap();
        Self {
            socket,
            active: vec!["original".to_owned()],
            overlap,
            changes: 0,
            retirements: 0,
            refuse_retirement: false,
        }
    }
    fn request(&mut self, stream: &mut TcpStream) -> &str {
        stream.set_nonblocking(false).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        let op = line.split_whitespace().nth(1).unwrap();
        let mut size = None;
        loop {
            let mut header = String::new();
            assert!(reader.read_line(&mut header).unwrap() > 0);
            if header == "\r\n" {
                break;
            }
            if let Some(n) = header.to_ascii_lowercase().strip_prefix("content-length:") {
                size = Some(n.trim().parse::<usize>().unwrap());
            }
        }
        let mut data = vec![0; size.unwrap()];
        reader.read_exact(&mut data).unwrap();
        if op == "/checkpoint" {
            return "ok";
        }
        if op == "/issue" {
            assert!(self.active.iter().any(|s| s.as_bytes() == data));
            self.changes = self.changes.saturating_add(1);
            self.active.push(format!("issued-{}", self.changes));
            return self.active.last().unwrap();
        }
        let (old, new) = std::str::from_utf8(&data)
            .unwrap()
            .split_once('\n')
            .unwrap();
        let accepts = |token: &str| self.active.iter().any(|s| s == token);
        let pair = (accepts(old), accepts(new));
        match (op, pair) {
            ("/verify", (false, false)) if old.is_empty() && self.active.is_empty() => "none",
            ("/create", (false, false)) if old.is_empty() && self.active.is_empty() => {
                self.active.push(new.to_owned());
                self.changes = self.changes.saturating_add(1);
                "created"
            }
            ("/verify", (true, true)) => "both",
            ("/verify", (true, false)) => "old",
            ("/verify", (false, true)) => "new",
            ("/change", (true, false)) => {
                if !self.overlap {
                    self.active.clear();
                }
                self.active.push(new.to_owned());
                self.changes = self.changes.saturating_add(1);
                "changed"
            }
            ("/retire", (true, true)) if self.refuse_retirement => "refused",
            ("/retire", (true, true)) => {
                self.active.retain(|s| s != old);
                self.retirements = self.retirements.saturating_add(1);
                "retired"
            }
            _ => panic!("invalid operation or neither credential works"),
        }
    }

    pub fn serve(
        &mut self,
        f: &Fixture,
        mut command: std::process::Command,
        kill_at: Option<usize>,
        success: bool,
    ) -> Option<Run> {
        let mut child = command
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut count = 0_usize;
        let started = Instant::now();
        while child.try_wait().unwrap().is_none() {
            assert!(started.elapsed() < Duration::from_secs(45));
            match self.socket.accept() {
                Ok((mut stream, _)) => {
                    let result = self.request(&mut stream);
                    count = count.saturating_add(1);
                    if Some(count) == kill_at {
                        f.run(ROTATE)
                            .expect_refusal("exclusive checkout")
                            .says("Another rotation");
                        child.kill().unwrap();
                        child.wait().unwrap();
                        return None;
                    }
                    let status = if result == "refused" {
                        "503 Unavailable"
                    } else {
                        "200 OK"
                    };
                    write!(
                        stream,
                        "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{result}",
                        result.len()
                    )
                    .unwrap();
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(e) => panic!("{e}"),
            }
        }
        let output = child.wait_with_output().unwrap();
        assert!(
            output.status.success() == success,
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(kill_at.is_none());
        Some(Run {
            code: output.status.code(),
            stdout: output.stdout,
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        })
    }
}
