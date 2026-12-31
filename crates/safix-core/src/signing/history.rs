//! Walk the statement tree once per command, without asking Git to follow renames.
use super::{BTreeMap, BTreeSet, Path, Result, Roster, Statement, Workspace, fail, trust};
use std::io::{BufReader, Read as _, Write as _};
use std::process::Stdio;

#[derive(Default)]
pub(super) struct History(BTreeMap<String, Vec<(u64, Vec<u8>)>>);

fn incomplete() -> crate::Error {
    fail("Cannot read statement history. Fetch the complete Git objects and retry.")
}

impl History {
    pub fn load(ws: &Workspace, root: &Path, head: &str) -> Result<Self> {
        let raw = trust::git(
            ws,
            root,
            &[
                "log",
                "--full-history",
                "-m",
                "--raw",
                "-z",
                "--no-abbrev",
                "--no-renames",
                "--format=",
                head,
                "--",
                ".safix/statements",
            ],
        )?;
        let mut objects = BTreeMap::<&str, BTreeSet<&str>>::new();
        let mut fields = raw.split(|b| *b == 0);
        while let Some(header) = fields.next() {
            if header.is_empty() {
                continue;
            }
            let name = fields.next().ok_or_else(incomplete)?;
            let Some(path) = std::str::from_utf8(name)
                .ok()
                .and_then(|s| s.strip_prefix(".safix/statements/"))
                .and_then(|s| s.strip_suffix(".sig"))
            else {
                continue;
            };
            let id = header.split(|b| *b == b' ').nth(3).ok_or_else(incomplete)?;
            if !id.iter().all(|b| *b == b'0') {
                objects
                    .entry(std::str::from_utf8(id).map_err(|_| incomplete())?)
                    .or_default()
                    .insert(path);
            }
        }
        if objects.is_empty() {
            return Ok(Self::default());
        }
        let mut child = ws
            .git()
            .command(root)
            .args(["--no-replace-objects", "cat-file", "--batch"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .map_err(|_| incomplete())?;
        let mut input = child.stdin.take().ok_or_else(incomplete)?;
        let output = child.stdout.take().ok_or_else(incomplete)?;
        let records = std::thread::scope(|scope| {
            let batch = &objects;
            let writer = scope.spawn(move || {
                for hash in batch.keys() {
                    writeln!(input, "{hash}").map_err(|_| incomplete())?;
                }
                Ok::<_, crate::Error>(())
            });
            let result = Self::receive(BufReader::new(output), batch);
            writer.join().map_err(|_| incomplete())??;
            result
        });
        if !child.wait().map_err(|_| incomplete())?.success() {
            return Err(incomplete());
        }
        records
    }

    fn receive(
        mut stream: impl std::io::BufRead,
        objects: &BTreeMap<&str, BTreeSet<&str>>,
    ) -> Result<Self> {
        let mut history = Self::default();
        let mut header = String::new();
        for (id, paths) in objects {
            header.clear();
            stream.read_line(&mut header).map_err(|_| incomplete())?;
            let mut words = header.split_ascii_whitespace();
            if words.next() != Some(id) || words.next() != Some("blob") {
                return Err(incomplete());
            }
            let size = words
                .next()
                .and_then(|s| s.parse::<u64>().ok())
                .ok_or_else(incomplete)?;
            let mut bytes = Vec::new();
            if stream
                .by_ref()
                .take(size)
                .read_to_end(&mut bytes)
                .map_err(|_| incomplete())? as u64
                != size
            {
                return Err(incomplete());
            }
            let mut lf = [0];
            stream.read_exact(&mut lf).map_err(|_| incomplete())?;
            if lf != [b'\n'] {
                return Err(incomplete());
            }
            if let Ok(record) = Statement::parse(&bytes)
                && paths.contains(record.path.as_str())
            {
                history
                    .0
                    .entry(record.path)
                    .or_default()
                    .push((record.serial, bytes));
            }
        }
        Ok(history)
    }

    pub fn highest(&self, path: &str, directory: &str, roster: &Roster, current: u64) -> u64 {
        let mut highest = current;
        for (serial, bytes) in self.0.get(path).into_iter().flatten() {
            if *serial > highest
                && Statement::verify(bytes, &roster.repository, &roster.signers, path, directory)
                    .is_ok()
            {
                highest = *serial;
            }
        }
        highest
    }
}
