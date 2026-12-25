//! What the `gcloud`, `az` and `scw` stubs share: a spool holding secrets and
//! a record of every invocation, the refusal of a value outside standard input,
//! and the switches that stand in for another writer.
//!
//! # What every one of the three enforces rather than records
//!
//! An invocation whose argument vector or environment carries a value the
//! stub holds, or a line of the spool's `forbidden` file, fails. The stub's own
//! switches are exempt, because they name another writer's value on purpose.
//!
//! # Switches, each `SAFIX_<TOOL>_STUB_<SWITCH>`
//!
//! - `SPOOL`: the directory of the secrets and the records.
//! - `SIGNED_OUT`: the tool answers as it does without credentials.
//! - `APPEARS=<name>=<value>`: once a read has answered that the name is absent,
//!   another writer creates it with that value.
//! - `MOVES=<name>`: once a read has answered with that name's value, another
//!   writer adds a version.
//! - `ANSWERS_AS=<name>=<other>`: a question about one name is answered about
//!   the other.
//! - `GARBLES`: the store keeps a value one byte longer than the one it took.

use std::io::{Read as _, Write as _};
use std::path::PathBuf;

/// The value `MOVES` adds, once.
const MOVED: &[u8] = b"moved-by-another";

/// One stubbed tool, by the word its variables carry.
pub struct Stub(pub &'static str);

/// One secret: its name as it was created, and its versions, oldest first.
#[derive(serde::Serialize, serde::Deserialize)]
pub struct Held {
    pub name: String,
    pub versions: Vec<Vec<u8>>,
}

impl Stub {
    /// Record the invocation and refuse one that carries a value.
    pub fn begin(&self) -> Vec<String> {
        let arguments: Vec<String> = std::env::args().skip(1).collect();
        self.record("argv", &arguments.join(" "));
        let own = format!("SAFIX_{}_STUB_", self.0);
        let environment = std::env::vars()
            .filter(|(key, _)| !key.starts_with(&own))
            .map(|(key, value)| format!("{key}={value}"));
        let forbidden = self.forbidden();
        for word in arguments.iter().cloned().chain(environment) {
            if forbidden.iter().any(|line| word.contains(line)) {
                fail(
                    64,
                    &format!("(stub) an argument or environment variable carries a value: {word}"),
                );
            }
        }
        arguments
    }

    /// Every line of four characters or more of a held value or of the spool's
    /// `forbidden` file.
    fn forbidden(&self) -> Vec<String> {
        let mut texts: Vec<String> = self
            .names()
            .iter()
            .filter_map(|name| self.load(name))
            .flat_map(|held| held.versions)
            .map(|value| String::from_utf8_lossy(&value).into_owned())
            .collect();
        texts.push(std::fs::read_to_string(self.spool().join("forbidden")).unwrap_or_default());
        texts
            .iter()
            .flat_map(|text| text.lines())
            .filter(|line| line.len() >= 4)
            .map(str::to_owned)
            .collect()
    }

    pub fn switch(&self, switch: &str) -> Option<String> {
        std::env::var(format!("SAFIX_{}_STUB_{switch}", self.0))
            .ok()
            .filter(|value| !value.is_empty())
    }

    /// The name a question about `name` is answered about.
    pub fn answered(&self, name: &str) -> String {
        self.switch("ANSWERS_AS")
            .and_then(|rule| {
                let (asked, other) = rule.split_once('=')?;
                (asked == name).then(|| other.to_owned())
            })
            .unwrap_or_else(|| name.to_owned())
    }

    /// Another writer creates a name this run was just told is absent.
    pub fn appears(&self, name: &str) {
        if let Some(rule) = self.switch("APPEARS")
            && let Some((appearing, value)) = rule.split_once('=')
            && appearing == name
        {
            self.store(&Held {
                name: name.to_owned(),
                versions: vec![value.as_bytes().to_vec()],
            });
        }
    }

    /// Another writer adds a version to a name this run was just answered
    /// about.
    pub fn moves(&self, name: &str) {
        if self.switch("MOVES").as_deref() == Some(name)
            && let Some(mut held) = self.load(name)
            && held.versions.last().map(Vec::as_slice) != Some(MOVED)
        {
            held.versions.push(MOVED.to_vec());
            self.store(&held);
        }
    }

    /// Standard input, whole.
    pub fn body(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        if std::io::stdin().lock().read_to_end(&mut bytes).is_err() {
            fail(64, "(stub) standard input could not be read");
        }
        if self.switch("GARBLES").is_some() {
            bytes.push(b'!');
        }
        bytes
    }

    /// Add a version, creating the secret where there is none; its number.
    pub fn add(&self, name: &str, value: Vec<u8>) -> usize {
        let mut held = self.load(name).unwrap_or_else(|| Held {
            name: name.to_owned(),
            versions: Vec::new(),
        });
        held.versions.push(value);
        self.store(&held);
        self.record("writes", name);
        held.versions.len()
    }

    fn spool(&self) -> PathBuf {
        PathBuf::from(
            self.switch("SPOOL")
                .unwrap_or_else(|| fail(64, "(stub) no spool is named")),
        )
    }

    /// Names are looked up without case, as Key Vault does; the other two
    /// suites use lower-case names alone.
    fn file(&self, name: &str) -> PathBuf {
        self.spool()
            .join("secrets")
            .join(name.to_ascii_lowercase().replace('/', "%"))
    }

    pub fn load(&self, name: &str) -> Option<Held> {
        serde_json::from_slice(&std::fs::read(self.file(name)).ok()?).ok()
    }

    pub fn store(&self, held: &Held) {
        let file = self.file(&held.name);
        if let Some(parent) = file.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let _ = std::fs::write(file, serde_json::to_vec(held).unwrap_or_default());
    }

    pub fn names(&self) -> Vec<String> {
        let mut found: Vec<String> = std::fs::read_dir(self.spool().join("secrets"))
            .into_iter()
            .flatten()
            .filter_map(Result::ok)
            .filter_map(|entry| std::fs::read(entry.path()).ok())
            .filter_map(|bytes| serde_json::from_slice::<Held>(&bytes).ok())
            .map(|held| held.name)
            .collect();
        found.sort();
        found
    }

    fn record(&self, name: &str, line: &str) {
        let spool = self.spool();
        let _ = std::fs::create_dir_all(&spool);
        let opened = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(spool.join(name));
        if let Ok(mut file) = opened {
            let _ = writeln!(file, "{line}");
        }
    }
}

/// Print one JSON document and exit as the tool does when it succeeds.
pub fn answer(document: &serde_json::Value) -> ! {
    println!("{document}");
    std::process::exit(0);
}

pub fn fail(code: i32, message: &str) -> ! {
    let _ = writeln!(std::io::stderr().lock(), "{message}");
    std::process::exit(code);
}

/// Standard base64, padded.
#[allow(dead_code, reason = "az answers with text and encodes nothing")]
pub fn base64(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut encoded = String::new();
    for chunk in bytes.chunks(3) {
        let group = chunk
            .iter()
            .chain(std::iter::repeat(&0))
            .take(3)
            .fold(0_usize, |group, byte| (group << 8) | usize::from(*byte));
        for (at, shift) in [18, 12, 6, 0].into_iter().enumerate() {
            let sextet = ALPHABET.get((group >> shift) & 0x3F).copied();
            encoded.push(match sextet {
                Some(letter) if at <= chunk.len() => char::from(letter),
                _ => '=',
            });
        }
    }
    encoded
}
