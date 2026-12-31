//! The reports `--json` writes.
//!
//! A second renderer beside [`crate::render`]: the same findings and outcomes,
//! written as one JSON document on standard output instead of paragraphs on
//! standard error. Every element is built here field by field from the
//! library's public types, so the decision that a field is published is made
//! in this module and nowhere else, and nothing the library adds later reaches
//! a document without passing through it.
//!
//! What a document may hold is what the prose already prints — names, keys,
//! paths, recipients, policy names, record timestamps, mapping names, field
//! names, refusal messages — and never a value or any digest of one.

pub mod audit;
pub mod check;
pub mod context;
pub mod explain;
pub mod list;
pub mod recovery;
pub mod rotate;
pub mod schemas;
pub mod sync;

use std::io::{IsTerminal as _, Write};
use std::sync::OnceLock;

use miette::Diagnostic;
use safix_core::Progress;
use serde::Serialize;

use crate::reporter::Refusal;

/// The version every document carries beside its schema.
pub const SAFIX_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Whether this invocation carried `--json`, recorded once before dispatch so
/// the refusal path can read it.
static REQUESTED: OnceLock<bool> = OnceLock::new();

/// Record whether the invocation carried `--json`.
pub fn record(requested: bool) {
    let _ = REQUESTED.set(requested);
}

/// Whether the invocation carried `--json`.
#[must_use]
pub fn requested() -> bool {
    REQUESTED.get().copied().unwrap_or(false)
}

/// The fields every report document opens with.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Envelope {
    /// `<name>/<major>`.
    pub schema: &'static str,
    /// The command's own version, informational.
    pub safix_version: &'static str,
    /// Whether the prose mode of the same run exits zero.
    pub ok: bool,
}

impl Envelope {
    /// The envelope of a report named by `schema`.
    #[must_use]
    pub const fn new(schema: &'static str, ok: bool) -> Self {
        Self {
            schema,
            safix_version: SAFIX_VERSION,
            ok,
        }
    }
}

// Use JSON escapes, not Rust's \u{...}: a terminal is still a JSON consumer.
struct TerminalJson;

impl serde_json::ser::Formatter for TerminalJson {
    fn write_string_fragment<W: ?Sized + Write>(
        &mut self,
        writer: &mut W,
        fragment: &str,
    ) -> std::io::Result<()> {
        let mut rest = fragment;
        while let Some(at) = rest.find(safix_core::terminal::acted_on) {
            let (before, affected) = rest.split_at(at);
            writer.write_all(before.as_bytes())?;
            let mut chars = affected.chars();
            if let Some(character) = chars.next() {
                for unit in character.encode_utf16(&mut [0; 2]) {
                    write!(writer, "\\u{unit:04x}")?;
                }
            }
            rest = chars.as_str();
        }
        writer.write_all(rest.as_bytes())
    }
}

/// Write one document to standard output, compact, on one line.
///
/// The only write to standard output any reporting verb makes under `--json`.
/// A reader that has gone ends the run as [`crate::output`] describes.
pub fn emit(document: &impl Serialize) {
    let mut out = crate::output::Stdout;
    let result = if std::io::stdout().is_terminal() {
        document.serialize(&mut serde_json::Serializer::with_formatter(
            &mut out,
            TerminalJson,
        ))
    } else {
        serde_json::to_writer(&mut out, document)
    };
    if result.is_ok() {
        let _ = out.write_all(b"\n");
    }
    let _ = out.flush();
}

/// The progress sink a verb is handed under `--json`.
///
/// Both of its channels go to standard error, so no library path reached under
/// `--json` can put a byte on standard output beside the document.
pub struct JsonTerminal;

impl Progress for JsonTerminal {
    fn write(&self, text: &str) {
        crate::output::err!("{text}");
    }

    fn write_output(&self, bytes: &[u8]) {
        if std::io::stderr().is_terminal() {
            crate::output::err!("{}", String::from_utf8_lossy(bytes));
            return;
        }
        let mut err = crate::output::Stderr;
        let _ = err.write_all(bytes);
        let _ = err.flush();
    }
}

/// One link of a refusal's cause chain.
#[derive(Debug, Serialize)]
pub struct Cause {
    /// The cause's stable code, when the cause is one of safix's refusals.
    pub code: Option<&'static str>,
    /// The cause's own message.
    pub message: String,
}

/// A refusal, as a program reads it.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RefusalDocument {
    /// Always `refusal/1`.
    pub schema: &'static str,
    /// The command's own version, informational.
    pub safix_version: &'static str,
    /// The refusal's stable code.
    pub code: String,
    /// The refusal's message, the text the plain rendering prints after
    /// `safix: `.
    pub message: String,
    /// The way out, where the refusal has one beyond its message.
    pub help: Option<String>,
    /// What caused it, outermost first.
    pub causes: Vec<Cause>,
}

impl RefusalDocument {
    /// The document for one refusal.
    #[must_use]
    pub fn of(refusal: &Refusal) -> Self {
        let mut causes = Vec::new();
        let mut next = std::error::Error::source(refusal);
        while let Some(cause) = next {
            causes.push(Cause {
                code: cause
                    .downcast_ref::<safix_core::Error>()
                    .or_else(|| {
                        cause
                            .downcast_ref::<Box<safix_core::Error>>()
                            .map(AsRef::as_ref)
                    })
                    .map(|error| error.code().as_str()),
                message: cause.to_string(),
            });
            next = cause.source();
        }
        Self {
            schema: "refusal/1",
            safix_version: SAFIX_VERSION,
            code: refusal
                .code()
                .map_or_else(String::new, |code| code.to_string()),
            message: refusal.to_string(),
            help: refusal.help().map(|help| help.to_string()),
            causes,
        }
    }
}

/// Write a copy of `document` into the corpus the schema check validates,
/// when the suite is run with `SAFIX_JSON_CORPUS` set.
#[cfg(test)]
pub fn corpus(schema: &str, label: &str, document: &impl Serialize) {
    let Some(root) = std::env::var_os("SAFIX_JSON_CORPUS") else {
        return;
    };
    let name = schema.split('/').next().unwrap_or(schema);
    let directory = std::path::Path::new(&root).join(name);
    std::fs::create_dir_all(&directory).expect("the corpus directory can be made");
    let bytes = serde_json::to_vec(document).expect("a document serializes");
    std::fs::write(directory.join(format!("unit-{label}.json")), bytes)
        .expect("the corpus document can be written");
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn terminal_json_preserves_text_without_applying_direction_or_control_codes() {
        let text = "a\u{202e}b\u{009b}c\u{1b}d";
        let mut bytes = Vec::new();
        text.serialize(&mut serde_json::Serializer::with_formatter(
            &mut bytes,
            TerminalJson,
        ))
        .unwrap();
        let encoded = String::from_utf8(bytes).unwrap();
        assert!(!encoded.chars().any(safix_core::terminal::acted_on));
        assert_eq!(serde_json::from_str::<String>(&encoded).unwrap(), text);
    }

    #[test]
    fn the_envelope_serializes_in_camel_case() {
        let text =
            serde_json::to_string(&Envelope::new("check/1", true)).expect("an envelope serializes");
        assert_eq!(
            text,
            format!(r#"{{"schema":"check/1","safixVersion":"{SAFIX_VERSION}","ok":true}}"#)
        );
    }

    #[test]
    fn a_runtime_refusal_carries_its_code_and_its_causes() {
        let refusal = Refusal::Runtime(safix_core::Error::NotInsideRepository);
        let document = RefusalDocument::of(&refusal);
        assert_eq!(document.code, "safix::not_a_repository");
        assert_eq!(document.schema, "refusal/1");
        assert!(document.help.is_some());
        corpus("refusal/1", "not-a-repository", &document);
    }
}
