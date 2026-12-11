//! A value inside a decrypted document: the storage envelope, the key path a
//! value is written at and read from, and the check that a document survives
//! sops' conversion to dotenv or INI.

use std::fmt::Write as _;
use std::path::PathBuf;

use serde_json::{Map, Value, json};

use crate::Secret;
use crate::ciphertext::{Format, Source, check_text_document, extract_json, insert_value};
use crate::fuzzing::{CANARY, assert_clean, exposed, holds_canary, required};
use crate::sops::document::keys_of;

fn source(format: Format, key: &str) -> Source {
    Source {
        path: PathBuf::from("fuzz.yaml"),
        format,
        key: key.to_owned(),
    }
}

/// The JSON a value is stored as.
fn stored(value: &Secret) -> Option<Value> {
    let mut bytes = Vec::new();
    required(
        value.write_storage_json_to(&mut bytes),
        "writing the storage form",
    )?;
    required(
        serde_json::from_slice(&bytes),
        "reading the storage form as JSON",
    )
}

/// The dotenv or INI text sops would write for a document this module has
/// accepted, with the version line that marks it as a sops document.
fn text_form(document: &Value, format: Format) -> String {
    let mut out = String::new();
    let Some(object) = document.as_object() else {
        return out;
    };
    if format == Format::Dotenv {
        for (key, value) in object {
            let _ = writeln!(out, "{key}={}", value.as_str().unwrap_or_default());
        }
        out.push_str("sops_version=3.9.0\n");
    } else {
        for (section, fields) in object {
            let _ = writeln!(out, "[{section}]");
            for (key, value) in fields.as_object().into_iter().flatten() {
                let _ = writeln!(out, "{key} = {}", value.as_str().unwrap_or_default());
            }
        }
        out.push_str("[sops]\nversion = 3.9.0\n");
    }
    out
}

/// The keys a document accepted for dotenv or INI should read back with.
fn expected_keys(document: &Value, format: Format) -> Vec<String> {
    let mut expected = Vec::new();
    for (key, fields) in document.as_object().into_iter().flatten() {
        if format == Format::Dotenv {
            expected.push(key.clone());
        } else {
            for (field, _) in fields.as_object().into_iter().flatten() {
                expected.push(format!("{key}/{field}"));
            }
        }
    }
    expected.sort();
    expected
}

/// Run the oracle on one input.
///
/// With the canary leading the bytes: the value survives the storage
/// envelope; written at a key path into a document it reads back from that
/// path; a document holding it where a scalar is wanted, or missing the path,
/// is refused without the value in the refusal. As JSON: a byte envelope is
/// accepted only when every element is a byte, and decodes to those bytes; a
/// document this module accepts for dotenv or INI reads back, through the
/// public document reader, with the keys it was accepted with.
///
/// # Panics
///
/// When a reader gives a wrong answer or a refusal carries the value.
pub fn oracle(input: &[u8]) {
    if holds_canary(input) {
        return;
    }
    let mut planted = CANARY.as_bytes().to_vec();
    planted.extend_from_slice(input);
    values(&planted);
    if let Ok(document) = serde_json::from_slice::<Value>(input) {
        envelope(&document);
        text_documents(&document);
    }
}

fn envelope(document: &Value) {
    let Some(elements) = document
        .as_object()
        .filter(|fields| fields.len() == 1)
        .and_then(|fields| fields.get("__safix_bytes_v1"))
        .and_then(Value::as_array)
    else {
        return;
    };
    let bytes: Option<Vec<u8>> = elements
        .iter()
        .map(|element| {
            element
                .as_u64()
                .and_then(|number| u8::try_from(number).ok())
        })
        .collect();
    let decoded = Secret::from_storage_json(document).ok();
    assert_eq!(
        decoded.as_ref().map(exposed),
        bytes,
        "a byte envelope decoded to other bytes, or one that is not bytes was accepted"
    );
}

fn values(planted: &[u8]) -> Option<()> {
    let value = required(Secret::read_from(&mut &*planted), "reading a slice")?;
    let envelope = stored(&value)?;
    let back = required(
        Secret::from_storage_json(&envelope),
        "decoding a stored value",
    )?;
    assert_eq!(
        exposed(&back),
        planted,
        "the storage envelope changed a value"
    );

    let mut document = json!({"other": "kept"});
    let mut replacement = envelope.clone();
    required(
        insert_value(&mut document, &["outer", "inner"], &mut replacement),
        "writing at a key path",
    )?;
    let text = required(serde_json::to_vec(&document), "encoding a document")?;
    let read = required(
        extract_json(&text, &source(Format::Json, "outer/inner")),
        "reading the written path",
    )?;
    assert_eq!(
        exposed(&read),
        planted,
        "the value at a written path changed"
    );

    let mut nested = Map::new();
    nested.insert("inner".into(), json!([envelope]));
    let unsupported = required(
        serde_json::to_vec(&json!({"outer": nested})),
        "encoding a document",
    )?;
    for key in ["outer/inner", "outer", "missing", "outer/inner/0/x"] {
        if let Err(error) = extract_json(&unsupported, &source(Format::Json, key)) {
            assert_clean(&error);
        }
    }
    Some(())
}

fn text_documents(document: &Value) {
    for format in [Format::Dotenv, Format::Ini] {
        if check_text_document(document, &source(format, "")).is_ok() {
            let text = text_form(document, format);
            let read: Option<Vec<String>> =
                required(keys_of(&text), "reading an accepted document")
                    .map(|keys| keys.into_keys().collect());
            assert_eq!(read, Some(expected_keys(document, format)), "{text}");
        }
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;
    use serde_json::{Map, Value};

    use super::oracle;
    use crate::fuzzing::{bytes, config};

    /// Names and values over the characters `check_text_document` judges.
    const NAME: &str = "[a-c_=#;\\[\\] ]{1,4}";
    const TEXT: &str = "[a-c =\\[#]{0,4}";

    proptest! {
        #![proptest_config(config("stored_value"))]

        #[test]
        fn any_bytes_hold(input in bytes()) {
            oracle(&input);
        }

        #[test]
        fn any_byte_envelope_holds(
            elements in proptest::collection::vec(
                prop_oneof![
                    (0_u64..256).prop_map(Value::from),
                    (256_u64..1024).prop_map(Value::from),
                    (-2_i64..0).prop_map(Value::from),
                    Just(Value::from("1")),
                ],
                0..4,
            ),
        ) {
            let document = serde_json::json!({"__safix_bytes_v1": elements});
            oracle(&serde_json::to_vec(&document).expect("encodes"));
        }

        #[test]
        fn any_flat_document_holds(fields in proptest::collection::btree_map(NAME, TEXT, 0..4)) {
            let object: Map<String, Value> = fields.into_iter().map(|(k, v)| (k, Value::String(v))).collect();
            oracle(&serde_json::to_vec(&Value::Object(object)).expect("encodes"));
        }

        #[test]
        fn any_sectioned_document_holds(
            sections in proptest::collection::btree_map(NAME, proptest::collection::btree_map(NAME, TEXT, 0..3), 0..3),
        ) {
            let object: Map<String, Value> = sections
                .into_iter()
                .map(|(section, fields)| {
                    let fields: Map<String, Value> = fields.into_iter().map(|(k, v)| (k, Value::String(v))).collect();
                    (section, Value::Object(fields))
                })
                .collect();
            oracle(&serde_json::to_vec(&Value::Object(object)).expect("encodes"));
        }
    }
}
