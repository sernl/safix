//! [`crate::sops::document`]: what a sops document says about itself in the
//! clear, read from YAML, JSON, dotenv and INI.
//!
//! The readers treat `/` as the separator of a key path, so a document whose
//! own keys contain `/` reports paths that do not round-trip through
//! `holds_key`. Declared keys are `/`-separated paths too, so no declaration
//! can name such a key; the oracle over arbitrary text therefore asserts that
//! `holds_key` answers without failing for every reported path, and the
//! property over written documents, whose keys hold no `/`, asserts that it
//! answers yes.

use serde_json::Value;

use crate::Error;
use crate::sops::document::{encrypted_update_index, holds_key, keys_of, recipients_of};

/// The components an update index names, or nothing when it is not a run of
/// bracketed JSON strings and integers.
fn index_components(index: &str) -> Option<Vec<String>> {
    let mut components = Vec::new();
    let mut rest = index;
    while let Some(inside) = rest.strip_prefix('[') {
        let mut values = serde_json::Deserializer::from_str(inside).into_iter::<Value>();
        let component = match values.next()?.ok()? {
            Value::String(text) => text,
            Value::Number(number) => number.as_u64()?.to_string(),
            _ => return None,
        };
        rest = inside.get(values.byte_offset()..)?.strip_prefix(']')?;
        components.push(component);
    }
    rest.is_empty().then_some(components)
}

/// Run the oracle on one input.
///
/// Recipients come back sorted, deduplicated and non-empty; every refusal is
/// one of the two document refusals; every reported key answers `holds_key`
/// without failing; and an update index decodes back to the key it was asked
/// for.
///
/// # Panics
///
/// When a reader gives a wrong answer.
pub fn oracle(input: &[u8]) {
    let Ok(text) = std::str::from_utf8(input) else {
        return;
    };
    let typed = |error: &Error| {
        matches!(
            error,
            Error::SopsDocumentUnreadable { .. } | Error::SopsStanzaUnreadable
        )
    };
    match recipients_of(text) {
        Ok(recipients) => {
            assert_ne!(recipients.len(), 0, "a read listed no recipient");
            assert!(recipients.windows(2).all(|pair| pair.first() < pair.get(1)));
        }
        Err(error) => assert!(typed(&error)),
    }
    match keys_of(text) {
        Ok(keys) => {
            for key in keys.keys() {
                assert!(holds_key(text, key).is_ok());
                match encrypted_update_index(text, key) {
                    Ok(Some(index)) => assert_eq!(
                        index_components(&index),
                        Some(key.split('/').map(str::to_owned).collect()),
                        "{index}"
                    ),
                    Ok(None) => {}
                    Err(error) => {
                        assert!(matches!(error, Error::SopsKeyIndex { .. }) || typed(&error));
                    }
                }
            }
        }
        Err(error) => assert!(typed(&error)),
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::fmt::Write as _;

    use proptest::prelude::*;
    use serde_json::{Map, Value, json};

    use super::oracle;
    use crate::fuzzing::{bytes, config};
    use crate::sops::document::{NO_METADATA, holds_key, keys_of, recipients_of};

    /// A document's data: sections of keys, each an encrypted leaf that is
    /// empty or not.
    type Sections = BTreeMap<String, BTreeMap<String, bool>>;

    /// What a document says about itself.
    #[derive(Debug, Clone)]
    struct Metadata {
        age: Vec<String>,
        pgp: Vec<String>,
        default_policy: bool,
    }

    const KEY: &str = "[a-r][a-z0-9_]{0,5}";

    fn leaf(empty: bool) -> String {
        if empty {
            "ENC[AES256_GCM,data:,iv:aXY=,tag:dGFn,type:str]".to_owned()
        } else {
            "ENC[AES256_GCM,data:ZGF0YQ==,iv:aXY=,tag:dGFn,type:str]".to_owned()
        }
    }

    fn metadata() -> impl Strategy<Value = Metadata> {
        (
            proptest::collection::vec("age1[ab]{2}", 0..3),
            proptest::collection::vec("[0-9A-F]{40}", 0..2),
            any::<bool>(),
        )
            .prop_map(|(age, pgp, default_policy)| Metadata {
                age,
                pgp,
                default_policy,
            })
    }

    /// The flattened metadata pairs sops writes into dotenv and INI.
    fn flat_metadata(metadata: &Metadata) -> Vec<(String, String)> {
        let mut pairs = vec![("version".to_owned(), "3.9.0".to_owned())];
        if metadata.default_policy {
            pairs.push(("unencrypted_suffix".to_owned(), "_unencrypted".to_owned()));
        }
        for (at, recipient) in metadata.age.iter().enumerate() {
            pairs.push((format!("age__list_{at}__map_recipient"), recipient.clone()));
        }
        for (at, fingerprint) in metadata.pgp.iter().enumerate() {
            pairs.push((format!("pgp__list_{at}__map_fp"), fingerprint.clone()));
        }
        pairs
    }

    fn nested_metadata(metadata: &Metadata) -> Value {
        let mut block = Map::new();
        block.insert("version".into(), json!("3.9.0"));
        if metadata.default_policy {
            block.insert("unencrypted_suffix".into(), json!("_unencrypted"));
        }
        if !metadata.age.is_empty() {
            let stanzas: Vec<Value> = metadata
                .age
                .iter()
                .map(|r| json!({"recipient": r, "enc": "x"}))
                .collect();
            block.insert("age".into(), Value::Array(stanzas));
        }
        if !metadata.pgp.is_empty() {
            let stanzas: Vec<Value> = metadata
                .pgp
                .iter()
                .map(|f| json!({"fp": f, "enc": "x"}))
                .collect();
            block.insert("pgp".into(), Value::Array(stanzas));
        }
        Value::Object(block)
    }

    fn expected_recipients(metadata: &Metadata) -> Vec<String> {
        let mut expected: Vec<String> = metadata
            .age
            .iter()
            .cloned()
            .chain(metadata.pgp.iter().map(|f| format!("pgp:{f}")))
            .collect();
        expected.sort();
        expected.dedup();
        if expected.is_empty() {
            expected.push(NO_METADATA.to_owned());
        }
        expected
    }

    /// The same flat document as YAML, JSON and dotenv.
    fn flat_renderings(data: &BTreeMap<String, bool>, metadata: &Metadata) -> Vec<String> {
        let mut object = Map::new();
        for (key, empty) in data {
            object.insert(key.clone(), json!(leaf(*empty)));
        }
        object.insert("sops".into(), nested_metadata(metadata));
        let value = Value::Object(object);
        let mut dotenv = String::new();
        for (key, empty) in data {
            let _ = writeln!(dotenv, "{key}={}", leaf(*empty));
        }
        for (key, value) in flat_metadata(metadata) {
            let _ = writeln!(dotenv, "sops_{key}={value}");
        }
        vec![
            serde_norway::to_string(&value).expect("YAML renders"),
            serde_json::to_string_pretty(&value).expect("JSON renders"),
            dotenv,
        ]
    }

    /// The same sectioned document as YAML, JSON and INI.
    fn sectioned_renderings(data: &Sections, metadata: &Metadata) -> Vec<String> {
        let mut object = Map::new();
        let mut ini = String::new();
        for (section, keys) in data {
            let mut fields = Map::new();
            let _ = writeln!(ini, "[{section}]");
            for (key, empty) in keys {
                fields.insert(key.clone(), json!(leaf(*empty)));
                let _ = writeln!(ini, "{key} = {}", leaf(*empty));
            }
            object.insert(section.clone(), Value::Object(fields));
        }
        object.insert("sops".into(), nested_metadata(metadata));
        let _ = writeln!(ini, "[sops]");
        for (key, value) in flat_metadata(metadata) {
            let _ = writeln!(ini, "{key} = {value}");
        }
        let value = Value::Object(object);
        vec![
            serde_norway::to_string(&value).expect("YAML renders"),
            serde_json::to_string_pretty(&value).expect("JSON renders"),
            ini,
        ]
    }

    fn agree(renderings: &[String], keys: &BTreeMap<String, bool>, metadata: &Metadata) {
        for text in renderings {
            assert_eq!(
                recipients_of(text).ok(),
                Some(expected_recipients(metadata)),
                "{text}"
            );
            let read: BTreeMap<String, bool> = keys_of(text)
                .expect("a written document reads")
                .into_iter()
                .map(|(key, state)| (key, state.empty))
                .collect();
            assert_eq!(&read, keys, "{text}");
            for key in keys.keys() {
                assert_eq!(holds_key(text, key).ok(), Some(true), "{key} in {text}");
            }
            oracle(text.as_bytes());
        }
    }

    proptest! {
        #![proptest_config(config("sops_metadata"))]

        #[test]
        fn any_bytes_hold(input in bytes()) {
            oracle(&input);
        }

        #[test]
        fn a_flat_document_reads_alike_in_every_format(
            data in proptest::collection::btree_map(KEY, any::<bool>(), 1..5),
            metadata in metadata(),
        ) {
            agree(&flat_renderings(&data, &metadata), &data, &metadata);
        }

        #[test]
        fn a_sectioned_document_reads_alike_in_every_format(
            data in proptest::collection::btree_map(KEY, proptest::collection::btree_map(KEY, any::<bool>(), 1..4), 1..3),
            metadata in metadata(),
        ) {
            let keys: BTreeMap<String, bool> = data
                .iter()
                .flat_map(|(section, keys)| keys.iter().map(move |(key, empty)| (format!("{section}/{key}"), *empty)))
                .collect();
            agree(&sectioned_renderings(&data, &metadata), &keys, &metadata);
        }
    }
}
