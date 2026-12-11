//! The JSON reader `safix import` reads a `.json` source with: one object whose
//! every value is a string.
//!
//! A nested object, an array, a number, a boolean and `null` are refused by
//! key and type rather than flattened or stringified, because every
//! flattening is a naming rule this command would be inventing.

use serde_json::Value;

use super::Assignment;
use crate::error::{Error, Result};
use crate::secret::Secret;

/// Read every string member of a JSON object.
///
/// # Errors
///
/// [`Error::ImportSourceUnparsable`] when the bytes are not JSON, are not one
/// object, or hold a member that is not a string. No refusal carries a value.
pub fn parse(bytes: &[u8]) -> Result<Vec<Assignment>> {
    let mut document: Value = serde_json::from_slice(bytes).map_err(|error| {
        refused(
            None,
            format!(
                "it is not a JSON document (line {}, column {})",
                error.line(),
                error.column()
            ),
        )
    })?;
    let read = assignments(&document);
    crate::ciphertext::wipe_json(&mut document);
    read
}

fn assignments(document: &Value) -> Result<Vec<Assignment>> {
    let Value::Object(members) = document else {
        return Err(refused(None, "it is not one JSON object".to_owned()));
    };
    members
        .iter()
        .map(|(key, value)| {
            let Value::String(text) = value else {
                return Err(refused(
                    Some(key.clone()),
                    format!("the value is {}, not a string", kind(value)),
                ));
            };
            Ok(Assignment {
                key: key.clone(),
                line: None,
                value: Secret::read_from(&mut text.as_bytes())?,
            })
        })
        .collect()
}

fn kind(value: &Value) -> &'static str {
    match value {
        Value::Null => "null",
        Value::Bool(_) => "a boolean",
        Value::Number(_) => "a number",
        Value::String(_) => "a string",
        Value::Array(_) => "an array",
        Value::Object(_) => "an object",
    }
}

fn refused(key: Option<String>, reason: String) -> Error {
    Error::ImportSourceUnparsable {
        line: None,
        key,
        reason,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fuzzing::CANARY;

    #[test]
    fn a_flat_object_reads_as_its_members() {
        let read = parse(br#"{"A": "1", "B": "two\nlines"}"#).expect("accepted");
        let pairs: Vec<(String, Vec<u8>)> = read
            .iter()
            .map(|assignment| {
                let mut bytes = Vec::new();
                assignment.value.write_to(&mut bytes).expect("memory");
                (assignment.key.clone(), bytes)
            })
            .collect();
        assert_eq!(
            pairs,
            vec![
                ("A".to_owned(), b"1".to_vec()),
                ("B".to_owned(), b"two\nlines".to_vec())
            ]
        );
    }

    #[test]
    fn a_nested_value_is_refused_by_key_and_type() {
        let text = format!(r#"{{"A": "{CANARY}", "B": {{"inner": "{CANARY}"}}}}"#);
        let refusal = parse(text.as_bytes()).err().expect("refused");
        let message = refusal.to_string();
        assert!(message.contains("key B"), "{message}");
        assert!(message.contains("an object"), "{message}");
        assert!(!message.contains(CANARY));
        assert!(!format!("{refusal:?}").contains(CANARY));
    }

    #[test]
    fn a_top_level_array_and_broken_json_are_refused() {
        assert!(parse(b"[]").is_err());
        let refusal = parse(format!("{{\"A\": \"{CANARY}").as_bytes())
            .err()
            .expect("refused");
        assert!(!refusal.to_string().contains(CANARY));
    }
}
