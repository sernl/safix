//! One leaf out of a store's JSON answer, without a tree of the rest.
//!
//! A store's answer to a read is a JSON document holding the value, and often
//! other values of the operator's beside it: a KV secret is a map of keys, and
//! only one of them is a mapping's. Parsing the answer into a
//! `serde_json::Value` would put every one of those values into an owned
//! `String` with no zeroizing owner. So a read walks one path through the
//! document instead, skipping every other member unread, and the one string it
//! was asked for becomes a [`Secret`] at the point it is parsed.
//!
//! The document itself is read out of a [`zeroize::Zeroizing`] buffer the
//! caller owns, so the only plaintext copy outside a [`Secret`] is the scratch
//! `serde_json` uses for a string carrying an escape, and that copy is zeroed
//! here before it is dropped.

use std::fmt;

use serde::de::{self, DeserializeSeed, Deserializer, IgnoredAny, MapAccess, Visitor};
use zeroize::Zeroize as _;

use crate::secret::Secret;

/// What one path through a document found.
pub(crate) enum Leaf {
    /// No member at some step of the path.
    Missing,
    /// The member is there, and it is `null`.
    Null,
    /// A string, now a value.
    Text(Secret),
    /// A non-negative integer.
    Number(u64),
    /// A boolean.
    Flag,
    /// Anything else: an object, an array, a negative or fractional number.
    Other,
}

/// The leaf at `path` in `document`, or the parse error.
///
/// # Errors
///
/// The document's own syntax error, as `serde_json` words it. The message
/// names a position and never quotes the input.
pub(crate) fn leaf(document: &[u8], path: &[&str]) -> Result<Leaf, String> {
    let mut deserializer = serde_json::Deserializer::from_slice(document);
    let found = Walk(path)
        .deserialize(&mut deserializer)
        .map_err(|cause| cause.to_string())?;
    deserializer.end().map_err(|cause| cause.to_string())?;
    Ok(found)
}

/// The leaf at `path`, as a value, where a string is the only shape a value
/// takes; `None` where the member is missing or null.
///
/// # Errors
///
/// The syntax error, or `found a non-string` where the member is some other
/// shape.
pub(crate) fn text(document: &[u8], path: &[&str]) -> Result<Option<Secret>, String> {
    match leaf(document, path)? {
        Leaf::Text(value) => Ok(Some(value)),
        Leaf::Missing | Leaf::Null => Ok(None),
        Leaf::Number(_) | Leaf::Flag | Leaf::Other => {
            Err(format!("the member at {} is not a string", path.join(".")))
        }
    }
}

/// One step of a path, or the leaf where the path is used up.
struct Walk<'p>(&'p [&'p str]);

impl<'de> DeserializeSeed<'de> for Walk<'_> {
    type Value = Leaf;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Leaf, D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Walk<'_> {
    type Value = Leaf;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a JSON document")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Leaf, A::Error> {
        let Some((wanted, rest)) = self.0.split_first() else {
            while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
            return Ok(Leaf::Other);
        };
        let mut found = Leaf::Missing;
        while let Some(key) = map.next_key::<Key>()? {
            if key.0 == *wanted && matches!(found, Leaf::Missing) {
                found = map.next_value_seed(Walk(rest))?;
            } else {
                map.next_value::<IgnoredAny>()?;
            }
        }
        Ok(found)
    }

    fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<Leaf, A::Error> {
        while seq.next_element::<IgnoredAny>()?.is_some() {}
        Ok(self.at_leaf(Leaf::Other))
    }

    fn visit_str<E: de::Error>(self, text: &str) -> Result<Leaf, E> {
        if !self.0.is_empty() {
            return Ok(Leaf::Missing);
        }
        Secret::read_from(&mut text.as_bytes())
            .map(Leaf::Text)
            .map_err(|_| E::custom("a string could not be held"))
    }

    fn visit_string<E: de::Error>(self, mut text: String) -> Result<Leaf, E> {
        let found = self.visit_str(&text);
        text.zeroize();
        found
    }

    fn visit_unit<E: de::Error>(self) -> Result<Leaf, E> {
        Ok(self.at_leaf(Leaf::Null))
    }

    fn visit_none<E: de::Error>(self) -> Result<Leaf, E> {
        Ok(self.at_leaf(Leaf::Null))
    }

    fn visit_bool<E: de::Error>(self, _: bool) -> Result<Leaf, E> {
        Ok(self.at_leaf(Leaf::Flag))
    }

    fn visit_u64<E: de::Error>(self, number: u64) -> Result<Leaf, E> {
        Ok(self.at_leaf(Leaf::Number(number)))
    }

    fn visit_i64<E: de::Error>(self, number: i64) -> Result<Leaf, E> {
        Ok(self.at_leaf(u64::try_from(number).map_or(Leaf::Other, Leaf::Number)))
    }

    fn visit_f64<E: de::Error>(self, _: f64) -> Result<Leaf, E> {
        Ok(self.at_leaf(Leaf::Other))
    }
}

impl Walk<'_> {
    /// What a scalar is, given whether the path ends here.
    fn at_leaf(&self, found: Leaf) -> Leaf {
        if self.0.is_empty() {
            found
        } else {
            Leaf::Missing
        }
    }
}

/// A member name. Names are not values, so an owned copy is fine.
struct Key(String);

impl<'de> de::Deserialize<'de> for Key {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer).map(Key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn value(text: &str) -> Secret {
        Secret::read_from(&mut text.as_bytes()).unwrap()
    }

    #[test]
    fn one_member_is_read_and_its_siblings_are_not_kept() {
        let document =
            br#"{"data":{"data":{"other":"not ours","value":"s3cr\nt"},"metadata":{"version":7}}}"#;
        let Leaf::Text(found) = leaf(document, &["data", "data", "value"]).unwrap() else {
            unreachable!("the value was not found")
        };
        assert!(found.equals(&value("s3cr\nt")));
        assert!(matches!(
            leaf(document, &["data", "metadata", "version"]).unwrap(),
            Leaf::Number(7)
        ));
        assert!(matches!(
            leaf(document, &["data", "data", "absent"]).unwrap(),
            Leaf::Missing
        ));
    }

    #[test]
    fn a_null_and_a_missing_member_are_told_apart() {
        let document = br#"{"data":{"data":null}}"#;
        assert!(matches!(
            leaf(document, &["data", "data"]).unwrap(),
            Leaf::Null
        ));
        assert!(matches!(
            leaf(document, &["data", "data", "value"]).unwrap(),
            Leaf::Missing
        ));
        assert!(
            text(document, &["data", "data", "value"])
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn a_non_string_value_is_refused_rather_than_stringified() {
        let document = br#"{"value":42}"#;
        assert!(text(document, &["value"]).is_err());
    }

    #[test]
    fn a_syntax_error_names_no_input() {
        let refusal = leaf(br#"{"value":"hunter2"#, &["value"]).err().unwrap();
        assert!(!refusal.contains("hunter2"));
    }
}
