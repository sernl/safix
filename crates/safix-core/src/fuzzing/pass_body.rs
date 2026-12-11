//! [`crate::pass`]'s entry body: the value, then a trailing block of fields.

use crate::Secret;
use crate::endpoint::{Field, Record, ResolvedFields};
use crate::fuzzing::{CANARY, assert_clean, exposed, holds_canary};
use crate::pass::{body_of, record_from};

/// A record as plain bytes, so two can be compared.
#[derive(Debug, PartialEq, Eq)]
pub struct Plain {
    /// The value, when there is one.
    pub value: Option<Vec<u8>>,
    /// The login field.
    pub username: Option<Vec<u8>>,
    /// The url field.
    pub url: Option<Vec<u8>>,
    /// The notes field.
    pub notes: Option<Vec<u8>>,
    /// The tags, in order.
    pub tags: Vec<Vec<u8>>,
}

fn field_bytes(field: &Field) -> Vec<u8> {
    match field {
        Field::Literal(text) => text.as_bytes().to_vec(),
        Field::Resolved(secret) => exposed(secret),
    }
}

fn plain(record: &Record) -> Plain {
    Plain {
        value: record.value.as_ref().map(exposed),
        username: record.fields.username.as_ref().map(field_bytes),
        url: record.fields.url.as_ref().map(field_bytes),
        notes: record.fields.notes.as_ref().map(field_bytes),
        tags: record.fields.tags.iter().map(field_bytes).collect(),
    }
}

fn resolved(bytes: &[u8]) -> Field {
    Field::Resolved(Secret::read_from(&mut &*bytes).unwrap_or_else(|_| Secret::empty()))
}

/// The record a plain description stands for.
#[must_use]
pub fn record(plain: &Plain) -> Record {
    Record {
        value: plain
            .value
            .as_deref()
            .and_then(|value| Secret::read_from(&mut &*value).ok()),
        fields: ResolvedFields {
            username: plain.username.as_deref().map(resolved),
            url: plain.url.as_deref().map(resolved),
            notes: plain.notes.as_deref().map(resolved),
            tags: plain.tags.iter().map(|tag| resolved(tag)).collect(),
        },
    }
}

/// Run the oracle on one input.
///
/// With the canary leading the bytes, a body that reads is a fixed point of
/// writing and reading again, and a body that is refused is refused without
/// the value in the refusal.
///
/// # Panics
///
/// When the reader gives a wrong answer or a refusal carries the value.
pub fn oracle(input: &[u8]) {
    if holds_canary(input) {
        return;
    }
    let mut body = CANARY.as_bytes().to_vec();
    body.extend_from_slice(input);
    match record_from(&body) {
        Ok(read) => {
            let again = record_from(&body_of(&read)).map(|record| plain(&record));
            assert_eq!(
                again.ok(),
                Some(plain(&read)),
                "a body is not a fixed point"
            );
        }
        Err(error) => assert_clean(&error),
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{Plain, oracle, plain, record};
    use crate::fuzzing::{bytes, config};
    use crate::pass::{body_of, record_from};

    /// A field's text: no newline, which would end its line.
    const FIELD: &str = "[a-z :/,]{0,8}";

    /// A tag: neither a newline nor the separator `, `.
    const TAG: &str = "[a-z:/]{0,6}";

    /// A value whose last line is not a field line, which a body with no field
    /// block would otherwise read as one.
    fn value() -> impl Strategy<Value = Option<Vec<u8>>> {
        proptest::option::of((bytes(), "[a-z ]{0,6}").prop_map(|(mut head, last)| {
            head.extend_from_slice(b"\nx");
            head.extend_from_slice(last.as_bytes());
            head
        }))
    }

    proptest! {
        #![proptest_config(config("pass_body"))]

        #[test]
        fn any_bytes_hold(input in bytes()) {
            oracle(&input);
        }

        #[test]
        fn a_written_record_reads_back(
            value in value(),
            username in proptest::option::of(FIELD),
            url in proptest::option::of(FIELD),
            notes in proptest::option::of(FIELD),
            tags in proptest::collection::vec(TAG, 0..3),
        ) {
            let written = Plain {
                value,
                username: username.map(String::into_bytes),
                url: url.map(String::into_bytes),
                notes: notes.map(String::into_bytes),
                tags: tags.into_iter().map(String::into_bytes).collect(),
            };
            let body = body_of(&record(&written));
            let read = record_from(&body).map(|read| plain(&read));
            prop_assert_eq!(read.ok(), Some(written));
            oracle(&body);
        }
    }
}
