//! [`crate::definition::recorded`]: round trip and the acceptance it documents.
//!
//! The reader is tolerant by design: it trims the digest and accepts any
//! non-empty text there, because a digest it reads wrongly is reported as
//! drift. The oracle asserts that documented contract and no stricter one.

use crate::definition::{FORMAT, recorded};
use crate::digest::sha256_hex;

/// Run the oracle on one input.
///
/// A record line holding the digest of the input reads back as that digest;
/// and any accepted text begins with the format tag and one space, and the
/// digest read is non-empty, untrimmed by nothing, and taken from after that
/// space.
///
/// # Panics
///
/// When the reader gives a wrong answer.
pub fn oracle(input: &[u8]) {
    let digest = sha256_hex(input);
    assert_eq!(
        recorded(&format!("{FORMAT} {digest}\n")),
        Some(digest.as_str())
    );

    let Ok(text) = std::str::from_utf8(input) else {
        return;
    };
    if let Some(read) = recorded(text) {
        let rest = text
            .strip_prefix(FORMAT)
            .and_then(|rest| rest.strip_prefix(' '));
        assert!(
            rest.is_some(),
            "a record without the tag and a space was accepted"
        );
        assert!(!read.is_empty() && read.trim() == read);
        assert!(rest.is_some_and(|rest| rest.contains(read)));
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::oracle;
    use crate::fuzzing::{bytes, config};

    /// Record-shaped text with the spacing and line breaks a hand edit leaves.
    const RECORD: &str = "safix-definition-v[12]( {0,2}[0-9a-f \n]{0,8}){0,2}\n{0,2}";

    proptest! {
        #![proptest_config(config("definition_record"))]

        #[test]
        fn any_bytes_hold(input in bytes()) {
            oracle(&input);
        }

        #[test]
        fn any_record_shaped_text_holds(text in RECORD) {
            oracle(text.as_bytes());
        }
    }
}
