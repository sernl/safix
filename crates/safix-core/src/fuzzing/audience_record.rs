//! [`crate::age_audience::recorded`]: round trip and canonical acceptance.

use crate::age_audience::{FORMAT, audience_digest, line, recorded};
use crate::digest::sha256_hex;

/// Run the oracle on one input.
///
/// The line written for an audience derived from the bytes and for the bytes
/// as ciphertext reads back as those two digests; and any text the reader
/// accepts is a line the writer could have produced, with or without its
/// newline.
///
/// # Panics
///
/// When the reader gives a wrong answer.
pub fn oracle(input: &[u8]) {
    let audience = audience_digest(&[String::from_utf8_lossy(input).into_owned()]);
    let written = line(&audience, input);
    assert_eq!(
        recorded(&written),
        Some((audience.as_str(), sha256_hex(input).as_str()))
    );

    let Ok(text) = std::str::from_utf8(input) else {
        return;
    };
    if let Some((audience, ciphertext)) = recorded(text) {
        let canonical = format!("{FORMAT} {audience} {ciphertext}");
        assert!(
            text == canonical || text.strip_suffix('\n') == Some(canonical.as_str()),
            "a record the writer never writes was accepted"
        );
        for digest in [audience, ciphertext] {
            assert!(
                digest.len() == 64
                    && digest
                        .bytes()
                        .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::oracle;
    use crate::fuzzing::{bytes, config};

    /// Record-shaped text: the tag, fields that are either digests as the
    /// writer spells them or hexadecimal-ish digits of nearly that length, and
    /// the whitespace a hand edit leaves.
    const RECORD: &str =
        "safix-age-audience-v1( ([0-9a-f]{64}|[0-9a-fA-F]{63,65})){0,3}[ \t\n]{0,2}";

    proptest! {
        #![proptest_config(config("audience_record"))]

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
