//! [`crate::age_header::ssh_tag`] and the recipient classifiers it relies on.

use crate::age_header::ssh_tag;
use crate::base64::{encode, encode_unpadded};
use crate::ciphertext::{is_hybrid_recipient, is_ssh_recipient};
use crate::digest::sha256;

/// Run the oracle on one input.
///
/// As a key blob: the tag of `ssh-ed25519 <base64 of the blob>` is the
/// unpadded base64 of the first four bytes of the blob's SHA-256. As text: a
/// recipient classed as SSH names an SSH kind, carries a non-empty key field
/// over the base64 alphabet, and holds no control character.
///
/// # Panics
///
/// When the tag or a classification is wrong.
pub fn oracle(input: &[u8]) {
    let recipient = format!("ssh-ed25519 {}", encode(input));
    let expected = sha256(input)
        .first_chunk::<4>()
        .map(|tag| ("ssh-ed25519".to_owned(), encode_unpadded(tag)));
    if input.is_empty() {
        assert_eq!(ssh_tag(&recipient), None);
    } else {
        assert_eq!(ssh_tag(&recipient), expected);
    }

    let Ok(text) = std::str::from_utf8(input) else {
        return;
    };
    if is_ssh_recipient(text) {
        let mut fields = text.split_ascii_whitespace();
        assert!(matches!(fields.next(), Some("ssh-ed25519" | "ssh-rsa")));
        let key = fields.next().unwrap_or_default();
        assert!(
            !key.is_empty()
                && key
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'=')),
            "an SSH recipient's key field is outside the base64 alphabet"
        );
        assert!(
            !text.chars().any(char::is_control),
            "an SSH recipient carries a control character"
        );
    }
    assert_eq!(
        is_hybrid_recipient(text),
        text.starts_with("age1pq1") || text.starts_with("age1tagpq1")
    );
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::oracle;
    use crate::fuzzing::{bytes, config};

    /// Recipient-shaped text with whitespace, control characters and comments
    /// in the places a hand-written line puts them.
    const RECIPIENT: &str = "(ssh-ed25519|ssh-rsa|ssh-dss|age1pq1)[ \t\n]{1,2}[A-Za-z0-9+/=_-]{0,8}([ \t\n\u{7}\u{1b}][a-z]{0,4}){0,2}";

    proptest! {
        #![proptest_config(config("ssh_tag"))]

        #[test]
        fn any_blob_holds(input in bytes()) {
            oracle(&input);
        }

        #[test]
        fn any_recipient_line_holds(text in RECIPIENT) {
            oracle(text.as_bytes());
        }
    }
}
