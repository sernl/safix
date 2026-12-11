//! [`crate::bech32`]: the encoding age spells identities and recipients in.

use crate::bech32::{decode, encode};

/// Run the oracle on one input.
///
/// As text: a string the decoder accepts is the encoder's output for what it
/// decoded to, up to case, so a decoder that accepted a non-canonical spelling
/// — a bad checksum, padding bits set, mixed case — is caught. As bytes: they
/// encode under age's identity prefix and decode back to themselves.
///
/// # Panics
///
/// When either round trip fails.
pub fn oracle(input: &[u8]) {
    if let Ok(text) = std::str::from_utf8(input)
        && let Some((hrp, data)) = decode(text)
    {
        assert_eq!(
            encode(&hrp, &data),
            Some(text.to_ascii_lowercase()),
            "an accepted string is not the encoding of what it decodes to"
        );
    }

    let encoded = encode("age-secret-key-", input);
    assert!(
        encoded.is_some(),
        "bytes under a valid prefix do not encode"
    );
    let decoded = encoded.as_deref().and_then(decode);
    assert_eq!(
        decoded,
        Some(("age-secret-key-".to_owned(), input.to_vec())),
        "encoded bytes do not decode to themselves"
    );
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::oracle;
    use crate::fuzzing::{bytes, config};

    /// Bech32-shaped text: a prefix, the separator, and characters from the
    /// alphabet with a few from outside it.
    const SHAPED: &str = "[a-zA-Z0-9-]{1,16}1[qpzry9x8gf2tvdw0s3jn54khce6mua7lQPZbio]{6,64}";

    proptest! {
        #![proptest_config(config("bech32"))]

        #[test]
        fn any_input_holds(input in bytes()) {
            oracle(&input);
        }

        #[test]
        fn any_shaped_string_holds(text in SHAPED) {
            oracle(text.as_bytes());
        }

        /// A valid string with one character changed: a checksum that is
        /// computed but not compared is what this finds.
        #[test]
        fn a_perturbed_string_holds(data in bytes(), index in 0_usize..2048, with in "[qpzry9x8gf2tvdw0s3jn54khce6mua7l]") {
            let mut text = crate::bech32::encode("age", &data).unwrap().into_bytes();
            let at = index.checked_rem(text.len()).unwrap_or(0);
            if let (Some(slot), Some(byte)) = (text.get_mut(at), with.bytes().next()) {
                *slot = byte;
            }
            oracle(&text);
        }
    }
}
