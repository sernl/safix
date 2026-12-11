//! [`crate::base64`]: round trip, canonical acceptance, and on every check the
//! encoder against the pinned coreutils `base64`.
//!
//! The coreutils decoder ignores line breaks, so its acceptance set is not a
//! reference for this strict decoder. The decoder is pinned instead by the
//! round trip, which says every encoding is accepted, and canonical
//! acceptance, which says nothing else is; with the encoder compared against
//! the tool, that fixes the decoder's acceptance set exactly.

use crate::base64::{decode, encode, encode_unpadded};

/// Run the oracle on one input.
///
/// The bytes are encoded both ways and decoded back; when they are text, they
/// are also decoded, and an accepted text must be one of the two encodings of
/// what it decoded to.
///
/// # Panics
///
/// When the codec gives a wrong answer.
pub fn oracle(input: &[u8]) {
    assert_eq!(decode(&encode(input)).as_deref(), Some(input));
    assert_eq!(decode(&encode_unpadded(input)).as_deref(), Some(input));
    if let Ok(text) = std::str::from_utf8(input)
        && let Some(decoded) = decode(text)
    {
        assert!(
            text == encode(&decoded) || text == encode_unpadded(&decoded),
            "a text that is not an encoding was accepted"
        );
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;
    use std::process::{Command, Stdio};

    use proptest::prelude::*;

    use super::{encode, oracle};
    use crate::fuzzing::{bytes, config, spawning};

    /// Text over the alphabet with a padding tail, or with a few bytes outside
    /// it, so that decoding is reached, and non-canonical tails offered, far
    /// more often than random bytes would manage.
    const TEXT: &str = "[A-Za-z0-9+/]{0,32}(={0,2}|[=_ -]{0,3})";

    /// What the pinned coreutils `base64` writes for these bytes, without
    /// wrapping and without the trailing newline.
    fn reference(input: &[u8]) -> String {
        let mut child = Command::new("base64")
            .arg("-w0")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .expect("coreutils base64 is on PATH");
        child
            .stdin
            .take()
            .expect("stdin is piped")
            .write_all(input)
            .expect("the input is written");
        let output = child.wait_with_output().expect("base64 runs");
        assert!(output.status.success(), "base64 refused its input");
        String::from_utf8(output.stdout).expect("base64 writes text")
    }

    proptest! {
        #![proptest_config(config("base64"))]

        #[test]
        fn any_bytes_hold(input in bytes()) {
            oracle(&input);
        }

        #[test]
        fn any_alphabet_text_holds(text in TEXT) {
            oracle(text.as_bytes());
        }
    }

    proptest! {
        #![proptest_config(spawning("base64"))]

        #[test]
        fn the_encoder_agrees_with_coreutils(input in bytes()) {
            prop_assert_eq!(encode(&input), reference(&input));
        }
    }
}
