//! The `encoding` a declaration names, undone before delivery.
//!
//! A stored value in an encoding is text spelling bytes; what is delivered is
//! the bytes. Exactly one trailing LF or CRLF is accepted, because an editor or
//! a pipe adds one, and anything else outside the alphabet is refused rather
//! than skipped: a decoder that skipped would deliver bytes nobody stored.

use zeroize::Zeroizing;

use crate::base64;
use crate::error::{Error, Result};
use crate::secret::Secret;

/// The bytes `value` spells in `encoding`.
///
/// # Errors
///
/// [`Error::EncodingInvalid`] naming the entry when the value is not that
/// encoding, or the encoding is not `base64`, `base64url` or `hex`.
pub(crate) fn decode(entry: &str, encoding: &str, value: &Secret) -> Result<Secret> {
    let invalid = || Error::EncodingInvalid {
        entry: entry.to_owned(),
        encoding: encoding.to_owned(),
    };
    let mut text = Zeroizing::new(Vec::with_capacity(value.len()));
    value
        .write_to(&mut *text)
        .map_err(|cause| Error::SecretRead { cause })?;
    let body = strip_one_newline(&text);
    let decoded = Zeroizing::new(
        match encoding {
            "base64" => base64::decode_bytes(body),
            "base64url" => base64::decode_url(body),
            "hex" => hex(body),
            _ => None,
        }
        .ok_or_else(invalid)?,
    );
    Secret::read_from(&mut decoded.as_slice())
}

/// The text without one trailing LF or CRLF.
fn strip_one_newline(text: &[u8]) -> &[u8] {
    text.strip_suffix(b"\r\n")
        .or_else(|| text.strip_suffix(b"\n"))
        .unwrap_or(text)
}

/// Hexadecimal in either case, two digits per byte.
fn hex(text: &[u8]) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) {
        return None;
    }
    let digit = |byte: u8| {
        char::from(byte)
            .to_digit(16)
            .and_then(|value| u8::try_from(value).ok())
    };
    text.chunks(2)
        .map(|pair| match pair {
            [high, low] => Some(digit(*high)? << 4 | digit(*low)?),
            _ => None,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn secret(bytes: &[u8]) -> Secret {
        Secret::read_from(&mut &bytes[..]).expect("a slice reads")
    }

    fn decoded(encoding: &str, stored: &[u8]) -> Option<Vec<u8>> {
        let value = decode("entry", encoding, &secret(stored)).ok()?;
        let mut out = Vec::new();
        value.write_to(&mut out).expect("a vector accepts");
        Some(out)
    }

    #[test]
    fn base64_decodes_with_one_trailing_newline() {
        assert_eq!(
            decoded("base64", b"aGVsbG8=").as_deref(),
            Some(&b"hello"[..])
        );
        assert_eq!(
            decoded("base64", b"aGVsbG8=\n").as_deref(),
            Some(&b"hello"[..])
        );
        assert_eq!(
            decoded("base64", b"aGVsbG8=\r\n").as_deref(),
            Some(&b"hello"[..])
        );
        assert_eq!(decoded("base64", b"aGVsbG8=\n\n"), None);
    }

    #[test]
    fn base64url_and_hex_decode() {
        assert_eq!(
            decoded("base64url", b"-_8").as_deref(),
            Some(&[0xfb, 0xff][..])
        );
        assert_eq!(
            decoded("hex", b"00ffAb").as_deref(),
            Some(&[0, 0xff, 0xab][..])
        );
        assert_eq!(decoded("hex", b"0g"), None);
        assert_eq!(decoded("hex", b"abc"), None);
    }

    #[test]
    fn a_refusal_names_the_entry_and_not_the_value() {
        let refusal = decode("api-token", "base64", &secret(b"CANARY not base64"))
            .err()
            .expect("refused");
        let text = refusal.to_string();
        assert!(text.contains("api-token"));
        assert!(!text.contains("CANARY"));
    }

    proptest::proptest! {
        #[test]
        fn every_encoding_round_trips(bytes in proptest::collection::vec(proptest::num::u8::ANY, 0..64)) {
            let standard = base64::encode(&bytes);
            let url = standard.replace('+', "-").replace('/', "_");
            let hex = bytes.iter().fold(String::new(), |mut hex, byte| {
                std::fmt::Write::write_fmt(&mut hex, format_args!("{byte:02x}")).expect("a String takes any text");
                hex
            });
            proptest::prop_assert_eq!(decoded("base64", standard.as_bytes()), Some(bytes.clone()));
            proptest::prop_assert_eq!(decoded("base64url", url.as_bytes()), Some(bytes.clone()));
            proptest::prop_assert_eq!(decoded("hex", hex.as_bytes()), Some(bytes.clone()));
            let crlf = format!("{}\r\n", hex.to_uppercase());
            proptest::prop_assert_eq!(decoded("hex", crlf.as_bytes()), Some(bytes));
        }
    }
}
