//! [`crate::age_header::stanzas`]: the binary header reader and its armor.

use crate::age_header::{Stanza, stanzas};
use crate::base64::encode;

/// The age v1 armor around these bytes, in sixty-four-column lines, with the
/// line ending given.
///
/// Written from the age v1 format's description of the armor, not from the
/// reader.
#[must_use]
pub fn armored(bytes: &[u8], newline: &str) -> Vec<u8> {
    let body = encode(bytes);
    let mut out = format!("-----BEGIN AGE ENCRYPTED FILE-----{newline}");
    let mut rest = body.as_str();
    while !rest.is_empty() {
        let (line, after) = rest.split_at(rest.len().min(64));
        out.push_str(line);
        out.push_str(newline);
        rest = after;
    }
    out.push_str("-----END AGE ENCRYPTED FILE-----");
    out.push_str(newline);
    out.into_bytes()
}

/// A result compared by its rendering, since a refusal has no equality.
fn rendered(result: crate::Result<Vec<Stanza>>) -> Result<Vec<Stanza>, String> {
    result.map_err(|error| error.to_string())
}

/// Run the oracle on one input.
///
/// Every stanza read names a type that is non-empty, holds no space and is not
/// grease; every refusal is the age header refusal; the armored form of the
/// bytes, with either line ending, reads exactly as the bytes do; and bytes
/// appended to an input that read reach nothing past its MAC line.
///
/// # Panics
///
/// When the reader gives a wrong answer.
pub fn oracle(input: &[u8]) {
    let direct = stanzas(input);
    match &direct {
        Ok(found) => {
            for stanza in found {
                assert!(!stanza.kind.is_empty() && !stanza.kind.contains(' '));
                assert!(!stanza.kind.ends_with("-grease"));
            }
        }
        Err(error) => assert!(
            matches!(error, crate::Error::AgeHeaderUnreadable { .. }),
            "an age header refusal of another kind"
        ),
    }
    let direct = rendered(direct);

    if !input
        .trim_ascii_start()
        .starts_with(b"-----BEGIN AGE ENCRYPTED FILE-----")
    {
        for newline in ["\n", "\r\n"] {
            assert_eq!(
                rendered(stanzas(&armored(input, newline))),
                direct,
                "the armored form reads differently"
            );
        }
    }

    let (head, tail) = input.split_at(input.len().checked_div(2).unwrap_or_default());
    if let Ok(found) = rendered(stanzas(head)) {
        let mut whole = head.to_vec();
        whole.extend_from_slice(tail);
        if !whole
            .trim_ascii_start()
            .starts_with(b"-----BEGIN AGE ENCRYPTED FILE-----")
        {
            assert_eq!(
                rendered(stanzas(&whole)),
                Ok(found),
                "bytes past the MAC were read"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{armored, oracle};
    use crate::age_header::{Stanza, stanzas};
    use crate::fuzzing::{bytes, config};

    /// A stanza type: the ones age writes, a plugin's, and grease.
    const KIND: &str =
        "(X25519|ssh-ed25519|ssh-rsa|scrypt|age-plugin-[a-z]{1,6}|[a-z]{1,6}-grease)";

    /// A header written from the age v1 format: the intro line, each stanza as
    /// `-> <type> <arguments>` with one body line, the MAC line, then payload.
    fn header(stanzas: &[(String, Vec<String>)], payload: &[u8]) -> Vec<u8> {
        let mut out = b"age-encryption.org/v1\n".to_vec();
        for (kind, arguments) in stanzas {
            out.extend_from_slice(b"-> ");
            out.extend_from_slice(kind.as_bytes());
            for argument in arguments {
                out.push(b' ');
                out.extend_from_slice(argument.as_bytes());
            }
            out.extend_from_slice(b"\nAAAA\n");
        }
        out.extend_from_slice(b"--- bWFj\n");
        out.extend_from_slice(payload);
        out
    }

    fn stanza() -> impl Strategy<Value = (String, Vec<String>)> {
        (KIND, proptest::collection::vec("[A-Za-z0-9+/]{1,8}", 0..3))
    }

    proptest! {
        #![proptest_config(config("age_header"))]

        #[test]
        fn any_bytes_hold(input in bytes()) {
            oracle(&input);
        }

        #[test]
        fn a_written_header_reads_back_without_grease(
            written in proptest::collection::vec(stanza(), 0..5),
            payload in bytes(),
        ) {
            let bytes = header(&written, &payload);
            let expected: Vec<Stanza> = written
                .iter()
                .filter(|(kind, _)| !kind.ends_with("-grease"))
                .map(|(kind, arguments)| Stanza {
                    kind: kind.clone(),
                    first_argument: arguments.first().cloned(),
                })
                .collect();
            prop_assert_eq!(stanzas(&bytes).ok(), Some(expected.clone()));
            prop_assert_eq!(stanzas(&armored(&bytes, "\r\n")).ok(), Some(expected));
            oracle(&bytes);
        }
    }
}
