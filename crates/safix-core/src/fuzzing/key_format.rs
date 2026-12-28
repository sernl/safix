//! [`crate::key_format`]: the PEM blocks of a stored certificate or key, and
//! the outer structure of its DER.

use super::{CANARY, assert_clean, exposed, holds_canary, required};
use crate::Secret;
use crate::key_format::{KeyEncoding, KeyType, convert};

/// The conversion of a value held to `kind`, or nothing where it is refused.
fn converted(kind: KeyType, encoding: KeyEncoding, value: &[u8]) -> Option<Vec<u8>> {
    let value = required(Secret::read_from(&mut &*value), "reading from memory")?;
    match convert("entry", kind, encoding, &value) {
        Ok(converted) => {
            let spelled = required(converted.spellings(), "spelling a conversion")?;
            assert!(!spelled.is_empty(), "a conversion has no other spelling");
            Some(exposed(&required(
                converted.value(),
                "writing a conversion",
            )?))
        }
        Err(refusal) => {
            assert_clean(&refusal);
            None
        }
    }
}

/// How many times `needle` occurs in `bytes`.
fn occurrences(bytes: &[u8], needle: &[u8]) -> usize {
    bytes
        .windows(needle.len())
        .filter(|window| *window == needle)
        .count()
}

/// Run the oracle on one input.
///
/// Conversion is total. What it delivers converts again to itself, in either
/// encoding; a chain is its leaf followed by its issuers; a certificate
/// delivery holds no private key; and no refusal carries the value.
///
/// # Panics
///
/// When any of these fails.
pub fn oracle(input: &[u8]) {
    use KeyEncoding::{Der, Pem};

    for kind in [KeyType::Certificate, KeyType::Pkcs8PrivateKey] {
        let pem = converted(kind, Pem, input);
        let der = converted(kind, Der, input);
        assert_eq!(pem.is_some(), der.is_some(), "the encodings disagree");
        if let (Some(pem), Some(der)) = (pem, der) {
            assert_eq!(
                converted(kind, Der, &pem).as_deref(),
                Some(der.as_slice()),
                "PEM does not convert back to the DER"
            );
            assert_eq!(
                converted(kind, Pem, &der).as_deref(),
                Some(pem.as_slice()),
                "DER does not convert back to the PEM"
            );
        }
    }

    let chain = converted(KeyType::CertificateChain, Pem, input);
    let leaf = converted(KeyType::Certificate, Pem, input);
    let issuers = converted(KeyType::IssuerChain, Pem, input);
    assert_eq!(chain.is_some(), leaf.is_some(), "a chain without its leaf");
    if let (Some(chain), Some(leaf)) = (&chain, leaf) {
        let mut whole = leaf;
        whole.extend(issuers.unwrap_or_default());
        assert_eq!(&whole, chain, "a chain is not its leaf and its issuers");
        assert_eq!(
            occurrences(chain, b"PRIVATE KEY"),
            0,
            "a chain names a private key"
        );
        assert!(
            occurrences(chain, b"-----BEGIN CERTIFICATE-----")
                == occurrences(chain, b"-----END CERTIFICATE-----"),
            "a chain's boundaries do not pair"
        );
    }

    // The same bytes with the canary planted where a refusal could pick it
    // up: outside every block, as a label, and as a body.
    for planted in [
        [CANARY.as_bytes(), b"\n", input].concat(),
        [
            b"-----BEGIN ",
            CANARY.as_bytes(),
            b"-----\n",
            input,
            b"\n-----END ",
            CANARY.as_bytes(),
            b"-----\n",
        ]
        .concat(),
        [
            b"-----BEGIN CERTIFICATE-----\n",
            CANARY.as_bytes(),
            b"\n-----END CERTIFICATE-----\n",
            input,
        ]
        .concat(),
    ] {
        for kind in KeyType::ALL {
            if let Some(delivered) = converted(kind, Pem, &planted) {
                assert!(
                    !holds_canary(&delivered),
                    "text outside every block was delivered"
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::oracle;
    use crate::fuzzing::{bytes, config};
    use crate::key_fixtures::{CERTIFICATE_INTERMEDIATE, CERTIFICATE_LEAF, KEY_PKCS8};

    proptest! {
        #![proptest_config(config("key_format"))]

        #[test]
        fn any_input_holds(input in bytes()) {
            oracle(&input);
        }

        /// A real bundle with one byte changed, or cut short: where a
        /// boundary, a label or a length read loosely shows.
        #[test]
        fn a_perturbed_bundle_holds(index in 0_usize..4096, byte in any::<u8>(), cut in any::<bool>()) {
            let mut bundle = [CERTIFICATE_LEAF, KEY_PKCS8, CERTIFICATE_INTERMEDIATE]
                .concat()
                .into_bytes();
            let at = index.checked_rem(bundle.len()).unwrap_or(0);
            if cut {
                bundle.truncate(at);
            } else if let Some(slot) = bundle.get_mut(at) {
                *slot = byte;
            }
            oracle(&bundle);
        }
    }
}
