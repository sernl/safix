//! [`crate::der`]: PEM armour and the PKCS#1 RSA private key.

use crate::der::{pem, rsa_private_key};

/// One DER length, appended, in its minimal form.
fn length(out: &mut Vec<u8>, value: usize) {
    if let Ok(short) = u8::try_from(value)
        && short < 0x80
    {
        out.push(short);
        return;
    }
    let bytes = value.to_be_bytes();
    let significant: Vec<u8> = bytes
        .iter()
        .copied()
        .skip_while(|byte| *byte == 0)
        .collect();
    out.push(0x80 | u8::try_from(significant.len()).unwrap_or(0));
    out.extend_from_slice(&significant);
}

/// One INTEGER of an unsigned magnitude with no leading zero, appended.
fn integer(out: &mut Vec<u8>, magnitude: &[u8]) {
    let mut content = Vec::with_capacity(magnitude.len().saturating_add(1));
    if magnitude.first().is_none_or(|first| first & 0x80 != 0) {
        content.push(0);
    }
    content.extend_from_slice(magnitude);
    out.push(0x02);
    length(out, content.len());
    out.extend_from_slice(&content);
}

/// Run the oracle on one input.
///
/// As DER: a key the reader accepts re-encodes, field by field, to exactly the
/// input, which is what strict DER promises — one encoding per key — and its
/// modulus and exponent are non-empty magnitudes with no leading zero. As PEM:
/// an accepted body, armoured again in 64-column lines, reads back to itself.
///
/// # Panics
///
/// When either fails.
pub fn oracle(input: &[u8]) {
    if let Some(key) = rsa_private_key(input) {
        assert!(
            [&key.n, &key.e]
                .iter()
                .all(|magnitude| magnitude.first().is_some_and(|first| *first != 0)),
            "an accepted key's modulus or exponent is not a minimal magnitude"
        );
        let mut body = Vec::new();
        integer(&mut body, &[]);
        for field in [
            key.n.as_slice(),
            &key.e,
            &key.d,
            &key.p,
            &key.q,
            &key.dp,
            &key.dq,
            &key.qi,
        ] {
            integer(&mut body, field);
        }
        let mut encoded = vec![0x30];
        length(&mut encoded, body.len());
        encoded.extend_from_slice(&body);
        assert_eq!(
            encoded, input,
            "an accepted key is not the one encoding of its fields"
        );
    }

    if let Some(body) = pem(input, "RSA PRIVATE KEY") {
        let encoded = crate::base64::encode(&body);
        let mut armoured = String::from("-----BEGIN RSA PRIVATE KEY-----\n");
        for line in encoded.as_bytes().chunks(64) {
            armoured.push_str(std::str::from_utf8(line).unwrap_or_default());
            armoured.push('\n');
        }
        armoured.push_str("-----END RSA PRIVATE KEY-----\n");
        assert_eq!(
            pem(armoured.as_bytes(), "RSA PRIVATE KEY")
                .as_deref()
                .map(Vec::as_slice),
            Some(body.as_slice()),
            "an accepted PEM body does not survive re-armouring"
        );
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::oracle;
    use crate::der::pem;
    use crate::fuzzing::{bytes, config};
    use crate::key_fixtures::RSA_PKCS1;

    fn der() -> Vec<u8> {
        pem(RSA_PKCS1.as_bytes(), "RSA PRIVATE KEY")
            .unwrap()
            .to_vec()
    }

    proptest! {
        #![proptest_config(config("der"))]

        #[test]
        fn any_input_holds(input in bytes()) {
            oracle(&input);
        }

        /// The real key with one byte changed, or cut short: where a length
        /// or a sign byte read loosely shows.
        #[test]
        fn a_perturbed_key_holds(index in 0_usize..2048, byte in any::<u8>(), cut in any::<bool>()) {
            let mut key = der();
            let at = index.checked_rem(key.len()).unwrap_or(0);
            if cut {
                key.truncate(at);
            } else if let Some(slot) = key.get_mut(at) {
                *slot = byte;
            }
            oracle(&key);
        }
    }

    #[test]
    fn the_fixture_holds() {
        oracle(&der());
        oracle(RSA_PKCS1.as_bytes());
    }
}
