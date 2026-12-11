//! [`crate::openssh_key`]: the public key blob, the `authorized_keys` line, and
//! the unencrypted `openssh-key-v1` private key.

use crate::openssh_key::{PublicKey, private_key, public_blob, public_line};

/// One SSH wire-format string, appended.
fn string(out: &mut Vec<u8>, bytes: &[u8]) {
    let length = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    out.extend_from_slice(&length.to_be_bytes());
    out.extend_from_slice(bytes);
}

/// One `mpint` of an unsigned magnitude with no leading zero, appended.
fn mpint(out: &mut Vec<u8>, magnitude: &[u8]) {
    if magnitude.first().is_some_and(|first| first & 0x80 != 0) {
        let mut signed = Vec::with_capacity(magnitude.len().saturating_add(1));
        signed.push(0);
        signed.extend_from_slice(magnitude);
        string(out, &signed);
    } else {
        string(out, magnitude);
    }
}

/// The one wire-format blob that states `key`.
fn blob(key: &PublicKey) -> Vec<u8> {
    let mut out = Vec::new();
    match key {
        PublicKey::Ed25519(point) => {
            string(&mut out, b"ssh-ed25519");
            string(&mut out, point);
        }
        PublicKey::P256(point) => {
            string(&mut out, b"ecdsa-sha2-nistp256");
            string(&mut out, b"nistp256");
            string(&mut out, point);
        }
        PublicKey::Rsa { e, n } => {
            string(&mut out, b"ssh-rsa");
            mpint(&mut out, e);
            mpint(&mut out, n);
        }
    }
    out
}

/// The shape every accepted key has.
fn well_formed(key: &PublicKey) -> bool {
    match key {
        PublicKey::Ed25519(point) => point.len() == 32,
        PublicKey::P256(point) => point.len() == 65 && point.first() == Some(&4),
        PublicKey::Rsa { e, n } => [e, n]
            .iter()
            .all(|magnitude| magnitude.first().is_some_and(|first| *first != 0)),
    }
}

/// Run the oracle on one input.
///
/// As a blob: a key the reader accepts is well formed, and re-encoding it
/// gives back exactly the input, which is what makes the reader strict — there
/// is one blob per key. As a line: a key is accepted only when its second
/// field is a blob the blob reader accepts as the same key. As a private key:
/// an accepted one has a 32-byte secret and a well-formed public half.
///
/// # Panics
///
/// When any of those fails.
pub fn oracle(input: &[u8]) {
    if let Some(key) = public_blob(input) {
        assert!(well_formed(&key), "an accepted blob states a malformed key");
        assert_eq!(
            blob(&key),
            input,
            "an accepted blob is not the one encoding of its key"
        );
    }

    if let Some(private) = private_key(input) {
        assert_eq!(
            private.secret.len(),
            32,
            "an accepted private key's secret is not 32 bytes"
        );
        assert!(
            well_formed(&private.public) && !matches!(private.public, PublicKey::Rsa { .. }),
            "an accepted private key's public half is malformed"
        );
    }

    let Ok(text) = std::str::from_utf8(input) else {
        return;
    };
    if let Some(key) = public_line(text) {
        let decoded = text
            .split_ascii_whitespace()
            .nth(1)
            .and_then(crate::base64::decode);
        assert_eq!(
            decoded.as_deref().and_then(public_blob),
            Some(key),
            "an accepted line's key is not its blob's"
        );
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{blob, oracle};
    use crate::base64::encode;
    use crate::fuzzing::{bytes, config};
    use crate::key_fixtures::{ED25519, ED25519_PUB, P256, P256_PUB, RSA_PUB};
    use crate::openssh_key::public_line;

    proptest! {
        #![proptest_config(config("openssh_key"))]

        #[test]
        fn any_input_holds(input in bytes()) {
            oracle(&input);
        }

        /// A real blob with one byte changed: the place a reader that skips a
        /// length check or accepts trailing bytes goes wrong.
        #[test]
        fn a_perturbed_blob_holds(index in 0_usize..512, byte in any::<u8>(), which in 0_usize..3) {
            let line = [ED25519_PUB, P256_PUB, RSA_PUB].get(which).copied().unwrap_or(ED25519_PUB);
            let key = public_line(line).unwrap();
            let mut perturbed = blob(&key);
            let at = index.checked_rem(perturbed.len()).unwrap_or(0);
            if let Some(slot) = perturbed.get_mut(at) {
                *slot = byte;
            }
            oracle(&perturbed);
            oracle(format!("ssh-ed25519 {}", encode(&perturbed)).as_bytes());
        }

        /// A real private key with one armoured character changed.
        #[test]
        fn a_perturbed_private_key_holds(index in 0_usize..1024, byte in any::<u8>(), p256 in any::<bool>()) {
            let mut text = if p256 { P256 } else { ED25519 }.as_bytes().to_vec();
            let at = index.checked_rem(text.len()).unwrap_or(0);
            if let Some(slot) = text.get_mut(at) {
                *slot = byte;
            }
            oracle(&text);
        }
    }

    #[test]
    fn the_fixtures_hold() {
        for input in [ED25519, P256, ED25519_PUB, P256_PUB, RSA_PUB] {
            oracle(input.as_bytes());
        }
        let key = public_line(ED25519_PUB).unwrap();
        oracle(&blob(&key));
    }
}
