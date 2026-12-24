//! The OpenSSH key formats safix reads: an unencrypted `openssh-key-v1`
//! private key holding one Ed25519 or ECDSA P-256 key, and the wire-format
//! public key blob of an `authorized_keys` line.
//!
//! `jwk_private_key` re-encodes a key `ssh-keygen` wrote, and the typed
//! generators' self-check compares the public half a tool wrote with the one
//! the private half carries. Both read only what a pinned tool wrote into the
//! staging root moments earlier. The reader is strict and total: a cipher or
//! KDF other than `none`, more than one key, mismatched check words, a key
//! type other than the two, a public blob that disagrees with the one in the
//! private section, a non-canonical padding and any truncation are `None`.
//! Everything decoded from the private section is held in buffers zeroed on
//! drop.

use zeroize::Zeroizing;

/// The magic that opens the decoded private key.
const MAGIC: &[u8] = b"openssh-key-v1\0";

/// A public key, as an `authorized_keys` line's blob states it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum PublicKey {
    /// The 32-byte Ed25519 point.
    Ed25519(Vec<u8>),
    /// The uncompressed SEC1 P-256 point, `04 || x || y`.
    P256(Vec<u8>),
    /// The exponent and modulus, unsigned, with no leading zero.
    Rsa {
        /// The public exponent.
        e: Vec<u8>,
        /// The modulus.
        n: Vec<u8>,
    },
}

/// An unencrypted private key.
#[derive(Debug)]
pub(crate) struct PrivateKey {
    /// Its public half.
    pub(crate) public: PublicKey,
    /// The Ed25519 seed or the P-256 scalar, 32 bytes, big-endian for P-256.
    pub(crate) secret: Zeroizing<Vec<u8>>,
}

/// A cursor over SSH wire-format bytes.
struct Wire<'a>(&'a [u8]);

impl<'a> Wire<'a> {
    fn u32(&mut self) -> Option<u32> {
        let (bytes, rest) = self.0.split_first_chunk::<4>()?;
        self.0 = rest;
        Some(u32::from_be_bytes(*bytes))
    }

    fn string(&mut self) -> Option<&'a [u8]> {
        let length = usize::try_from(self.u32()?).ok()?;
        let (bytes, rest) = self.0.split_at_checked(length)?;
        self.0 = rest;
        Some(bytes)
    }

    /// An `mpint`, non-negative and minimally encoded, without its sign byte.
    fn mpint(&mut self) -> Option<&'a [u8]> {
        match self.string()? {
            [] => Some(&[]),
            [first, ..] if *first & 0x80 != 0 => None,
            [0] => None,
            [0, second, ..] if *second & 0x80 == 0 => None,
            [0, rest @ ..] => Some(rest),
            bytes => Some(bytes),
        }
    }
}

/// Read the wire-format public key blob.
pub(crate) fn public_blob(blob: &[u8]) -> Option<PublicKey> {
    let mut wire = Wire(blob);
    let key = match wire.string()? {
        b"ssh-ed25519" => {
            let point = wire.string()?;
            (point.len() == 32).then(|| PublicKey::Ed25519(point.to_vec()))?
        }
        b"ecdsa-sha2-nistp256" => {
            if wire.string()? != b"nistp256" {
                return None;
            }
            let point = wire.string()?;
            (point.len() == 65 && point.first() == Some(&4))
                .then(|| PublicKey::P256(point.to_vec()))?
        }
        b"ssh-rsa" => {
            let e = wire.mpint()?.to_vec();
            let n = wire.mpint()?.to_vec();
            if e.is_empty() || n.is_empty() {
                return None;
            }
            PublicKey::Rsa { e, n }
        }
        _ => return None,
    };
    wire.0.is_empty().then_some(key)
}

/// Read the public key of an `authorized_keys` line: its second field,
/// base64-decoded, whose own type must match the first.
pub(crate) fn public_line(line: &str) -> Option<PublicKey> {
    let mut fields = line.split_ascii_whitespace();
    let kind = fields.next()?;
    let blob = crate::base64::decode(fields.next()?)?;
    let mut wire = Wire(&blob);
    if wire.string()? != kind.as_bytes() {
        return None;
    }
    public_blob(&blob)
}

/// Read an unencrypted `openssh-key-v1` private key in its PEM armour.
pub(crate) fn private_key(text: &[u8]) -> Option<PrivateKey> {
    let decoded = crate::der::pem(text, "OPENSSH PRIVATE KEY")?;
    let rest = decoded.strip_prefix(MAGIC)?;
    let mut wire = Wire(rest);
    if wire.string()? != b"none" || wire.string()? != b"none" || !wire.string()?.is_empty() {
        return None;
    }
    if wire.u32()? != 1 {
        return None;
    }
    let outer_public = public_blob(wire.string()?)?;
    let section = wire.string()?;
    if !wire.0.is_empty() {
        return None;
    }

    let mut inner = Wire(section);
    if inner.u32()? != inner.u32()? {
        return None;
    }
    let (public, secret) = match inner.string()? {
        b"ssh-ed25519" => {
            let point = inner.string()?;
            let pair = inner.string()?;
            let (seed, tail) = pair.split_at_checked(32)?;
            if point.len() != 32 || tail != point {
                return None;
            }
            (
                PublicKey::Ed25519(point.to_vec()),
                Zeroizing::new(seed.to_vec()),
            )
        }
        b"ecdsa-sha2-nistp256" => {
            if inner.string()? != b"nistp256" {
                return None;
            }
            let point = inner.string()?;
            let scalar = inner.mpint()?;
            if point.len() != 65
                || point.first() != Some(&4)
                || scalar.is_empty()
                || scalar.len() > 32
            {
                return None;
            }
            let mut padded = Zeroizing::new(vec![0_u8; 32]);
            let offset = 32_usize.checked_sub(scalar.len())?;
            padded.get_mut(offset..)?.copy_from_slice(scalar);
            (PublicKey::P256(point.to_vec()), padded)
        }
        _ => return None,
    };
    if public != outer_public {
        return None;
    }
    inner.string()?;
    let padding = inner.0;
    if padding.len() >= 8
        || padding
            .iter()
            .zip(1_u8..)
            .any(|(byte, expected)| *byte != expected)
    {
        return None;
    }
    Some(PrivateKey { public, secret })
}

/// Whether a private key file holds an RSA key, read from what is in the
/// clear: the PKCS#1 armour, or the public blob an `openssh-key-v1` file
/// carries outside its private section, encrypted or not.
pub(crate) fn is_rsa_private_key(text: &[u8]) -> bool {
    if text
        .windows(b"-----BEGIN RSA PRIVATE KEY-----".len())
        .any(|window| window == b"-----BEGIN RSA PRIVATE KEY-----")
    {
        return true;
    }
    let Some(decoded) = crate::der::pem(text, "OPENSSH PRIVATE KEY") else {
        return false;
    };
    let Some(rest) = decoded.strip_prefix(MAGIC) else {
        return false;
    };
    let mut wire = Wire(rest);
    let outer = (|| {
        wire.string()?;
        wire.string()?;
        wire.string()?;
        (wire.u32()? == 1).then_some(())?;
        public_blob(wire.string()?)
    })();
    matches!(outer, Some(PublicKey::Rsa { .. }))
}

#[cfg(test)]
mod tests {
    use super::{PublicKey, is_rsa_private_key, private_key, public_line};
    use crate::key_fixtures::{
        ED25519, ED25519_PUB, ENCRYPTED_ED25519, P256, P256_PUB, RSA_OPENSSH, RSA_PKCS1, RSA_PUB,
    };

    #[test]
    fn rsa_private_keys_are_told_from_the_others_by_what_is_in_the_clear() {
        assert!(is_rsa_private_key(RSA_PKCS1.as_bytes()));
        assert!(is_rsa_private_key(RSA_OPENSSH.as_bytes()));
        for other in [ED25519, ENCRYPTED_ED25519, P256] {
            assert!(!is_rsa_private_key(other.as_bytes()));
        }
    }

    #[test]
    fn an_ed25519_key_reads_and_matches_its_public_line() {
        let key = private_key(ED25519.as_bytes()).unwrap();
        assert_eq!(key.secret.len(), 32);
        assert_eq!(Some(key.public), public_line(ED25519_PUB));
    }

    #[test]
    fn a_p256_key_reads_and_matches_its_public_line() {
        let key = private_key(P256.as_bytes()).unwrap();
        assert_eq!(key.secret.len(), 32);
        assert!(matches!(&key.public, PublicKey::P256(point) if point.len() == 65));
        assert_eq!(Some(key.public), public_line(P256_PUB));
    }

    #[test]
    fn an_rsa_public_line_reads() {
        let key = public_line(RSA_PUB).unwrap();
        assert!(matches!(&key, PublicKey::Rsa { e, n } if e == &[1, 0, 1] && n.len() == 256));
    }

    #[test]
    fn an_encrypted_key_is_refused() {
        assert!(private_key(ENCRYPTED_ED25519.as_bytes()).is_none());
    }

    #[test]
    fn a_truncated_or_altered_key_is_refused() {
        let decoded = crate::der::pem(ED25519.as_bytes(), "OPENSSH PRIVATE KEY").unwrap();
        let armour = |bytes: &[u8]| {
            format!(
                "-----BEGIN OPENSSH PRIVATE KEY-----\n{}\n-----END OPENSSH PRIVATE KEY-----\n",
                crate::base64::encode(bytes)
            )
        };
        assert!(private_key(armour(&decoded).as_bytes()).is_some());
        for cut in [10, decoded.len() / 2, decoded.len().saturating_sub(1)] {
            assert!(
                private_key(armour(decoded.get(..cut).unwrap()).as_bytes()).is_none(),
                "{cut}"
            );
        }
        let mut two_keys = decoded.to_vec();
        if let Some(count) = two_keys.get_mut(15 + 4 + 4 + 4 + 4 + 4 + 3) {
            *count = 2;
        }
        assert!(private_key(armour(&two_keys).as_bytes()).is_none());
    }

    #[test]
    fn a_line_whose_type_disagrees_with_its_blob_is_refused() {
        let blob = ED25519_PUB.split_ascii_whitespace().nth(1).unwrap();
        assert!(public_line(&format!("ssh-rsa {blob}")).is_none());
    }
}
