//! PEM armour and the DER structures safix reads: a PKCS#1 RSA private key,
//! PKCS#3 Diffie-Hellman parameters, and the algorithm a public key names.
//!
//! `jwk_private_key` with `algorithm = "rsa"` takes its key from `ssh-keygen
//! -m PEM`, which writes PKCS#1, because PKCS#1 carries the CRT parameters a
//! private RSA JWK must state once it states the primes. Reading nine integers
//! out of a sequence is this module's whole job; it is strict DER — definite,
//! minimally encoded lengths and minimally encoded non-negative integers — and
//! total, so any other input is `None` rather than a panic.
//!
//! The bytes it reads were written by a pinned tool into the staging root
//! moments earlier, and everything decoded is held in buffers that are zeroed
//! on drop.

use zeroize::Zeroizing;

/// The body of the first PEM block with this label, base64-decoded.
///
/// Lines between the armour lines are joined with surrounding whitespace
/// removed; a block with headers, a missing end line or a body that is not
/// strict base64 is `None`.
pub(crate) fn pem(text: &[u8], label: &str) -> Option<Zeroizing<Vec<u8>>> {
    let text = std::str::from_utf8(text).ok()?;
    let begin = format!("-----BEGIN {label}-----");
    let end = format!("-----END {label}-----");
    let mut lines = text
        .lines()
        .map(str::trim)
        .skip_while(|line| *line != begin);
    lines.next()?;
    let mut body = Zeroizing::new(String::with_capacity(text.len()));
    for line in lines {
        if line == end {
            return crate::base64::decode(&body).map(Zeroizing::new);
        }
        if line.contains(':') {
            return None;
        }
        body.push_str(line);
    }
    None
}

/// A PKCS#1 RSA private key, every integer as unsigned big-endian bytes with
/// no leading zero.
#[derive(Debug)]
pub(crate) struct RsaPrivateKey {
    /// The modulus.
    pub(crate) n: Vec<u8>,
    /// The public exponent.
    pub(crate) e: Vec<u8>,
    /// The private exponent.
    pub(crate) d: Zeroizing<Vec<u8>>,
    /// The first prime.
    pub(crate) p: Zeroizing<Vec<u8>>,
    /// The second prime.
    pub(crate) q: Zeroizing<Vec<u8>>,
    /// `d mod (p - 1)`.
    pub(crate) dp: Zeroizing<Vec<u8>>,
    /// `d mod (q - 1)`.
    pub(crate) dq: Zeroizing<Vec<u8>>,
    /// `q⁻¹ mod p`.
    pub(crate) qi: Zeroizing<Vec<u8>>,
}

/// A cursor over DER bytes.
pub(crate) struct Der<'a>(pub(crate) &'a [u8]);

impl<'a> Der<'a> {
    /// One element with this tag, its content. The cursor stays where it is
    /// when the next element has another.
    pub(crate) fn element(&mut self, tag: u8) -> Option<&'a [u8]> {
        if self.0.first() != Some(&tag) {
            return None;
        }
        self.any().map(|(_, content)| content)
    }

    /// One element of any single-byte tag, its tag and its content.
    pub(crate) fn any(&mut self) -> Option<(u8, &'a [u8])> {
        let (&found, rest) = self.0.split_first()?;
        if found & 0x1f == 0x1f {
            return None;
        }
        let (&first, mut rest) = rest.split_first()?;
        let length = if first < 0x80 {
            usize::from(first)
        } else {
            let count = usize::from(first & 0x7f);
            if count == 0 || count > 4 {
                return None;
            }
            let (bytes, after) = rest.split_at_checked(count)?;
            rest = after;
            if bytes.first() == Some(&0) {
                return None;
            }
            let length = bytes.iter().try_fold(0_usize, |acc, byte| {
                acc.checked_mul(256)?.checked_add(usize::from(*byte))
            })?;
            if length < 0x80 {
                return None;
            }
            length
        };
        let (content, after) = rest.split_at_checked(length)?;
        self.0 = after;
        Some((found, content))
    }

    /// One non-negative INTEGER, minimally encoded, without its sign byte.
    fn unsigned(&mut self) -> Option<&'a [u8]> {
        let content = self.element(0x02)?;
        match content {
            [] => None,
            [first, ..] if *first & 0x80 != 0 => None,
            [0, second, ..] if *second & 0x80 == 0 => None,
            [0] => Some(&[]),
            [0, rest @ ..] => Some(rest),
            _ => Some(content),
        }
    }
}

/// The content of the algorithm identifier's OID in a `SubjectPublicKeyInfo`.
pub(crate) fn public_key_algorithm(der: &[u8]) -> Option<&[u8]> {
    let mut outer = Der(der);
    let mut info = Der(outer.element(0x30)?);
    if !outer.0.is_empty() {
        return None;
    }
    Der(info.element(0x30)?).element(0x06)
}

/// Read a PKCS#1 `RSAPrivateKey` from DER.
pub(crate) fn rsa_private_key(der: &[u8]) -> Option<RsaPrivateKey> {
    let mut outer = Der(der);
    let sequence = outer.element(0x30)?;
    if !outer.0.is_empty() {
        return None;
    }
    let mut inner = Der(sequence);
    if !inner.unsigned()?.is_empty() {
        return None;
    }
    let mut next = || inner.unsigned().map(<[u8]>::to_vec);
    let key = RsaPrivateKey {
        n: next()?,
        e: next()?,
        d: Zeroizing::new(next()?),
        p: Zeroizing::new(next()?),
        q: Zeroizing::new(next()?),
        dp: Zeroizing::new(next()?),
        dq: Zeroizing::new(next()?),
        qi: Zeroizing::new(next()?),
    };
    if !inner.0.is_empty() || key.n.is_empty() || key.e.is_empty() {
        return None;
    }
    Some(key)
}

/// PKCS#3 `DHParameter`: the prime and the generator, as unsigned big-endian
/// bytes with no leading zero.
#[derive(Debug)]
pub(crate) struct DhParameters {
    /// The prime modulus.
    pub(crate) p: Vec<u8>,
    /// The generator.
    pub(crate) g: Vec<u8>,
}

impl DhParameters {
    /// The bit length of the prime.
    pub(crate) fn prime_bits(&self) -> usize {
        self.p.first().map_or(0, |first| {
            self.p
                .len()
                .saturating_sub(1)
                .saturating_mul(8)
                .saturating_add(8_usize.saturating_sub(first.leading_zeros() as usize))
        })
    }
}

/// Read a PKCS#3 `DHParameter` from DER: a sequence of the prime, the
/// generator, and an optional private value length.
pub(crate) fn dh_parameters(der: &[u8]) -> Option<DhParameters> {
    let mut outer = Der(der);
    let sequence = outer.element(0x30)?;
    if !outer.0.is_empty() {
        return None;
    }
    let mut inner = Der(sequence);
    let p = inner.unsigned()?.to_vec();
    let g = inner.unsigned()?.to_vec();
    if !inner.0.is_empty() {
        inner.unsigned()?;
    }
    if !inner.0.is_empty() || p.is_empty() || g.is_empty() {
        return None;
    }
    Some(DhParameters { p, g })
}

#[cfg(test)]
mod tests {
    use super::{dh_parameters, pem, rsa_private_key};
    use crate::key_fixtures::RSA_PKCS1 as RSA;

    #[test]
    fn a_key_ssh_keygen_wrote_reads() {
        let der = pem(RSA.as_bytes(), "RSA PRIVATE KEY").unwrap();
        let key = rsa_private_key(&der).unwrap();
        assert_eq!(key.n.len(), 256);
        assert_eq!(key.e, [1, 0, 1]);
        assert_eq!(key.p.len(), 128);
        assert_eq!(key.q.len(), 128);
        assert!(key.n.first().is_some_and(|byte| *byte != 0));
    }

    #[test]
    fn a_truncated_key_is_refused() {
        let der = pem(RSA.as_bytes(), "RSA PRIVATE KEY").unwrap();
        for cut in [0, 1, 4, der.len() / 2, der.len().saturating_sub(1)] {
            assert!(rsa_private_key(der.get(..cut).unwrap()).is_none(), "{cut}");
        }
    }

    #[test]
    fn trailing_bytes_are_refused() {
        let mut der = pem(RSA.as_bytes(), "RSA PRIVATE KEY").unwrap().to_vec();
        der.push(0);
        assert!(rsa_private_key(&der).is_none());
    }

    #[test]
    fn a_non_minimal_length_is_refused() {
        assert!(rsa_private_key(&[0x30, 0x81, 0x03, 0x02, 0x01, 0x00]).is_none());
        assert!(rsa_private_key(&[0x30, 0x82, 0x00, 0x03, 0x02, 0x01, 0x00]).is_none());
    }

    #[test]
    fn a_non_minimal_or_negative_integer_is_refused() {
        let key = |modulus: &[u8]| {
            let mut fields = vec![0x02, 0x01, 0x00];
            fields.extend_from_slice(modulus);
            for _ in 0..7 {
                fields.extend_from_slice(&[0x02, 0x01, 0x05]);
            }
            let mut der = vec![0x30, u8::try_from(fields.len()).unwrap()];
            der.extend_from_slice(&fields);
            der
        };
        assert!(rsa_private_key(&key(&[0x02, 0x01, 0x05])).is_some());
        assert!(rsa_private_key(&key(&[0x02, 0x02, 0x00, 0x85])).is_some());
        assert!(rsa_private_key(&key(&[0x02, 0x02, 0x00, 0x05])).is_none());
        assert!(rsa_private_key(&key(&[0x02, 0x01, 0x85])).is_none());
    }

    #[test]
    fn pem_refuses_headers_and_a_missing_end() {
        assert!(
            pem(
                b"-----BEGIN X-----\nProc-Type: 4\nAAAA\n-----END X-----\n",
                "X"
            )
            .is_none()
        );
        assert!(pem(b"-----BEGIN X-----\nAAAA\n", "X").is_none());
        assert_eq!(
            pem(b"junk\n-----BEGIN X-----\nAA\nAA\n-----END X-----\n", "X")
                .unwrap()
                .as_slice(),
            [0, 0, 0]
        );
    }

    /// RFC 7919's ffdhe2048 group as `openssl genpkey -genparam` writes it.
    const FFDHE2048: &str = "-----BEGIN DH PARAMETERS-----
MIIBCAKCAQEA//////////+t+FRYortKmq/cViAnPTzx2LnFg84tNpWp4TZBFGQz
+8yTnc4kmz75fS/jY2MMddj2gbICrsRhetPfHtXV/WVhJDP1H18GbtCFY2VVPe0a
87VXE15/V8k1mE8McODmi3fipona8+/och3xWKE2rec1MKzKT0g6eXq8CrGCsyT7
YdEIqUuyyOP7uWrat2DX9GgdT0Kj3jlN9K5W7edjcrsZCwenyO4KbXCeAvzhzffi
7MA0BM0oNC9hkXL+nOmFg/+OTxIy7vKBg8P+OxtMb61zO7X8vC7CIAXFjvGDfRaD
ssbzSibBsu/6iGtCOGEoXJf//////////wIBAg==
-----END DH PARAMETERS-----
";

    #[test]
    fn dh_parameters_read_the_prime_and_generator() {
        let der = pem(FFDHE2048.as_bytes(), "DH PARAMETERS").unwrap();
        let parameters = dh_parameters(&der).unwrap();
        assert_eq!(parameters.prime_bits(), 2048);
        assert_eq!(parameters.g, [2]);
        assert_eq!(parameters.p.last(), Some(&0xff));
    }

    #[test]
    fn dh_parameters_refuse_truncation_and_trailing_bytes() {
        let der = pem(FFDHE2048.as_bytes(), "DH PARAMETERS").unwrap();
        for cut in [0, 1, 4, der.len() / 2, der.len().saturating_sub(1)] {
            assert!(dh_parameters(der.get(..cut).unwrap()).is_none(), "{cut}");
        }
        let mut longer = der.to_vec();
        longer.push(0);
        assert!(dh_parameters(&longer).is_none());
    }

    #[test]
    fn a_private_value_length_is_accepted_and_nothing_after_it() {
        let with = |extra: &[u8]| {
            let mut fields = vec![0x02, 0x01, 0x17, 0x02, 0x01, 0x02];
            fields.extend_from_slice(extra);
            let mut der = vec![0x30, u8::try_from(fields.len()).unwrap()];
            der.extend_from_slice(&fields);
            der
        };
        assert_eq!(dh_parameters(&with(&[])).unwrap().prime_bits(), 5);
        assert!(dh_parameters(&with(&[0x02, 0x01, 0x40])).is_some());
        assert!(dh_parameters(&with(&[0x02, 0x01, 0x40, 0x02, 0x01, 0x01])).is_none());
        assert!(dh_parameters(&with(&[0x04, 0x01, 0x40])).is_none());
    }
}
