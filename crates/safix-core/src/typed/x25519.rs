//! `wireguard_private_key` and `age_identity`: X25519 keys whose random bytes
//! are drawn here and whose one cryptographic step — the scalar multiplication
//! that gives the public half — is `age-keygen -y`'s.
//!
//! A `WireGuard` key and a native age identity are the same object in two
//! spellings: thirty-two random bytes used as a `Curve25519` scalar. So the
//! `WireGuard` public key is obtained by spelling the private key as an age
//! identity, asking `age-keygen -y` for its recipient, and spelling the
//! recipient's thirty-two bytes in base64. Both tools clamp the scalar before
//! they multiply, so the clamping applied here for `WireGuard`'s sake changes
//! neither public half.
//!
//! A hybrid post-quantum identity is the one case minted by the tool outright,
//! with `age-keygen -pq`, because its ML-KEM half is not thirty-two random
//! bytes.

use zeroize::Zeroizing;

use super::Minted;
use super::tools::Tool;
use crate::error::{Error, Result};
use crate::random::Source;

/// The human-readable part of a native age identity.
const IDENTITY: &str = "age-secret-key-";

/// The human-readable part of a native age recipient.
const RECIPIENT: &str = "age";

/// The line a hybrid identity begins with.
const HYBRID_IDENTITY: &[u8] = b"AGE-SECRET-KEY-PQ-1";

/// The prefix of a hybrid recipient.
const HYBRID_RECIPIENT: &[u8] = b"age1pq1";

fn mismatch(generator: &str, role: &str) -> Error {
    Error::TypedGeneratorMismatch {
        generator: generator.to_owned(),
        role: role.to_owned(),
    }
}

/// The age identity line of a scalar, upper case as `age-keygen` writes it.
fn identity_of(scalar: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
    let encoded = Zeroizing::new(crate::bech32::encode(IDENTITY, scalar)?);
    Some(Zeroizing::new(encoded.to_ascii_uppercase().into_bytes()))
}

/// The recipient `age-keygen -y` derives from an identity line, without the
/// trailing newline.
fn recipient_of(tool: &Tool, generator: &str, identity: &[u8]) -> Result<Vec<u8>> {
    let mut input = Zeroizing::new(Vec::with_capacity(identity.len().saturating_add(1)));
    input.extend_from_slice(identity);
    input.push(b'\n');
    let output = tool.run(generator, ["-y"], Some(&input), None)?;
    let line = output
        .split(|byte| *byte == b'\n')
        .find(|line| !line.is_empty())
        .ok_or_else(|| mismatch(generator, "recipient"))?;
    Ok(line.to_vec())
}

/// Thirty-two random bytes.
fn scalar(source: &mut dyn Source) -> Result<Zeroizing<[u8; 32]>> {
    let mut drawn = Zeroizing::new([0_u8; 32]);
    source.fill(&mut drawn[..])?;
    Ok(drawn)
}

/// The scalar's identity, checked to decode back to the scalar.
fn checked_identity(generator: &str, scalar: &[u8; 32]) -> Result<Zeroizing<Vec<u8>>> {
    let identity = identity_of(scalar).ok_or_else(|| mismatch(generator, "primary"))?;
    let round_trip = std::str::from_utf8(&identity)
        .ok()
        .and_then(crate::bech32::decode)
        .map(|(hrp, bytes)| (hrp, Zeroizing::new(bytes)));
    match round_trip {
        Some((hrp, bytes)) if hrp == IDENTITY && bytes.as_slice() == scalar => Ok(identity),
        _ => Err(mismatch(generator, "primary")),
    }
}

/// A `WireGuard` private key, clamped as `wg genkey` clamps it, and its public
/// key, both in padded standard base64.
///
/// # Errors
///
/// What the source reports, [`Error::GeneratorToolFailed`] when `age-keygen`
/// fails, and [`Error::TypedGeneratorMismatch`] when its answer is not one
/// recipient.
pub(crate) fn wireguard(source: &mut dyn Source, tool: &Tool, generator: &str) -> Result<Minted> {
    let mut key = scalar(source)?;
    if let Some(first) = key.first_mut() {
        *first &= 0xf8;
    }
    if let Some(last) = key.last_mut() {
        *last = (*last & 0x7f) | 0x40;
    }
    let identity = checked_identity(generator, &key)?;
    let recipient = recipient_of(tool, generator, &identity)?;
    let public = std::str::from_utf8(&recipient)
        .ok()
        .and_then(crate::bech32::decode)
        .filter(|(hrp, bytes)| hrp == RECIPIENT && bytes.len() == 32)
        .ok_or_else(|| mismatch(generator, "public"))?
        .1;
    Ok(Minted {
        primary: Zeroizing::new(crate::base64::encode(&key[..]).into_bytes()),
        roles: vec![(
            "public",
            Zeroizing::new(crate::base64::encode(&public).into_bytes()),
        )],
    })
}

/// A native X25519 age identity and its recipient, or a hybrid one when
/// `hybrid` is set.
///
/// # Errors
///
/// As [`wireguard`].
pub(crate) fn age(
    source: &mut dyn Source,
    tool: &Tool,
    generator: &str,
    hybrid: bool,
) -> Result<Minted> {
    if hybrid {
        let output = tool.run(generator, ["-pq"], None, None)?;
        let identity = output
            .split(|byte| *byte == b'\n')
            .find(|line| line.starts_with(HYBRID_IDENTITY))
            .ok_or_else(|| mismatch(generator, "primary"))?;
        let identity = Zeroizing::new(identity.to_vec());
        let recipient = recipient_of(tool, generator, &identity)?;
        if !recipient.starts_with(HYBRID_RECIPIENT) {
            return Err(mismatch(generator, "recipient"));
        }
        return Ok(Minted {
            primary: identity,
            roles: vec![("recipient", Zeroizing::new(recipient))],
        });
    }
    let key = scalar(source)?;
    let identity = checked_identity(generator, &key)?;
    let recipient = recipient_of(tool, generator, &identity)?;
    let valid = std::str::from_utf8(&recipient)
        .ok()
        .and_then(crate::bech32::decode)
        .is_some_and(|(hrp, bytes)| hrp == RECIPIENT && bytes.len() == 32);
    if !valid {
        return Err(mismatch(generator, "recipient"));
    }
    Ok(Minted {
        primary: identity,
        roles: vec![("recipient", Zeroizing::new(recipient))],
    })
}
