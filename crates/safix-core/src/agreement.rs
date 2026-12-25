//! The record of what a two-way mapping's two sides last agreed on.
//!
//! `safix sync` keeps one beside every two-way mapping's store side, in a
//! companion entry or in a hidden field of the item, and judges by it which
//! side moved. It says nothing about the value to a reader who does not
//! already hold it, except that a guess can be tested against it: so the
//! record is a slow, memory-hard hash under a salt of its own, and a reader
//! who can see the record and not the item pays that cost once per guess and
//! per record.
//!
//! The line is
//!
//! ```text
//! safix-sync-v2 m=19456,t=2,p=1 <salt> <hash>
//! ```
//!
//! Argon2id, version 19, with its memory in KiB, its passes and its lanes, a
//! 16-byte salt and a 32-byte hash, both in lowercase hexadecimal. The
//! parameters are read from the record when it is checked, so a later release
//! can raise [`MEMORY_KIB`] or [`PASSES`] and still read what this one wrote.
//!
//! Releases before this format wrote `safix-sync-v1 <sha256>`, an unsalted
//! digest. Such a record is still checked as what it is, and is replaced by the
//! format above when its mapping next records an agreement; no run writes one
//! only to replace it.
//!
//! The salt makes two records of one value differ, so a record is never
//! compared with another: [`Agreement::matches`] recomputes the hash of a
//! value under the record's own salt and parameters.

use argon2::{Algorithm, Argon2, Block, Params, Version};
use zeroize::Zeroize as _;

use crate::error::{Error, Result};
use crate::secret::Secret;

/// The tag of the records this release writes.
pub const FORMAT: &str = "safix-sync-v2";

/// The tag of the unsalted records earlier releases wrote.
const UNSALTED: &str = "safix-sync-v1";

/// The memory one hash fills, in KiB. With [`PASSES`] it is the smaller of the
/// two settings OWASP recommends for Argon2id, tens of milliseconds a check.
const MEMORY_KIB: u32 = 19_456;

/// How many passes a hash makes over that memory.
const PASSES: u32 = 2;

/// How many lanes it is divided into.
const LANES: u32 = 1;

const SALT_BYTES: usize = 16;
const HASH_BYTES: usize = 32;

/// The most a record may ask a check to spend, so a record someone altered
/// cannot make a run exhaust the machine's memory or never finish.
const MOST_MEMORY_KIB: u32 = 262_144;
const MOST_PASSES: u32 = 16;
const MOST_LANES: u32 = 4;

/// One record, read.
pub(crate) enum Agreement {
    /// An unsalted SHA-256 digest, from a release before [`FORMAT`].
    Unsalted([u8; HASH_BYTES]),
    /// A record in [`FORMAT`].
    Salted {
        /// What the hash cost.
        params: Params,
        /// The record's own salt.
        salt: [u8; SALT_BYTES],
        /// The hash of the agreed value.
        hash: [u8; HASH_BYTES],
    },
}

impl Agreement {
    /// Read a record, or say why it is not one this release reads.
    pub(crate) fn parse(record: &Secret) -> std::result::Result<Self, &'static str> {
        let mut line = zeroize::Zeroizing::new(Vec::with_capacity(record.len()));
        record
            .write_to(&mut *line)
            .map_err(|_| "it could not be read")?;
        let line = std::str::from_utf8(&line).map_err(|_| "it is not text")?;
        let mut words = line.split(' ');
        let read = match words.next() {
            Some(UNSALTED) => Self::Unsalted(
                words
                    .next()
                    .and_then(unhex)
                    .ok_or("its digest is damaged")?,
            ),
            Some(FORMAT) => Self::Salted {
                params: words
                    .next()
                    .and_then(parameters)
                    .ok_or("its parameters are damaged or outside what safix spends")?,
                salt: words.next().and_then(unhex).ok_or("its salt is damaged")?,
                hash: words.next().and_then(unhex).ok_or("its hash is damaged")?,
            },
            _ => return Err("it is not in a format this release of safix reads"),
        };
        if words.next().is_some() {
            return Err("something follows it");
        }
        Ok(read)
    }

    /// Whether `value` is the value this record was made from.
    pub(crate) fn matches(&self, value: &Secret) -> bool {
        match self {
            Self::Unsalted(digest) => {
                unhex(value.fingerprint()).is_some_and(|found| same(&found, digest))
            }
            Self::Salted { params, salt, hash } => {
                hashed(params, salt, value).is_some_and(|found| same(&found, hash))
            }
        }
    }
}

/// A new record of `value`, under a salt of its own.
///
/// # Errors
///
/// [`Error::RandomnessUnavailable`] when the system has no salt to give, and
/// [`Error::SecretRead`] when the value cannot be read.
pub(crate) fn record(value: &Secret) -> Result<Secret> {
    let mut salt = [0_u8; SALT_BYTES];
    crate::random::fill(&mut salt)?;
    let unhashed = || Error::SecretRead {
        cause: std::io::Error::other("the value could not be hashed"),
    };
    let params =
        Params::new(MEMORY_KIB, PASSES, LANES, Some(HASH_BYTES)).map_err(|_| unhashed())?;
    let hash = hashed(&params, &salt, value).ok_or_else(unhashed)?;
    let line = format!(
        "{FORMAT} m={MEMORY_KIB},t={PASSES},p={LANES} {} {}",
        hex(&salt),
        hex(&hash)
    );
    Secret::read_from(&mut line.as_bytes())
}

/// The Argon2id hash of `value`, with the memory it filled wiped.
fn hashed(params: &Params, salt: &[u8], value: &Secret) -> Option<[u8; HASH_BYTES]> {
    let mut bytes = zeroize::Zeroizing::new(Vec::with_capacity(value.len()));
    value.write_to(&mut *bytes).ok()?;
    let mut memory = vec![Block::default(); params.block_count()];
    let mut hash = [0_u8; HASH_BYTES];
    let done = Argon2::new(Algorithm::Argon2id, Version::V0x13, params.clone())
        .hash_password_into_with_memory(&bytes, salt, &mut hash, memory.as_mut_slice());
    for block in &mut memory {
        block.zeroize();
    }
    done.ok().map(|()| hash)
}

/// Read `m=…,t=…,p=…`, within what a check may spend.
fn parameters(word: &str) -> Option<Params> {
    let mut parts = word.split(',');
    let mut next = |name: &str, most: u32| {
        parts
            .next()?
            .strip_prefix(name)?
            .strip_prefix('=')
            .filter(|digits| digits.bytes().all(|byte| byte.is_ascii_digit()))?
            .parse::<u32>()
            .ok()
            .filter(|value| *value <= most)
    };
    let memory = next("m", MOST_MEMORY_KIB)?;
    let passes = next("t", MOST_PASSES)?;
    let lanes = next("p", MOST_LANES)?;
    if parts.next().is_some() {
        return None;
    }
    Params::new(memory, passes, lanes, Some(HASH_BYTES)).ok()
}

/// Whether two hashes are equal, in a time that does not depend on where they
/// differ.
fn same(left: &[u8; HASH_BYTES], right: &[u8; HASH_BYTES]) -> bool {
    left.iter()
        .zip(right)
        .fold(0_u8, |difference, (one, two)| difference | (one ^ two))
        == 0
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;

    let mut text = String::with_capacity(bytes.len().saturating_mul(2));
    for byte in bytes {
        // Writing to a string cannot fail.
        let _ = write!(text, "{byte:02x}");
    }
    text
}

/// Exactly `N` bytes of lowercase hexadecimal.
fn unhex<const N: usize>(word: impl AsRef<str>) -> Option<[u8; N]> {
    let (pairs, odd) = word.as_ref().as_bytes().as_chunks::<2>();
    if pairs.len() != N || !odd.is_empty() {
        return None;
    }
    let nibble = |digit: u8| match digit {
        b'0'..=b'9' => digit.checked_sub(b'0'),
        b'a'..=b'f' => digit.checked_sub(b'a')?.checked_add(10),
        _ => None,
    };
    let mut bytes = [0_u8; N];
    for (byte, [high, low]) in bytes.iter_mut().zip(pairs) {
        *byte = nibble(*high)? << 4 | nibble(*low)?;
    }
    Some(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn secret(text: &str) -> Secret {
        Secret::read_from(&mut text.as_bytes()).unwrap()
    }

    fn line(record: &Secret) -> String {
        let mut bytes = Vec::new();
        record.write_to(&mut bytes).unwrap();
        String::from_utf8(bytes).unwrap()
    }

    #[test]
    fn a_record_matches_its_own_value_and_no_other() {
        let read = Agreement::parse(&record(&secret("agreed")).unwrap()).unwrap();
        assert!(read.matches(&secret("agreed")));
        assert!(!read.matches(&secret("agreed ")));
        assert!(!read.matches(&secret("")));
    }

    #[test]
    fn two_records_of_one_value_differ_and_neither_holds_it_or_its_digest() {
        let value = secret("agreed");
        let one = line(&record(&value).unwrap());
        let two = line(&record(&value).unwrap());
        assert_ne!(one, two);
        for held in [&one, &two] {
            assert!(held.starts_with("safix-sync-v2 m=19456,t=2,p=1 "), "{held}");
            assert!(!held.contains("agreed"));
            assert!(!held.contains(&value.fingerprint()));
        }
    }

    /// The digest of the seven bytes `fixture`, taken with `sha256sum`: a
    /// record an earlier release wrote.
    #[test]
    fn an_unsalted_record_is_checked_as_what_it_is() {
        let read = Agreement::parse(&secret(
            "safix-sync-v1 f16d05ec6b29248d2c61adb1e9263f78e4f7bace1b955014a2d17872cfe4064d",
        ))
        .unwrap();
        assert!(read.matches(&secret("fixture")));
        assert!(!read.matches(&secret("fixturf")));
    }

    /// A record that costs less than this release writes is still read under
    /// its own parameters.
    #[test]
    fn a_record_is_checked_under_the_parameters_it_names() {
        let salt = [7_u8; SALT_BYTES];
        let params = Params::new(64, 3, 2, Some(HASH_BYTES)).unwrap();
        let hash = hashed(&params, &salt, &secret("agreed")).unwrap();
        let written = |parameters: &str| {
            secret(&format!(
                "{FORMAT} {parameters} {} {}",
                hex(&salt),
                hex(&hash)
            ))
        };
        let read = Agreement::parse(&written("m=64,t=3,p=2")).unwrap();
        assert!(read.matches(&secret("agreed")));
        let read = Agreement::parse(&written("m=64,t=2,p=2")).unwrap();
        assert!(!read.matches(&secret("agreed")));
    }

    #[test]
    fn a_damaged_or_unknown_record_is_refused() {
        let good = line(&record(&secret("agreed")).unwrap());
        let words: Vec<&str> = good.split(' ').collect();
        let hash = *words.last().unwrap();
        let with = |at: usize, word: &str| {
            let mut words = words.clone();
            *words.get_mut(at).unwrap() = word;
            words.join(" ")
        };
        for damaged in [
            String::new(),
            "agreed".to_owned(),
            with(0, "safix-sync-v3"),
            with(0, "safix-bridge-sync-v1"),
            with(1, "m=4294967295,t=2,p=1"),
            with(1, "m=19456,t=99,p=1"),
            with(1, "m=19456,t=2"),
            with(1, "m=19456,t=2,p=1,x=1"),
            with(1, "m=+19456,t=2,p=1"),
            with(1, "t=2,m=19456,p=1"),
            with(2, "00"),
            with(3, hash.get(1..).unwrap()),
            with(3, &hash.replace(|c: char| c.is_ascii_hexdigit(), "G")),
            format!("{good} more"),
            format!("{good}\n"),
            words.get(..3).unwrap().join(" "),
            "safix-sync-v1 abcdef".to_owned(),
        ] {
            assert!(Agreement::parse(&secret(&damaged)).is_err(), "{damaged:?}");
        }
    }
}
