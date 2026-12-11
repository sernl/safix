//! The six types minted from the operating system's random source alone:
//! `password`, `passphrase`, `mnemonic`, `hex`, `base64` and `uuid`.
//!
//! Each takes a [`Source`] so a test can hold it to a known answer, and each
//! returns its value in a buffer allocated at its final size before it is
//! filled, so nothing reallocates and leaves a copy behind; the buffer is
//! zeroed when it is dropped.

use zeroize::Zeroizing;

use super::options::Charset;
use super::wordlist;
use crate::error::{Error, Result};
use crate::random::{Source, uniform_index};

/// The lower-case hexadecimal digits.
const HEX: &[u8; 16] = b"0123456789abcdef";

fn charset(charset: Charset) -> Vec<u8> {
    match charset {
        Charset::Alphanumeric => (b'a'..=b'z')
            .chain(b'A'..=b'Z')
            .chain(b'0'..=b'9')
            .collect(),
        Charset::Ascii => (b'!'..=b'~').collect(),
    }
}

/// `length` characters drawn uniformly from the charset.
///
/// # Errors
///
/// What the source reports.
pub(crate) fn password(
    source: &mut dyn Source,
    length: usize,
    set: Charset,
) -> Result<Zeroizing<Vec<u8>>> {
    let symbols = charset(set);
    let mut out = Zeroizing::new(Vec::with_capacity(length));
    for _ in 0..length {
        let index = uniform_index(symbols.len(), source)?;
        out.push(*symbols.get(index).ok_or_else(out_of_range)?);
    }
    Ok(out)
}

fn out_of_range() -> Error {
    Error::RandomnessUnavailable {
        cause: "a draw landed outside its set".into(),
    }
}

/// `words` words of the BIP-39 English list joined by `separator`, eleven bits
/// of a sixteen-bit draw each; 2048 divides 65536, so no word is favoured.
///
/// # Errors
///
/// What the source reports.
pub(crate) fn passphrase(
    source: &mut dyn Source,
    words: usize,
    separator: &str,
) -> Result<Zeroizing<Vec<u8>>> {
    let longest = wordlist::words()
        .iter()
        .map(|word| word.len())
        .max()
        .unwrap_or(0);
    let capacity = words
        .saturating_mul(longest)
        .saturating_add(words.saturating_mul(separator.len()));
    let mut out = Zeroizing::new(Vec::with_capacity(capacity));
    for position in 0..words {
        let mut draw = Zeroizing::new([0_u8; 2]);
        source.fill(&mut draw[..])?;
        let index = usize::from(u16::from_le_bytes(*draw) & 0x07ff);
        if position > 0 {
            out.extend_from_slice(separator.as_bytes());
        }
        out.extend_from_slice(wordlist::word(index).ok_or_else(out_of_range)?.as_bytes());
    }
    Ok(out)
}

/// The BIP-39 mnemonic of these entropy bytes (16, 20, 24, 28 or 32 of them).
///
/// # Errors
///
/// [`Error::RandomnessUnavailable`] for an entropy length BIP 39 does not
/// define, which no declaration reaches.
pub(crate) fn mnemonic_of(entropy: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    if ![16, 20, 24, 28, 32].contains(&entropy.len()) {
        return Err(out_of_range());
    }
    let checksum_bits = entropy.len() / 4;
    let total_bits = entropy
        .len()
        .saturating_mul(8)
        .saturating_add(checksum_bits);
    let words = total_bits / 11;
    let digest = crate::digest::sha256(entropy);
    let checksum = digest.first().copied().unwrap_or(0);
    let bit = |position: usize| -> u16 {
        let byte = if position < entropy.len().saturating_mul(8) {
            entropy.get(position / 8).copied().unwrap_or(0)
        } else {
            checksum
        };
        let within = u32::try_from(position % 8).unwrap_or(0);
        u16::from((byte >> (7_u32.saturating_sub(within))) & 1)
    };
    let mut out = Zeroizing::new(Vec::with_capacity(words.saturating_mul(9)));
    for word in 0..words {
        let start = word.saturating_mul(11);
        let index = (0..11).fold(0_u16, |acc, offset| {
            (acc << 1) | bit(start.saturating_add(offset))
        });
        if word > 0 {
            out.push(b' ');
        }
        out.extend_from_slice(
            wordlist::word(usize::from(index))
                .ok_or_else(out_of_range)?
                .as_bytes(),
        );
    }
    Ok(out)
}

/// A checksum-valid BIP-39 mnemonic of `words` words.
///
/// # Errors
///
/// What the source reports.
pub(crate) fn mnemonic(source: &mut dyn Source, words: usize) -> Result<Zeroizing<Vec<u8>>> {
    let mut entropy = Zeroizing::new(vec![0_u8; words.saturating_mul(4) / 3]);
    source.fill(&mut entropy)?;
    mnemonic_of(&entropy)
}

/// Random bytes, `bytes` of them.
fn draw(source: &mut dyn Source, bytes: usize) -> Result<Zeroizing<Vec<u8>>> {
    let mut drawn = Zeroizing::new(vec![0_u8; bytes]);
    source.fill(&mut drawn)?;
    Ok(drawn)
}

fn push_hex(out: &mut Vec<u8>, byte: u8) {
    out.push(HEX.get(usize::from(byte >> 4)).copied().unwrap_or(b'0'));
    out.push(HEX.get(usize::from(byte & 0x0f)).copied().unwrap_or(b'0'));
}

/// `bytes` random bytes as lower-case hexadecimal.
///
/// # Errors
///
/// What the source reports.
pub(crate) fn hex(source: &mut dyn Source, bytes: usize) -> Result<Zeroizing<Vec<u8>>> {
    let drawn = draw(source, bytes)?;
    let mut out = Zeroizing::new(Vec::with_capacity(bytes.saturating_mul(2)));
    for byte in drawn.iter() {
        push_hex(&mut out, *byte);
    }
    Ok(out)
}

/// `bytes` random bytes as padded standard base64.
///
/// # Errors
///
/// What the source reports.
pub(crate) fn base64(source: &mut dyn Source, bytes: usize) -> Result<Zeroizing<Vec<u8>>> {
    let drawn = draw(source, bytes)?;
    Ok(Zeroizing::new(crate::base64::encode(&drawn).into_bytes()))
}

/// A version 4 UUID with the RFC 9562 variant, in lower case.
///
/// # Errors
///
/// What the source reports.
pub(crate) fn uuid(source: &mut dyn Source) -> Result<Zeroizing<Vec<u8>>> {
    let mut drawn = draw(source, 16)?;
    if let Some(version) = drawn.get_mut(6) {
        *version = (*version & 0x0f) | 0x40;
    }
    if let Some(variant) = drawn.get_mut(8) {
        *variant = (*variant & 0x3f) | 0x80;
    }
    let mut out = Zeroizing::new(Vec::with_capacity(36));
    for (position, byte) in drawn.iter().enumerate() {
        if [4, 6, 8, 10].contains(&position) {
            out.push(b'-');
        }
        push_hex(&mut out, *byte);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::{base64, hex, mnemonic, mnemonic_of, passphrase, password, uuid};
    use crate::random::Os;
    use crate::random::tests::Fixed;
    use crate::typed::options::Charset;

    fn text(bytes: &[u8]) -> &str {
        std::str::from_utf8(bytes).unwrap()
    }

    #[test]
    fn a_password_from_a_fixed_stream() {
        let mut source = Fixed::new(&[0, 25, 26, 51, 52, 61, 248, 62]);
        let value = password(&mut source, 7, Charset::Alphanumeric).unwrap();
        assert_eq!(text(&value), "azAZ09a");
    }

    #[test]
    fn an_ascii_password_stays_printable() {
        let value = password(&mut Os, 512, Charset::Ascii).unwrap();
        assert_eq!(value.len(), 512);
        assert!(value.iter().all(|byte| (b'!'..=b'~').contains(byte)));
        let value = password(&mut Os, 512, Charset::Alphanumeric).unwrap();
        assert!(value.iter().all(u8::is_ascii_alphanumeric));
    }

    #[test]
    fn a_passphrase_from_fixed_draws() {
        let mut source = Fixed::new(&[0x00, 0x00, 0xff, 0xff, 0x01, 0x08]);
        let value = passphrase(&mut source, 3, ".").unwrap();
        assert_eq!(text(&value), "abandon.zoo.ability");
    }

    /// The English vectors of `trezor/python-mnemonic`'s `vectors.json` (MIT),
    /// one per word count, entropy and mnemonic.
    const VECTORS: &[(&str, &str)] = &[
        (
            "00000000000000000000000000000000",
            "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
        ),
        (
            "7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f",
            "legal winner thank year wave sausage worth useful legal winner thank yellow",
        ),
        (
            "808080808080808080808080808080808080808080808080",
            "letter advice cage absurd amount doctor acoustic avoid letter advice cage absurd amount doctor acoustic avoid letter always",
        ),
        (
            "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo vote",
        ),
        (
            "9e885d952ad362caeb4efe34a8e91bd2",
            "ozone drill grab fiber curtain grace pudding thank cruise elder eight picnic",
        ),
        (
            "f585c11aec520db57dd353c69554b21a89b20fb0650966fa0a9d6f74fd989d8f",
            "void come effort suffer camp survey warrior heavy shoot primary clutch crush open amazing screen patrol group space point ten exist slush involve unfold",
        ),
    ];

    fn unhex(text: &str) -> Vec<u8> {
        text.as_bytes()
            .chunks(2)
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).unwrap(), 16).unwrap())
            .collect()
    }

    #[test]
    fn the_bip_39_vectors() {
        for (entropy, expected) in VECTORS {
            assert_eq!(
                text(&mnemonic_of(&unhex(entropy)).unwrap()),
                *expected,
                "{entropy}"
            );
        }
    }

    #[test]
    fn every_word_count_has_its_length() {
        for words in [12, 15, 18, 21, 24] {
            let value = mnemonic(&mut Os, words).unwrap();
            assert_eq!(text(&value).split(' ').count(), words);
        }
    }

    #[test]
    fn hex_and_base64_decode_to_their_byte_count() {
        let mut source = Fixed::new(&[0xde, 0xad, 0xbe, 0xef]);
        assert_eq!(text(&hex(&mut source, 4).unwrap()), "deadbeef");
        let value = hex(&mut Os, 32).unwrap();
        assert_eq!(value.len(), 64);
        assert!(
            value
                .iter()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(byte))
        );
        let value = base64(&mut Os, 64).unwrap();
        assert_eq!(crate::base64::decode(text(&value)).unwrap().len(), 64);
        let mut source = Fixed::new(b"foobar");
        assert_eq!(text(&base64(&mut source, 6).unwrap()), "Zm9vYmFy");
    }

    #[test]
    fn a_uuid_has_its_version_and_variant() {
        let mut source = Fixed::new(&[0xff; 16]);
        assert_eq!(
            text(&uuid(&mut source).unwrap()),
            "ffffffff-ffff-4fff-bfff-ffffffffffff"
        );
        let mut source = Fixed::new(&[0x00; 16]);
        assert_eq!(
            text(&uuid(&mut source).unwrap()),
            "00000000-0000-4000-8000-000000000000"
        );
        let value = uuid(&mut Os).unwrap();
        let shape: Vec<usize> = text(&value).split('-').map(str::len).collect();
        assert_eq!(shape, [8, 4, 4, 4, 12]);
    }
}
