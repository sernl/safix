//! Bech32 (BIP 173), the encoding age spells its identities and recipients in.
//!
//! An encoding with a BCH checksum, not cryptography. Written out rather than
//! depended on for the reason `crate::base64` is: the two functions are short,
//! held to the published vectors below, and cost the locked graph nothing.
//!
//! One deviation from BIP 173 is age's: no ninety-character limit, because a
//! hybrid post-quantum recipient is far longer than that. Everything else is
//! strict — mixed case, a character outside the alphabet, a bad checksum and
//! non-zero padding bits are each refused.

/// The data alphabet, in value order.
const CHARSET: &[u8; 32] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";

/// The BCH generator BIP 173 specifies.
const GENERATOR: [u32; 5] = [
    0x3b6a_57b2,
    0x2650_8e6d,
    0x1ea1_19fa,
    0x3d42_33dd,
    0x2a14_62b3,
];

/// The checksum's constant for Bech32, as opposed to Bech32m's.
const BECH32: u32 = 1;

/// How many characters the checksum takes.
const CHECKSUM: usize = 6;

/// The BCH polynomial over a sequence of five-bit values.
fn polymod(values: impl Iterator<Item = u8>) -> u32 {
    let mut check: u32 = 1;
    for value in values {
        let top = check >> 25;
        check = ((check & 0x01ff_ffff) << 5) ^ u32::from(value);
        for (bit, generator) in GENERATOR.iter().enumerate() {
            if (top >> bit) & 1 == 1 {
                check ^= generator;
            }
        }
    }
    check
}

/// The human-readable part expanded for the checksum: high bits, a zero, low
/// bits.
fn expanded(hrp: &[u8]) -> impl Iterator<Item = u8> + '_ {
    hrp.iter()
        .map(|byte| byte >> 5)
        .chain(std::iter::once(0))
        .chain(hrp.iter().map(|byte| byte & 0x1f))
}

/// Regroup bits from `from` wide to `to` wide; on the way to five bits the
/// tail is padded with zeros, on the way back it must be zero and shorter than
/// a whole group.
fn regroup(data: &[u8], from: u32, to: u32, pad: bool) -> Option<Vec<u8>> {
    let mut accumulator: u32 = 0;
    let mut bits: u32 = 0;
    let mask = (1_u32 << to).checked_sub(1)?;
    let capacity = data
        .len()
        .checked_mul(usize::try_from(from).ok()?)?
        .checked_div(usize::try_from(to).ok()?)?
        .checked_add(1)?;
    let mut out = Vec::with_capacity(capacity);
    for value in data {
        let value = u32::from(*value);
        if value >> from != 0 {
            return None;
        }
        accumulator = ((accumulator << from) | value) & 0x0fff_ffff;
        bits = bits.checked_add(from)?;
        while bits >= to {
            bits = bits.checked_sub(to)?;
            out.push(u8::try_from((accumulator >> bits) & mask).ok()?);
        }
    }
    if pad {
        if bits > 0 {
            out.push(u8::try_from((accumulator << to.checked_sub(bits)?) & mask).ok()?);
        }
    } else if bits >= from || (accumulator << to.checked_sub(bits)?) & mask != 0 {
        return None;
    }
    Some(out)
}

/// Encode bytes under a human-readable part, in lower case.
///
/// Nothing for a human-readable part that is empty, holds a character outside
/// `!` to `~`, or holds an upper-case letter.
pub(crate) fn encode(hrp: &str, data: &[u8]) -> Option<String> {
    let hrp = hrp.as_bytes();
    if hrp.is_empty()
        || hrp
            .iter()
            .any(|byte| !(33..=126).contains(byte) || byte.is_ascii_uppercase())
    {
        return None;
    }
    let five = regroup(data, 8, 5, true)?;
    let check = polymod(
        expanded(hrp)
            .chain(five.iter().copied())
            .chain(std::iter::repeat_n(0, CHECKSUM)),
    ) ^ BECH32;
    let mut out = String::with_capacity(
        hrp.len()
            .checked_add(1)?
            .checked_add(five.len())?
            .checked_add(CHECKSUM)?,
    );
    out.push_str(std::str::from_utf8(hrp).ok()?);
    out.push('1');
    for value in five.iter().copied().chain((0..CHECKSUM).map(|index| {
        let shift = 5_u32.saturating_mul(5_u32.saturating_sub(u32::try_from(index).unwrap_or(0)));
        u8::try_from((check >> shift) & 0x1f).unwrap_or(0)
    })) {
        out.push(char::from(*CHARSET.get(usize::from(value))?));
    }
    Some(out)
}

/// The human-readable part, lower-cased, and the five-bit data of a valid
/// Bech32 string.
pub(crate) fn decode_five(text: &str) -> Option<(String, Vec<u8>)> {
    let has_lower = text.bytes().any(|byte| byte.is_ascii_lowercase());
    let has_upper = text.bytes().any(|byte| byte.is_ascii_uppercase());
    if has_lower && has_upper {
        return None;
    }
    let lowered = text.to_ascii_lowercase();
    let separator = lowered.rfind('1')?;
    let (hrp, rest) = lowered.split_at(separator);
    let data = rest.get(1..)?;
    if hrp.is_empty()
        || data.len() < CHECKSUM
        || hrp.bytes().any(|byte| !(33..=126).contains(&byte))
    {
        return None;
    }
    let values = data
        .bytes()
        .map(|byte| {
            CHARSET
                .iter()
                .position(|candidate| *candidate == byte)
                .and_then(|position| u8::try_from(position).ok())
        })
        .collect::<Option<Vec<u8>>>()?;
    if polymod(expanded(hrp.as_bytes()).chain(values.iter().copied())) != BECH32 {
        return None;
    }
    let payload = values.get(..values.len().checked_sub(CHECKSUM)?)?.to_vec();
    Some((hrp.to_owned(), payload))
}

/// The human-readable part, lower-cased, and the bytes of a valid Bech32
/// string.
pub(crate) fn decode(text: &str) -> Option<(String, Vec<u8>)> {
    let (hrp, five) = decode_five(text)?;
    Some((hrp, regroup(&five, 5, 8, false)?))
}

#[cfg(test)]
mod tests {
    use super::{decode, decode_five, encode};

    /// BIP 173's valid Bech32 strings.
    const VALID: &[&str] = &[
        "A12UEL5L",
        "a12uel5l",
        "an83characterlonghumanreadablepartthatcontainsthenumber1andtheexcludedcharactersbio1tt5tgs",
        "abcdef1qpzry9x8gf2tvdw0s3jn54khce6mua7lmqqqxw",
        "11qqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqqc8247j",
        "split1checkupstagehandshakeupstreamerranterredcaperred2y9e3w",
        "?1ezyfcl",
    ];

    /// BIP 173's invalid Bech32 strings, less the one invalid only for
    /// exceeding the ninety-character limit age does not keep.
    const INVALID: &[&str] = &[
        "\u{20}1nwldj5",
        "\u{7f}1axkwrx",
        "\u{80}1eym55h",
        "pzry9x0s0muk",
        "1pzry9x0s0muk",
        "x1b4n0q5v",
        "li1dgmt3",
        "de1lg7wt\u{ff}",
        "A1G7SGD8",
        "10a06t8",
        "1qzzfhee",
    ];

    #[test]
    fn the_bip_173_valid_strings_validate() {
        for text in VALID {
            assert!(decode_five(text).is_some(), "{text}");
        }
    }

    #[test]
    fn the_bip_173_invalid_strings_are_refused() {
        for text in INVALID {
            assert!(decode_five(text).is_none(), "{text:?}");
        }
    }

    #[test]
    fn mixed_case_is_refused() {
        assert!(decode_five("A12uEL5L").is_none());
    }

    #[test]
    fn an_age_identity_round_trips() {
        // A throwaway identity `age-keygen -pq=false` minted for this test.
        let identity = "AGE-SECRET-KEY-1TVHWSGURJGC8NWR0ESZ2990RZWAPLJY457EQZWP97HYK3XG79MZSY56NME";
        let (hrp, bytes) = decode(identity).unwrap();
        assert_eq!(hrp, "age-secret-key-");
        assert_eq!(bytes.len(), 32);
        assert_eq!(encode(&hrp, &bytes).unwrap().to_ascii_uppercase(), identity);
    }

    #[test]
    fn every_length_round_trips() {
        for length in 0..=64_u8 {
            let bytes: Vec<u8> = (0..length).map(|byte| byte.wrapping_mul(37)).collect();
            let text = encode("age", &bytes).unwrap();
            assert_eq!(decode(&text).unwrap(), ("age".to_owned(), bytes));
        }
    }

    #[test]
    fn an_upper_case_hrp_is_refused_for_encoding() {
        assert!(encode("AGE", &[1, 2, 3]).is_none());
        assert!(encode("", &[1]).is_none());
    }
}
