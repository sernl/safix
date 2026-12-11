//! [`crate::stamps`]' record reader: round trip and canonical acceptance.

use crate::stamps::{Stamps, line, parse};

/// Run the oracle on one input.
///
/// Stamps taken from the input's first sixteen bytes read back from the line
/// written for them; and any text the reader accepts is the line written for
/// what it read, with or without its newline.
///
/// # Panics
///
/// When the reader gives a wrong answer.
pub fn oracle(input: &[u8]) {
    let mut padded = [0_u8; 16];
    for (slot, byte) in padded.iter_mut().zip(input) {
        *slot = *byte;
    }
    let (created, updated) = padded.split_at(8);
    let stamps = Stamps {
        created: u64::from_be_bytes(created.try_into().unwrap_or_default()),
        updated: u64::from_be_bytes(updated.try_into().unwrap_or_default()),
    };
    assert_eq!(parse(&line(stamps)), Some(stamps));

    let Ok(text) = std::str::from_utf8(input) else {
        return;
    };
    if let Some(read) = parse(text) {
        let canonical = line(read);
        assert!(
            text == canonical || Some(text) == canonical.strip_suffix('\n'),
            "a record the writer never writes was accepted"
        );
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::oracle;
    use crate::fuzzing::{bytes, config};

    /// Record-shaped text: the tag, both fields with the signs, leading zeros
    /// and spacing a hand edit or another program might write.
    const RECORD: &str =
        "v1 created=[+-]?0{0,2}[0-9]{1,20} updated=[+-]?0{0,2}[0-9]{1,20}( x)?\n{0,3}";

    proptest! {
        #![proptest_config(config("stamp_record"))]

        #[test]
        fn any_bytes_hold(input in bytes()) {
            oracle(&input);
        }

        #[test]
        fn any_record_shaped_text_holds(text in RECORD) {
            oracle(text.as_bytes());
        }
    }
}
