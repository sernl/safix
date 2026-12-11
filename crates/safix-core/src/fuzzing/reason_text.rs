//! [`crate::access::reason::validate`]: the check every `--reason` passes.

use crate::access::reason::validate;

/// Whether a reason has the shape a record carries, decided here without the
/// standard library's notions of whitespace and control characters: some
/// character other than the Unicode white space set, at most 512 bytes of
/// UTF-8 (`str::len` counts bytes), and no character in C0, DEL or C1.
fn acceptable(text: &str) -> bool {
    let blank = |character: char| {
        matches!(
            character,
            '\u{9}'..='\u{d}'
                | ' '
                | '\u{85}'
                | '\u{a0}'
                | '\u{1680}'
                | '\u{2000}'..='\u{200a}'
                | '\u{2028}'
                | '\u{2029}'
                | '\u{202f}'
                | '\u{205f}'
                | '\u{3000}'
        )
    };
    let control = |character: char| matches!(character, '\0'..='\u{1f}' | '\u{7f}'..='\u{9f}');
    !text.chars().all(blank) && text.len() <= 512 && !text.chars().any(control)
}

/// Run the oracle on one input.
///
/// The reader accepts exactly the reasons the independent predicate accepts.
///
/// # Panics
///
/// When the two disagree.
pub fn oracle(input: &[u8]) {
    let Ok(text) = std::str::from_utf8(input) else {
        return;
    };
    assert_eq!(validate(text).is_ok(), acceptable(text), "{text:?}");
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::oracle;
    use crate::fuzzing::{bytes, config};

    proptest! {
        #![proptest_config(config("reason_text"))]

        #[test]
        fn any_bytes_hold(input in bytes()) {
            oracle(&input);
        }

        #[test]
        fn any_reason_shaped_text_holds(text in "[a é\t\u{7f}\u{a0}]{0,8}") {
            oracle(text.as_bytes());
        }

        #[test]
        fn a_reason_near_the_bound_holds(ascii in 200_usize..320, wide in "é{0,160}") {
            oracle(format!("{}{wide}", "a".repeat(ascii)).as_bytes());
        }
    }
}
