//! [`crate::install`]'s template placeholders, `<safix:name>`.

use std::collections::BTreeMap;

use crate::Secret;
use crate::fuzzing::{CANARY, assert_clean, exposed, holds_canary};
use crate::install::render_template;

/// The rendering read left to right: text up to `<safix:` is copied, the name
/// up to the next `>` is looked up and its value copied, and the value is never
/// read again. Nothing when a placeholder is unterminated or names nothing
/// known.
#[must_use]
pub fn scanned(template: &str, values: &BTreeMap<&str, Vec<u8>>) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut rest = template;
    while let Some((literal, after)) = rest.split_once("<safix:") {
        out.extend_from_slice(literal.as_bytes());
        let (name, after) = after.split_once('>')?;
        out.extend_from_slice(values.get(name)?);
        rest = after;
    }
    out.extend_from_slice(rest.as_bytes());
    Some(out)
}

/// Run the oracle on one input.
///
/// The input as a template, over two values that each carry the canary and one
/// of which spells a placeholder, renders as the scanner renders it, or is
/// refused exactly when the scanner finds nothing, without either value in
/// the refusal.
///
/// # Panics
///
/// When the rendering differs or a refusal carries a value.
pub fn oracle(input: &[u8]) {
    if holds_canary(input) {
        return;
    }
    let template = String::from_utf8_lossy(input);
    let plain: BTreeMap<&str, Vec<u8>> = [
        ("a", format!("{CANARY}<safix:b>").into_bytes()),
        ("b", format!("{CANARY}\n").into_bytes()),
    ]
    .into_iter()
    .collect();
    let values: BTreeMap<&str, Secret> = plain
        .iter()
        .filter_map(|(name, value)| {
            Secret::read_from(&mut value.as_slice())
                .ok()
                .map(|secret| (*name, secret))
        })
        .collect();
    let expected = scanned(&template, &plain);
    match render_template(&template, &values) {
        Ok(rendered) => assert_eq!(Some(exposed(&rendered)), expected, "{template:?}"),
        Err(error) => {
            assert_eq!(expected, None, "{template:?} was refused");
            assert_clean(&error);
        }
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::oracle;
    use crate::fuzzing::{bytes, config};

    /// A segment: literal text, a known or unknown placeholder, or a
    /// placeholder left open.
    const SEGMENT: &str = "([a-z<>: ]{0,4}|<safix:[abc]>|<safix:a|<safix:)";

    proptest! {
        #![proptest_config(config("template"))]

        #[test]
        fn any_bytes_hold(input in bytes()) {
            oracle(&input);
        }

        #[test]
        fn any_template_of_segments_holds(segments in proptest::collection::vec(SEGMENT, 0..6)) {
            oracle(segments.concat().as_bytes());
        }
    }
}
