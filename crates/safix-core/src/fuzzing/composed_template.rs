//! [`crate::declaration_file::composed`]: the `composed` template reader.

use crate::declaration_file::composed::{Segment, parse};

/// The template text for these segments: literal `$` doubled, references
/// written as `${NAME}`.
fn encode(segments: &[Segment]) -> String {
    let mut out = String::new();
    for segment in segments {
        match segment {
            Segment::Literal(text) => out.push_str(&text.replace('$', "$$")),
            Segment::Reference(name) => {
                out.push_str("${");
                out.push_str(name);
                out.push('}');
            }
        }
    }
    out
}

/// Whether a name is `[A-Z][A-Z0-9_]*`, checked byte by byte.
fn environment_shaped(name: &str) -> bool {
    let mut bytes = name.bytes();
    bytes.next().is_some_and(|first| first.is_ascii_uppercase())
        && bytes.all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'_')
}

/// Run the oracle on one input.
///
/// A template the reader accepts has no empty literal, no two adjacent
/// literals and only environment-shaped references, and its segments written
/// back as a template read as the same segments.
///
/// # Panics
///
/// When the reader gives a wrong answer.
pub fn oracle(input: &[u8]) {
    let Ok(text) = std::str::from_utf8(input) else {
        return;
    };
    let Ok(segments) = parse(text) else {
        return;
    };
    let mut previous_literal = false;
    for segment in &segments {
        match segment {
            Segment::Literal(text) => {
                assert!(!text.is_empty() && !previous_literal, "{segments:?}");
                previous_literal = true;
            }
            Segment::Reference(name) => {
                assert!(environment_shaped(name), "{segments:?}");
                previous_literal = false;
            }
        }
    }
    assert_eq!(
        parse(&encode(&segments)).ok(),
        Some(segments),
        "the segments written back read differently"
    );
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{Segment, encode, oracle, parse};
    use crate::fuzzing::{bytes, config};

    /// Segments as a writer would hold them: adjacent literals merged and no
    /// empty literal.
    fn normal(segments: Vec<Segment>) -> Vec<Segment> {
        let mut out: Vec<Segment> = Vec::new();
        for segment in segments {
            match (out.last_mut(), segment) {
                (_, Segment::Literal(text)) if text.is_empty() => {}
                (Some(Segment::Literal(held)), Segment::Literal(text)) => held.push_str(&text),
                (_, segment) => out.push(segment),
            }
        }
        out
    }

    fn segment() -> impl Strategy<Value = Segment> {
        prop_oneof![
            "[a-z${} ]{1,4}".prop_map(Segment::Literal),
            "[A-Z][A-Z0-9_]{0,4}".prop_map(Segment::Reference),
        ]
    }

    proptest! {
        #![proptest_config(config("composed_template"))]

        #[test]
        fn any_bytes_hold(input in bytes()) {
            oracle(&input);
        }

        #[test]
        fn any_text_over_the_template_alphabet_holds(text in "[a-zA-Z_${} ]{0,24}") {
            oracle(text.as_bytes());
        }

        #[test]
        fn a_written_template_reads_back(segments in proptest::collection::vec(segment(), 0..6)) {
            let segments = normal(segments);
            prop_assert_eq!(parse(&encode(&segments)).ok(), Some(segments));
        }
    }
}
