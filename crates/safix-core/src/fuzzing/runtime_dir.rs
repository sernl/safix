//! [`crate::install::expand_runtime_dir`] against an independent scanner.

use crate::install::expand_runtime_dir;

/// The expansion read left to right: `%%` is a percent sign, `%r` is the
/// runtime directory, and every other character, a lone `%` included, is
/// itself. What is substituted is never scanned again.
#[must_use]
pub fn scanned(template: &str, runtime: &str) -> String {
    let mut out = String::new();
    let mut characters = template.chars().peekable();
    while let Some(character) = characters.next() {
        match (character, characters.peek()) {
            ('%', Some('%')) => {
                out.push('%');
                characters.next();
            }
            ('%', Some('r')) => {
                out.push_str(runtime);
                characters.next();
            }
            _ => out.push(character),
        }
    }
    out
}

/// Run the oracle on one input.
///
/// The input's text, split at its first NUL into a template and a runtime
/// directory, expands as the scanner expands it.
///
/// # Panics
///
/// When the expansion differs.
pub fn oracle(input: &[u8]) {
    let text = String::from_utf8_lossy(input);
    let (template, runtime) = text.split_once('\0').unwrap_or((&text, "/run/user/1000"));
    assert_eq!(
        expand_runtime_dir(template, runtime),
        scanned(template, runtime),
        "{template:?} with {runtime:?}"
    );
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::oracle;
    use crate::fuzzing::{bytes, config};

    proptest! {
        #![proptest_config(config("runtime_dir"))]

        #[test]
        fn any_bytes_hold(input in bytes()) {
            oracle(&input);
        }

        #[test]
        fn any_template_over_the_escape_alphabet_holds(
            template in "[a%r/]{0,16}",
            runtime in "[a%r/]{0,6}",
        ) {
            oracle(format!("{template}\0{runtime}").as_bytes());
        }
    }
}
