//! [`crate::git`]'s reader of `git var` ident lines.

use crate::git::{Identity, parse_identity};

/// Run the oracle on one input.
///
/// The address read never holds a closing bracket and the name never holds an
/// opening one; and an ident line written from a name without `<` and an
/// address without `<` or `>` reads back as that name and address, trimmed.
///
/// # Panics
///
/// When the reader gives a wrong answer.
pub fn oracle(input: &[u8]) {
    let text = String::from_utf8_lossy(input);
    let read = parse_identity(&text);
    assert!(!read.name.contains('<') && !read.email.contains('>'));

    let (name, email) = text.split_once('\0').unwrap_or((&text, ""));
    if !name.contains(['<', '\n']) && !email.contains(['<', '>', '\n']) {
        assert_eq!(
            parse_identity(&format!("{name} <{email}> 1700000000 +0000")),
            Identity {
                name: name.trim().to_owned(),
                email: email.trim().to_owned(),
            }
        );
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::oracle;
    use crate::fuzzing::{bytes, config};

    proptest! {
        #![proptest_config(config("git_ident"))]

        #[test]
        fn any_bytes_hold(input in bytes()) {
            oracle(&input);
        }

        #[test]
        fn any_name_and_address_hold(name in "[A-Za-z .<>-]{0,12}", email in "[a-z@.<> ]{0,12}") {
            oracle(format!("{name}\0{email}").as_bytes());
        }
    }
}
