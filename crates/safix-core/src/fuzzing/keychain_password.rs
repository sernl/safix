//! [`crate::macos_keychain`]'s reader of the password line `security
//! find-generic-password -g` prints.

use crate::macos_keychain::password_in;

/// The line for these bytes, in the form Apple's `print_buffer` gives them.
fn printed(password: &[u8]) -> Vec<u8> {
    let plain = |byte: &u8| (b' '..=b'~').contains(byte) && *byte != b'\\';
    let mut line = b"password: ".to_vec();
    if !password.iter().all(plain) {
        line.extend_from_slice(b"0x");
        for byte in password {
            line.extend_from_slice(format!("{byte:02X}").as_bytes());
        }
        line.push(b' ');
        if password.iter().any(plain) {
            line.push(b' ');
        }
    }
    if password.iter().any(plain) {
        line.push(b'"');
        for byte in password {
            if plain(byte) {
                line.push(*byte);
            } else {
                line.extend_from_slice(format!("\\{byte:03o}").as_bytes());
            }
        }
        line.push(b'"');
    }
    line.push(b'\n');
    line
}

/// Any bytes are read or refused, and any password's printed line reads back as
/// that password.
///
/// # Panics
///
/// When a printed password reads back as anything else: that is the finding.
pub fn oracle(input: &[u8]) {
    let _ = password_in(input);
    let read = password_in(&printed(input));
    assert!(
        read.is_some_and(|read| read.as_slice() == input),
        "a printed password did not read back"
    );
}

#[cfg(test)]
mod tests {
    use super::oracle;
    use crate::fuzzing::{bytes, config};
    use proptest::proptest;

    proptest! {
        #![proptest_config(config("keychain_password"))]

        #[test]
        fn any_bytes_hold(input in bytes()) {
            oracle(&input);
        }
    }
}
