//! Canonical acceptance for signed statement records.

/// # Panics
/// If an accepted body is not the canonical representation.
pub fn oracle(input: &[u8]) {
    if let Ok(record) = crate::signing::Statement::parse(input) {
        let body = input.split(|b| *b == b'\n').next().unwrap_or_default();
        assert_eq!(serde_json::to_vec(&record).ok().as_deref(), Some(body));
    }
}

#[cfg(test)]
mod tests {
    use crate::fuzzing::{bytes, config};
    use proptest::prelude::*;

    proptest! {
        #![proptest_config(config("statement"))]
        #[test]
        fn canonical(input in bytes()) {
            super::oracle(&input);
        }
    }
}
