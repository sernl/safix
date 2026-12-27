//! [`crate::typed::pem`]: the armour lines of a stored PEM value.

use crate::typed::pem::{blocks, is_pkcs12};

/// Run the oracle on one input.
///
/// Every block found is a stretch of the input that opens and closes with its
/// own label, the blocks do not overlap and come in order, and the stretches
/// alone read back as the same labels: what is between blocks changes nothing.
/// Input holding a block is text, so it never begins a PKCS#12 file as well.
///
/// # Panics
///
/// When any of that fails.
pub fn oracle(input: &[u8]) {
    let archive = is_pkcs12(input);
    let Some(found) = blocks(input) else {
        return;
    };
    let mut rest = std::str::from_utf8(input).unwrap_or_default();
    let mut joined = String::new();
    for block in &found {
        let after = rest.split_once(block.text).map(|(_, after)| after);
        assert!(
            after.is_some(),
            "a block is not where the one before it ended"
        );
        rest = after.unwrap_or_default();
        assert!(
            block
                .text
                .trim_start()
                .starts_with(&format!("-----BEGIN {}-----", block.label))
                && block
                    .text
                    .trim_end()
                    .ends_with(&format!("-----END {}-----", block.label)),
            "a block does not open and close with its label"
        );
        joined.push_str(block.text);
        if !joined.ends_with('\n') {
            joined.push('\n');
        }
    }
    let labels = |blocks: &[crate::typed::pem::Block<'_>]| -> Vec<(String, bool)> {
        blocks
            .iter()
            .map(|block| (block.label.to_owned(), block.encrypted))
            .collect()
    };
    assert_eq!(
        Some(labels(&found)),
        blocks(joined.as_bytes()).map(|again| labels(&again)),
        "the blocks alone do not read back"
    );
    assert!(
        !archive || !input.starts_with(b"-----BEGIN "),
        "armour was read as a PKCS#12 file"
    );
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::oracle;
    use crate::fuzzing::{bytes, config};

    /// Lines a PEM value is made of, whole and damaged.
    fn line() -> impl Strategy<Value = &'static str> {
        prop::sample::select(vec![
            "-----BEGIN CERTIFICATE-----\n",
            "-----END CERTIFICATE-----\n",
            "-----BEGIN PRIVATE KEY-----\r\n",
            "-----END PRIVATE KEY-----\r\n",
            "-----BEGIN -----\n",
            "-----END CERTIFICATE----\n",
            "  -----BEGIN CERTIFICATE-----  \n",
            "-----END CERTIFICATE-----",
            "Proc-Type: 4,ENCRYPTED\n",
            "MIIEAAIBAzCC\n",
            "\n",
            "subject=CN=leaf\n",
        ])
    }

    proptest! {
        #![proptest_config(config("pem_armour"))]

        #[test]
        fn any_input_holds(input in bytes()) {
            oracle(&input);
        }

        #[test]
        fn any_order_of_armour_lines_holds(lines in prop::collection::vec(line(), 0..12)) {
            oracle(lines.concat().as_bytes());
        }
    }
}
