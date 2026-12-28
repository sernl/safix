//! PEM blocks as an entry holds them: which kinds, how many, and whether one
//! is encrypted.
//!
//! This reads armour lines and nothing inside them. What a block's body means
//! is OpenSSL's to say, inside the envelope; what is decided here is which
//! refusal names the mistake, before a tool that would report it less plainly
//! is started. Text between blocks is ignored, because OpenSSL's own output
//! puts some there and every PEM reader skips it.

use zeroize::Zeroizing;

/// One block: its label, its lines from `BEGIN` to `END`, and whether its
/// headers say the body is encrypted.
///
/// It borrows a value, so it has no `Debug`.
pub(crate) struct Block<'a> {
    /// The label of the armour lines, such as `CERTIFICATE`.
    pub(crate) label: &'a str,
    /// The block, armour lines included.
    pub(crate) text: &'a str,
    /// Whether an RFC 1421 `Proc-Type` header says `ENCRYPTED`.
    pub(crate) encrypted: bool,
}

/// The label an armour line of this kind carries.
fn label<'a>(line: &'a str, kind: &str) -> Option<&'a str> {
    line.trim()
        .strip_prefix(kind)?
        .strip_suffix("-----")
        .filter(|label| !label.is_empty())
}

/// Every block of `text`, in order.
///
/// `None` for text that is not UTF-8, and for armour that does not balance: a
/// block with no end, an end with no block, or one block inside another.
pub(crate) fn blocks(text: &[u8]) -> Option<Vec<Block<'_>>> {
    let text = std::str::from_utf8(text).ok()?;
    let mut found = Vec::new();
    let mut open: Option<(&str, usize, bool)> = None;
    let mut offset = 0_usize;
    for line in text.split_inclusive('\n') {
        let start = offset;
        offset = offset.checked_add(line.len())?;
        if let Some(begun) = label(line, "-----BEGIN ") {
            if open.is_some() {
                return None;
            }
            open = Some((begun, start, false));
        } else if let Some(ended) = label(line, "-----END ") {
            let (label, from, encrypted) = open.take()?;
            if label != ended {
                return None;
            }
            found.push(Block {
                label,
                text: text.get(from..offset)?,
                encrypted,
            });
        } else if let Some((_, _, encrypted)) = &mut open
            && line.trim_start().starts_with("Proc-Type:")
            && line.contains("ENCRYPTED")
        {
            *encrypted = true;
        }
    }
    open.is_none().then_some(found)
}

/// Whether these bytes begin a PKCS#12 file, in DER or as base64 of it: a
/// sequence whose first member is the integer 3, the version every PKCS#12
/// file states and no PEM or DER key does.
pub(crate) fn is_pkcs12(value: &[u8]) -> bool {
    if begins_pfx(value) {
        return true;
    }
    let head: Zeroizing<Vec<u8>> = Zeroizing::new(
        value
            .iter()
            .copied()
            .filter(|byte| !byte.is_ascii_whitespace())
            .take(16)
            .collect(),
    );
    crate::base64::decode_bytes(&head)
        .map(Zeroizing::new)
        .is_some_and(|der| begins_pfx(&der))
}

fn begins_pfx(der: &[u8]) -> bool {
    let [0x30, length, rest @ ..] = der else {
        return false;
    };
    let long = if *length < 0x80 {
        0
    } else {
        usize::from(length & 0x7f)
    };
    rest.get(long..)
        .is_some_and(|content| content.starts_with(&[0x02, 0x01, 0x03]))
}

#[cfg(test)]
mod tests {
    use super::{blocks, is_pkcs12};

    fn labels(text: &str) -> Option<Vec<(String, bool)>> {
        blocks(text.as_bytes()).map(|found| {
            found
                .iter()
                .map(|block| (block.label.to_owned(), block.encrypted))
                .collect()
        })
    }

    #[test]
    fn blocks_are_found_in_order_among_other_text() {
        let text = "subject=CN=leaf\r\n-----BEGIN CERTIFICATE-----\r\nAA==\r\n-----END CERTIFICATE-----\r\n\n-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-256-CBC,00\n\nAA==\n-----END RSA PRIVATE KEY-----";
        assert_eq!(
            labels(text),
            Some(vec![
                ("CERTIFICATE".to_owned(), false),
                ("RSA PRIVATE KEY".to_owned(), true)
            ])
        );
        let found = blocks(text.as_bytes()).unwrap();
        assert!(
            found
                .first()
                .unwrap()
                .text
                .starts_with("-----BEGIN CERTIFICATE-----")
        );
        assert!(
            found
                .last()
                .unwrap()
                .text
                .ends_with("-----END RSA PRIVATE KEY-----")
        );
    }

    #[test]
    fn armour_that_does_not_balance_is_not_read() {
        for text in [
            "-----BEGIN A-----\nAA==\n",
            "-----END A-----\n",
            "-----BEGIN A-----\n-----END B-----\n",
            "-----BEGIN A-----\n-----BEGIN B-----\n-----END B-----\n-----END A-----\n",
        ] {
            assert!(blocks(text.as_bytes()).is_none(), "{text:?}");
        }
        assert!(blocks(b"\xff").is_none());
        assert_eq!(labels("no armour"), Some(Vec::new()));
    }

    #[test]
    fn a_pkcs12_file_is_recognised_in_der_and_in_base64() {
        assert!(is_pkcs12(&[0x30, 0x82, 0x04, 0x00, 0x02, 0x01, 0x03, 0x30]));
        assert!(is_pkcs12(b"MIIEAAIBAzCCA8YG\nCSqGSIb3DQEHAaCC"));
        // The PKCS#8 and PKCS#1 versions are 0, and SEC1's is 1.
        assert!(!is_pkcs12(&[0x30, 0x82, 0x04, 0x00, 0x02, 0x01, 0x00]));
        assert!(!is_pkcs12(b"-----BEGIN PRIVATE KEY-----"));
        assert!(!is_pkcs12(b""));
        assert!(!is_pkcs12(&[0x30, 0x84]));
    }
}
