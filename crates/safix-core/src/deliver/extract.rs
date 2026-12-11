//! One field selected out of a structured value, as `extract` declares.
//!
//! JSON fields are addressed by RFC 6901 pointers. INI fields use the same
//! pointer syntax with exactly two tokens, `/<section>/<key>`, or one token for a
//! key before the first section header. The INI reader works over bytes and
//! keeps nothing it does not return.

use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::secret::Secret;

/// The field `pointer` selects out of `value`, read as `format`.
///
/// # Errors
///
/// [`Error::ExtractionFailed`] naming the entry, the format and the pointer
/// when the document does not parse, the pointer selects nothing, or what it
/// selects is not text.
pub(crate) fn extract(entry: &str, format: &str, pointer: &str, value: &Secret) -> Result<Secret> {
    let failed = || Error::ExtractionFailed {
        entry: entry.to_owned(),
        format: format.to_owned(),
        pointer: pointer.to_owned(),
    };
    let mut text = Zeroizing::new(Vec::with_capacity(value.len()));
    value
        .write_to(&mut *text)
        .map_err(|cause| Error::SecretRead { cause })?;
    match format {
        "json" => crate::ciphertext::extract_pointer(&text, pointer).ok_or_else(failed),
        "ini" => {
            let field = ini(&text, pointer).ok_or_else(failed)?;
            Secret::read_from(&mut &*field)
        }
        _ => Err(failed()),
    }
}

/// The value of `/<section>/<key>`, or of `/<key>` before any section.
fn ini<'text>(text: &'text [u8], pointer: &str) -> Option<&'text [u8]> {
    let tokens: Vec<String> = pointer
        .strip_prefix('/')?
        .split('/')
        .map(|token| token.replace("~1", "/").replace("~0", "~"))
        .collect();
    let (want_section, want_key) = match tokens.as_slice() {
        [key] => ("", key.as_str()),
        [section, key] => (section.as_str(), key.as_str()),
        _ => return None,
    };
    let mut section: &[u8] = b"";
    for raw in text.split(|byte| *byte == b'\n') {
        let line = trim(raw.strip_suffix(b"\r").unwrap_or(raw));
        if line.is_empty() || line.starts_with(b";") || line.starts_with(b"#") {
            continue;
        }
        if let Some(inner) = line
            .strip_prefix(b"[")
            .and_then(|rest| rest.strip_suffix(b"]"))
        {
            section = trim(inner);
            continue;
        }
        let at = line.iter().position(|byte| *byte == b'=')?;
        let (key, rest) = line.split_at(at);
        if section == want_section.as_bytes() && trim(key) == want_key.as_bytes() {
            return Some(trim(rest.get(1..).unwrap_or_default()));
        }
    }
    None
}

/// The bytes without leading or trailing spaces and tabs.
fn trim(bytes: &[u8]) -> &[u8] {
    let start = bytes
        .iter()
        .position(|byte| !matches!(byte, b' ' | b'\t'))
        .unwrap_or(bytes.len());
    let end = bytes
        .iter()
        .rposition(|byte| !matches!(byte, b' ' | b'\t'))
        .map_or(start, |at| at.saturating_add(1));
    bytes.get(start..end).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn secret(bytes: &[u8]) -> Secret {
        Secret::read_from(&mut &bytes[..]).expect("a slice reads")
    }

    fn field(format: &str, pointer: &str, document: &[u8]) -> Option<Vec<u8>> {
        let value = extract("entry", format, pointer, &secret(document)).ok()?;
        let mut out = Vec::new();
        value.write_to(&mut out).expect("a vector accepts");
        Some(out)
    }

    #[test]
    fn a_json_pointer_selects_a_nested_field() {
        let document = br#"{"database":{"password":"pw","a/b":{"~":"x"}},"list":["zero"]}"#;
        assert_eq!(
            field("json", "/database/password", document).as_deref(),
            Some(&b"pw"[..])
        );
        assert_eq!(
            field("json", "/database/a~1b/~0", document).as_deref(),
            Some(&b"x"[..])
        );
        assert_eq!(
            field("json", "/list/0", document).as_deref(),
            Some(&b"zero"[..])
        );
        assert_eq!(field("json", "/database", document), None);
        assert_eq!(field("json", "/missing", document), None);
        assert_eq!(field("json", "database", document), None);
    }

    #[test]
    fn an_ini_pointer_selects_a_section_key() {
        let document = b"top = 1\n[database]\n; comment\nuser = admin\r\npassword =  p=w \n";
        assert_eq!(
            field("ini", "/database/password", document).as_deref(),
            Some(&b"p=w"[..])
        );
        assert_eq!(field("ini", "/top", document).as_deref(), Some(&b"1"[..]));
        assert_eq!(field("ini", "/database/missing", document), None);
        assert_eq!(field("ini", "/a/b/c", document), None);
    }

    #[test]
    fn a_refusal_names_no_value() {
        let refusal = extract("db", "json", "/x", &secret(b"CANARY"))
            .err()
            .expect("refused");
        assert!(!refusal.to_string().contains("CANARY"));
        assert!(refusal.to_string().contains("db"));
    }
}
