//! A `composed` value rendered from its parts.
//!
//! Measured first and written second, into one buffer of exactly the rendered
//! length that zeroes itself, as the installer renders a template: a buffer
//! grown by reallocation leaves copies behind that nothing zeroes.

use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::secret::Secret;

/// One piece of a template, its reference already resolved.
pub(super) enum Part<'a> {
    /// Text copied as written.
    Literal(&'a str),
    /// A referenced entry's delivered text.
    Value(Secret),
}

/// The parts, concatenated.
///
/// # Errors
///
/// [`Error::SecretRead`] when a part cannot be written into the buffer.
pub(super) fn render(parts: &[Part<'_>]) -> Result<Secret> {
    let length = parts.iter().fold(0_usize, |total, part| {
        total.saturating_add(match part {
            Part::Literal(text) => text.len(),
            Part::Value(value) => value.len(),
        })
    });
    let mut rendered = Zeroizing::new(Vec::with_capacity(length));
    for part in parts {
        match part {
            Part::Literal(text) => rendered.extend_from_slice(text.as_bytes()),
            Part::Value(value) => value
                .write_to(&mut *rendered)
                .map_err(|cause| Error::SecretRead { cause })?,
        }
    }
    Secret::read_from(&mut rendered.as_slice())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn literals_and_values_concatenate() {
        let user = Secret::read_from(&mut &b"admin"[..]).expect("reads");
        let password = Secret::read_from(&mut &b"p@ss"[..]).expect("reads");
        let rendered = render(&[
            Part::Literal("postgres://"),
            Part::Value(user),
            Part::Literal(":"),
            Part::Value(password),
            Part::Literal("@db/app"),
        ])
        .expect("renders");
        let mut out = Vec::new();
        rendered.write_to(&mut out).expect("writes");
        assert_eq!(out, b"postgres://admin:p@ss@db/app");
    }
}
