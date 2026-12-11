//! The `composed` template: literal text, `${NAME}` references and `$$`.

use std::fmt::{Display, Formatter, Result as FmtResult};

use super::names;

/// One piece of a `composed` template.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Segment {
    /// Text copied as written, with every `$$` already read as one `$`.
    Literal(String),
    /// The value of the declaration whose variable is this name.
    Reference(String),
}

/// Why a template could not be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Malformed(&'static str);

impl Display for Malformed {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> FmtResult {
        formatter.write_str(self.0)
    }
}

impl std::error::Error for Malformed {}

/// Read a `composed` template into its segments.
///
/// A `$` not followed by `{` or `$` is literal, and so is every brace outside a
/// reference. Adjacent literal text is one segment.
///
/// # Errors
///
/// Refuses a `${` with no closing `}`, a reference whose name is not
/// `[A-Z][A-Z0-9_]*`.
pub fn parse(text: &str) -> Result<Vec<Segment>, Malformed> {
    let mut segments = Vec::new();
    let mut literal = String::new();
    let mut rest = text;
    while let Some(at) = rest.find('$') {
        let (before, from_dollar) = rest.split_at(at);
        literal.push_str(before);
        let after = from_dollar.get(1..).unwrap_or_default();
        if let Some(tail) = after.strip_prefix('$') {
            literal.push('$');
            rest = tail;
        } else if let Some(open) = after.strip_prefix('{') {
            let close = open
                .find('}')
                .ok_or(Malformed("opens a reference with ${ and never closes it"))?;
            let (name, tail) = open.split_at(close);
            if !names::is_environment_shaped(name) {
                return Err(Malformed("references a name that is not [A-Z][A-Z0-9_]*"));
            }
            if !literal.is_empty() {
                segments.push(Segment::Literal(std::mem::take(&mut literal)));
            }
            segments.push(Segment::Reference(name.to_owned()));
            rest = tail.get(1..).unwrap_or_default();
        } else {
            literal.push('$');
            rest = after;
        }
    }
    literal.push_str(rest);
    if !literal.is_empty() {
        segments.push(Segment::Literal(literal));
    }
    Ok(segments)
}

/// The names a template references, in order of first appearance.
pub(crate) fn references(segments: &[Segment]) -> Vec<&str> {
    let mut seen: Vec<&str> = Vec::new();
    for segment in segments {
        if let Segment::Reference(name) = segment
            && !seen.contains(&name.as_str())
        {
            seen.push(name);
        }
    }
    seen
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn references_literals_and_escapes_are_told_apart() {
        assert_eq!(
            parse("postgres://${USER}:$${PASS}@{host}/$x").unwrap(),
            vec![
                Segment::Literal("postgres://".into()),
                Segment::Reference("USER".into()),
                Segment::Literal(":${PASS}@{host}/$x".into()),
            ]
        );
    }

    #[test]
    fn an_unclosed_or_misnamed_reference_is_refused() {
        assert!(parse("${USER").is_err());
        assert!(parse("${user}").is_err());
        assert!(parse("${}").is_err());
    }
}
