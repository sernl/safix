//! The dotenv reader `safix import` and `safix init --from` read a source with.
//!
//! Readers of dotenv files disagree. A POSIX shell expands `$VAR` and a
//! leading `~`, runs a backtick, reads `\n` inside double quotes as two
//! characters and lets the last of two assignments win; python-dotenv and
//! docker compose interpolate `${VAR}` and read `\n` as a newline; other
//! readers keep all of it literal. An import is the one moment a value is
//! read, so a reading that silently picks one convention stores a value the
//! application may never have seen. This reader therefore accepts only the
//! constructs every convention reads the same way, and refuses the rest,
//! naming the line and the key and never the value.
//!
//! Accepted:
//!
//! - blank lines, and lines whose first non-blank character is `#`;
//! - an optional `export` followed by blanks;
//! - a key matching `[A-Za-z_][A-Za-z0-9_]*`, with blanks around `=`;
//! - an unquoted value, ending at the end of the line or at a `#` preceded by
//!   a blank, with surrounding blanks removed;
//! - a single-quoted value, literal byte for byte, which may span lines;
//! - a double-quoted value, which may span lines, whose only escapes are `\"`
//!   and `\\`.
//!
//! Refused: `$` and a backtick outside single quotes; any other backslash
//! escape inside double quotes; a backslash, a quote, `~`, or a shell control
//! character inside an unquoted value; a repeated key; an unterminated quote;
//! text after a closing quote; a line that is not an assignment; bytes that
//! are not UTF-8.
//!
//! `init` writes names and `import` writes ciphertext, so neither writes a
//! dotenv file. [`crate::age_dotenv`] does, one value at a time, and what it
//! uses is here beside the reader it has to agree with: [`locate`] says where
//! each value sits, [`encode`] spells a value every convention reads the same
//! way, and [`replace_value`] and [`append`] leave every other byte alone. That
//! caller changes one key of a file other tools write, so a construct only a
//! value's reading depends on is a finding about that value there, and refuses
//! nothing about the lines around it.

use std::ops::Range;

use zeroize::Zeroizing;

use super::Assignment;
use crate::error::{Error, Result};
use crate::secret::Secret;

const NOT_UTF8: &str = "the bytes are not UTF-8";
const NOT_AN_ASSIGNMENT: &str = "the line is not a KEY=value assignment";
const UNTERMINATED: &str = "the quote that opens the value is never closed";
const TEXT_AFTER_QUOTE: &str =
    "text follows the closing quote; only a comment after a blank may follow it";
const INTERPOLATION: &str = "the value holds a `$` outside single quotes, which dotenv readers \
     disagree on interpolating; write the value in single quotes";
const COMMAND: &str = "the value holds a backtick outside single quotes, which a shell runs as a \
     command; write the value in single quotes";
const ESCAPE: &str = "a double-quoted value holds a backslash escape other than \\\" or \\\\, which \
     dotenv readers disagree on; write the value in single quotes";
const UNSPELLABLE: &str = "the value holds both a single quote and a `$` or a backtick, which no \
     dotenv spelling reads alike everywhere";
const NOT_TEXT_ON_A_LINE: &str = "the value holds a NUL, a carriage return or bytes that are not \
     UTF-8, which a dotenv file cannot carry";
const SHELL_CHARACTER: &str = "an unquoted value holds a quote, a backslash, `~` or a shell control \
     character, which a shell interprets; write the value in single quotes";

/// Read every assignment of a dotenv file, in source order.
///
/// # Errors
///
/// [`Error::ImportSourceUnparsable`] for every refused construct listed in the
/// module documentation, carrying the line and, where one was read, the key.
/// [`Error::SecretRead`] cannot occur in practice: values are handed to
/// [`Secret`] from memory.
pub fn parse(bytes: &[u8]) -> Result<Vec<Assignment>> {
    let mut assignments: Vec<Assignment> = Vec::new();
    for located in locate(bytes)?.assignments {
        let assignment = Assignment {
            value: located.value.map_err(|reason| {
                refused(located.line, Some(located.key.clone()), reason.to_owned())
            })?,
            line: Some(located.line),
            key: located.key,
        };
        if let Some(earlier) = assignments.iter().find(|seen| seen.key == assignment.key) {
            return Err(refused(
                assignment.line.unwrap_or_default(),
                Some(assignment.key),
                format!(
                    "the key is assigned again after line {}, and dotenv readers disagree on \
                     which assignment wins",
                    earlier.line.unwrap_or_default()
                ),
            ));
        }
        assignments.push(assignment);
    }
    Ok(assignments)
}

/// One assignment, and where its value sits.
pub(crate) struct Located {
    pub(crate) key: String,
    pub(crate) line: usize,
    /// The value as it is spelled, quotes included.
    pub(crate) value_span: Range<usize>,
    /// The value, or why dotenv readers disagree on it.
    pub(crate) value: std::result::Result<Secret, &'static str>,
}

/// A dotenv file's assignments, and its whole-line comments without their line
/// ends, in source order.
pub(crate) struct File {
    pub(crate) assignments: Vec<Located>,
    pub(crate) comments: Vec<Range<usize>>,
}

/// Every assignment and comment of a dotenv file, and where each sits.
///
/// # Errors
///
/// [`Error::ImportSourceUnparsable`] where the lines themselves cannot be told
/// apart: bytes that are not UTF-8, a line that is not an assignment, an
/// unterminated quote, or text after a closing quote.
pub(crate) fn locate(bytes: &[u8]) -> Result<File> {
    if let Err(invalid) = std::str::from_utf8(bytes) {
        let line = bytes
            .get(..invalid.valid_up_to())
            .map_or(1, |valid| valid.split(|&byte| byte == b'\n').count());
        return Err(refused(line, None, NOT_UTF8.to_owned()));
    }
    let mut reader = Reader {
        bytes,
        at: 0,
        line: 1,
        comments: Vec::new(),
    };
    let mut assignments = Vec::new();
    while let Some(located) = reader.assignment()? {
        assignments.push(located);
    }
    Ok(File {
        assignments,
        comments: reader.comments,
    })
}

/// A value spelled so that every convention reads these bytes back: bare where
/// nothing in it means anything to a reader, else in single quotes, else in
/// double quotes.
///
/// # Errors
///
/// The reason no spelling carries it.
pub(crate) fn encode(value: &[u8]) -> std::result::Result<Zeroizing<Vec<u8>>, &'static str> {
    if std::str::from_utf8(value).is_err() || value.contains(&0) || value.contains(&b'\r') {
        return Err(NOT_TEXT_ON_A_LINE);
    }
    let bare = |byte: &u8| byte.is_ascii_alphanumeric() || b"_-./:@%+,=".contains(byte);
    if value.iter().all(bare) {
        return Ok(Zeroizing::new(value.to_vec()));
    }
    let quote = if value.contains(&b'\'') { b'"' } else { b'\'' };
    if quote == b'"' && (value.contains(&b'$') || value.contains(&b'`')) {
        return Err(UNSPELLABLE);
    }
    let room = value.len().saturating_mul(2).saturating_add(2);
    let mut spelled = Zeroizing::new(Vec::with_capacity(room));
    spelled.push(quote);
    for &byte in value {
        if quote == b'"' && matches!(byte, b'"' | b'\\') {
            spelled.push(b'\\');
        }
        spelled.push(byte);
    }
    spelled.push(quote);
    Ok(spelled)
}

/// `text` with `replacement` in place of the bytes at `span`.
pub(crate) fn splice(text: &[u8], span: &Range<usize>, replacement: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut spliced = Zeroizing::new(Vec::with_capacity(
        text.len().saturating_add(replacement.len()),
    ));
    spliced.extend_from_slice(text.get(..span.start).unwrap_or_default());
    spliced.extend_from_slice(replacement);
    spliced.extend_from_slice(text.get(span.end..).unwrap_or_default());
    spliced
}

/// `text` with an encoded value in place of the one at `span`, a blank kept
/// before a comment that follows it.
pub(crate) fn replace_value(
    text: &[u8],
    span: &Range<usize>,
    encoded: &[u8],
) -> Zeroizing<Vec<u8>> {
    if text.get(span.end) != Some(&b'#') {
        return splice(text, span, encoded);
    }
    let mut spaced = Zeroizing::new(Vec::with_capacity(encoded.len().saturating_add(1)));
    spaced.extend_from_slice(encoded);
    spaced.push(b' ');
    splice(text, span, &spaced)
}

/// `text` with one more line at its end, the last one closed first.
pub(crate) fn append_line(text: &[u8], line: &[u8]) -> Zeroizing<Vec<u8>> {
    let room = text.len().saturating_add(line.len()).saturating_add(2);
    let mut grown = Zeroizing::new(Vec::with_capacity(room));
    grown.extend_from_slice(text);
    if !text.is_empty() && !text.ends_with(b"\n") {
        grown.push(b'\n');
    }
    grown.extend_from_slice(line);
    grown.push(b'\n');
    grown
}

/// `text` with an encoded value assigned to a new key at its end.
pub(crate) fn append(text: &[u8], key: &str, encoded: &[u8]) -> Zeroizing<Vec<u8>> {
    let room = key.len().saturating_add(encoded.len()).saturating_add(1);
    let mut line = Zeroizing::new(Vec::with_capacity(room));
    line.extend_from_slice(key.as_bytes());
    line.push(b'=');
    line.extend_from_slice(encoded);
    append_line(text, &line)
}

fn refused(line: usize, key: Option<String>, reason: String) -> Error {
    Error::ImportSourceUnparsable {
        line: Some(line),
        key,
        reason,
    }
}

struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
    line: usize,
    comments: Vec<Range<usize>>,
}

/// A value read to its end, or why dotenv readers disagree on it.
type Value = std::result::Result<Zeroizing<Vec<u8>>, &'static str>;

impl Reader<'_> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.at).copied()
    }

    fn advance(&mut self) {
        self.at = self.at.saturating_add(1);
    }

    fn bump(&mut self) -> Option<u8> {
        let byte = self.peek()?;
        self.at = self.at.saturating_add(1);
        if byte == b'\n' {
            self.line = self.line.saturating_add(1);
        }
        Some(byte)
    }

    fn skip_blanks(&mut self) -> bool {
        let start = self.at;
        while matches!(self.peek(), Some(b' ' | b'\t')) {
            self.advance();
        }
        self.at > start
    }

    fn at_line_end(&self) -> bool {
        match self.peek() {
            None | Some(b'\n') => true,
            Some(b'\r') => matches!(
                self.bytes.get(self.at.saturating_add(1)),
                None | Some(b'\n')
            ),
            Some(_) => false,
        }
    }

    fn end_line(&mut self) {
        if self.peek() == Some(b'\r') {
            self.advance();
        }
        self.bump();
    }

    fn skip_comment(&mut self) {
        while !matches!(self.peek(), None | Some(b'\n')) {
            self.advance();
        }
    }

    fn assignment(&mut self) -> Result<Option<Located>> {
        loop {
            let start = self.at;
            self.skip_blanks();
            if self.peek().is_none() {
                return Ok(None);
            }
            if self.peek() == Some(b'#') {
                self.skip_comment();
                self.comments.push(start..self.at);
            } else if self.at_line_end() {
                self.end_line();
            } else {
                break;
            }
        }
        let line = self.line;
        self.export_prefix();
        let Some(key) = self.key() else {
            return Err(refused(line, None, NOT_AN_ASSIGNMENT.to_owned()));
        };
        self.skip_blanks();
        if self.peek() != Some(b'=') {
            return Err(refused(line, Some(key), NOT_AN_ASSIGNMENT.to_owned()));
        }
        self.advance();
        self.skip_blanks();
        let quoted = matches!(self.peek(), Some(b'\'' | b'"'));
        let start = self.at;
        let value = match self.peek() {
            Some(b'\'') => self.single_quoted(),
            Some(b'"') => self.double_quoted(),
            _ => Ok(self.unquoted()),
        };
        let value = match value {
            Ok(value) => value,
            Err(reason) => return Err(refused(line, Some(key), reason.to_owned())),
        };
        let mut value_span = start..self.at;
        if !quoted {
            let spelled = self.bytes.get(value_span.clone()).unwrap_or_default();
            value_span.end = start.saturating_add(spelled.trim_ascii_end().len());
        }
        if quoted {
            let blank = self.skip_blanks();
            if !self.at_line_end() && (!blank || self.peek() != Some(b'#')) {
                return Err(refused(line, Some(key), TEXT_AFTER_QUOTE.to_owned()));
            }
        }
        if self.peek() == Some(b'#') {
            self.skip_comment();
        }
        self.end_line();
        Ok(Some(Located {
            key,
            line,
            value_span,
            value: match value {
                Ok(value) => Ok(Secret::read_from(&mut value.as_slice())?),
                Err(reason) => Err(reason),
            },
        }))
    }

    fn export_prefix(&mut self) {
        let rest = self.bytes.get(self.at..).unwrap_or_default();
        if rest.starts_with(b"export") && matches!(rest.get(6), Some(b' ' | b'\t')) {
            self.at = self.at.saturating_add(6);
            self.skip_blanks();
        }
    }

    fn key(&mut self) -> Option<String> {
        let start = self.at;
        if !matches!(self.peek(), Some(byte) if byte.is_ascii_alphabetic() || byte == b'_') {
            return None;
        }
        while matches!(self.peek(), Some(byte) if byte.is_ascii_alphanumeric() || byte == b'_') {
            self.advance();
        }
        let key = self.bytes.get(start..self.at)?;
        Some(key.iter().map(|&byte| char::from(byte)).collect())
    }

    /// A buffer that holds any value read from here without reallocating, so
    /// no unzeroed copy of a partial value is left behind by growth.
    fn buffer(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(Vec::with_capacity(self.bytes.len().saturating_sub(self.at)))
    }

    /// The outer refusal is a quote that never closes, past which no line can be
    /// told from another; the inner one is about this value alone.
    fn single_quoted(&mut self) -> std::result::Result<Value, &'static str> {
        let mut value = self.buffer();
        self.advance();
        loop {
            match self.bump() {
                None => return Err(UNTERMINATED),
                Some(b'\'') => return Ok(Ok(value)),
                Some(byte) => value.push(byte),
            }
        }
    }

    fn double_quoted(&mut self) -> std::result::Result<Value, &'static str> {
        let mut value = self.buffer();
        let mut disputed = None;
        self.advance();
        loop {
            match self.bump() {
                None => return Err(UNTERMINATED),
                Some(b'"') => return Ok(disputed.map_or(Ok(value), Err)),
                Some(b'\\') => match self.bump() {
                    Some(escaped @ (b'"' | b'\\')) => value.push(escaped),
                    None => return Err(UNTERMINATED),
                    Some(_) => disputed = disputed.or(Some(ESCAPE)),
                },
                Some(b'$') => disputed = disputed.or(Some(INTERPOLATION)),
                Some(b'`') => disputed = disputed.or(Some(COMMAND)),
                Some(byte) => value.push(byte),
            }
        }
    }

    fn unquoted(&mut self) -> Value {
        let mut value = self.buffer();
        let mut disputed = None;
        while !self.at_line_end() {
            let Some(byte) = self.peek() else { break };
            let after_blank = self
                .at
                .checked_sub(1)
                .and_then(|previous| self.bytes.get(previous))
                .is_some_and(|&previous| previous == b' ' || previous == b'\t');
            match byte {
                b'#' if after_blank => break,
                b'$' => disputed = disputed.or(Some(INTERPOLATION)),
                b'`' => disputed = disputed.or(Some(COMMAND)),
                b'\'' | b'"' | b'\\' | b'~' | b';' | b'&' | b'|' | b'<' | b'>' | b'(' | b')' => {
                    disputed = disputed.or(Some(SHELL_CHARACTER));
                }
                _ => value.push(byte),
            }
            self.advance();
        }
        while value
            .last()
            .is_some_and(|&byte| byte == b' ' || byte == b'\t')
        {
            value.pop();
        }
        disputed.map_or(Ok(value), Err)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    type Read = (String, usize, Vec<u8>);

    fn bytes_of(value: &Secret) -> Vec<u8> {
        let mut bytes = Vec::new();
        value
            .write_to(&mut bytes)
            .expect("a write to memory succeeds");
        bytes
    }

    fn read(input: &str) -> Vec<Read> {
        parse(input.as_bytes())
            .expect("accepted")
            .into_iter()
            .map(|assignment| {
                let value = bytes_of(&assignment.value);
                (assignment.key, assignment.line.unwrap_or_default(), value)
            })
            .collect()
    }

    fn one(key: &str, line: usize, value: &[u8]) -> Read {
        (key.to_owned(), line, value.to_vec())
    }

    fn refusal(input: &[u8]) -> (Option<usize>, Option<String>, String) {
        let refusal = parse(input).err().expect("refused");
        let Error::ImportSourceUnparsable { line, key, reason } = refusal else {
            unreachable!("refused for another reason: {refusal}");
        };
        (line, key, reason)
    }

    #[test]
    fn comments_blanks_and_export_are_skipped() {
        assert_eq!(
            read("# head\n\n  export A=1\nB = two # note\n"),
            vec![one("A", 3, b"1"), one("B", 4, b"two")]
        );
    }

    #[test]
    fn a_single_quoted_value_spans_lines_byte_for_byte() {
        assert_eq!(
            read("K='a\\n$b\n`c`\nd'\nL=x\n"),
            vec![one("K", 1, b"a\\n$b\n`c`\nd"), one("L", 4, b"x")]
        );
    }

    #[test]
    fn a_double_quoted_value_takes_two_escapes() {
        assert_eq!(
            read("K=\"say \\\"hi\\\" \\\\ there\"\n"),
            vec![one("K", 1, b"say \"hi\" \\ there")]
        );
    }

    #[test]
    fn a_hash_without_a_blank_before_it_is_part_of_the_value() {
        assert_eq!(read("K=a#b\n"), vec![one("K", 1, b"a#b")]);
        assert_eq!(read("K= #b\n"), vec![one("K", 1, b"")]);
    }

    #[test]
    fn crlf_line_ends_are_line_ends() {
        assert_eq!(
            read("A=1\r\nB='2'\r\n"),
            vec![one("A", 1, b"1"), one("B", 2, b"2")]
        );
    }

    #[test]
    fn interpolation_is_refused_unquoted_and_double_quoted() {
        let (line, key, reason) = refusal(b"A=1\nURL=\"postgres://${USER}@db\"\n");
        assert_eq!((line, key.as_deref()), (Some(2), Some("URL")));
        assert!(reason.contains("interpolating"), "{reason}");
        assert!(refusal(b"URL=$HOME\n").2.contains("interpolating"));
    }

    #[test]
    fn a_newline_escape_is_refused() {
        assert!(refusal(b"K=\"a\\nb\"\n").2.contains("backslash escape"));
    }

    #[test]
    fn a_repeated_key_names_both_lines() {
        let (line, key, reason) = refusal(b"K=1\nL=2\nK=3\n");
        assert_eq!((line, key.as_deref()), (Some(3), Some("K")));
        assert!(reason.contains("after line 1"), "{reason}");
    }

    #[test]
    fn malformed_lines_are_refused() {
        assert_eq!(refusal(b"K='open\n").2, UNTERMINATED);
        assert_eq!(refusal(b"K='x'y\n").2, TEXT_AFTER_QUOTE);
        assert_eq!(refusal(b"just words\n").2, NOT_AN_ASSIGNMENT);
        assert_eq!(refusal(b"1K=x\n").2, NOT_AN_ASSIGNMENT);
        assert_eq!(refusal(b"K=a;b\n").2, SHELL_CHARACTER);
        assert_eq!(refusal(b"K=~/x\n").2, SHELL_CHARACTER);
        assert_eq!(refusal(b"A=1\nK=\xff\n").0, Some(2));
    }

    #[test]
    fn a_replaced_value_keeps_the_rest_of_its_line_and_the_file() {
        let text = b"# c\nexport A = old  # note\nB=\"${X}\"\nC= #empty\r\nD='x\ny'\n";
        let set = |key: &str, value: &[u8]| {
            let file = locate(text).expect("lines that can be told apart");
            let held = file
                .assignments
                .into_iter()
                .find(|one| one.key == key)
                .expect("the key");
            let encoded = encode(value).expect("a value with a spelling");
            String::from_utf8(replace_value(text, &held.value_span, &encoded).to_vec())
                .expect("text")
        };
        assert_eq!(
            set("A", b"new one"),
            "# c\nexport A = 'new one'  # note\nB=\"${X}\"\nC= #empty\r\nD='x\ny'\n"
        );
        assert_eq!(
            set("C", b"now"),
            "# c\nexport A = old  # note\nB=\"${X}\"\nC= now #empty\r\nD='x\ny'\n"
        );
        assert_eq!(
            set("D", b"z"),
            "# c\nexport A = old  # note\nB=\"${X}\"\nC= #empty\r\nD=z\n"
        );
    }

    #[test]
    fn a_value_no_spelling_carries_is_refused() {
        assert_eq!(encode(b"it's $x").err(), Some(UNSPELLABLE));
        assert_eq!(encode(b"a\rb").err(), Some(NOT_TEXT_ON_A_LINE));
        assert_eq!(encode(b"\xff").err(), Some(NOT_TEXT_ON_A_LINE));
    }

    mod properties {
        use proptest::prelude::*;

        use super::super::{append, encode, locate, parse, replace_value};
        use super::bytes_of;
        use crate::error::Error;
        use crate::fuzzing::CANARY;

        /// The test-only encoder: single quotes when the value holds none,
        /// otherwise double quotes with the two escapes this reader accepts.
        fn test_encoded(key: &str, value: &str) -> String {
            if value.contains('\'') {
                let escaped = value.replace('\\', "\\\\").replace('"', "\\\"");
                format!("{key}=\"{escaped}\"\n")
            } else {
                format!("{key}='{value}'\n")
            }
        }

        fn assignments() -> impl Strategy<Value = Vec<(String, String)>> {
            proptest::collection::btree_map(
                "[A-Za-z_][A-Za-z0-9_]{0,8}",
                "[ -#%-_a-~\t\n]{0,24}",
                0..6,
            )
            .prop_map(|map| map.into_iter().collect())
        }

        proptest! {
            /// A value written over one key, or appended, reads back as itself
            /// and every other assignment reads as it did.
            #[test]
            fn a_written_value_reads_back_and_moves_nothing_else(
                pairs in assignments(),
                at in 0usize..7,
                value in "[ -~\t\n]{0,24}",
            ) {
                let text: String = pairs.iter().map(|(key, value)| test_encoded(key, value)).collect();
                let Ok(encoded) = encode(value.as_bytes()) else { return Ok(()) };
                let mut expected: Vec<(String, Vec<u8>)> = pairs
                    .into_iter()
                    .map(|(key, value)| (key, value.into_bytes()))
                    .collect();
                let written = if let Some(held) = expected.get_mut(at) {
                    held.1 = value.into_bytes();
                    let file = locate(text.as_bytes()).expect("an encoded file is accepted");
                    let span = file.assignments.get(at).expect("the same key").value_span.clone();
                    replace_value(text.as_bytes(), &span, &encoded)
                } else {
                    expected.push(("APPENDED_KEY".to_owned(), value.into_bytes()));
                    append(text.as_bytes(), "APPENDED_KEY", &encoded)
                };
                let read: Vec<(String, Vec<u8>)> = parse(&written)
                    .expect("a written file is accepted")
                    .iter()
                    .map(|assignment| (assignment.key.clone(), bytes_of(&assignment.value)))
                    .collect();
                prop_assert_eq!(read, expected);
            }

            #[test]
            fn an_encoded_file_reads_back_as_written(pairs in assignments()) {
                let text: String = pairs.iter().map(|(key, value)| test_encoded(key, value)).collect();
                let read: Vec<(String, Vec<u8>)> = parse(text.as_bytes())
                    .expect("an encoded file is accepted")
                    .iter()
                    .map(|assignment| (assignment.key.clone(), bytes_of(&assignment.value)))
                    .collect();
                let expected: Vec<(String, Vec<u8>)> = pairs
                    .into_iter()
                    .map(|(key, value)| (key, value.into_bytes()))
                    .collect();
                prop_assert_eq!(read, expected);
            }

            #[test]
            fn no_refusal_carries_a_value(
                prefix in "[ -~]{0,8}",
                shape in 0usize..8,
            ) {
                let value = format!("{prefix}{CANARY}");
                let text = match shape {
                    0 => format!("K=\"{value}$x\"\n"),
                    1 => format!("K='{value}\n"),
                    2 => format!("K=\"{value}\\n\"\n"),
                    3 => format!("K={value};\n"),
                    4 => format!("K='{value}'trail\n"),
                    5 => format!("K='{value}'\nK='{value}'\n"),
                    6 => format!("K=`{value}`\n"),
                    _ => format!("{value}\n"),
                };
                let mut bytes = text.into_bytes();
                if shape == 7 {
                    bytes.push(0xff);
                }
                if let Err(refusal) = parse(&bytes) {
                    let ours = matches!(refusal, Error::ImportSourceUnparsable { .. });
                    let shown = refusal.to_string().contains(CANARY);
                    let debugged = format!("{refusal:?}").contains(CANARY);
                    prop_assert!(ours);
                    prop_assert!(!shown);
                    prop_assert!(!debugged);
                }
            }
        }
    }
}
