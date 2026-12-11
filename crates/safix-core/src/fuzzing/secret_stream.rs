//! [`crate::Secret`]'s stream readers: a line, and lines up to a marker.

use std::io::{self, Read};

use crate::Secret;
use crate::fuzzing::{CANARY, assert_clean, exposed, holds_canary};

/// A reader that hands out its bytes in chunks of one to five, interrupts
/// every third call, and fails or ends when the bytes run out.
struct Chunked<'a> {
    rest: &'a [u8],
    calls: usize,
    fail_at_end: bool,
}

impl Read for Chunked<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        self.calls = self.calls.wrapping_add(1);
        if self.calls.checked_rem(3) == Some(0) {
            return Err(io::Error::from(io::ErrorKind::Interrupted));
        }
        let Some(&first) = self.rest.first() else {
            return if self.fail_at_end {
                Err(io::Error::other("the stream broke"))
            } else {
                Ok(0)
            };
        };
        let size = usize::from(first.checked_rem(5).unwrap_or_default())
            .saturating_add(1)
            .min(self.rest.len())
            .min(buffer.len());
        let (taken, rest) = self.rest.split_at(size);
        for (slot, byte) in buffer.iter_mut().zip(taken) {
            *slot = *byte;
        }
        self.rest = rest;
        Ok(size)
    }
}

/// The line before the first newline, when there is one.
fn line_of(data: &[u8]) -> Option<&[u8]> {
    data.iter()
        .position(|byte| *byte == b'\n')
        .and_then(|end| data.get(..end))
}

/// Every complete line, each with its newline, up to the first one that is the
/// marker alone.
fn until_marker(data: &[u8], marker: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut rest = data;
    while let Some(end) = rest.iter().position(|byte| *byte == b'\n') {
        let (line, after) = rest.split_at(end);
        if line == marker {
            break;
        }
        out.extend_from_slice(line);
        out.push(b'\n');
        rest = after.get(1..).unwrap_or_default();
    }
    out
}

/// Run the oracle on one input.
///
/// Read through a reader that chunks and interrupts, each reader returns what
/// splitting the bytes on newlines returns; and a stream that fails after the
/// value is refused without the value in the refusal.
///
/// # Panics
///
/// When a reader gives a wrong answer or a refusal carries the value.
pub fn oracle(input: &[u8]) {
    if holds_canary(input) {
        return;
    }
    let mut data = CANARY.as_bytes().to_vec();
    data.extend_from_slice(input);

    let chunked = |fail_at_end| Chunked {
        rest: &data,
        calls: 0,
        fail_at_end,
    };

    let line = Secret::read_line_from(&mut chunked(false))
        .ok()
        .map(|line| line.map(|value| exposed(&value)));
    assert_eq!(line, Some(line_of(&data).map(<[u8]>::to_vec)));

    for marker in ["EOF", "", "."] {
        let read =
            Secret::read_until_marker(&mut chunked(false), marker).map(|value| exposed(&value));
        assert_eq!(
            read.ok(),
            Some(until_marker(&data, marker.as_bytes())),
            "marker {marker:?}"
        );
    }

    if line_of(&data).is_none() {
        let refused = Secret::read_line_from(&mut chunked(true));
        assert!(refused.is_err(), "a broken stream was read as a line");
        if let Err(error) = refused {
            assert_clean(&error);
        }
    }
    if let Err(error) = Secret::read_until_marker(&mut chunked(true), "EOF") {
        assert_clean(&error);
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::oracle;
    use crate::fuzzing::{bytes, config};

    proptest! {
        #![proptest_config(config("secret_stream"))]

        #[test]
        fn any_bytes_hold(input in bytes()) {
            oracle(&input);
        }

        #[test]
        fn any_lines_hold(lines in proptest::collection::vec("(EOF|\\.|[a-z]{0,6})", 0..8), tail in "[a-z]{0,3}") {
            oracle(format!("{}\n{tail}", lines.join("\n")).as_bytes());
        }
    }
}
