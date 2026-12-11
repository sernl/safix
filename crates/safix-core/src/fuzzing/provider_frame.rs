//! [`crate::provider::frame`]: the bounded NDJSON frame decoder on the
//! provider's standard input.

use crate::fuzzing::holds_canary;
use crate::provider::Kind;
use crate::provider::frame::{FrameDecoder, MIN_FRAME_BYTES};

/// The frames and the first refusal one stream holds under `limit`, read
/// from the framing rules rather than from the decoder: a frame is the UTF-8,
/// non-empty, carriage-return-free bytes before each LF, and no frame may grow
/// past `limit` bytes.
fn model(stream: &[u8], limit: usize) -> (Vec<Vec<u8>>, Option<Kind>) {
    let mut frames = Vec::new();
    let mut held = Vec::new();
    for &byte in stream {
        if byte == b'\n' {
            if held.is_empty() {
                return (frames, Some(Kind::InvalidRequest));
            }
            if std::str::from_utf8(&held).is_err() {
                return (frames, Some(Kind::ParseError));
            }
            frames.push(std::mem::take(&mut held));
        } else if byte == b'\r' || held.len() == limit {
            return (frames, Some(Kind::InvalidRequest));
        } else {
            held.push(byte);
        }
    }
    (frames, None)
}

/// Run the oracle on one input.
///
/// The first four bytes choose chunk sizes and the rest is the stream. Fed
/// whole or in chunks, the decoder yields the frames the framing rules give
/// and fails with the first refusal they give; fed in chunks, the frames
/// before a refusal are a prefix of those; and no refusal and no decoder
/// state renders a frame's bytes.
///
/// # Panics
///
/// When the decoder gives a wrong answer or renders a payload.
pub fn oracle(input: &[u8]) {
    let (cuts, stream) = input.split_at(input.len().min(4));
    let (frames, refusal) = model(stream, MIN_FRAME_BYTES);

    let Ok(mut whole) = FrameDecoder::new(MIN_FRAME_BYTES) else {
        return;
    };
    match whole.push(stream) {
        Ok(read) => {
            assert_eq!(refusal, None);
            let read: Vec<Vec<u8>> = read.iter().map(|frame| frame.to_vec()).collect();
            assert_eq!(read, frames);
        }
        Err(error) => {
            assert_eq!(Some(error.kind()), refusal);
            assert!(!holds_canary(format!("{error:?} {whole:?}").as_bytes()));
        }
    }

    let Ok(mut chunked) = FrameDecoder::new(MIN_FRAME_BYTES) else {
        return;
    };
    let mut sizes = cuts
        .iter()
        .cycle()
        .map(|&cut| usize::from(cut).saturating_add(1));
    let mut rest = stream;
    let mut read = Vec::new();
    let mut first = None;
    while !rest.is_empty() {
        let size = sizes.next().unwrap_or(rest.len()).min(rest.len());
        let (chunk, after) = rest.split_at(size);
        rest = after;
        match chunked.push(chunk) {
            Ok(more) => read.extend(more.iter().map(|frame| frame.to_vec())),
            Err(error) => {
                first = Some(error.kind());
                break;
            }
        }
    }
    assert_eq!(first, refusal);
    assert!(
        frames.starts_with(&read),
        "a split stream gave other frames"
    );
    if refusal.is_none() {
        assert_eq!(read, frames);
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::oracle;
    use crate::fuzzing::{CANARY, bytes, config};
    use crate::provider::frame::{FrameDecoder, MIN_FRAME_BYTES, encode};
    use crate::provider::{Kind, ProtocolError};

    proptest! {
        #![proptest_config(config("provider_frame"))]

        #[test]
        fn any_bytes_hold(input in bytes()) {
            oracle(&input);
        }

        #[test]
        fn any_stream_of_frames_holds(cuts in any::<[u8; 4]>(), stream in "([a-z{}\":]{0,6}[\n\r]?){0,8}") {
            let mut input = cuts.to_vec();
            input.extend_from_slice(stream.as_bytes());
            oracle(&input);
        }

        #[test]
        fn a_frame_at_the_limit_is_read_and_one_over_is_refused(over in 0_usize..3) {
            let mut decoder = FrameDecoder::new(MIN_FRAME_BYTES).expect("the minimum is a limit");
            let mut stream = vec![b'a'; MIN_FRAME_BYTES.saturating_add(over)];
            stream.push(b'\n');
            let read = decoder.push(&stream).map(|frames| frames.len());
            if over == 0 {
                prop_assert_eq!(read, Ok(1));
            } else {
                prop_assert_eq!(read.map_err(ProtocolError::kind), Err(Kind::InvalidRequest));
            }
        }

        #[test]
        fn an_encoded_frame_reads_back(text in "[ -~]{0,64}") {
            let payload = format!("{CANARY}{text}");
            let frame = encode(payload.as_bytes(), MIN_FRAME_BYTES).expect("it fits");
            let mut decoder = FrameDecoder::new(MIN_FRAME_BYTES).expect("the minimum is a limit");
            let read = decoder.push(&frame).expect("a frame reads");
            prop_assert_eq!(read.len(), 1);
            prop_assert_eq!(read.first().map(|frame| frame.to_vec()), Some(payload.into_bytes()));
            oracle(&[[0_u8; 4].as_slice(), &frame].concat());
        }
    }
}
