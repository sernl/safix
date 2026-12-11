//! Bounded NDJSON framing: one UTF-8 JSON object per LF-terminated line.
//!
//! The decoder is incremental, so a frame split across any number of pipe
//! reads decodes to the same bytes as one read, and bounded, so a peer that
//! never sends LF is refused once the active limit is reached rather than
//! buffered without end.

use zeroize::Zeroizing;

use super::{Kind, ProtocolError};

/// The largest frame version 1 permits, in JSON bytes, excluding the LF.
pub const ABSOLUTE_MAX_FRAME_BYTES: usize = 1_048_576;

/// The smallest frame limit a peer may negotiate.
pub const MIN_FRAME_BYTES: usize = 4096;

const OVERSIZE: ProtocolError =
    ProtocolError::new(Kind::InvalidRequest, "frame exceeds the active limit");

/// An incremental decoder of LF-delimited frames under a byte limit.
pub struct FrameDecoder {
    limit: usize,
    payload: Zeroizing<Vec<u8>>,
}

impl std::fmt::Debug for FrameDecoder {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("FrameDecoder")
            .field("limit", &self.limit)
            .field("buffered", &self.payload.len())
            .finish()
    }
}

impl FrameDecoder {
    /// A decoder refusing any frame longer than `limit` JSON bytes.
    ///
    /// # Errors
    ///
    /// A `limit` outside [`MIN_FRAME_BYTES`] to [`ABSOLUTE_MAX_FRAME_BYTES`].
    pub fn new(limit: usize) -> Result<Self, ProtocolError> {
        validate_limit(limit)?;
        Ok(Self {
            limit,
            payload: Zeroizing::new(Vec::new()),
        })
    }

    /// The active limit.
    #[must_use]
    pub const fn limit(&self) -> usize {
        self.limit
    }

    /// Replace the limit, between frames only.
    ///
    /// # Errors
    ///
    /// A limit out of range, or a frame partly received.
    pub fn set_limit(&mut self, limit: usize) -> Result<(), ProtocolError> {
        validate_limit(limit)?;
        if !self.payload.is_empty() {
            return Err(ProtocolError::new(
                Kind::InvalidRequest,
                "the frame limit cannot change within a frame",
            ));
        }
        self.limit = limit;
        Ok(())
    }

    /// Whether bytes of an unterminated frame are held, which makes end of
    /// input a truncated frame rather than a clean disconnect.
    #[must_use]
    pub fn mid_frame(&self) -> bool {
        !self.payload.is_empty()
    }

    /// Feed bytes; every frame they complete, in order.
    ///
    /// # Errors
    ///
    /// An empty frame, a CR, a frame that is not UTF-8, or one longer than the
    /// limit. Every error is fatal to the session.
    pub fn push(&mut self, bytes: &[u8]) -> Result<Vec<Zeroizing<Vec<u8>>>, ProtocolError> {
        let mut frames = Vec::new();
        for &byte in bytes {
            match byte {
                b'\n' => {
                    if self.payload.is_empty() {
                        return Err(ProtocolError::new(Kind::InvalidRequest, "empty frame"));
                    }
                    if std::str::from_utf8(&self.payload).is_err() {
                        return Err(ProtocolError::new(
                            Kind::ParseError,
                            "frame payload is not UTF-8",
                        ));
                    }
                    frames.push(std::mem::replace(
                        &mut self.payload,
                        Zeroizing::new(Vec::new()),
                    ));
                }
                b'\r' => {
                    return Err(ProtocolError::new(
                        Kind::InvalidRequest,
                        "carriage return in a frame",
                    ));
                }
                _ => {
                    if self.payload.len() >= self.limit {
                        return Err(OVERSIZE);
                    }
                    self.reserve_one();
                    self.payload.push(byte);
                }
            }
        }
        Ok(frames)
    }

    /// Grow into a fresh zeroizing allocation, so a reallocation never frees
    /// an unwiped copy of a partial frame.
    fn reserve_one(&mut self) {
        if self.payload.len() < self.payload.capacity() {
            return;
        }
        let capacity = self
            .payload
            .capacity()
            .saturating_mul(2)
            .clamp(256.min(self.limit), self.limit);
        let mut grown = Zeroizing::new(Vec::with_capacity(capacity));
        grown.extend_from_slice(&self.payload);
        self.payload = grown;
    }
}

fn validate_limit(limit: usize) -> Result<(), ProtocolError> {
    if (MIN_FRAME_BYTES..=ABSOLUTE_MAX_FRAME_BYTES).contains(&limit) {
        Ok(())
    } else {
        Err(ProtocolError::new(
            Kind::InvalidParams,
            "frame limit outside 4096 to 1048576 bytes",
        ))
    }
}

/// One serialized object as a frame: the bytes and the terminating LF.
///
/// # Errors
///
/// A frame longer than `limit` JSON bytes is refused as
/// [`Kind::MessageTooLarge`] before any byte is written.
pub fn encode(payload: &[u8], limit: usize) -> Result<Zeroizing<Vec<u8>>, ProtocolError> {
    if payload.len() > limit {
        return Err(ProtocolError::new(
            Kind::MessageTooLarge,
            "the result does not fit the negotiated frame",
        ));
    }
    let mut frame = Zeroizing::new(Vec::with_capacity(payload.len().saturating_add(1)));
    frame.extend_from_slice(payload);
    frame.push(b'\n');
    Ok(frame)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decoder() -> FrameDecoder {
        FrameDecoder::new(MIN_FRAME_BYTES).unwrap()
    }

    #[test]
    fn a_frame_split_across_reads_decodes_whole() {
        let mut frames = decoder();
        let mut seen = Vec::new();
        for chunk in [&b"{\"a\""[..], b":", b"1}", b"\n{}\n"] {
            seen.extend(
                frames
                    .push(chunk)
                    .unwrap()
                    .into_iter()
                    .map(|frame| frame.to_vec()),
            );
        }
        assert_eq!(seen, vec![b"{\"a\":1}".to_vec(), b"{}".to_vec()]);
        assert!(!frames.mid_frame());
    }

    #[test]
    fn a_non_utf8_frame_is_refused() {
        let refused = decoder().push(&[0xff, b'\n']).unwrap_err();
        assert_eq!(refused.kind(), Kind::ParseError);
    }

    #[test]
    fn an_empty_frame_and_a_carriage_return_are_refused() {
        assert!(decoder().push(b"\n").is_err());
        assert!(decoder().push(b"{}\r\n").is_err());
    }

    #[test]
    fn the_limit_counts_json_bytes_only() {
        let mut frames = decoder();
        let exact = vec![b' '; MIN_FRAME_BYTES];
        assert_eq!(frames.push(&exact).unwrap().len(), 0);
        assert_eq!(frames.push(b"\n").unwrap().len(), 1);
        let over = vec![b' '; MIN_FRAME_BYTES.saturating_add(1)];
        assert_eq!(decoder().push(&over).unwrap_err(), OVERSIZE);
    }

    #[test]
    fn the_limit_changes_between_frames_only() {
        let mut frames = FrameDecoder::new(ABSOLUTE_MAX_FRAME_BYTES).unwrap();
        frames.push(b"{").unwrap();
        assert!(frames.set_limit(MIN_FRAME_BYTES).is_err());
        frames.push(b"}\n").unwrap();
        frames.set_limit(MIN_FRAME_BYTES).unwrap();
        assert_eq!(frames.limit(), MIN_FRAME_BYTES);
        assert!(FrameDecoder::new(MIN_FRAME_BYTES.saturating_sub(1)).is_err());
    }

    #[test]
    fn an_oversize_result_is_refused_before_writing() {
        let refused = encode(&[b' '; 10], 9).unwrap_err();
        assert_eq!(refused.kind(), Kind::MessageTooLarge);
        assert_eq!(encode(b"{}", 9).unwrap().as_slice(), b"{}\n");
    }
}
