//! The endpoint's standard output, written against a bound.
//!
//! The descriptor is put in non-blocking mode once, and a frame is written in
//! as many writes as the pipe takes. When the pipe is full the writer waits in
//! `poll` for room, never past the frame's bound, and starts no write at or
//! after it. A reader that stops reading therefore holds the endpoint until
//! the bound and no longer.
//!
//! A frame stopped part-way leaves the stream inside a frame for good: the
//! next byte written would continue it, so no later frame could be read
//! apart from it. The session ends instead, and its reader meets end of input
//! in the middle of a frame, which a version 1 decoder refuses as a truncated
//! frame rather than decoding.
//!
//! The non-blocking flag belongs to the open file description, which every
//! duplicate of the same end shares: a shell's own standard output, or a
//! caller's copy of the descriptor. So the writer turns the flag on only if it
//! was off, and turns it off again when it is dropped, which a return, an
//! error and an unwinding panic all do. A process killed outright leaves it
//! on; the command's signal handler covers the signals it catches.

use std::io;
use std::os::fd::AsFd;
use std::time::Instant;

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::fs::{OFlags, fcntl_getfl, fcntl_setfl};
use rustix::io::Errno;

/// How much of a frame reached the output.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Written {
    /// Every byte, the terminating LF included.
    Whole,
    /// No byte: the bound passed before the output took any. The stream is
    /// still between frames.
    Unsent,
    /// Some bytes and not the LF: the stream is inside a frame and can carry
    /// nothing more.
    Cut,
}

/// Where frames go.
pub(super) trait Output {
    /// Write `frame`, starting no write at or after `bound`.
    ///
    /// # Errors
    ///
    /// A write or a wait that fails other than by being interrupted or by
    /// the output being full, such as a reader that closed its end.
    fn write_frame(&mut self, frame: &[u8], bound: Instant) -> io::Result<Written>;
}

/// A pipe, or any descriptor, written without blocking.
pub(super) struct Pipe<F: AsFd> {
    descriptor: F,
    /// Whether this writer turned the non-blocking flag on, and so turns it
    /// off when dropped.
    set_here: bool,
}

impl<F: AsFd> Pipe<F> {
    /// Put `descriptor` in non-blocking mode for as long as this lives.
    ///
    /// # Errors
    ///
    /// The descriptor's flags cannot be read or set.
    pub(super) fn new(descriptor: F) -> io::Result<Self> {
        let flags = fcntl_getfl(&descriptor)?;
        let set_here = !flags.contains(OFlags::NONBLOCK);
        if set_here {
            fcntl_setfl(&descriptor, flags | OFlags::NONBLOCK)?;
        }
        Ok(Self {
            descriptor,
            set_here,
        })
    }
}

impl<F: AsFd> Drop for Pipe<F> {
    /// Turn off exactly the flag [`Pipe::new`] turned on, leaving any other
    /// change to the description's flags in place.
    fn drop(&mut self) {
        if self.set_here
            && let Ok(flags) = fcntl_getfl(&self.descriptor)
        {
            let _ = fcntl_setfl(&self.descriptor, flags.difference(OFlags::NONBLOCK));
        }
    }
}

impl<F: AsFd> Output for Pipe<F> {
    fn write_frame(&mut self, frame: &[u8], bound: Instant) -> io::Result<Written> {
        let mut rest = frame;
        while !rest.is_empty() {
            let Some(left) = bound
                .checked_duration_since(Instant::now())
                .filter(|left| !left.is_zero())
            else {
                return Ok(if rest.len() == frame.len() {
                    Written::Unsent
                } else {
                    Written::Cut
                });
            };
            match rustix::io::write(&self.descriptor, rest) {
                Ok(count) => rest = rest.get(count..).unwrap_or_default(),
                Err(Errno::INTR) => (),
                // `EWOULDBLOCK` is the same number on linux and darwin.
                Err(Errno::AGAIN) => {
                    let timeout = Timespec::try_from(left).map_err(io::Error::other)?;
                    let mut wanted = [PollFd::new(&self.descriptor, PollFlags::OUT)];
                    match poll(&mut wanted, Some(&timeout)) {
                        // Room, a closed reader the next write reports, or
                        // the bound, which the next turn sees.
                        Ok(_) | Err(Errno::INTR) => (),
                        Err(cause) => return Err(cause.into()),
                    }
                }
                Err(cause) => return Err(cause.into()),
            }
        }
        Ok(Written::Whole)
    }
}

#[cfg(test)]
mod tests {
    use std::io::Read as _;
    use std::os::fd::OwnedFd;
    use std::time::Duration;

    use super::*;

    /// A pipe no process another test starts meanwhile inherits an end of.
    fn pipe() -> (OwnedFd, OwnedFd) {
        let (reader, writer) = std::io::pipe().unwrap();
        (reader.into(), writer.into())
    }

    /// A pipe whose write end has no room left.
    fn full_pipe() -> (OwnedFd, Pipe<OwnedFd>) {
        let (reader, writer) = pipe();
        let writer = Pipe::new(writer).unwrap();
        for chunk in [4096, 1] {
            let filler = vec![b'x'; chunk];
            while rustix::io::write(&writer.descriptor, &filler).is_ok() {}
        }
        (reader, writer)
    }

    /// Everything left in `reader` once every write end is closed.
    fn rest(reader: OwnedFd) -> Vec<u8> {
        let mut bytes = Vec::new();
        std::fs::File::from(reader).read_to_end(&mut bytes).unwrap();
        bytes
    }

    fn frame(len: usize) -> Vec<u8> {
        let mut frame = vec![b'v'; len];
        frame.push(b'\n');
        frame
    }

    /// A reader that never reads holds a frame larger than the room it left
    /// until the bound and no longer, and what reached it is no frame.
    #[test]
    fn a_reader_that_stops_reading_stops_the_write_at_the_bound() {
        let (reader, mut writer) = full_pipe();
        // One page of room, so the frame is cut rather than never started.
        let mut page = vec![0_u8; 4096];
        rustix::io::read(&reader, &mut page).unwrap();
        let started = Instant::now();
        let bound = started.checked_add(Duration::from_millis(300)).unwrap();
        let written = writer.write_frame(&frame(3 * 4096), bound).unwrap();
        let elapsed = started.elapsed();
        assert!(elapsed >= Duration::from_millis(300), "{elapsed:?}");
        assert!(elapsed < Duration::from_secs(2), "{elapsed:?}");
        if cfg!(target_os = "linux") {
            assert_eq!(written, Written::Cut);
        } else {
            assert_ne!(written, Written::Whole);
        }
        drop(writer);
        let delivered = rest(reader);
        assert!(!delivered.contains(&b'\n'));
        let taken = delivered
            .iter()
            .position(|byte| *byte == b'v')
            .map_or(0, |at| delivered.len().saturating_sub(at));
        assert!(taken < 3 * 4096, "{taken}");
    }

    #[test]
    fn a_full_pipe_takes_no_byte_of_a_frame_past_its_bound() {
        let (reader, mut writer) = full_pipe();
        let bound = Instant::now()
            .checked_add(Duration::from_millis(100))
            .unwrap();
        assert_eq!(
            writer.write_frame(&frame(16), bound).unwrap(),
            Written::Unsent
        );
        drop(writer);
        assert!(!rest(reader).contains(&b'v'));
    }

    /// A reader that drains a frame many times the pipe's size in small,
    /// slow reads gets all of it while the bound holds.
    #[test]
    fn a_slow_reader_within_the_bound_gets_the_whole_frame() {
        let (reader, writer) = pipe();
        let mut writer = Pipe::new(writer).unwrap();
        let len = 512 * 1024;
        let drained = std::thread::spawn(move || {
            let mut reader = std::fs::File::from(reader);
            let mut bytes = Vec::new();
            let mut chunk = [0_u8; 16 * 1024];
            loop {
                let count = reader.read(&mut chunk).unwrap();
                if count == 0 {
                    return bytes;
                }
                bytes.extend_from_slice(chunk.get(..count).unwrap());
                std::thread::sleep(Duration::from_millis(2));
            }
        });
        let bound = Instant::now().checked_add(Duration::from_secs(30)).unwrap();
        assert_eq!(
            writer.write_frame(&frame(len), bound).unwrap(),
            Written::Whole
        );
        drop(writer);
        assert_eq!(drained.join().unwrap(), frame(len));
    }
}
