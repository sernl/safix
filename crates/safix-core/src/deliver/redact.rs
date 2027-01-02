//! Masking delivered values in the output of the command `safix run` starts.
//!
//! [`Redactor`] is an Aho-Corasick automaton over every form of every value a
//! run masks; [`Stream`] runs it over one output stream and replaces each match
//! with [`MASK`]; [`pump`] carries a child's standard output and standard error
//! through one stream each to safix's own.
//!
//! What is matched is exact bytes: the value, the value less one trailing line
//! break, and for each of those its standard and URL-safe base64 (padded,
//! unpadded, and the characters that do not depend on what precedes the value
//! inside a longer base64 text), its RFC 3986 percent-encoding with upper- and
//! lower-case hexadecimal, and, for text, its JSON string escaping in the
//! minimal form. Any other transformation of a value passes, and so does a
//! value the command writes somewhere other than these two streams.
//!
//! A value shorter than [`MINIMUM`] bytes is not masked, nor are its forms: it
//! would match wherever those few bytes occur in ordinary output, and since the
//! masks would sit exactly where the value occurs, the output would spell the
//! value by where it is masked.
//!
//! A stream holds back only the trailing bytes that could still begin a
//! match, and [`pump`] releases them once they have waited [`HOLD`], so no
//! output waits longer than that. A held run that begins a value and is
//! [`SHOWN`] bytes or longer is released as the mask, never as itself, and the
//! bytes that continue that same value afterwards join the mask; a byte that
//! leaves it is shown. A shorter run is released as itself, which is how up to
//! three leading bytes of a value can be shown, and the automaton's state
//! survives that release, so the rest of the value is still masked. The end of
//! a stream releases by the same rule.
//!
//! The automaton's bytes are the values', so they are zeroed when the
//! [`Redactor`] is dropped, and the node array is allocated once at its final
//! size so that no reallocation leaves a copy behind. A stream's held bytes and
//! the pump's buffers are zeroed as they are released and when dropped.

use std::collections::VecDeque;
use std::io::{self, Write};
use std::os::fd::OwnedFd;
use std::process::ExitStatus;
use std::time::{Duration, Instant};

use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::io::Errno;
use zeroize::{Zeroize, Zeroizing};

use crate::error::{Error, Result};
use crate::secret::Secret;

/// What a masked run of bytes is replaced with.
pub const MASK: &[u8] = b"[REDACTED]";

/// The shortest value masked, in bytes.
pub const MINIMUM: usize = 6;

/// The most bytes the forms of every masked value may hold together.
pub const LIMIT: usize = 1 << 20;

/// The longest a stream holds bytes that could begin a value before they are
/// shown.
pub const HOLD: Duration = Duration::from_millis(100);

/// The longest run of a value's leading bytes a release may show: a held run
/// that begins a value and is longer than this is released as the mask.
pub const SHOWN: usize = 3;

/// The most bytes read from a stream at once.
const CHUNK: usize = 8192;

/// The standard base64 alphabet, RFC 4648 §4.
const STANDARD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// The URL- and filename-safe base64 alphabet, RFC 4648 §5.
const URL_SAFE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// One state of the automaton. The root is index 0, which is never a child, so
/// 0 also means "none" in `child` and `sibling`.
#[derive(Clone, Copy, Default)]
struct Node {
    /// The byte on the edge into this node.
    byte: u8,
    /// The first child, or 0.
    child: u32,
    /// The next child of the same parent, or 0.
    sibling: u32,
    /// The longest proper suffix of this node's path that is also a path.
    failure: u32,
    /// The length of this node's path.
    depth: u32,
    /// The longest form ending at this node, or 0.
    longest: u32,
    /// The longest suffix of this node's path that is a proper prefix of a
    /// form: what a stream ending here must hold back.
    retain: u32,
}

/// Every form of every masked value, compiled.
pub struct Redactor {
    /// The root's children by byte, or 0.
    root: Box<[u32; 256]>,
    nodes: Vec<Node>,
}

impl std::fmt::Debug for Redactor {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("Redactor")
    }
}

impl Drop for Redactor {
    fn drop(&mut self) {
        self.root.zeroize();
        for node in &mut self.nodes {
            node.byte.zeroize();
        }
    }
}

impl Redactor {
    /// Compile the forms of these values, each named by its entry.
    ///
    /// # Errors
    ///
    /// [`Error::RedactionTooLarge`] when the forms exceed [`LIMIT`] bytes
    /// together, naming the entries whose forms are largest until what remains
    /// fits.
    pub fn new<'a>(values: impl IntoIterator<Item = (&'a str, &'a Secret)>) -> Result<Self> {
        Self::compile(values, MINIMUM)
    }

    // Service diagnostics may include short passwords: masking too much here
    // is preferable to disclosing even a short credential to the terminal.
    pub(crate) fn credentials<'a>(values: impl IntoIterator<Item = &'a Secret>) -> Result<Self> {
        Self::compile(values.into_iter().map(|v| ("credential", v)), 1)
    }

    fn compile<'a>(
        values: impl IntoIterator<Item = (&'a str, &'a Secret)>,
        minimum: usize,
    ) -> Result<Self> {
        let mut forms: Vec<Zeroizing<Vec<u8>>> = Vec::new();
        let mut sizes: Vec<(usize, &str)> = Vec::new();
        for (entry, value) in values {
            let own = forms_of(value.expose(), minimum);
            sizes.push((
                own.iter()
                    .map(|form| form.len())
                    .fold(0, usize::saturating_add),
                entry,
            ));
            forms.extend(own);
        }
        forms.sort_unstable_by(|left, right| left.as_slice().cmp(right.as_slice()));
        forms.dedup_by(|left, right| left == right);
        let total = forms
            .iter()
            .map(|form| form.len())
            .fold(0, usize::saturating_add);
        if total > LIMIT {
            sizes.sort_by(|left, right| right.0.cmp(&left.0).then(left.1.cmp(right.1)));
            let excess = total.saturating_sub(LIMIT);
            let mut dropped = 0_usize;
            let mut entries = Vec::new();
            for (size, entry) in sizes {
                if dropped >= excess {
                    break;
                }
                dropped = dropped.saturating_add(size);
                entries.push(entry.to_owned());
            }
            return Err(Error::RedactionTooLarge {
                entries,
                limit: LIMIT,
            });
        }
        let mut redactor = Self {
            root: Box::new([0; 256]),
            nodes: Vec::with_capacity(total.saturating_add(1)),
        };
        redactor.nodes.push(Node::default());
        for form in &forms {
            redactor.insert(form)?;
        }
        redactor.link();
        Ok(redactor)
    }

    /// Whether there is nothing to mask.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.nodes.len() <= 1
    }

    /// Fresh state for one output stream.
    #[must_use]
    pub fn stream(&self) -> Stream<'_> {
        let longest = self.nodes.iter().map(|node| node.depth).max().unwrap_or(0);
        let longest = usize::try_from(longest).unwrap_or(0);
        Stream {
            redactor: self,
            state: 0,
            position: 0,
            pending: Zeroizing::new(Vec::with_capacity(longest.saturating_add(CHUNK))),
            intervals: VecDeque::new(),
            in_mask: false,
            swallowing: false,
        }
    }

    fn node(&self, index: u32) -> Node {
        usize::try_from(index)
            .ok()
            .and_then(|index| self.nodes.get(index))
            .copied()
            .unwrap_or_default()
    }

    fn node_mut(&mut self, index: u32) -> Option<&mut Node> {
        usize::try_from(index)
            .ok()
            .and_then(|index| self.nodes.get_mut(index))
    }

    /// The child of `state` along `byte`.
    fn edge(&self, state: u32, byte: u8) -> Option<u32> {
        if state == 0 {
            return self
                .root
                .get(usize::from(byte))
                .copied()
                .filter(|next| *next != 0);
        }
        let mut child = self.node(state).child;
        while child != 0 {
            let node = self.node(child);
            if node.byte == byte {
                return Some(child);
            }
            child = node.sibling;
        }
        None
    }

    /// The state after `byte` from `state`.
    fn next(&self, mut state: u32, byte: u8) -> u32 {
        loop {
            if let Some(next) = self.edge(state, byte) {
                return next;
            }
            if state == 0 {
                return 0;
            }
            state = self.node(state).failure;
        }
    }

    fn insert(&mut self, form: &[u8]) -> Result<()> {
        let overflow = || Error::RedactionTooLarge {
            entries: Vec::new(),
            limit: LIMIT,
        };
        let mut state = 0_u32;
        for &byte in form {
            state = if let Some(next) = self.edge(state, byte) {
                next
            } else {
                let index = u32::try_from(self.nodes.len()).map_err(|_| overflow())?;
                let parent = self.node(state);
                self.nodes.push(Node {
                    byte,
                    sibling: if state == 0 { 0 } else { parent.child },
                    depth: parent.depth.checked_add(1).ok_or_else(overflow)?,
                    ..Node::default()
                });
                if state == 0 {
                    if let Some(slot) = self.root.get_mut(usize::from(byte)) {
                        *slot = index;
                    }
                } else if let Some(parent) = self.node_mut(state) {
                    parent.child = index;
                }
                index
            };
        }
        let length = u32::try_from(form.len()).map_err(|_| overflow())?;
        if let Some(node) = self.node_mut(state) {
            node.longest = length;
        }
        Ok(())
    }

    /// Failure links, and the longest match and the hold length each state
    /// inherits through them, breadth first.
    fn link(&mut self) {
        let mut queue: VecDeque<u32> = self
            .root
            .iter()
            .copied()
            .filter(|child| *child != 0)
            .collect();
        while let Some(state) = queue.pop_front() {
            let node = self.node(state);
            let failure = self.node(node.failure);
            if let Some(entry) = self.node_mut(state) {
                entry.longest = entry.longest.max(failure.longest);
                entry.retain = if entry.child == 0 {
                    failure.retain
                } else {
                    entry.depth
                };
            }
            let mut child = node.child;
            while child != 0 {
                let byte = self.node(child).byte;
                let mut fallback = node.failure;
                let link = loop {
                    if let Some(next) = self.edge(fallback, byte) {
                        break next;
                    }
                    if fallback == 0 {
                        break 0;
                    }
                    fallback = self.node(fallback).failure;
                };
                if let Some(entry) = self.node_mut(child) {
                    entry.failure = link;
                }
                queue.push_back(child);
                child = self.node(child).sibling;
            }
        }
    }
}

/// The state of one output stream.
pub struct Stream<'r> {
    redactor: &'r Redactor,
    state: u32,
    /// How many bytes have been pushed.
    position: u64,
    /// Bytes pushed and not yet emitted.
    pending: Zeroizing<Vec<u8>>,
    /// Merged half-open ranges of positions to mask.
    intervals: VecDeque<(u64, u64)>,
    /// Whether the last byte emitted was masked.
    in_mask: bool,
    /// Whether a release masked a run that began a value, so the bytes that
    /// continue it are masked as they arrive.
    swallowing: bool,
}

impl std::fmt::Debug for Stream<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("Stream")
    }
}

impl Stream<'_> {
    /// Append to `output` what can be shown of `input`, holding back the
    /// trailing bytes that could begin a value.
    pub fn push(&mut self, input: &[u8], output: &mut Vec<u8>) {
        for chunk in input.chunks(CHUNK) {
            self.step(chunk, false, output);
        }
    }

    /// Append the held bytes to `output`, keeping the matching state: as the
    /// mask when they begin a value and are more than [`SHOWN`] bytes long,
    /// so that they and the rest of that value are masked, and as themselves
    /// otherwise, when the rest of a value they begin is still masked.
    pub fn release(&mut self, output: &mut Vec<u8>) {
        self.step(&[], true, output);
    }

    /// Append everything held, at the end of the stream, by the rule of
    /// [`Stream::release`].
    pub fn finish(mut self, output: &mut Vec<u8>) {
        self.step(&[], true, output);
    }

    /// Whether bytes are held back.
    #[must_use]
    pub fn holding(&self) -> bool {
        !self.pending.is_empty()
    }

    /// Mask the `length` positions ending at the current one, merged with the
    /// masked ranges they meet.
    fn cover(&mut self, length: u64) {
        let mut start = self.position.saturating_sub(length);
        while let Some(&(previous, end)) = self.intervals.back() {
            if end < start {
                break;
            }
            start = start.min(previous);
            self.intervals.pop_back();
        }
        self.intervals.push_back((start, self.position));
    }

    fn step(&mut self, input: &[u8], release: bool, output: &mut Vec<u8>) {
        self.pending.extend_from_slice(input);
        for &byte in input {
            let continued = self
                .swallowing
                .then(|| self.redactor.edge(self.state, byte))
                .flatten();
            self.state = continued.unwrap_or_else(|| self.redactor.next(self.state, byte));
            self.position = self.position.saturating_add(1);
            self.swallowing = continued.is_some();
            if self.swallowing {
                self.cover(1);
            }
            let length = u64::from(self.redactor.node(self.state).longest);
            if length != 0 {
                self.cover(length);
            }
        }
        let held = usize::try_from(self.redactor.node(self.state).retain)
            .unwrap_or(0)
            .min(self.pending.len());
        let leading = usize::try_from(self.redactor.node(self.state).retain).unwrap_or(0);
        if release && leading > SHOWN && held > 0 {
            self.cover(u64::try_from(held).unwrap_or(u64::MAX));
            // The run a value's later bytes continue is the held one, which a
            // completed form's state reaches through its failure links.
            let depth = u32::try_from(leading).unwrap_or(u32::MAX);
            while self.state != 0 && self.redactor.node(self.state).depth > depth {
                self.state = self.redactor.node(self.state).failure;
            }
            self.swallowing = true;
        }
        let retained = if release { 0 } else { held };
        let emit = self.pending.len().saturating_sub(retained);
        let first = self
            .position
            .saturating_sub(u64::try_from(self.pending.len()).unwrap_or(u64::MAX));
        for (offset, byte) in self.pending.iter().take(emit).enumerate() {
            let at = first.saturating_add(u64::try_from(offset).unwrap_or(u64::MAX));
            while self.intervals.front().is_some_and(|&(_, end)| end <= at) {
                self.intervals.pop_front();
            }
            let covered = self
                .intervals
                .front()
                .is_some_and(|&(start, _)| start <= at);
            if covered {
                if !self.in_mask {
                    output.extend_from_slice(MASK);
                }
            } else {
                output.push(*byte);
            }
            self.in_mask = covered;
        }
        if let Some(emitted) = self.pending.get_mut(..emit) {
            emitted.zeroize();
        }
        self.pending.copy_within(emit.., 0);
        if let Some(stale) = self.pending.get_mut(retained..) {
            stale.zeroize();
        }
        self.pending.truncate(retained);
    }
}

/// Every form of one value that is masked.
fn forms_of(value: &[u8], minimum: usize) -> Vec<Zeroizing<Vec<u8>>> {
    let mut forms = Vec::new();
    let trimmed = value
        .strip_suffix(b"\r\n")
        .or_else(|| value.strip_suffix(b"\n"));
    for base in std::iter::once(value).chain(trimmed) {
        if base.len() < minimum {
            continue;
        }
        forms.push(Zeroizing::new(base.to_vec()));
        for alphabet in [STANDARD, URL_SAFE] {
            forms.push(base64(base, alphabet, true));
            forms.push(base64(base, alphabet, false));
            for shift in 0..3 {
                if let Some(core) = base64_core(base, alphabet, shift) {
                    forms.push(core);
                }
            }
        }
        forms.push(percent(base, b"0123456789ABCDEF"));
        forms.push(percent(base, b"0123456789abcdef"));
        if std::str::from_utf8(base).is_ok() {
            forms.push(json_escaped(base));
        }
    }
    forms.retain(|form| form.len() >= minimum);
    forms
}

/// The base64 of `bytes`, padded or not.
fn base64(bytes: &[u8], alphabet: &[u8; 64], padded: bool) -> Zeroizing<Vec<u8>> {
    let mut encoded = Zeroizing::new(Vec::with_capacity(
        bytes.len().div_ceil(3).saturating_mul(4),
    ));
    for chunk in bytes.chunks(3) {
        let first = chunk.first().copied().unwrap_or(0);
        let second = chunk.get(1).copied().unwrap_or(0);
        let third = chunk.get(2).copied().unwrap_or(0);
        let mut triple = (u32::from(first) << 16) | (u32::from(second) << 8) | u32::from(third);
        let sextet = |shift: u32| {
            usize::try_from((triple >> shift) & 0x3F)
                .ok()
                .and_then(|at| alphabet.get(at))
                .copied()
                .unwrap_or(b'=')
        };
        encoded.push(sextet(18));
        encoded.push(sextet(12));
        if chunk.len() > 1 {
            encoded.push(sextet(6));
        } else if padded {
            encoded.push(b'=');
        }
        if chunk.len() > 2 {
            encoded.push(sextet(0));
        } else if padded {
            encoded.push(b'=');
        }
        triple.zeroize();
    }
    encoded
}

/// The base64 characters that depend on `bytes` alone when they follow
/// `shift` other bytes inside a longer base64 text.
///
/// With `shift` bytes before them the value occupies bits `8 * shift` to
/// `8 * (shift + len)`, and character `i` covers bits `6 * i` to `6 * i + 6`,
/// so the characters wholly inside are those from `ceil(8 * shift / 6)` to
/// `floor(8 * (shift + len) / 6)`.
fn base64_core(bytes: &[u8], alphabet: &[u8; 64], shift: usize) -> Option<Zeroizing<Vec<u8>>> {
    let mut shifted = Zeroizing::new(Vec::with_capacity(bytes.len().saturating_add(shift)));
    shifted.resize(shift, 0);
    shifted.extend_from_slice(bytes);
    let encoded = base64(&shifted, alphabet, false);
    let start = shift.saturating_mul(8).div_ceil(6);
    let end = shift.saturating_add(bytes.len()).saturating_mul(8) / 6;
    encoded
        .get(start..end)
        .map(|core| Zeroizing::new(core.to_vec()))
}

/// RFC 3986 percent-encoding: every byte outside the unreserved set as `%XX`.
fn percent(bytes: &[u8], digits: &[u8; 16]) -> Zeroizing<Vec<u8>> {
    let unreserved = |byte: u8| byte.is_ascii_alphanumeric() || b"-._~".contains(&byte);
    let length = bytes
        .iter()
        .map(|byte| if unreserved(*byte) { 1_usize } else { 3 })
        .fold(0, usize::saturating_add);
    let mut encoded = Zeroizing::new(Vec::with_capacity(length));
    for &byte in bytes {
        if unreserved(byte) {
            encoded.push(byte);
        } else {
            encoded.push(b'%');
            encoded.push(digits.get(usize::from(byte >> 4)).copied().unwrap_or(b'0'));
            encoded.push(
                digits
                    .get(usize::from(byte & 0x0F))
                    .copied()
                    .unwrap_or(b'0'),
            );
        }
    }
    encoded
}

/// The JSON string escaping of text in its minimal form: `"` and `\` escaped,
/// the five control characters with short escapes written so, every other
/// control character as `\u00xx`, and nothing else changed.
pub(super) fn json_escaped(text: &[u8]) -> Zeroizing<Vec<u8>> {
    let short = |byte: u8| match byte {
        b'"' => Some(b'"'),
        b'\\' => Some(b'\\'),
        0x08 => Some(b'b'),
        0x0C => Some(b'f'),
        b'\n' => Some(b'n'),
        b'\r' => Some(b'r'),
        b'\t' => Some(b't'),
        _ => None,
    };
    let length = text
        .iter()
        .map(|byte| match (short(*byte), *byte < 0x20) {
            (Some(_), _) => 2_usize,
            (None, true) => 6,
            (None, false) => 1,
        })
        .fold(0, usize::saturating_add);
    let digits = b"0123456789abcdef";
    let mut escaped = Zeroizing::new(Vec::with_capacity(length));
    for &byte in text {
        if let Some(letter) = short(byte) {
            escaped.extend_from_slice(&[b'\\', letter]);
        } else if byte < 0x20 {
            escaped.extend_from_slice(b"\\u00");
            escaped.push(digits.get(usize::from(byte >> 4)).copied().unwrap_or(b'0'));
            escaped.push(
                digits
                    .get(usize::from(byte & 0x0F))
                    .copied()
                    .unwrap_or(b'0'),
            );
        } else {
            escaped.push(byte);
        }
    }
    escaped
}

/// One of the child's two output streams on its way to safix's own.
struct Lane<'r, W> {
    source: Option<OwnedFd>,
    stream: Option<Stream<'r>>,
    sink: W,
    /// When the bytes now held began to be held.
    held_since: Option<Instant>,
    /// Once the child has exited, how many more bytes are read.
    left: Option<u64>,
}

impl<W: Write> Lane<'_, W> {
    fn open(&self) -> bool {
        self.source.is_some()
    }

    /// Write `output` and empty it; a sink that refuses ends the lane, and
    /// closing the source leaves the child's next write to fail as it would
    /// have failed on the sink itself.
    fn deliver(&mut self, output: &mut Vec<u8>) {
        let written = output.is_empty()
            || self
                .sink
                .write_all(output)
                .and_then(|()| self.sink.flush())
                .is_ok();
        output.zeroize();
        output.clear();
        if !written {
            self.close();
        }
    }

    fn close(&mut self) {
        self.source = None;
        self.stream = None;
        self.held_since = None;
    }

    /// Show what is held and end the lane.
    fn end(&mut self, output: &mut Vec<u8>) {
        if let Some(stream) = self.stream.take() {
            stream.finish(output);
            self.deliver(output);
        }
        self.close();
    }

    /// Read once from the source and pass what was read through the stream.
    fn read(&mut self, buffer: &mut [u8], output: &mut Vec<u8>, now: Instant) {
        let Some(source) = &self.source else {
            return;
        };
        let wanted = match self.left {
            Some(left) => usize::try_from(left)
                .unwrap_or(usize::MAX)
                .min(buffer.len()),
            None => buffer.len(),
        };
        if wanted == 0 {
            self.end(output);
            return;
        }
        let Some(window) = buffer.get_mut(..wanted) else {
            return;
        };
        let count = loop {
            match rustix::io::read(source, &mut *window) {
                Err(Errno::INTR) => (),
                other => break other,
            }
        };
        match count {
            Ok(0) | Err(_) => self.end(output),
            Ok(count) => {
                if let Some(left) = &mut self.left {
                    *left = left.saturating_sub(u64::try_from(count).unwrap_or(u64::MAX));
                }
                if let (Some(stream), Some(read)) = (&mut self.stream, window.get(..count)) {
                    stream.push(read, output);
                    let holding = stream.holding();
                    self.held_since = if holding {
                        Some(self.held_since.unwrap_or(now))
                    } else {
                        None
                    };
                }
                window.zeroize();
                self.deliver(output);
            }
        }
    }

    /// Show what has been held for [`HOLD`].
    fn release_if_due(&mut self, output: &mut Vec<u8>, now: Instant) {
        let due = self
            .held_since
            .is_some_and(|since| now.saturating_duration_since(since) >= HOLD);
        if due {
            if let Some(stream) = &mut self.stream {
                stream.release(output);
            }
            self.held_since = None;
            self.deliver(output);
        }
    }

    /// When this lane's held bytes are due.
    fn due(&self) -> Option<Instant> {
        self.held_since
            .filter(|_| self.open())
            .and_then(|since| since.checked_add(HOLD))
    }
}

/// Carry the child's standard output and standard error to `out` and `err`
/// through `redactor`, until both end or, once `exited` reports end of file,
/// until each has given up what it held when the child exited.
///
/// `exited` is the read end of a pipe whose write end the waiter on the child
/// closes once the child has been waited on. Every byte the child wrote before
/// it exited is in the pipe by then, so each stream is read for as many bytes
/// as it holds at that moment and no more: a process the child left running
/// with the streams open cannot keep the run from ending. Its later writes
/// fail, because the streams are closed when this returns.
///
/// # Errors
///
/// A failure of `poll` other than an interruption, after both streams have
/// been closed rather than passed through unmasked.
pub fn pump<O: Write, E: Write>(
    redactor: &Redactor,
    stdout: OwnedFd,
    stderr: OwnedFd,
    exited: OwnedFd,
    out: O,
    err: E,
) -> io::Result<()> {
    let mut lanes = (
        Lane {
            source: Some(stdout),
            stream: Some(redactor.stream()),
            sink: out,
            held_since: None,
            left: None,
        },
        Lane {
            source: Some(stderr),
            stream: Some(redactor.stream()),
            sink: err,
            held_since: None,
            left: None,
        },
    );
    let mut exited = Some(exited);
    let mut buffer = Zeroizing::new(vec![0_u8; CHUNK]);
    let mut output = Zeroizing::new(Vec::with_capacity(CHUNK.saturating_mul(2)));
    while lanes.0.open() || lanes.1.open() {
        if exited.is_none() {
            // Draining: every byte counted is already in the pipe.
            for lane in [&mut lanes.0 as &mut dyn Drain, &mut lanes.1] {
                lane.drain(&mut buffer, &mut output);
            }
            continue;
        }
        let now = Instant::now();
        let due = [lanes.0.due(), lanes.1.due()].into_iter().flatten().min();
        let timeout = match due {
            Some(due) => Some(
                Timespec::try_from(due.saturating_duration_since(now)).map_err(io::Error::other)?,
            ),
            None => None,
        };
        let (ready_out, ready_err, ready_exit) = {
            let mut fds: Vec<PollFd<'_>> = Vec::with_capacity(3);
            let mut slots = [None; 3];
            for (slot, fd) in [
                lanes.0.source.as_ref(),
                lanes.1.source.as_ref(),
                exited.as_ref(),
            ]
            .into_iter()
            .enumerate()
            {
                if let (Some(fd), Some(place)) = (fd, slots.get_mut(slot)) {
                    *place = Some(fds.len());
                    fds.push(PollFd::new(fd, PollFlags::IN));
                }
            }
            match poll(&mut fds, timeout.as_ref()) {
                Ok(_) => (),
                Err(Errno::INTR) => continue,
                Err(cause) => {
                    lanes.0.close();
                    lanes.1.close();
                    return Err(cause.into());
                }
            }
            let ready = |slot: Option<usize>| {
                slot.and_then(|at| fds.get(at)).is_some_and(|fd| {
                    fd.revents()
                        .intersects(PollFlags::IN | PollFlags::HUP | PollFlags::ERR)
                })
            };
            (ready(slots[0]), ready(slots[1]), ready(slots[2]))
        };
        let now = Instant::now();
        if ready_out {
            lanes.0.read(&mut buffer, &mut output, now);
        }
        if ready_err {
            lanes.1.read(&mut buffer, &mut output, now);
        }
        lanes.0.release_if_due(&mut output, now);
        lanes.1.release_if_due(&mut output, now);
        if ready_exit {
            exited = None;
            for lane in [&mut lanes.0 as &mut dyn Drain, &mut lanes.1] {
                lane.count_left();
            }
        }
    }
    Ok(())
}

/// Wait on `child`, started with its standard output and standard error piped
/// by [`Child::pipe_output`](super::Child::pipe_output), carrying both
/// through `redactor` to safix's own until it has exited.
///
/// The child is waited on by a thread of its own, which records the delivery
/// done the moment the wait returns, as an unmasked run does on its own
/// thread, and only then closes the pipe [`pump`] watches; so a signal is the
/// child's for exactly as long as it is without masking.
///
/// # Errors
///
/// The wait's own failure, or [`pump`]'s.
pub fn wait(redactor: &Redactor, child: std::process::Child) -> io::Result<ExitStatus> {
    wait_into(redactor, child, io::stdout(), io::stderr())
}

/// [`wait`], carrying the child's output to `out` and `err`.
fn wait_into<O: Write, E: Write>(
    redactor: &Redactor,
    mut child: std::process::Child,
    out: O,
    err: E,
) -> io::Result<ExitStatus> {
    let (Some(stdout), Some(stderr)) = (child.stdout.take(), child.stderr.take()) else {
        return Err(io::Error::other("the command's output was not piped"));
    };
    let (exit_reader, exit_writer) = pipe()?;
    std::thread::scope(|scope| {
        let waiter = scope.spawn(move || {
            let waited = child.wait();
            crate::scratch::delivery_done();
            drop(exit_writer);
            waited
        });
        let pumped = pump(
            redactor,
            stdout.into(),
            stderr.into(),
            exit_reader,
            out,
            err,
        );
        let status = waiter
            .join()
            .map_err(|_| io::Error::other("the wait on the command did not return"))?;
        pumped?;
        status
    })
}

/// A pipe neither end of which a process started meanwhile inherits: a
/// copy of the write end held by another process would keep its reader
/// from ever seeing the end of the stream.
fn pipe() -> io::Result<(OwnedFd, OwnedFd)> {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let ends = rustix::pipe::pipe_with(rustix::pipe::PipeFlags::CLOEXEC)?;
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    let ends = {
        let ends = rustix::pipe::pipe()?;
        rustix::io::fcntl_setfd(&ends.0, rustix::io::FdFlags::CLOEXEC)?;
        rustix::io::fcntl_setfd(&ends.1, rustix::io::FdFlags::CLOEXEC)?;
        ends
    };
    Ok(ends)
}

/// The draining half of a lane, over either sink type.
trait Drain {
    /// Fix how many bytes are left to read: what the pipe holds now.
    fn count_left(&mut self);
    /// Read the next of them, or end the lane once there are none.
    fn drain(&mut self, buffer: &mut [u8], output: &mut Vec<u8>);
}

impl<W: Write> Drain for Lane<'_, W> {
    fn count_left(&mut self) {
        let left = self
            .source
            .as_ref()
            .map_or(Ok(0), rustix::io::ioctl_fionread)
            .unwrap_or(0);
        self.left = Some(left);
    }

    fn drain(&mut self, buffer: &mut [u8], output: &mut Vec<u8>) {
        if self.open() {
            self.read(buffer, output, Instant::now());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn secret(bytes: &[u8]) -> Secret {
        let mut reader = bytes;
        Secret::read_from(&mut reader).unwrap()
    }

    fn redactor(values: &[&[u8]]) -> Redactor {
        let secrets: Vec<Secret> = values.iter().map(|value| secret(value)).collect();
        Redactor::new(secrets.iter().map(|value| ("entry", value))).unwrap()
    }

    /// Every match of every form found independently, merged, and rendered:
    /// shares no state and no suffix logic with [`Stream`].
    fn reference(input: &[u8], values: &[&[u8]]) -> Vec<u8> {
        let forms: Vec<Vec<u8>> = values
            .iter()
            .flat_map(|value| forms_of(value, MINIMUM))
            .map(|form| form.to_vec())
            .collect();
        let mut intervals = Vec::new();
        for form in &forms {
            for (start, window) in input.windows(form.len()).enumerate() {
                if window == form.as_slice() {
                    intervals.push((start, start.checked_add(form.len()).unwrap()));
                }
            }
        }
        intervals.sort_unstable();
        // The end of the stream masks a trailing run longer than `SHOWN`
        // that begins some form without completing it.
        let trailing = forms
            .iter()
            .flat_map(|form| {
                (SHOWN.checked_add(1).unwrap()..form.len())
                    .filter(|&length| input.ends_with(form.get(..length).unwrap()))
            })
            .max();
        if let Some(length) = trailing {
            intervals.push((input.len().checked_sub(length).unwrap(), input.len()));
        }
        intervals.sort_unstable();
        let mut merged: Vec<(usize, usize)> = Vec::new();
        for (start, end) in intervals {
            match merged.last_mut() {
                Some(last) if last.1 >= start => last.1 = last.1.max(end),
                _ => merged.push((start, end)),
            }
        }
        let mut result = Vec::new();
        let mut cursor = 0;
        for (start, end) in merged {
            result.extend_from_slice(input.get(cursor..start).unwrap());
            result.extend_from_slice(MASK);
            cursor = end;
        }
        result.extend_from_slice(input.get(cursor..).unwrap());
        result
    }

    fn streamed(redactor: &Redactor, parts: &[&[u8]]) -> Vec<u8> {
        let mut stream = redactor.stream();
        let mut output = Vec::new();
        for part in parts {
            stream.push(part, &mut output);
        }
        stream.finish(&mut output);
        output
    }

    // Drill: retaining nothing at a chunk boundary (`retained = 0` always)
    // turns this test red on the first split value.
    #[test]
    fn a_value_split_at_every_boundary_is_masked() {
        let values: &[&[u8]] = &[b"abcabd", b"cabdab", b"bdabdabda"];
        let redactor = redactor(values);
        let input = b"xabcabdabdabdaz abcab abcabdabcabd!";
        let expected = reference(input, values);
        assert_ne!(expected, input.to_vec());
        for first in 0..=input.len() {
            for second in first..=input.len() {
                let (head, rest) = input.split_at(first);
                let (middle, tail) = rest.split_at(second.checked_sub(first).unwrap());
                let output = streamed(&redactor, &[head, middle, tail]);
                assert_eq!(output, expected, "cut at {first} and {second}");
            }
        }
    }

    #[test]
    fn values_shorter_than_the_minimum_are_left_alone() {
        let redactor = redactor(&[b"12345", b"123456"]);
        assert_eq!(
            streamed(&redactor, &[b"port 12345, pin 123456"]),
            b"port 12345, pin [REDACTED]"
        );
        assert!(self::redactor(&[b"short"]).is_empty());
    }

    #[test]
    fn the_encoded_forms_named_in_the_documentation_are_masked() {
        let value = b"user:p@ss w/rd\"\n";
        let redactor = redactor(&[value]);
        for shown in [
            "Authorization: Basic dXNlcjpwQHNzIHcvcmQiCg==\n",
            "trimmed dXNlcjpwQHNzIHcvcmQi\n",
            "url user%3Ap%40ss%20w%2Frd%22%0A\n",
            "lower user%3ap%40ss%20w%2frd%22\n",
            "json {\"v\":\"user:p@ss w/rd\\\"\\n\"}\n",
            "raw user:p@ss w/rd\"\n",
        ] {
            let output = String::from_utf8(streamed(&redactor, &[shown.as_bytes()])).unwrap();
            assert!(output.contains("[REDACTED]"), "{shown:?} became {output:?}");
            assert!(!output.contains("p@ss"), "{shown:?} became {output:?}");
        }
    }

    #[test]
    fn a_value_inside_a_longer_base64_text_is_masked_at_every_offset() {
        let value = b"correct horse battery";
        let redactor = redactor(&[value]);
        for prefix in [&b""[..], b"a", b"ab", b"abc", b"abcd"] {
            let whole = [prefix, &value[..], b"!?"].concat();
            for alphabet in [STANDARD, URL_SAFE] {
                let encoded = base64(&whole, alphabet, true);
                let output = streamed(&redactor, &[&encoded]);
                assert!(
                    output.windows(MASK.len()).any(|window| window == MASK),
                    "offset {} in {:?}",
                    prefix.len(),
                    String::from_utf8_lossy(&encoded)
                );
                let core = base64_core(value, alphabet, prefix.len() % 3).unwrap();
                assert!(
                    !output
                        .windows(core.len())
                        .any(|window| window == core.as_slice()),
                    "the value's characters survived at offset {}",
                    prefix.len()
                );
            }
        }
    }

    /// What a stream shows of `parts`, each part after the first arriving
    /// once the hold on the bytes before it has expired, which is what
    /// [`Stream::release`] stands for; the stream then ends.
    fn stalled(redactor: &Redactor, parts: &[&[u8]]) -> Vec<u8> {
        let mut stream = redactor.stream();
        let mut output = Vec::new();
        for (index, part) in parts.iter().enumerate() {
            if index > 0 {
                stream.release(&mut output);
            }
            stream.push(part, &mut output);
        }
        stream.finish(&mut output);
        output
    }

    /// Whether `output` shows `MASK` exactly once and no four consecutive
    /// bytes of `spelling`.
    fn masked_once_without_a_run_of(output: &[u8], spelling: &[u8]) -> bool {
        let masks = output
            .windows(MASK.len())
            .filter(|window| *window == MASK)
            .count();
        let leaked = spelling
            .windows(SHOWN.checked_add(1).unwrap())
            .any(|run| output.windows(run.len()).any(|window| window == run));
        masks == 1 && !leaked
    }

    const VALUE: &[u8] = b"correct-horse-7";

    // Drill: releasing every held run as itself, as the hold did before,
    // turns this test red: the output shows `correct-horse-` and then the
    // mask over nothing, since the last byte completes no match on its own.
    #[test]
    fn a_value_stalled_before_its_last_byte_is_masked_once() {
        let redactor = redactor(&[VALUE]);
        let (head, last) = VALUE.split_at(VALUE.len().checked_sub(1).unwrap());
        let output = stalled(
            &redactor,
            &[&[&b"pw "[..], head].concat(), &[last, b"!"].concat()],
        );
        assert_eq!(output, b"pw [REDACTED]!");
        assert!(masked_once_without_a_run_of(&output, VALUE));
    }

    // Drill: flushing the held bytes at the end of the stream turns this test
    // red: the output ends `correct-horse-`.
    #[test]
    fn a_value_whose_last_byte_never_arrives_is_masked_at_the_end() {
        let redactor = redactor(&[VALUE]);
        let head = VALUE.get(..VALUE.len().checked_sub(1).unwrap()).unwrap();
        let output = stalled(&redactor, &[&[&b"pw "[..], head].concat()]);
        assert_eq!(output, b"pw [REDACTED]");
    }

    /// The documented residue: a write that splits a value after its third
    /// byte and stalls shows those three bytes, and masks the rest.
    #[test]
    fn three_leading_bytes_stalled_are_shown_and_the_rest_is_masked() {
        let redactor = redactor(&[VALUE]);
        let output = stalled(&redactor, &[b"pw cor", b"rect-horse-7!"]);
        assert_eq!(output, b"pw cor[REDACTED]!");
    }

    // Drill: keeping on masking after the continuation leaves the value
    // turns this test red on the bytes after the divergence; masking
    // nothing of the continuation turns it red on `rs`.
    #[test]
    fn output_that_leaves_a_masked_stall_is_shown() {
        let redactor = redactor(&[VALUE]);
        assert_eq!(
            stalled(&redactor, &[b"Prompt: correct-ho", b"use!"]),
            b"Prompt: [REDACTED]use!"
        );
        assert_eq!(
            stalled(&redactor, &[b"Prompt: correct-ho", b"rsX done"]),
            b"Prompt: [REDACTED]X done"
        );
    }

    // Drill: releasing every held run as itself turns this test red on
    // every spelling.
    #[test]
    fn encoded_spellings_stalled_before_their_last_byte_are_masked_once() {
        let value = b"user:p@ss w/rd\"";
        let redactor = redactor(&[value]);
        for spelling in [
            base64(value, STANDARD, true),
            base64(value, URL_SAFE, false),
            percent(value, b"0123456789ABCDEF"),
            json_escaped(value),
        ] {
            let (head, last) = spelling.split_at(spelling.len().checked_sub(1).unwrap());
            let tail = [last, b" end"].concat();
            for parts in [&[head, tail.as_slice()][..], &[head][..]] {
                let output = stalled(&redactor, parts);
                assert!(
                    masked_once_without_a_run_of(&output, &spelling),
                    "{:?} became {:?}",
                    String::from_utf8_lossy(&spelling),
                    String::from_utf8_lossy(&output)
                );
            }
        }
    }

    #[test]
    fn forms_beyond_the_limit_are_refused_naming_the_largest() {
        let big = vec![b'x'; LIMIT / 4];
        let small = b"small-but-long-enough".to_vec();
        let secrets = [secret(&big), secret(&small)];
        let refused = Redactor::new([("big", &secrets[0]), ("small", &secrets[1])]).unwrap_err();
        assert!(
            matches!(
                &refused,
                Error::RedactionTooLarge { entries, limit } if entries == &["big"] && *limit == LIMIT
            ),
            "unexpected refusal {}",
            refused.code()
        );
    }

    proptest::proptest! {
        #[test]
        fn arbitrary_values_and_reads_match_the_whole_input(
            input in proptest::collection::vec(0_u8..4, 0..200),
            values in proptest::collection::vec(proptest::collection::vec(0_u8..4, 6..12), 0..6),
            chunk in 1_usize..24,
        ) {
            let borrowed: Vec<&[u8]> = values.iter().map(Vec::as_slice).collect();
            let redactor = redactor(&borrowed);
            let parts: Vec<&[u8]> = input.chunks(chunk).collect();
            proptest::prop_assert_eq!(streamed(&redactor, &parts), reference(&input, &borrowed));
        }
    }

    /// A sink that hands each write to the test as it happens.
    struct Sink(std::sync::mpsc::Sender<Vec<u8>>);

    impl Write for Sink {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0.send(bytes.to_vec()).map_err(io::Error::other)?;
            Ok(bytes.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// A value written into a pipe across the reader's buffer boundary is
    /// masked, and a held run of four bytes that begins a value and that
    /// nobody completes is released as the mask within [`HOLD`] of being
    /// read, rather than held for ever or shown.
    // Drill: releasing every held run as itself, as the hold did before,
    // turns this test red: standard error shows `waiting 0123`.
    #[test]
    fn the_pump_masks_across_reads_and_releases_a_held_prefix() {
        let redactor = redactor(&[b"0123456789abcdef"]);
        let (out_reader, out_writer) = pipe().unwrap();
        let (err_reader, err_writer) = pipe().unwrap();
        let (exit_reader, exit_writer) = pipe().unwrap();
        let mut filler = vec![b'.'; CHUNK - 5];
        filler.extend_from_slice(b"0123456789abcdef|");
        rustix::io::write(&out_writer, &filler).unwrap();
        rustix::io::write(&err_writer, b"waiting 0123").unwrap();

        let (sent, received) = std::sync::mpsc::channel::<Vec<u8>>();
        let mut out = Vec::new();
        std::thread::scope(|scope| {
            let pumping = scope.spawn(|| {
                pump(
                    &redactor,
                    out_reader,
                    err_reader,
                    exit_reader,
                    &mut out,
                    Sink(sent),
                )
            });
            let mut err = Vec::new();
            let bound = Instant::now() + Duration::from_secs(30);
            while !err.ends_with(MASK) {
                let left = bound.saturating_duration_since(Instant::now());
                err.extend(
                    received
                        .recv_timeout(left)
                        .expect("the held prefix was never shown"),
                );
            }
            assert_eq!(err, b"waiting [REDACTED]");
            drop(out_writer);
            drop(err_writer);
            drop(exit_writer);
            pumping.join().unwrap().unwrap();
        });
        let mut expected = vec![b'.'; CHUNK - 5];
        expected.extend_from_slice(b"[REDACTED]|");
        assert_eq!(out, expected);
    }

    /// Once the child has exited, a stream is read for what it then holds and
    /// no more, even while something else keeps its write end open.
    #[test]
    fn a_stream_left_open_by_a_descendant_does_not_hold_the_pump() {
        let redactor = redactor(&[b"0123456789abcdef"]);
        let (out_reader, out_writer) = pipe().unwrap();
        let (err_reader, _err_writer) = pipe().unwrap();
        let (exit_reader, exit_writer) = pipe().unwrap();
        rustix::io::write(&out_writer, b"last words 0123456789abcdef\n").unwrap();
        drop(exit_writer);
        let mut out = Vec::new();
        pump(
            &redactor,
            out_reader,
            err_reader,
            exit_reader,
            &mut out,
            io::sink(),
        )
        .unwrap();
        assert_eq!(out, b"last words [REDACTED]\n");
        // A child another test forks holds a copy of the reading end until it
        // executes its program, so the end closed here is waited for.
        let closed = (0..500).any(|_| {
            let refused = rustix::io::write(&out_writer, b"x") == Err(Errno::PIPE);
            if !refused {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            refused
        });
        assert!(closed, "the stream was left open");
    }

    /// A real child writes a value less its last byte and waits on a pipe
    /// the test holds. The test closes that pipe only once the output shows
    /// the mask, which is the hold having expired before the last byte was
    /// written; the last byte then joins the mask rather than following a
    /// shown run of the value.
    // Drill: releasing every held run as itself turns this test red: the
    // output shows `pw correct-horse-` and never the mask before the pipe
    // is closed.
    #[test]
    fn a_child_stalled_before_the_last_byte_of_a_value_shows_the_mask_once() {
        use std::process::{Command, Stdio};
        let redactor = redactor(&[VALUE]);
        let (head, last) = VALUE.split_at(VALUE.len().checked_sub(1).unwrap());
        assert_eq!(last, b"7");
        let mut child = Command::new("sh")
            .args(["-c", "cat; printf '7!'"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut signal = child.stdin.take().unwrap();
        signal.write_all(&[&b"pw "[..], head].concat()).unwrap();
        let (sent, received) = std::sync::mpsc::channel::<Vec<u8>>();
        std::thread::scope(|scope| {
            let waiting = scope.spawn(|| wait_into(&redactor, child, Sink(sent), io::sink()));
            let mut out = Vec::new();
            let bound = Instant::now() + Duration::from_secs(30);
            while !out.ends_with(MASK) {
                let left = bound.saturating_duration_since(Instant::now());
                out.extend(
                    received
                        .recv_timeout(left)
                        .expect("the stalled value was never masked"),
                );
            }
            assert_eq!(out, b"pw [REDACTED]");
            drop(signal);
            let status = waiting.join().unwrap().unwrap();
            assert!(status.success(), "{status}");
            out.extend(received.iter().flatten());
            assert_eq!(out, b"pw [REDACTED]!");
            assert!(masked_once_without_a_run_of(&out, VALUE));
        });
    }
}
