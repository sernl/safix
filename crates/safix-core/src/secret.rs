//! The plaintext value type.

use std::io::{self, Read, Write};

use secrecy::{ExposeSecret as _, SecretSlice};
use zeroize::Zeroizing;

use crate::error::{Error, Result};
use crate::probe::{
    DebugFallback as _, DisplayFallback as _, FromStrFallback as _, FromStringFallback as _,
    Implements, SerializeFallback as _, ToStringFallback as _,
};

/// Where the growing read buffer starts. Larger than any value an operator
/// types and than any key an age or ssh identity is spelled as, so the ordinary
/// read never grows and never copies.
const INITIAL_BUFFER: usize = 4096;

/// What a byte the terminal would otherwise interpret is shown as.
///
/// A value is arbitrary bytes, and a preview draws them on a terminal that
/// reads some of those bytes as instructions: an `\x1b` in a value would move
/// the cursor, repaint the region the picker cleared, or set a title. Replacing
/// every control character with one visible glyph means a value can be looked
/// at without being executed.
const CONTROL_PLACEHOLDER: char = '\u{b7}';

/// What marks a preview that stopped before the value ended.
///
/// One column wide, and it is spent from the region rather than added to it, so
/// a marked line is still exactly as wide as the caller allowed.
const TRUNCATED: char = '\u{2026}';

/// A plaintext value, in memory, on its way to or from `sops`.
///
/// # What this type refuses to be
///
/// It implements none of `Debug`, `Display` or `serde::Serialize`, so it cannot
/// reach a format string, a panic message, a log line or a JSON document. The
/// absence is not a convention: [the probes below](#compile-time-probes) are
/// `const` assertions, so adding any of the three fails the build.
///
/// The reason is the runtime this replaces. In shell a value is a string, and a
/// string can be spelled into a herestring, a command substitution, an argument
/// or a log with no diagnostic at all — which is why that runtime carried four
/// comments saying do not, one at each place where the natural spelling is the
/// leaking one. Here those four mistakes are absent constructors and absent
/// traits, and the compiler is what enforces them.
///
/// # How a value gets in, and how it gets out
///
/// In through [`Secret::read_from`] or [`Secret::read_from_stdin`], and out
/// through [`Secret::write_to`], [`Secret::write_json_to`] or
/// [`Secret::preview_into`]. There is no conversion from a `String` or a
/// `&str` — that absence is compiled too — and no accessor returning the bytes,
/// so every egress is into a writer: the piped standard input of a `sops` child
/// process, and the terminal a preview is drawn on.
///
/// # What is zeroed, and what cannot be
///
/// The buffer is zeroed when the value is dropped, including when a read fails
/// partway. The read grows its buffer by allocating a new one, copying, and
/// zeroing the old one, rather than by letting `Vec` reallocate — a
/// reallocation copies the bytes into a fresh allocation and frees the old one
/// without zeroing, and `zeroize`'s own documentation for `Vec` says it "cannot
/// ensure that previous reallocations did not leave values on the heap". The
/// final buffer is allocated at exactly the value's length, so the handoff to
/// the secret box does not reallocate either.
///
/// The CLI sets a zero soft core limit, but a crash collector can ignore it.
/// This type cannot prevent swapping, crash collection or debugger access.
///
/// # Compile-time probes
///
/// See the assertions immediately below this type in `secret.rs`.
pub struct Secret(SecretSlice<u8>);

const _: () = assert!(
    !Implements::<Secret>::DEBUG,
    "Secret must not implement Debug"
);
const _: () = assert!(
    !Implements::<Secret>::DISPLAY,
    "Secret must not implement Display"
);
const _: () = assert!(
    !Implements::<Secret>::SERIALIZE,
    "Secret must not implement serde::Serialize"
);
const _: () = assert!(
    !Implements::<Secret>::FROM_STRING,
    "Secret must not be constructible from an owned string"
);
const _: () = assert!(
    !Implements::<Secret>::FROM_STR,
    "Secret must not be constructible from a borrowed string"
);
// The probe that would have caught `preview_into` being written as a returning
// method: a rendering that came back as a `String` is a rendering the caller
// can `to_string` a value into, and `ToString` is what every such shape ends
// up spelled as.
const _: () = assert!(
    !Implements::<Secret>::TO_STRING,
    "Secret must not be convertible into an owned string"
);

impl Secret {
    /// Read a value to end of stream.
    ///
    /// # Errors
    ///
    /// Returns [`Error::SecretRead`] if the stream fails. Whatever had been
    /// read is zeroed first, so no partial value survives the failure.
    pub fn read_from<R: Read>(source: &mut R) -> Result<Self> {
        let (buffer, filled) =
            read_zeroizing(source).map_err(|cause| Error::SecretRead { cause })?;

        let exact = buffer.get(..filled).ok_or_else(|| Error::SecretRead {
            cause: io::Error::other("read more bytes than the buffer holds"),
        })?;

        Ok(Self(SecretSlice::new(Box::from(exact))))
    }

    /// Read a value from this process's own standard input, to end of stream.
    ///
    /// # Errors
    ///
    /// As [`Secret::read_from`].
    pub fn read_from_stdin() -> Result<Self> {
        Self::read_from(&mut io::stdin().lock())
    }

    /// Read one line, without the newline that ended it.
    ///
    /// One byte at a time, deliberately. The two prompts of `set` read two
    /// consecutive lines from one stream, so a reader that buffered ahead would
    /// swallow the confirmation into the first read's buffer and then find the
    /// stream empty — which is why `bash`'s own `read` builtin reads a byte at a
    /// time from a pipe, and why matching it here is the faithful spelling
    /// rather than the slow one.
    ///
    /// `None` when the stream ended before a newline arrived, which is what
    /// `read` returning non-zero means: whatever bytes had arrived are zeroed
    /// rather than returned, because a value the operator did not finish typing
    /// is not a value.
    ///
    /// # Errors
    ///
    /// Returns [`Error::SecretRead`] if the stream fails.
    pub fn read_line_from<R: Read>(source: &mut R) -> Result<Option<Self>> {
        let (buffer, filled, complete) =
            read_line_zeroizing(source).map_err(|cause| Error::SecretRead { cause })?;

        if !complete {
            return Ok(None);
        }

        let exact = buffer.get(..filled).ok_or_else(|| Error::SecretRead {
            cause: io::Error::other("read more bytes than the buffer holds"),
        })?;

        Ok(Some(Self(SecretSlice::new(Box::from(exact)))))
    }

    /// Read every complete line up to one holding `marker` alone, keeping the
    /// newline that ended each.
    ///
    /// How a multi-line prompt is answered, and it is the shell runtime's loop:
    /// each line is appended with its newline, the marker line is consumed and
    /// contributes nothing, and a trailing line the stream ended before
    /// terminating is dropped — `read -r` reports failure there and the loop
    /// body never runs, so the partial line never joins the value.
    ///
    /// # Errors
    ///
    /// Returns [`Error::SecretRead`] if the stream fails.
    pub fn read_until_marker<R: Read>(source: &mut R, marker: &str) -> Result<Self> {
        let (buffer, filled) = read_until_marker_zeroizing(source, marker.as_bytes())
            .map_err(|cause| Error::SecretRead { cause })?;

        let exact = buffer.get(..filled).ok_or_else(|| Error::SecretRead {
            cause: io::Error::other("read more bytes than the buffer holds"),
        })?;

        Ok(Self::from_slice(exact))
    }

    /// Read lines typed at a terminal until the operator ends the input with
    /// the terminal's end-of-file character, `^D`.
    ///
    /// How a `multiline-hidden` prompt is answered on a terminal, with clan's
    /// rule for what the value is: the lines as typed, joined by newlines. A
    /// `^D` at the start of a line ends the input, and the newline before it is
    /// not part of the value; a `^D` after some characters of a line ends the
    /// input too, and those characters are the value's last line. An empty
    /// line typed before the `^D` is how a value ending in a newline is
    /// entered.
    ///
    /// For a terminal in canonical mode only, which is what tells the two `^D`
    /// cases apart: there a read returns at most one line, so a read that ends
    /// without a newline was ended by `^D` and a read of nothing is a `^D` at the
    /// start of a line. A pipe returns whatever is buffered, line or not; its
    /// reader is [`Secret::read_joined_until_marker`].
    ///
    /// # Errors
    ///
    /// Returns [`Error::SecretRead`] if the stream fails.
    pub fn read_until_end_of_input<R: Read>(source: &mut R) -> Result<Self> {
        let (buffer, filled) =
            read_terminal_lines_zeroizing(source).map_err(|cause| Error::SecretRead { cause })?;
        Self::joined(&buffer, filled)
    }

    /// Read every complete line up to one holding `marker` alone, as
    /// [`Secret::read_until_marker`] does, with the newline that ended the last
    /// line left out.
    ///
    /// The value is the lines joined by newlines, which is what
    /// [`Secret::read_until_end_of_input`] reads at a terminal: the same lines
    /// piped with the marker after them, or typed with `^D` after them, are the
    /// same value.
    ///
    /// # Errors
    ///
    /// Returns [`Error::SecretRead`] if the stream fails.
    pub fn read_joined_until_marker<R: Read>(source: &mut R, marker: &str) -> Result<Self> {
        let (buffer, filled) = read_until_marker_zeroizing(source, marker.as_bytes())
            .map_err(|cause| Error::SecretRead { cause })?;
        Self::joined(&buffer, filled)
    }

    /// The first `filled` bytes of `buffer` without one final newline.
    fn joined(buffer: &[u8], filled: usize) -> Result<Self> {
        let exact = buffer.get(..filled).ok_or_else(|| Error::SecretRead {
            cause: io::Error::other("read more bytes than the buffer holds"),
        })?;
        Ok(Self::from_slice(exact.strip_suffix(b"\n").unwrap_or(exact)))
    }

    /// A value from bytes already in hand.
    ///
    /// Private, and it stays private: the type's whole discipline is that a
    /// value enters through a stream, so a constructor taking bytes is one this
    /// module may use and nothing outside it may reach.
    fn from_slice(bytes: &[u8]) -> Self {
        Self(SecretSlice::new(Box::from(bytes)))
    }

    /// Write the value to a sink — in practice the piped standard input of the
    /// backend. This is the type's only egress.
    ///
    /// # Errors
    ///
    /// Returns the sink's own failure.
    pub fn write_to<W: Write>(&self, sink: &mut W) -> io::Result<()> {
        sink.write_all(self.0.expose_secret())
    }

    /// Whether a text-only backend can represent these bytes.
    #[must_use]
    pub(crate) fn is_utf8(&self) -> bool {
        std::str::from_utf8(self.0.expose_secret()).is_ok()
    }

    /// Whether the value holds a NUL byte, which no environment variable can
    /// carry.
    #[must_use]
    pub(crate) fn contains_nul(&self) -> bool {
        self.0.expose_secret().contains(&0)
    }

    /// The bytes, for the masking automaton, which compiles them into memory
    /// it zeroes itself. Crate-internal: no embedder reaches the bytes.
    #[must_use]
    pub(crate) fn expose(&self) -> &[u8] {
        self.0.expose_secret()
    }

    /// Whether the value holds `byte`, for a channel that changes it on the
    /// way.
    #[must_use]
    pub(crate) fn contains_byte(&self, byte: u8) -> bool {
        self.0.expose_secret().contains(&byte)
    }

    /// A second value holding the same bytes, zeroed independently.
    #[must_use]
    pub(crate) fn duplicate(&self) -> Self {
        Self::from_slice(self.0.expose_secret())
    }

    /// Place the value in a delivery child's environment under `variable`.
    ///
    /// The type's one egress into an environment, and it takes the delivery
    /// child rather than a process builder: [`crate::deliver::Child`] is
    /// constructed only by the delivery module and cannot be rendered. The
    /// bytes are handed over borrowed; the standard library's own copies, made
    /// here and at spawn, are freed without zeroing, which the delivery module
    /// documents.
    pub(crate) fn set_in(&self, child: &mut crate::deliver::Child, variable: &str) {
        use std::os::unix::ffi::OsStrExt as _;
        child.set_environment(
            variable,
            std::ffi::OsStr::from_bytes(self.0.expose_secret()),
        );
    }

    /// Write a JSON string for a text-only destination.
    ///
    /// # Errors
    ///
    /// Invalid UTF-8 is refused before the first byte is written.
    pub fn write_json_to<W: Write>(&self, sink: &mut W) -> io::Result<()> {
        let text = std::str::from_utf8(self.0.expose_secret()).map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "destination requires UTF-8 text",
            )
        })?;
        serde_json::to_writer(sink, text).map_err(io::Error::other)
    }

    /// Encode a value without changing bytes or confusing empty with missing.
    ///
    /// # Errors
    ///
    /// Returns the sink's failure.
    pub fn write_storage_json_to<W: Write>(&self, sink: &mut W) -> io::Result<()> {
        let bytes = self.0.expose_secret();
        if !bytes.is_empty()
            && let Ok(text) = std::str::from_utf8(bytes)
        {
            return serde_json::to_writer(sink, text).map_err(io::Error::other);
        }
        sink.write_all(b"{\"__safix_bytes_v1\":")?;
        serde_json::to_writer(&mut *sink, bytes).map_err(io::Error::other)?;
        sink.write_all(b"}")
    }

    /// Decode a scalar or the exact versioned binary storage representation.
    ///
    /// # Errors
    ///
    /// Refuses unsupported shapes and malformed byte sequences.
    pub fn from_storage_json(value: &serde_json::Value) -> Result<Self> {
        let invalid = || Error::DocumentOperation {
            operation: "decode stored value",
            path: "<memory>".into(),
            cause: "expected a scalar or a valid safix byte envelope".into(),
        };
        match value {
            serde_json::Value::String(text) => Ok(Self::from_slice(text.as_bytes())),
            serde_json::Value::Number(number) => {
                let text = Zeroizing::new(number.to_string());
                Ok(Self::from_slice(text.as_bytes()))
            }
            serde_json::Value::Bool(flag) => {
                Ok(Self::from_slice(if *flag { b"true" } else { b"false" }))
            }
            serde_json::Value::Object(fields) if fields.len() == 1 => {
                let array = fields
                    .get("__safix_bytes_v1")
                    .and_then(serde_json::Value::as_array)
                    .ok_or_else(invalid)?;
                let mut bytes = Zeroizing::new(Vec::with_capacity(array.len()));
                for number in array {
                    let byte = number
                        .as_u64()
                        .and_then(|number| u8::try_from(number).ok())
                        .ok_or_else(invalid)?;
                    bytes.push(byte);
                }
                Ok(Self::from_slice(&bytes))
            }
            _ => Err(invalid()),
        }
    }

    /// Draw the value into a terminal writer, bounded to `lines` lines of
    /// `columns` columns.
    ///
    /// The third egress, and the last one this type will grow: a sink rather
    /// than a returned `String` because the plaintext's lifetime is then the
    /// write's lifetime. The rejected shape was
    /// `to_preview_string() -> String` — the same rectangle of characters, but
    /// as a heap allocation with no zeroizing owner, reachable by every caller
    /// in the workspace forever. Nothing is returned and nothing escapes as
    /// bytes, so the type's compile-time probes stay exactly as they are.
    ///
    /// What reaches the sink is sanitized and bounded:
    ///
    /// - a control character is replaced by one visible glyph, so a value
    ///   cannot repaint the region it is drawn in;
    /// - a line wider than `columns` is cut, with the last column spent on a
    ///   truncation marker rather than on a character;
    /// - content past `lines` lines is not drawn, and the last line drawn
    ///   carries the same marker;
    /// - a value that is not valid UTF-8 is described by its size instead,
    ///   because a preview of mojibake tells an operator nothing and a
    ///   byte count tells them what they are holding.
    ///
    /// An empty value draws nothing, and so does a region with no room in it.
    /// Each line drawn is terminated by a newline, including the last.
    ///
    /// # Errors
    ///
    /// Returns the sink's own failure.
    pub fn preview_into(
        &self,
        sink: &mut impl Write,
        lines: usize,
        columns: usize,
    ) -> io::Result<()> {
        if lines == 0 || columns == 0 {
            return Ok(());
        }

        let bytes = self.0.expose_secret();
        if bytes.is_empty() {
            return Ok(());
        }

        let Ok(text) = std::str::from_utf8(bytes) else {
            let count = bytes.len();
            return writeln!(sink, "{count} bytes, not valid UTF-8");
        };

        // One trailing newline is how a value arrives from a stream that ended
        // on one, and drawing it as a second empty line would spend a line of
        // the region — and, on a one-line region, mark the preview truncated —
        // for a byte nobody stored.
        let body = text.strip_suffix('\n').unwrap_or(text);

        let mut remaining = body.split('\n').peekable();
        let mut drawn: usize = 0;
        while let Some(line) = remaining.next() {
            // `peek` after taking the line rather than before: the body has to
            // ask the iterator whether anything follows what it just took, and
            // that is what decides whether the last slot drawn carries the
            // truncation marker.
            let more_lines = remaining.peek().is_some();
            let last_slot = drawn.saturating_add(1) == lines;
            write_preview_line(sink, line, columns, last_slot && more_lines)?;
            if last_slot {
                return Ok(());
            }
            drawn = drawn.saturating_add(1);
        }

        Ok(())
    }

    /// The same value with one trailing newline removed, when there is one.
    ///
    /// For the one reader that needs it: `keepassxc-cli show` prints an entry's
    /// password followed by a newline of its own, so what arrives on that pipe is
    /// the value plus one byte nobody stored. Removing exactly one is exact
    /// rather than approximate, whatever the entry holds — a value stored without
    /// a trailing newline comes back as `value\n` and loses the added byte, and
    /// one stored with it comes back as `value\n\n` and keeps its own.
    ///
    /// `pub(crate)`, and a method rather than a caller slicing the bytes, because
    /// the type's discipline is that the plaintext does not leave it: a reader
    /// that trimmed the byte itself would need the slice.
    #[must_use]
    pub(crate) fn without_one_trailing_newline(&self) -> Self {
        let bytes = self.0.expose_secret();
        match bytes.split_last() {
            Some((b'\n', rest)) => Self::from_slice(rest),
            _ => Self::from_slice(bytes),
        }
    }

    /// A SHA-256 of the value, as hex.
    ///
    /// The one derivative of a value this type produces, and it exists for one
    /// caller: [`crate::sync`]'s record of the last agreement between a safix
    /// entry and a database entry, which is written into the encrypted database
    /// and nowhere else. A digest of a secret is a guess-confirmation oracle for
    /// anyone holding it, so where it may land is the caller's constraint and it
    /// is stated there; what this promises is only that the value itself does not
    /// leave the type to be hashed.
    ///
    /// `pub(crate)`, and it stays that way: an embedder holding a value can hash
    /// it themselves, and offering the operation here would invite committing the
    /// result.
    #[must_use]
    pub(crate) fn fingerprint(&self) -> String {
        crate::digest::sha256_hex(self.0.expose_secret())
    }

    /// Whether the value holds a byte the store's own command cannot carry.
    ///
    /// `keepassxc-cli add --password-prompt` reads one line, so a value carrying
    /// a newline cannot be written through it: what would land is the bytes
    /// before the first newline. The caller refuses rather than writing, and this
    /// is the question it asks — here rather than at the caller, because the
    /// answer needs the bytes.
    #[must_use]
    pub(crate) fn spans_lines(&self) -> bool {
        self.0.expose_secret().contains(&b'\n')
    }

    /// Whether two values are the same, without branching on where they differ.
    ///
    /// The length is compared first and is therefore leaked, which is what
    /// comparing two strings in shell also leaks and is not what this is
    /// defending: the two values being compared are the operator's two entries
    /// of one secret, and the question is whether a mistyped confirmation can be
    /// narrowed down from how long the comparison took.
    #[must_use]
    pub fn equals(&self, other: &Self) -> bool {
        let left = self.0.expose_secret();
        let right = other.0.expose_secret();
        if left.len() != right.len() {
            return false;
        }
        let mut difference = 0_u8;
        for (one, two) in left.iter().zip(right.iter()) {
            difference |= one ^ two;
        }
        difference == 0
    }

    /// The value's length in bytes.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.expose_secret().len()
    }

    /// Whether the value is empty, which is what a stream that was already at
    /// its end produces.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// No value at all.
    ///
    /// Not a conversion and not a constructor from data — it carries none — so
    /// it does not weaken the absence [the probes above](#compile-time-probes)
    /// hold. It exists because `edit` opens on an empty buffer when the entry
    /// holds nothing yet, and "holds nothing yet" has to be a value of this type
    /// rather than an `Option` the write path would have to branch on.
    #[must_use]
    pub fn empty() -> Self {
        Self::from_slice(&[])
    }
}

/// Draw one line of a preview, sanitized and clipped to `columns`.
///
/// `continues` says that content follows which the region has no room for, so
/// the marker is written whether or not this line itself overflowed.
///
/// A character at a time, into a four-byte stack buffer, because the
/// alternative is a `String` of the sanitized plaintext — which is the
/// allocation `preview_into`'s whole shape exists to avoid.
fn write_preview_line(
    sink: &mut impl Write,
    line: &str,
    columns: usize,
    continues: bool,
) -> io::Result<()> {
    // `nth` walks at most one character past the region, which is what tells a
    // line that exactly fills it apart from one that does not.
    let overflows = line.chars().nth(columns).is_some();
    let marked = overflows || continues;
    let room = if marked {
        columns.saturating_sub(1)
    } else {
        columns
    };

    let mut encoded = [0_u8; 4];
    for character in line.chars().take(room) {
        let shown = if character.is_control() {
            CONTROL_PLACEHOLDER
        } else {
            character
        };
        sink.write_all(shown.encode_utf8(&mut encoded).as_bytes())?;
    }

    if marked {
        sink.write_all(TRUNCATED.encode_utf8(&mut encoded).as_bytes())?;
    }

    sink.write_all(b"\n")
}

/// Read to end of stream into a buffer that is zeroed on every path out,
/// growing it by hand so that no reallocation leaves a copy behind.
///
/// Returns the buffer and how much of it is the value; the buffer is longer
/// than the value whenever it grew.
pub(crate) fn read_zeroizing<R: Read>(source: &mut R) -> io::Result<(Zeroizing<Vec<u8>>, usize)> {
    let mut buffer = Zeroizing::new(vec![0_u8; INITIAL_BUFFER]);
    let mut filled: usize = 0;

    loop {
        if filled == buffer.len() {
            let grown = buffer
                .len()
                .checked_mul(2)
                .ok_or_else(|| io::Error::other("value too large to buffer"))?;

            let mut bigger = Zeroizing::new(vec![0_u8; grown]);
            let head = bigger
                .get_mut(..filled)
                .ok_or_else(|| io::Error::other("grown buffer is shorter than the old one"))?;
            head.copy_from_slice(buffer.as_slice());

            // The old buffer is dropped here, and dropping it zeroes it. This
            // assignment is the whole reason the read does not use
            // `read_to_end`.
            buffer = bigger;
        }

        let window = buffer
            .get_mut(filled..)
            .ok_or_else(|| io::Error::other("read past the end of the buffer"))?;

        match source.read(window) {
            Ok(0) => break,
            Ok(read) => {
                filled = filled
                    .checked_add(read)
                    .ok_or_else(|| io::Error::other("value too large to buffer"))?;
            }
            Err(cause) if cause.kind() == io::ErrorKind::Interrupted => {}
            Err(cause) => return Err(cause),
        }
    }

    Ok((buffer, filled))
}

/// The most a canonical-mode terminal returns from one read: linux's line
/// buffer is 4096 bytes, darwin's smaller, so a read this long always holds a
/// whole line and a read that ends without a newline was ended by `^D`.
const TERMINAL_READ: usize = 8192;

/// Read canonical-mode lines until `^D`, into a buffer that is zeroed on every
/// path out.
///
/// Returns the buffer and how much of it is the input, the final newline
/// included when the input ended with one.
fn read_terminal_lines_zeroizing<R: Read>(
    source: &mut R,
) -> io::Result<(Zeroizing<Vec<u8>>, usize)> {
    let mut buffer = Zeroizing::new(vec![0_u8; TERMINAL_READ]);
    let mut filled: usize = 0;

    loop {
        let wanted = filled
            .checked_add(TERMINAL_READ)
            .ok_or_else(|| io::Error::other("value too large to buffer"))?;
        if buffer.len() < wanted {
            let grown = buffer
                .len()
                .checked_mul(2)
                .ok_or_else(|| io::Error::other("value too large to buffer"))?
                .max(wanted);
            let mut bigger = Zeroizing::new(vec![0_u8; grown]);
            let head = bigger
                .get_mut(..filled)
                .ok_or_else(|| io::Error::other("grown buffer is shorter than the old one"))?;
            head.copy_from_slice(buffer.get(..filled).unwrap_or_default());
            buffer = bigger;
        }

        let window = buffer
            .get_mut(filled..wanted)
            .ok_or_else(|| io::Error::other("read past the end of the buffer"))?;

        match source.read(window) {
            Ok(0) => return Ok((buffer, filled)),
            Ok(read) => {
                let ended_line = window.get(read.saturating_sub(1)) == Some(&b'\n');
                filled = filled
                    .checked_add(read)
                    .ok_or_else(|| io::Error::other("value too large to buffer"))?;
                if !ended_line {
                    return Ok((buffer, filled));
                }
            }
            Err(cause) if cause.kind() == io::ErrorKind::Interrupted => {}
            Err(cause) => return Err(cause),
        }
    }
}

/// Read up to and including one newline, a byte at a time, into a buffer that is
/// zeroed on every path out.
///
/// Returns the buffer, how much of it is the line without its newline, and
/// whether a newline was reached at all.
fn read_line_zeroizing<R: Read>(source: &mut R) -> io::Result<(Zeroizing<Vec<u8>>, usize, bool)> {
    let mut buffer = Zeroizing::new(vec![0_u8; INITIAL_BUFFER]);
    let mut filled: usize = 0;

    loop {
        if filled == buffer.len() {
            let grown = buffer
                .len()
                .checked_mul(2)
                .ok_or_else(|| io::Error::other("line too long to buffer"))?;

            let mut bigger = Zeroizing::new(vec![0_u8; grown]);
            let head = bigger
                .get_mut(..filled)
                .ok_or_else(|| io::Error::other("grown buffer is shorter than the old one"))?;
            head.copy_from_slice(buffer.as_slice());
            buffer = bigger;
        }

        let window = buffer
            .get_mut(filled..filled.saturating_add(1))
            .ok_or_else(|| io::Error::other("read past the end of the buffer"))?;

        match source.read(window) {
            Ok(0) => return Ok((buffer, filled, false)),
            Ok(_) => {
                if window.first() == Some(&b'\n') {
                    return Ok((buffer, filled, true));
                }
                filled = filled
                    .checked_add(1)
                    .ok_or_else(|| io::Error::other("line too long to buffer"))?;
            }
            Err(cause) if cause.kind() == io::ErrorKind::Interrupted => {}
            Err(cause) => return Err(cause),
        }
    }
}

/// Read whole lines until one holds `marker` alone, into a buffer that is zeroed
/// on every path out.
///
/// Returns the buffer and how much of it is the value. The marker's own line is
/// consumed and contributes nothing, and a final line the stream ended before
/// terminating is left out of the count.
fn read_until_marker_zeroizing<R: Read>(
    source: &mut R,
    marker: &[u8],
) -> io::Result<(Zeroizing<Vec<u8>>, usize)> {
    let mut buffer = Zeroizing::new(vec![0_u8; INITIAL_BUFFER]);
    let mut filled: usize = 0;
    let mut line_start: usize = 0;

    loop {
        if filled == buffer.len() {
            let grown = buffer
                .len()
                .checked_mul(2)
                .ok_or_else(|| io::Error::other("value too large to buffer"))?;
            let mut bigger = Zeroizing::new(vec![0_u8; grown]);
            let head = bigger
                .get_mut(..filled)
                .ok_or_else(|| io::Error::other("grown buffer is shorter than the old one"))?;
            head.copy_from_slice(buffer.as_slice());
            buffer = bigger;
        }

        let window = buffer
            .get_mut(filled..filled.saturating_add(1))
            .ok_or_else(|| io::Error::other("read past the end of the buffer"))?;

        match source.read(window) {
            // A line the stream ended before terminating is dropped, which is
            // what `while IFS= read -r line` does with it.
            Ok(0) => return Ok((buffer, line_start)),
            Ok(_) => {
                let ended = window.first() == Some(&b'\n');
                filled = filled
                    .checked_add(1)
                    .ok_or_else(|| io::Error::other("value too large to buffer"))?;
                if !ended {
                    continue;
                }
                let line = buffer
                    .get(line_start..filled.saturating_sub(1))
                    .ok_or_else(|| io::Error::other("the line is outside the buffer"))?;
                if line == marker {
                    return Ok((buffer, line_start));
                }
                line_start = filled;
            }
            Err(cause) if cause.kind() == io::ErrorKind::Interrupted => {}
            Err(cause) => return Err(cause),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::io::{self, Cursor, Read};

    use super::{INITIAL_BUFFER, Secret};
    use crate::error::Error;

    fn round_trip(input: &[u8]) -> Vec<u8> {
        let secret = Secret::read_from(&mut Cursor::new(input.to_vec()))
            .expect("reading a cursor cannot fail");
        let mut sink = Vec::new();
        secret
            .write_to(&mut sink)
            .expect("writing a vec cannot fail");
        sink
    }

    #[test]
    fn a_value_survives_the_round_trip_unchanged() {
        for input in [
            b"".as_slice(),
            b"a".as_slice(),
            b"a value with\na newline in it".as_slice(),
            b"\x00\xff\x00trailing nul and high bytes\x00".as_slice(),
        ] {
            assert_eq!(round_trip(input), input);
        }
    }

    #[test]
    fn a_value_longer_than_the_buffer_survives_the_growth() {
        let long = vec![b'x'; INITIAL_BUFFER.saturating_mul(3).saturating_add(17)];
        assert_eq!(round_trip(&long), long);
        assert_eq!(
            Secret::read_from(&mut Cursor::new(long.clone()))
                .expect("reading a cursor cannot fail")
                .len(),
            long.len()
        );
    }

    #[test]
    fn an_empty_stream_makes_an_empty_value() {
        let secret =
            Secret::read_from(&mut Cursor::new(Vec::new())).expect("reading a cursor cannot fail");
        assert!(secret.is_empty());
        assert_eq!(secret.len(), 0);
    }

    /// A reader that yields some bytes and then fails, which is the shape a
    /// pipe takes when the writer dies partway.
    struct FailsAfter {
        remaining: usize,
    }

    impl Read for FailsAfter {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            if self.remaining == 0 {
                return Err(io::Error::other("the writer went away"));
            }
            let take = self.remaining.min(buffer.len());
            buffer
                .get_mut(..take)
                .expect("take is bounded by the buffer length")
                .fill(b'z');
            self.remaining = self.remaining.saturating_sub(take);
            Ok(take)
        }
    }

    #[test]
    fn a_read_that_fails_partway_yields_no_value() {
        let outcome = Secret::read_from(&mut FailsAfter { remaining: 128 });
        assert!(matches!(outcome, Err(Error::SecretRead { .. })));
    }

    /// A reader that reports an interruption once, which is not a failure and
    /// must not truncate the value.
    struct InterruptsOnce {
        interrupted: bool,
        payload: Vec<u8>,
    }

    impl Read for InterruptsOnce {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            if !self.interrupted {
                self.interrupted = true;
                return Err(io::Error::from(io::ErrorKind::Interrupted));
            }
            let take = self.payload.len().min(buffer.len());
            let taken: Vec<u8> = self.payload.drain(..take).collect();
            buffer
                .get_mut(..take)
                .expect("take is bounded by the buffer length")
                .copy_from_slice(&taken);
            Ok(take)
        }
    }

    #[test]
    fn an_interruption_is_retried_rather_than_treated_as_the_end() {
        let secret = Secret::read_from(&mut InterruptsOnce {
            interrupted: false,
            payload: b"not truncated".to_vec(),
        })
        .expect("an interruption is not a failure");

        let mut sink = Vec::new();
        secret
            .write_to(&mut sink)
            .expect("writing a vec cannot fail");
        assert_eq!(sink, b"not truncated");
    }

    fn line(input: &[u8]) -> (Option<Vec<u8>>, Vec<u8>) {
        let mut source = Cursor::new(input.to_vec());
        let read = Secret::read_line_from(&mut source).expect("reading a cursor cannot fail");
        let mut rest = Vec::new();
        source.read_to_end(&mut rest).expect("a cursor can be read");
        let value = read.map(|secret| {
            let mut sink = Vec::new();
            secret
                .write_to(&mut sink)
                .expect("writing a vec cannot fail");
            sink
        });
        (value, rest)
    }

    #[test]
    fn a_line_read_stops_at_the_newline_and_leaves_the_rest_of_the_stream() {
        let (value, rest) = line(b"first\nsecond\n");
        assert_eq!(value.as_deref(), Some(b"first".as_slice()));
        assert_eq!(rest, b"second\n");
    }

    #[test]
    fn a_stream_that_ends_before_a_newline_yields_no_line() {
        assert_eq!(line(b"unfinished").0, None);
        assert_eq!(line(b"").0, None);
    }

    #[test]
    fn an_empty_line_is_a_value_and_not_an_absent_one() {
        assert_eq!(line(b"\nrest").0.as_deref(), Some(b"".as_slice()));
    }

    #[test]
    fn a_line_longer_than_the_buffer_survives_the_growth() {
        let mut input = vec![b'x'; INITIAL_BUFFER.saturating_mul(2).saturating_add(9)];
        let expected = input.clone();
        input.push(b'\n');
        assert_eq!(line(&input).0.as_deref(), Some(expected.as_slice()));
    }

    fn json_of(input: &[u8]) -> String {
        let secret =
            Secret::read_from(&mut Cursor::new(input.to_vec())).expect("a cursor can be read");
        let mut sink = Vec::new();
        secret
            .write_json_to(&mut sink)
            .expect("writing a vec cannot fail");
        String::from_utf8(sink).expect("the encoding is valid utf-8 by construction")
    }

    #[test]
    fn text_json_preserves_unicode_and_control_characters() {
        assert_eq!(json_of(b"plain"), r#""plain""#);
        assert_eq!(
            json_of(br#"a "quoted" \ back"#),
            r#""a \"quoted\" \\ back""#
        );
        assert_eq!(json_of(b"tab\there"), r#""tab\there""#);
        assert_eq!(json_of(b"bell\x07"), "\"bell\\u0007\"");
        assert_eq!(json_of("caf\u{e9}".as_bytes()), "\"caf\u{e9}\"");
    }

    #[test]
    fn text_json_rejects_invalid_utf8_before_writing() {
        let value = Secret::read_from(&mut b"\0\xff\xfeA\n".as_slice()).expect("read bytes");
        let mut output = Vec::new();
        let error = value
            .write_json_to(&mut output)
            .expect_err("text-only boundary");
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
        assert_eq!(output, [] as [u8; 0]);
    }

    #[test]
    fn storage_preserves_binary_empty_and_literal_envelope_strings() {
        for input in [
            b"\0\xff\xfeA\n".as_slice(),
            b"",
            br#"{"__safix_bytes_v1":[255]}"#,
        ] {
            let original = Secret::read_from(&mut &*input).expect("read input");
            let mut encoded = Vec::new();
            original
                .write_storage_json_to(&mut encoded)
                .expect("encode");
            let json = serde_json::from_slice(&encoded).expect("JSON");
            let decoded = Secret::from_storage_json(&json).expect("decode");
            let mut output = Vec::new();
            decoded.write_to(&mut output).expect("write output");
            assert_eq!(output, input);
        }
    }

    #[test]
    fn malformed_binary_storage_is_refused() {
        for value in [
            serde_json::json!({"__safix_bytes_v1": [256]}),
            serde_json::json!({"__safix_bytes_v1": [-1]}),
            serde_json::json!({"__safix_bytes_v1": ["255"]}),
            serde_json::json!({"__safix_bytes_v1": [], "extra": true}),
        ] {
            assert!(Secret::from_storage_json(&value).is_err());
        }
    }

    fn until_eof(input: &[u8]) -> Vec<u8> {
        let secret = Secret::read_until_marker(&mut Cursor::new(input.to_vec()), "EOF")
            .expect("a cursor can be read");
        let mut sink = Vec::new();
        secret
            .write_to(&mut sink)
            .expect("writing a vec cannot fail");
        sink
    }

    /// A canonical-mode terminal as a reader: one read returns one of these
    /// chunks, as the line discipline returns one line, a line cut short by
    /// `^D`, or nothing for a `^D` at the start of a line.
    struct Typed(std::collections::VecDeque<&'static [u8]>);

    impl Read for Typed {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            let Some(chunk) = self.0.pop_front() else {
                return Ok(0);
            };
            let count = chunk.len().min(buffer.len());
            match (buffer.get_mut(..count), chunk.get(..count)) {
                (Some(into), Some(from)) => into.copy_from_slice(from),
                _ => return Err(io::Error::other("a read past either end")),
            }
            Ok(count)
        }
    }

    fn typed(reads: &[&'static [u8]]) -> Vec<u8> {
        let mut terminal = Typed(reads.iter().copied().collect());
        let secret = Secret::read_until_end_of_input(&mut terminal).expect("a fake can be read");
        let mut sink = Vec::new();
        secret
            .write_to(&mut sink)
            .expect("writing a vec cannot fail");
        sink
    }

    /// clan's rule: the lines joined by newlines. A `^D` on a line of its own
    /// adds nothing, one after part of a line keeps that part and ends the
    /// input, and an empty line before the `^D` is a trailing newline.
    ///
    /// The chunk after a `^D` is never read: the second case carries one, and
    /// a reader that went on past the short read would append it.
    #[test]
    fn typed_lines_end_at_eof_and_join_with_newlines() {
        assert_eq!(typed(&[b"one\n", b"two\n", b""]), b"one\ntwo");
        assert_eq!(typed(&[b"one\n", b"two", b"never read\n"]), b"one\ntwo");
        assert_eq!(typed(&[b"one\n", b"\n", b""]), b"one\n");
        assert_eq!(typed(&[b""]), b"");
        assert_eq!(typed(&[b"\n", b""]), b"");
    }

    fn joined_until_eof(input: &[u8]) -> Vec<u8> {
        let secret = Secret::read_joined_until_marker(&mut Cursor::new(input.to_vec()), "EOF")
            .expect("a cursor can be read");
        let mut sink = Vec::new();
        secret
            .write_to(&mut sink)
            .expect("writing a vec cannot fail");
        sink
    }

    /// The lines piped before the marker are the value the same lines typed
    /// before `^D` are, and what follows the marker is left for the next read.
    #[test]
    fn piped_lines_before_the_marker_join_as_typed_lines_do() {
        let mut stream = Cursor::new(b"one\ntwo\nEOF\nrest\n".to_vec());
        let secret =
            Secret::read_joined_until_marker(&mut stream, "EOF").expect("a cursor can be read");
        let mut sink = Vec::new();
        secret
            .write_to(&mut sink)
            .expect("writing a vec cannot fail");
        assert_eq!(sink, b"one\ntwo");
        let mut rest = Vec::new();
        stream.read_to_end(&mut rest).expect("a cursor can be read");
        assert_eq!(rest, b"rest\n");
        assert_eq!(joined_until_eof(b"one\n\nEOF\n"), b"one\n");
        assert_eq!(joined_until_eof(b"EOF\n"), b"");
    }

    #[test]
    fn a_multiline_read_keeps_each_lines_newline_and_drops_the_marker() {
        assert_eq!(until_eof(b"one\ntwo\nEOF\nrest\n"), b"one\ntwo\n");
        assert_eq!(until_eof(b"EOF\n"), b"");
        assert_eq!(until_eof(b""), b"");
    }

    #[test]
    fn a_multiline_read_drops_a_line_the_stream_never_terminated() {
        assert_eq!(until_eof(b"one\nunfinished"), b"one\n");
        assert_eq!(until_eof(b"unfinished"), b"");
    }

    #[test]
    fn a_multiline_read_survives_growing_past_its_buffer() {
        let mut input = vec![b'x'; INITIAL_BUFFER.saturating_mul(2).saturating_add(5)];
        input.push(b'\n');
        let expected = input.clone();
        input.extend_from_slice(b"EOF\n");
        assert_eq!(until_eof(&input), expected);
    }

    #[test]
    fn two_values_are_equal_exactly_when_their_bytes_are() {
        let of = |bytes: &[u8]| {
            Secret::read_from(&mut Cursor::new(bytes.to_vec())).expect("a cursor can be read")
        };
        assert!(of(b"same").equals(&of(b"same")));
        assert!(of(b"").equals(&of(b"")));
        assert!(!of(b"same").equals(&of(b"samf")));
        assert!(!of(b"same").equals(&of(b"same ")));
        assert!(!of(b"").equals(&of(b"a")));
    }

    /// What a preview of `input` into a region of `lines` by `columns` draws.
    ///
    /// The sink is a `Vec<u8>` and the assertion is over its bytes, so a raw
    /// escape reaching the terminal is a visible difference rather than an
    /// invisible one.
    fn preview(input: &[u8], lines: usize, columns: usize) -> Vec<u8> {
        let secret =
            Secret::read_from(&mut Cursor::new(input.to_vec())).expect("a cursor can be read");
        let mut sink = Vec::new();
        secret
            .preview_into(&mut sink, lines, columns)
            .expect("writing a vec cannot fail");
        sink
    }

    #[test]
    fn a_value_inside_the_region_is_drawn_whole_and_unmarked() {
        assert_eq!(preview(b"grafana-token", 4, 20), b"grafana-token\n");
        assert_eq!(preview(b"one\ntwo", 4, 20), b"one\ntwo\n");
    }

    #[test]
    fn the_column_bound_is_exact_and_the_marker_is_spent_from_it() {
        // Five characters in five columns is not truncation, so nothing is
        // spent on a marker; six is, and the marker takes the last column
        // rather than a sixth.
        assert_eq!(preview(b"abcde", 4, 5), "abcde\n".as_bytes());
        assert_eq!(preview(b"abcdef", 4, 5), "abcd\u{2026}\n".as_bytes());
        assert_eq!(preview(b"abcdefghij", 4, 5), "abcd\u{2026}\n".as_bytes());
    }

    #[test]
    fn the_line_bound_is_exact_and_the_last_line_drawn_carries_the_marker() {
        assert_eq!(preview(b"one\ntwo", 2, 10), "one\ntwo\n".as_bytes());
        assert_eq!(
            preview(b"one\ntwo\nthree", 2, 10),
            "one\ntwo\u{2026}\n".as_bytes()
        );
    }

    #[test]
    fn a_value_larger_than_the_region_in_both_directions_stays_inside_it() {
        let mut long = Vec::new();
        for _ in 0..40 {
            long.extend_from_slice(b"0123456789012345678901234567890123456789\n");
        }
        let drawn = preview(&long, 3, 8);
        let text = String::from_utf8(drawn).expect("the preview writes valid UTF-8");
        let rows: Vec<&str> = text.lines().collect();
        assert_eq!(rows.len(), 3);
        for row in rows {
            assert_eq!(row.chars().count(), 8, "a row wider than the region: {row}");
        }
    }

    #[test]
    fn a_control_byte_reaches_the_sink_as_a_placeholder_rather_than_itself() {
        let drawn = preview(b"a\x1b[31mred\r\nnext\ttab", 4, 40);
        assert_eq!(drawn, "a\u{b7}[31mred\u{b7}\nnext\u{b7}tab\n".as_bytes());
        assert!(
            !drawn.contains(&0x1b),
            "an escape byte reached the terminal"
        );
        assert!(!drawn.contains(&b'\r'), "a carriage return reached it too");
    }

    #[test]
    fn a_value_that_is_not_text_is_described_by_its_size() {
        let drawn = preview(b"\xff\xfe\x00\x01", 4, 40);
        assert_eq!(drawn, b"4 bytes, not valid UTF-8\n");
        assert!(!drawn.contains(&0xff), "a byte of the value was drawn");
    }

    #[test]
    fn nothing_is_drawn_for_an_empty_value_or_a_region_with_no_room() {
        assert_eq!(preview(b"", 4, 20), [] as [u8; 0]);
        assert_eq!(preview(b"grafana-token", 0, 20), [] as [u8; 0]);
        assert_eq!(preview(b"grafana-token", 4, 0), [] as [u8; 0]);
    }

    #[test]
    fn one_trailing_newline_does_not_spend_a_line() {
        // The byte a stream that ended on a newline leaves behind is not a
        // second line of the value, and on a one-line region drawing it as one
        // would report the value truncated when it was not.
        assert_eq!(preview(b"only\n", 1, 10), b"only\n");
        assert_eq!(preview(b"only\n\n", 2, 10), b"only\n\n");
    }
}
