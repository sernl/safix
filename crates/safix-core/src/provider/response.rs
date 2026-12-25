//! What the endpoint writes: results, errors, and the mapping from a safix
//! refusal to the wire's kinds.
//!
//! A refusal reaches the wire as its kind and its stable safix code, never as
//! its prose: the prose names entries, users and paths, and version 1 forbids
//! all three in an error.

use serde::Serialize;
use serde_json::{Value, json};
use zeroize::Zeroizing;

use super::frame;
use super::{Kind, ProtocolError};
use crate::error::Code;
use crate::{Error, Secret};

/// The wire refusal a safix refusal becomes.
///
/// The kinds a client acts on are named; everything else is the protocol's
/// catch-all, `operation_failed`, with the safix code as its message so the
/// failure is still identifiable.
pub(super) fn refusal(error: &Error) -> ProtocolError {
    let code = error.code();
    let kind = match code {
        Code::UnknownProfile | Code::ReasonUnusable => Kind::InvalidParams,
        Code::UnknownUser
        | Code::UnknownName
        | Code::ReasonRequired
        | Code::ProviderRootNotAllowed
        | Code::ProviderRootsUnsafe => Kind::PermissionDenied,
        Code::DocumentOperation if no_identity(error) => Kind::PermissionDenied,
        Code::AccessLogUnwritable => Kind::Unavailable,
        _ => Kind::OperationFailed,
    };
    ProtocolError::new(kind, code.as_str())
}

/// Whether a decryption failed for want of an identity that opens it, which is
/// a permission the caller lacks rather than a fault.
fn no_identity(error: &Error) -> bool {
    matches!(
        error,
        Error::DocumentOperation { operation: "decrypt", cause, .. }
            if crate::offer::opened_nothing(cause)
    )
}

/// The refusal a sops that ran and refused becomes: exit 128 is sops's
/// "could not retrieve the data key", which no identity of the caller's
/// opened.
pub(super) const fn sops_status(status: i32) -> ProtocolError {
    if status == 128 {
        ProtocolError::new(Kind::PermissionDenied, "safix::document_operation")
    } else {
        ProtocolError::new(Kind::OperationFailed, "safix::document_operation")
    }
}

/// An error response frame. `id` is `None` where the request's id could not
/// be read.
pub(super) fn error(id: Option<u64>, refusal: ProtocolError) -> Zeroizing<Vec<u8>> {
    let body = json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": {
            "code": refusal.kind().code(),
            "message": refusal.message(),
            "data": {
                "kind": refusal.kind().as_str(),
                "retryable": refusal.kind().retryable(),
            },
        },
    });
    let mut bytes = Zeroizing::new(body.to_string().into_bytes());
    bytes.push(b'\n');
    bytes
}

/// A result frame for a result that holds no value.
pub(super) fn result(
    id: u64,
    result: &Value,
    limit: usize,
) -> Result<Zeroizing<Vec<u8>>, ProtocolError> {
    Envelope::new(id, result).frame(limit)
}

/// The success envelope, serialized from a result that may borrow decrypted
/// values: the bytes go straight into a buffer wiped on drop.
#[derive(Serialize)]
pub(super) struct Envelope<T> {
    jsonrpc: &'static str,
    id: u64,
    result: T,
}

impl<T: Serialize> Envelope<T> {
    /// `{"jsonrpc":"2.0","id":…,"result":…}`.
    pub(super) const fn new(id: u64, result: T) -> Self {
        Self {
            jsonrpc: "2.0",
            id,
            result,
        }
    }

    /// The envelope as one frame under `limit`.
    pub(super) fn frame(&self, limit: usize) -> Result<Zeroizing<Vec<u8>>, ProtocolError> {
        let mut payload = Wiped(Zeroizing::new(Vec::new()));
        serde_json::to_writer(&mut payload, self)
            .map_err(|_| ProtocolError::new(Kind::Internal, "the result could not be encoded"))?;
        frame::encode(&payload.0, limit)
    }
}

/// A buffer that grows into fresh allocations wiped on drop, so no
/// reallocation frees an unwiped copy of a value.
struct Wiped(Zeroizing<Vec<u8>>);

/// A result frame written piecewise, for a result that carries decrypted
/// values: each value is encoded straight from its [`Secret`] into the wiped
/// buffer, so no unwiped copy of it is ever made.
pub(super) struct Payload(Wiped);

impl Payload {
    /// The envelope up to the start of the result object.
    pub(super) fn begin(id: u64) -> Self {
        let mut payload = Self(Wiped(Zeroizing::new(Vec::new())));
        payload.raw(&format!(r#"{{"jsonrpc":"2.0","id":{id},"result":"#));
        payload
    }

    /// Literal JSON text.
    pub(super) fn raw(&mut self, text: &str) {
        let _ = std::io::Write::write_all(&mut self.0, text.as_bytes());
    }

    /// One serialized non-secret value, such as a correlation name.
    pub(super) fn json<T: Serialize + ?Sized>(&mut self, value: &T) -> Result<(), ProtocolError> {
        serde_json::to_writer(&mut self.0, value)
            .map_err(|_| ProtocolError::new(Kind::Internal, "the result could not be encoded"))
    }

    /// One value as a JSON string.
    ///
    /// # Errors
    ///
    /// `operation_failed` for a value that is not UTF-8, which the protocol's
    /// string cannot carry.
    pub(super) fn secret(&mut self, value: &Secret) -> Result<(), ProtocolError> {
        if !value.is_utf8() {
            return Err(NOT_TEXT);
        }
        value.write_json_to(&mut self.0).map_err(|_| NOT_TEXT)
    }

    /// The closing brace of the envelope, and the frame under `limit`.
    pub(super) fn finish(mut self, limit: usize) -> Result<Zeroizing<Vec<u8>>, ProtocolError> {
        self.raw("}");
        frame::encode(&self.0.0, limit)
    }
}

/// The refusal of a value the protocol cannot carry.
pub(super) const NOT_TEXT: ProtocolError =
    ProtocolError::new(Kind::OperationFailed, "the value is not UTF-8 text");

impl std::io::Write for Wiped {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        let needed = self.0.len().saturating_add(bytes.len());
        if needed > self.0.capacity() {
            let mut grown = Zeroizing::new(Vec::with_capacity(
                needed.max(self.0.capacity().saturating_mul(2)).max(256),
            ));
            grown.extend_from_slice(&self.0);
            self.0 = grown;
        }
        self.0.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_holder_without_the_entry_is_permission_denied() {
        let refusal = refusal(&Error::UnknownName {
            user: "alice".into(),
            name: "CANARY_NAME".into(),
            held: vec!["CANARY_HELD".into()],
            declarations: crate::declared::Declared::Flake,
        });
        assert_eq!(refusal.kind(), Kind::PermissionDenied);
        assert_eq!(refusal.message(), "safix::unknown_name");
    }

    #[test]
    fn an_error_frame_names_no_path() {
        let frame = error(
            Some(4),
            refusal(&Error::DocumentOperation {
                operation: "decrypt",
                path: "/CANARY/secrets.yaml".into(),
                cause: "sops decrypt exited with status 128: no identity was found to open the document's data key".into(),
            }),
        );
        let text = std::str::from_utf8(&frame).unwrap();
        assert!(!text.contains("CANARY"));
        let value: Value = serde_json::from_str(text).unwrap();
        assert_eq!(value.pointer("/error/code"), Some(&json!(-32005)));
        assert_eq!(
            value.pointer("/error/data/kind"),
            Some(&json!("permission_denied"))
        );
        assert_eq!(value.pointer("/error/data/retryable"), Some(&json!(false)));
    }

    #[test]
    fn a_non_utf8_value_is_refused() {
        let value = Secret::read_from(&mut &[0xff_u8, 0xfe][..]).unwrap();
        let mut payload = Payload::begin(1);
        assert_eq!(payload.secret(&value), Err(NOT_TEXT));
        let text = Secret::read_from(&mut &b"line one\nline two"[..]).unwrap();
        let mut payload = Payload::begin(1);
        payload.secret(&text).unwrap();
        let frame = payload.finish(4096).unwrap();
        let value: Value = serde_json::from_slice(frame.strip_suffix(b"\n").unwrap()).unwrap();
        assert_eq!(value.get("result"), Some(&json!("line one\nline two")));
    }

    #[test]
    fn an_unwritable_log_is_retryable() {
        let refusal = refusal(&Error::AccessLogUnwritable {
            path: "/l".into(),
            cause: "c".into(),
            config: "/c".into(),
        });
        assert_eq!(refusal.kind(), Kind::Unavailable);
        assert!(refusal.kind().retryable());
    }
}
