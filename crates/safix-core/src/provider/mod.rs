//! safix as an external provider for secretspec.
//!
//! secretspec launches `safix provider` with two pipes and speaks
//! `secretspec.provider` version 1 to it: bounded NDJSON frames carrying
//! JSON-RPC 2.0. The endpoint answers reads of one holder's entries in the
//! repository holding the manifest, and nothing else: it advertises no write,
//! asks its client for nothing, and writes nothing to standard error.
//!
//! [`frame`] is the framing, [`request`] the strict decoding of what arrives,
//! [`roots`] the user's list of repositories the endpoint may serve, [`claim`]
//! the registration file secretspec discovers the endpoint through, and
//! [`serve`] the session, which writes each frame against a bound.

mod address;
pub mod claim;
pub mod frame;
mod output;
pub mod request;
mod response;
pub mod roots;
mod session;

pub use session::serve;

/// The application protocol this endpoint speaks.
pub const PROTOCOL: &str = "secretspec.provider";

/// The one version of [`PROTOCOL`] this endpoint implements.
pub const VERSION: u64 = 1;

/// The provider URI scheme, and the name a claim file is registered under.
pub const SCHEME: &str = "safix";

/// The largest integer a version 1 peer sends or accepts: JavaScript's exactly
/// representable limit.
pub const MAX_INTEGER: u64 = 9_007_199_254_740_991;

/// The application methods this endpoint advertises, in the order
/// `rpc.initialize` lists them.
pub const METHODS: [&str; 5] = [
    "provider.resolve_address",
    "provider.get",
    "provider.get_many",
    "provider.exists",
    "provider.reflect",
];

/// The self-contained `OpenRPC` document `rpc.discover` returns.
pub const OPENRPC: &str = include_str!("../../../../schema/secretspec-provider.openrpc.json");

/// A failure as the wire names it: the error `kind` a version 1 receiver
/// branches on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// The frame is not one JSON object.
    ParseError,
    /// The object is not a request the session can accept now.
    InvalidRequest,
    /// No method by that name exists.
    MethodNotFound,
    /// The parameters are not the method's.
    InvalidParams,
    /// The endpoint failed in a way it cannot name.
    Internal,
    /// No version both peers implement.
    UnsupportedVersion,
    /// A method this endpoint did not advertise.
    CapabilityRequired,
    /// The request's deadline passed.
    DeadlineExceeded,
    /// The client cancelled the request.
    Cancelled,
    /// A dependency is unavailable; the request may be repeated.
    Unavailable,
    /// The caller may not have this value.
    PermissionDenied,
    /// The address names two things at once.
    Conflict,
    /// Any other failure.
    OperationFailed,
    /// The result does not fit the negotiated frame.
    MessageTooLarge,
}

impl Kind {
    /// The JSON-RPC error code version 1 assigns the kind.
    #[must_use]
    pub const fn code(self) -> i64 {
        match self {
            Self::ParseError => -32700,
            Self::InvalidRequest => -32600,
            Self::MethodNotFound => -32601,
            Self::InvalidParams => -32602,
            Self::Internal => -32603,
            Self::UnsupportedVersion => -32000,
            Self::CapabilityRequired => -32001,
            Self::DeadlineExceeded => -32002,
            Self::Cancelled => -32003,
            Self::Unavailable => -32004,
            Self::PermissionDenied => -32005,
            Self::Conflict => -32007,
            Self::OperationFailed => -32008,
            Self::MessageTooLarge => -32009,
        }
    }

    /// The kind as `error.data.kind` spells it.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ParseError => "parse_error",
            Self::InvalidRequest => "invalid_request",
            Self::MethodNotFound => "method_not_found",
            Self::InvalidParams => "invalid_params",
            Self::Internal => "internal",
            Self::UnsupportedVersion => "unsupported_version",
            Self::CapabilityRequired => "capability_required",
            Self::DeadlineExceeded => "deadline_exceeded",
            Self::Cancelled => "cancelled",
            Self::Unavailable => "unavailable",
            Self::PermissionDenied => "permission_denied",
            Self::Conflict => "conflict",
            Self::OperationFailed => "operation_failed",
            Self::MessageTooLarge => "message_too_large",
        }
    }

    /// Whether `error.data.retryable` is true for the kind.
    #[must_use]
    pub const fn retryable(self) -> bool {
        matches!(self, Self::Unavailable)
    }
}

/// A refusal on the wire: a kind and a message that names no entry, path or
/// value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProtocolError {
    kind: Kind,
    message: &'static str,
}

impl ProtocolError {
    /// A refusal of `kind` carrying `message`.
    #[must_use]
    pub const fn new(kind: Kind, message: &'static str) -> Self {
        Self { kind, message }
    }

    /// Its kind.
    #[must_use]
    pub const fn kind(self) -> Kind {
        self.kind
    }

    /// Its message: a safix refusal code or a fixed sentence.
    #[must_use]
    pub const fn message(self) -> &'static str {
        self.message
    }
}
