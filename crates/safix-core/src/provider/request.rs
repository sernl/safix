//! Strict decoding of one frame into a request the session can act on.
//!
//! Version 1 rejects what a lenient decoder would drop: an unknown member of a
//! request envelope or of its `params`, a duplicate key anywhere, nesting
//! deeper than 64 containers, and an integer out of its field's range. A
//! request is decoded in two passes, the first of which only walks the frame
//! for duplicate keys and depth, because a decoder into a map keeps the last
//! of two equal keys without saying so.

use std::collections::HashSet;
use std::fmt;

use serde::Deserialize;
use serde::de::{self, DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value};

use super::{Kind, MAX_INTEGER, ProtocolError};

/// The deepest nesting a frame may carry.
const MAX_DEPTH: usize = 64;

/// The longest string an address, a name or a profile may carry.
const MAX_STRING: usize = 4096;

/// The most requests one `provider.get_many` may carry.
pub const MAX_BATCH: usize = 1024;

const PARAMS: ProtocolError = ProtocolError::new(Kind::InvalidParams, "invalid params");
const ENVELOPE: ProtocolError = ProtocolError::new(Kind::InvalidRequest, "invalid request");

/// One decoded frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Request {
    /// `rpc.discover`.
    Discover(Envelope),
    /// `rpc.initialize`.
    Initialize(Envelope, Box<Initialize>),
    /// `rpc.shutdown`.
    Shutdown(Envelope),
    /// One of the advertised provider methods.
    Call(Envelope, Call),
    /// A `provider.` method this endpoint does not advertise.
    Unadvertised(Envelope),
    /// A request naming no method version 1 defines.
    UnknownMethod(Envelope),
    /// An application request whose parameters are not its method's.
    Refused(Envelope, ProtocolError),
    /// An `rpc.initialize` whose parameters are not its method's.
    InvalidInitialize(Envelope, ProtocolError),
    /// A well-formed `rpc.cancel`.
    Cancel(u64),
    /// A notification the session ignores: an unknown method or a malformed
    /// cancellation.
    Ignored,
    /// A response object, which this endpoint never solicits.
    Response,
}

/// What every request carries besides its method's parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Envelope {
    /// The request id, from 1 to [`MAX_INTEGER`].
    pub id: u64,
    /// The absolute deadline, in milliseconds since the Unix epoch.
    pub deadline_unix_ms: u64,
}

/// The parameters of `rpc.initialize`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Initialize {
    /// The application protocol the client asks for.
    pub protocol: String,
    /// The versions it offers.
    pub versions: Vec<u64>,
    /// Its largest frame.
    pub max_frame_bytes: usize,
    /// Its in-flight limit.
    pub max_in_flight: u64,
    /// The URI scheme discovery used.
    pub scheme: String,
    /// The configured provider URI.
    pub uri: String,
    /// The manifest's project, when the host names one.
    pub project: Option<String>,
    /// The active profile, when the host names one.
    pub profile: Option<String>,
    /// The manifest's directory, when the host names one.
    pub base_dir: Option<String>,
    /// The session's reason, when the host names one.
    pub reason: Option<String>,
}

/// An advertised provider method and its parameters.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Call {
    /// `provider.resolve_address`.
    ResolveAddress(Address),
    /// `provider.get`.
    Get(Address),
    /// `provider.get_many`: correlation names and addresses, in order.
    GetMany(Vec<(String, Address)>),
    /// `provider.exists`.
    Exists(Address),
    /// `provider.reflect`.
    Reflect {
        /// The project the declarations are discovered for.
        project: String,
        /// The profile they are discovered in.
        profile: String,
    },
}

/// An address, in either of the protocol's two forms.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Address {
    /// `{project, profile, key}`, compiled through the declarations.
    Convention {
        /// The manifest's project name.
        project: String,
        /// The profile the key is read in.
        profile: String,
        /// The secretspec key, a variable.
        key: String,
    },
    /// A reference naming an entry directly.
    Native {
        /// The entry name.
        item: String,
    },
}

impl Request {
    /// Decode one frame.
    ///
    /// # Errors
    ///
    /// A frame that is not one JSON object, holds a duplicate key or nests too
    /// deep, or whose envelope is not a version 1 request or notification. Each
    /// is fatal to the session; a request whose parameters alone are wrong is
    /// [`Request::Refused`] instead, which leaves the session usable.
    pub fn decode(frame: &[u8]) -> Result<Self, ProtocolError> {
        let mut shape = serde_json::Deserializer::from_slice(frame);
        Shape { depth: 0 }
            .deserialize(&mut shape)
            .and_then(|()| shape.end())
            .map_err(|_| ProtocolError::new(Kind::ParseError, "frame is not one JSON object"))?;
        let Value::Object(object) = serde_json::from_slice::<Value>(frame)
            .map_err(|_| ProtocolError::new(Kind::ParseError, "frame is not one JSON object"))?
        else {
            return Err(ProtocolError::new(
                Kind::ParseError,
                "frame is not one JSON object",
            ));
        };
        if !object.contains_key("method") {
            return if object.contains_key("id")
                && (object.contains_key("result") || object.contains_key("error"))
            {
                Ok(Self::Response)
            } else {
                Err(ENVELOPE)
            };
        }
        if object.contains_key("id") {
            request(object)
        } else {
            notification(&object)
        }
    }
}

fn notification(object: &Map<String, Value>) -> Result<Request, ProtocolError> {
    let members = ["jsonrpc", "method", "params"];
    if object.len() != members.len() || !members.iter().all(|member| object.contains_key(*member)) {
        return Err(ENVELOPE);
    }
    if object.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return Err(ENVELOPE);
    }
    let (Some(method), Some(Value::Object(params))) = (
        object.get("method").and_then(Value::as_str),
        object.get("params"),
    ) else {
        return Err(ENVELOPE);
    };
    if method != "rpc.cancel" || params.len() != 1 {
        return Ok(Request::Ignored);
    }
    Ok(params
        .get("id")
        .and_then(request_id)
        .map_or(Request::Ignored, Request::Cancel))
}

fn request(mut object: Map<String, Value>) -> Result<Request, ProtocolError> {
    let members = ["jsonrpc", "id", "method", "_meta", "params"];
    if object.len() != members.len() || !members.iter().all(|member| object.contains_key(*member)) {
        return Err(ENVELOPE);
    }
    if object.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return Err(ENVELOPE);
    }
    let id = object.get("id").and_then(request_id).ok_or(ENVELOPE)?;
    let deadline_unix_ms = match object.get("_meta") {
        Some(Value::Object(meta))
            if meta
                .keys()
                .all(|key| key == "deadline_unix_ms" || key == "parent_request_id") =>
        {
            meta.get("deadline_unix_ms")
                .and_then(Value::as_u64)
                .filter(|deadline| *deadline <= MAX_INTEGER)
                .ok_or(ENVELOPE)?
        }
        _ => return Err(ENVELOPE),
    };
    let method = object
        .get("method")
        .and_then(Value::as_str)
        .filter(|method| !method.is_empty() && method.len() <= 256)
        .ok_or(ENVELOPE)?
        .to_owned();
    let Some(params @ Value::Object(_)) = object.remove("params") else {
        return Err(ENVELOPE);
    };
    let envelope = Envelope {
        id,
        deadline_unix_ms,
    };
    let decoded = match method.as_str() {
        "rpc.discover" => empty(params).map(|()| Request::Discover(envelope)),
        "rpc.shutdown" => empty(params).map(|()| Request::Shutdown(envelope)),
        "rpc.initialize" => {
            return Ok(match initialize(params) {
                Ok(init) => Request::Initialize(envelope, Box::new(init)),
                Err(refusal) => Request::InvalidInitialize(envelope, refusal),
            });
        }
        "provider.resolve_address" => address_params(params)
            .map(Call::ResolveAddress)
            .map(|call| Request::Call(envelope, call)),
        "provider.get" => address_params(params)
            .map(Call::Get)
            .map(|call| Request::Call(envelope, call)),
        "provider.exists" => address_params(params)
            .map(Call::Exists)
            .map(|call| Request::Call(envelope, call)),
        "provider.get_many" => get_many(params).map(|call| Request::Call(envelope, call)),
        "provider.reflect" => reflect(params).map(|call| Request::Call(envelope, call)),
        other if other.starts_with("provider.") => Ok(Request::Unadvertised(envelope)),
        _ => Ok(Request::UnknownMethod(envelope)),
    };
    Ok(decoded.unwrap_or_else(|refusal| Request::Refused(envelope, refusal)))
}

fn request_id(value: &Value) -> Option<u64> {
    value.as_u64().filter(|id| (1..=MAX_INTEGER).contains(id))
}

fn empty(params: Value) -> Result<(), ProtocolError> {
    match params {
        Value::Object(map) if map.is_empty() => Ok(()),
        _ => Err(PARAMS),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InitializeParams {
    protocol: String,
    versions: Vec<u64>,
    client: Product,
    limits: Limits,
    #[serde(default)]
    client_methods: Vec<String>,
    application: Application,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Product {
    name: String,
    version: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Limits {
    max_frame_bytes: u64,
    max_in_flight: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Application {
    scheme: String,
    uri: String,
    context: Context,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Context {
    project: Option<String>,
    profile: Option<String>,
    base_dir: Option<String>,
    reason: Option<String>,
    requested_authorization_duration_ms: Option<u64>,
}

fn initialize(params: Value) -> Result<Initialize, ProtocolError> {
    let params: InitializeParams = serde_json::from_value(params).map_err(|_| PARAMS)?;
    let mut versions = params.versions.clone();
    versions.sort_unstable();
    versions.dedup();
    let context = &params.application.context;
    let valid = !params.versions.is_empty()
        && versions.len() == params.versions.len()
        && params
            .versions
            .iter()
            .all(|version| (1..=u64::from(u32::MAX)).contains(version))
        && (1..=256).contains(&params.client.name.len())
        && (1..=256).contains(&params.client.version.len())
        && (4096..=1_048_576).contains(&params.limits.max_frame_bytes)
        && (1..=32).contains(&params.limits.max_in_flight)
        && params
            .client_methods
            .iter()
            .all(|method| (1..=256).contains(&method.len()))
        && (1..=32_768).contains(&params.application.uri.len())
        && [&context.project, &context.profile]
            .into_iter()
            .flatten()
            .all(|text| (1..=MAX_STRING).contains(&text.len()))
        && context
            .base_dir
            .as_ref()
            .is_none_or(|text| text.len() <= 32_768)
        && context
            .reason
            .as_ref()
            .is_none_or(|text| text.len() <= MAX_STRING)
        && context
            .requested_authorization_duration_ms
            .is_none_or(|duration| (1..=MAX_INTEGER).contains(&duration));
    if !valid {
        return Err(PARAMS);
    }
    let max_frame_bytes = usize::try_from(params.limits.max_frame_bytes).map_err(|_| PARAMS)?;
    let Context {
        project,
        profile,
        base_dir,
        reason,
        ..
    } = params.application.context;
    Ok(Initialize {
        protocol: params.protocol,
        versions: params.versions,
        max_frame_bytes,
        max_in_flight: params.limits.max_in_flight,
        scheme: params.application.scheme,
        uri: params.application.uri,
        project,
        profile,
        base_dir,
        reason,
    })
}

fn bounded(text: &Value) -> Option<String> {
    text.as_str()
        .filter(|text| text.len() <= MAX_STRING)
        .map(str::to_owned)
}

fn address(value: &Value) -> Result<Address, ProtocolError> {
    let Value::Object(object) = value else {
        return Err(PARAMS);
    };
    match object.get("kind").and_then(Value::as_str) {
        Some("convention") => {
            if object.len() != 4 {
                return Err(PARAMS);
            }
            let field = |name: &str| object.get(name).and_then(bounded).ok_or(PARAMS);
            Ok(Address::Convention {
                project: field("project")?,
                profile: field("profile")?,
                key: field("key")?,
            })
        }
        Some("native") => {
            let (2, Some(Value::Object(coordinates))) = (object.len(), object.get("coordinates"))
            else {
                return Err(PARAMS);
            };
            let mut item = None;
            for (name, value) in coordinates {
                match (name.as_str(), value) {
                    ("item", value) => {
                        item = bounded(value).filter(|item| !item.is_empty());
                    }
                    ("field" | "vault" | "section" | "version", Value::Null) => {}
                    ("field" | "vault" | "section" | "version", Value::String(_)) => {
                        return Err(ProtocolError::new(
                            Kind::InvalidParams,
                            "safix supports no coordinate besides item",
                        ));
                    }
                    _ => return Err(PARAMS),
                }
            }
            item.map(|item| Address::Native { item }).ok_or(PARAMS)
        }
        _ => Err(PARAMS),
    }
}

fn address_params(params: Value) -> Result<Address, ProtocolError> {
    match params {
        Value::Object(map) if map.len() == 1 => map.get("address").map_or(Err(PARAMS), address),
        _ => Err(PARAMS),
    }
}

fn get_many(params: Value) -> Result<Call, ProtocolError> {
    let Value::Object(map) = params else {
        return Err(PARAMS);
    };
    let (1, Some(Value::Array(requests))) = (map.len(), map.get("requests")) else {
        return Err(PARAMS);
    };
    if requests.len() > MAX_BATCH {
        return Err(PARAMS);
    }
    let mut names = HashSet::new();
    let mut batch = Vec::with_capacity(requests.len());
    for entry in requests {
        let Value::Object(entry) = entry else {
            return Err(PARAMS);
        };
        let (2, Some(name), Some(target)) = (
            entry.len(),
            entry
                .get("name")
                .and_then(bounded)
                .filter(|name| !name.is_empty()),
            entry.get("address"),
        ) else {
            return Err(PARAMS);
        };
        if !names.insert(name.clone()) {
            return Err(PARAMS);
        }
        batch.push((name, address(target)?));
    }
    Ok(Call::GetMany(batch))
}

fn reflect(params: Value) -> Result<Call, ProtocolError> {
    let Value::Object(map) = params else {
        return Err(PARAMS);
    };
    let (2, Some(project), Some(profile)) = (
        map.len(),
        map.get("project").and_then(bounded),
        map.get("profile").and_then(bounded),
    ) else {
        return Err(PARAMS);
    };
    Ok(Call::Reflect { project, profile })
}

/// A walk of a frame that keeps nothing, refusing duplicate keys and nesting
/// deeper than [`MAX_DEPTH`].
#[derive(Clone, Copy)]
struct Shape {
    depth: usize,
}

impl Shape {
    fn deeper<E: de::Error>(self) -> Result<Self, E> {
        let depth = self.depth.saturating_add(1);
        if depth > MAX_DEPTH {
            return Err(E::custom("nested too deep"));
        }
        Ok(Self { depth })
    }
}

impl<'de> DeserializeSeed<'de> for Shape {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Shape {
    type Value = ();

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a JSON value")
    }

    fn visit_bool<E: de::Error>(self, _: bool) -> Result<(), E> {
        Ok(())
    }

    fn visit_i64<E: de::Error>(self, _: i64) -> Result<(), E> {
        Ok(())
    }

    fn visit_u64<E: de::Error>(self, _: u64) -> Result<(), E> {
        Ok(())
    }

    fn visit_f64<E: de::Error>(self, _: f64) -> Result<(), E> {
        Ok(())
    }

    fn visit_str<E: de::Error>(self, _: &str) -> Result<(), E> {
        Ok(())
    }

    fn visit_unit<E: de::Error>(self) -> Result<(), E> {
        Ok(())
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut sequence: A) -> Result<(), A::Error> {
        let inner = self.deeper()?;
        while sequence.next_element_seed(inner)?.is_some() {}
        Ok(())
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        let inner = self.deeper()?;
        let mut keys = HashSet::new();
        while let Some(key) = map.next_key::<String>()? {
            if !keys.insert(key) {
                return Err(de::Error::custom("duplicate key"));
            }
            map.next_value_seed(inner)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(value: &Value) -> Vec<u8> {
        serde_json::to_vec(value).unwrap()
    }

    fn get(params: &Value) -> Request {
        Request::decode(&frame(&serde_json::json!({
            "jsonrpc": "2.0", "id": 7, "method": "provider.get",
            "_meta": { "deadline_unix_ms": 5 }, "params": params,
        })))
        .unwrap()
    }

    const ENVELOPE_7: Envelope = Envelope {
        id: 7,
        deadline_unix_ms: 5,
    };

    #[test]
    fn a_convention_address_decodes() {
        let decoded = get(&serde_json::json!({ "address": {
            "kind": "convention", "project": "demo", "profile": "default", "key": "API_TOKEN"
        }}));
        assert_eq!(
            decoded,
            Request::Call(
                ENVELOPE_7,
                Call::Get(Address::Convention {
                    project: "demo".into(),
                    profile: "default".into(),
                    key: "API_TOKEN".into(),
                })
            )
        );
    }

    #[test]
    fn an_unknown_params_member_is_refused() {
        let decoded = get(&serde_json::json!({
            "address": { "kind": "native", "coordinates": { "item": "db" } },
            "extra": true,
        }));
        assert_eq!(decoded, Request::Refused(ENVELOPE_7, PARAMS));
    }

    #[test]
    fn a_coordinate_besides_item_is_refused() {
        let decoded = get(&serde_json::json!({ "address": {
            "kind": "native", "coordinates": { "item": "db", "field": "password" }
        }}));
        assert!(
            matches!(decoded, Request::Refused(_, refusal) if refusal.kind() == Kind::InvalidParams)
        );
        let nulls = get(&serde_json::json!({ "address": {
            "kind": "native", "coordinates": { "item": "db", "field": null, "version": null }
        }}));
        assert_eq!(
            nulls,
            Request::Call(ENVELOPE_7, Call::Get(Address::Native { item: "db".into() }))
        );
    }

    #[test]
    fn a_duplicate_key_is_fatal() {
        let refused = Request::decode(br#"{"jsonrpc":"2.0","jsonrpc":"2.0"}"#).unwrap_err();
        assert_eq!(refused.kind(), Kind::ParseError);
        let nested = Request::decode(
            br#"{"jsonrpc":"2.0","id":1,"method":"provider.get","_meta":{"deadline_unix_ms":1},"params":{"address":{"kind":"native","kind":"native","coordinates":{"item":"a"}}}}"#,
        );
        assert!(nested.is_err());
    }

    #[test]
    fn an_unknown_envelope_member_is_fatal() {
        let refused = Request::decode(
            br#"{"jsonrpc":"2.0","id":1,"method":"rpc.discover","_meta":{"deadline_unix_ms":1},"params":{},"extra":1}"#,
        )
        .unwrap_err();
        assert_eq!(refused.kind(), Kind::InvalidRequest);
        assert!(
            Request::decode(br#"{"jsonrpc":"2.0","method":"x","params":{},"extra":true}"#).is_err()
        );
    }

    #[test]
    fn ids_and_depth_are_bounded() {
        for id in ["0", "-1", "1.5", "\"1\"", "9007199254740992"] {
            let text = format!(
                r#"{{"jsonrpc":"2.0","id":{id},"method":"rpc.discover","_meta":{{"deadline_unix_ms":1}},"params":{{}}}}"#
            );
            assert!(
                Request::decode(text.as_bytes()).is_err(),
                "id {id} was accepted"
            );
        }
        let deep = format!("{}{}", "[".repeat(65), "]".repeat(65));
        assert!(Request::decode(deep.as_bytes()).is_err());
    }

    #[test]
    fn notifications_are_ignored_unless_a_valid_cancel() {
        assert_eq!(
            Request::decode(br#"{"jsonrpc":"2.0","method":"rpc.cancel","params":{"id":3}}"#)
                .unwrap(),
            Request::Cancel(3)
        );
        assert_eq!(
            Request::decode(br#"{"jsonrpc":"2.0","method":"rpc.cancel","params":{"id":"bad"}}"#)
                .unwrap(),
            Request::Ignored
        );
        assert_eq!(
            Request::decode(br#"{"jsonrpc":"2.0","method":"future.notice","params":{}}"#).unwrap(),
            Request::Ignored
        );
        assert_eq!(
            Request::decode(br#"{"jsonrpc":"2.0","id":1,"result":{}}"#).unwrap(),
            Request::Response
        );
    }

    #[test]
    fn methods_not_advertised_are_told_apart_from_unknown_ones() {
        let unadvertised = Request::decode(
            br#"{"jsonrpc":"2.0","id":2,"method":"provider.set","_meta":{"deadline_unix_ms":1},"params":{"address":{},"value":"x"}}"#,
        )
        .unwrap();
        assert!(matches!(unadvertised, Request::Unadvertised(_)));
        let unknown = Request::decode(
            br#"{"jsonrpc":"2.0","id":2,"method":"resolver.get","_meta":{"deadline_unix_ms":1},"params":{}}"#,
        )
        .unwrap();
        assert!(matches!(unknown, Request::UnknownMethod(_)));
    }

    #[test]
    fn a_batch_with_a_repeated_name_is_refused() {
        let frame = br#"{"jsonrpc":"2.0","id":2,"method":"provider.get_many","_meta":{"deadline_unix_ms":1},"params":{"requests":[{"name":"A","address":{"kind":"native","coordinates":{"item":"a"}}},{"name":"A","address":{"kind":"native","coordinates":{"item":"b"}}}]}}"#;
        assert!(matches!(
            Request::decode(frame).unwrap(),
            Request::Refused(..)
        ));
    }
}
