//! [`crate::provider::request`]: the strict decoder of one frame into a
//! request.

use crate::fuzzing::holds_canary;
use crate::provider::Kind;
use crate::provider::request::Request;

/// Run the oracle on one input.
///
/// Decoding is total; a refusal of a request's `params` is an invalid-params
/// refusal and nothing else; and no refusal renders the frame's text.
///
/// # Panics
///
/// When the decoder gives a wrong answer or renders the frame.
pub fn oracle(input: &[u8]) {
    match Request::decode(input) {
        Err(error) => {
            assert!(matches!(
                error.kind(),
                Kind::ParseError | Kind::InvalidRequest
            ));
            assert!(!holds_canary(format!("{error:?}").as_bytes()));
        }
        Ok(Request::Refused(_, error)) => {
            assert_eq!(error.kind(), Kind::InvalidParams);
            assert!(!holds_canary(format!("{error:?}").as_bytes()));
        }
        Ok(_) => {}
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;
    use serde_json::{Value, json};

    use super::oracle;
    use crate::fuzzing::{CANARY, bytes, config};
    use crate::provider::request::{Envelope, Request};
    use crate::provider::{Kind, ProtocolError};

    const ENVELOPE: Envelope = Envelope {
        id: 7,
        deadline_unix_ms: 1_000,
    };

    fn frame(method: &str, params: &Value) -> Vec<u8> {
        serde_json::to_vec(&json!({
            "jsonrpc": "2.0",
            "id": ENVELOPE.id,
            "method": method,
            "_meta": {"deadline_unix_ms": ENVELOPE.deadline_unix_ms},
            "params": params,
        }))
        .expect("encodes")
    }

    proptest! {
        #![proptest_config(config("provider_request"))]

        #[test]
        fn any_bytes_hold(input in bytes()) {
            oracle(&input);
        }

        #[test]
        fn an_unknown_params_member_is_invalid_params(
            method in prop_oneof![Just("rpc.discover"), Just("rpc.shutdown"), Just("provider.get")],
            member in "[a-z]{1,6}",
        ) {
            let input = frame(method, &json!({ member: CANARY }));
            oracle(&input);
            let decoded = Request::decode(&input);
            prop_assert!(
                matches!(&decoded, Ok(Request::Refused(envelope, error))
                    if *envelope == ENVELOPE && error.kind() == Kind::InvalidParams),
                "{:?}", decoded
            );
        }

        #[test]
        fn an_unknown_method_is_method_not_found(method in "[a-z]{1,8}\\.[a-z]{1,8}") {
            prop_assume!(!method.starts_with("rpc."));
            let input = frame(&method, &json!({}));
            oracle(&input);
            let decoded = Request::decode(&input);
            let expected = if method.starts_with("provider.") {
                Request::Unadvertised(ENVELOPE)
            } else {
                Request::UnknownMethod(ENVELOPE)
            };
            prop_assert_eq!(decoded, Ok(expected));
        }

        #[test]
        fn an_unknown_envelope_member_is_an_invalid_request(member in "[a-z]{1,6}") {
            prop_assume!(!["jsonrpc", "id", "method", "params", "result", "error"].contains(&member.as_str()));
            let mut object: serde_json::Map<String, Value> =
                serde_json::from_slice(&frame("rpc.discover", &json!({}))).expect("an object");
            object.insert(member, json!(CANARY));
            let input = serde_json::to_vec(&object).expect("encodes");
            oracle(&input);
            prop_assert_eq!(
                Request::decode(&input).map_err(ProtocolError::kind),
                Err(Kind::InvalidRequest)
            );
        }
    }
}
