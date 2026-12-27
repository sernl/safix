//! Cloudflare Secrets Store, through Cloudflare's API.
//!
//! This is the account-level store other Cloudflare services bind to, and not
//! a Worker's own secrets, whose API replaces a value unconditionally. The
//! create is `POST /accounts/{account}/secrets_store/stores/{store}/secrets`;
//! a change is a separate `PATCH` by the secret's id, which safix never sends.
//! No answer carries a value: the API documents it as "write only".
//!
//! Read on 2026-12-26 from
//! <https://developers.cloudflare.com/api/resources/secrets_store/> and its
//! schema (`info.version` 4.0.0, `cloudflare/api-schemas`), and from wrangler
//! 4.156.0's `src/secrets-store/client.ts`, which sends the same requests.
//!
//! # What says that a name is taken
//!
//! The reference documents that a create can fail and not how a taken name is
//! answered. People who ran it published the answer: status 400 with `{"code":
//! 1003, "message": "secret_name_already_exists: <name>"}`
//! (<https://github.com/notationlabs/notation/pull/124>, which builds a lock on
//! only one of two creates succeeding, and
//! <https://github.com/wildbitca/provider-upjet-cloudflare/pull/44>). So that
//! message is what is read, and neither the status nor the code alone, which
//! `maximum_stores_exceeded` shares. Any other answer is a refusal, and since a
//! create never names an existing secret's id, no answer read wrongly could
//! have replaced one. safix itself has not observed the service.

use std::collections::BTreeMap;
use std::time::Duration;

use serde::Deserialize;

use super::create_only::{self, Created, Creation, Page, Place, Service};
use super::curl::Reply;
use crate::error::Result;
use crate::secret::Secret;
use crate::target_report::{StoreDeclared, StoreEndpoint, StoreMapping, StoreTarget};

/// The most secrets the API lists on one page.
const PER_PAGE: usize = 100;

/// How an answer to a create says that the name is taken.
const TAKEN: &str = "secret_name_already_exists";

/// Open the target; see [`create_only::open`] for what it refuses.
pub(crate) fn open<'p>(declared: &StoreDeclared) -> Result<Box<dyn StoreEndpoint + 'p>> {
    create_only::open(Cloudflare::default(), declared)
}

/// The scopes each declared secret is created with, by address.
#[derive(Default)]
pub(super) struct Cloudflare(BTreeMap<(String, String), Vec<String>>);

impl Cloudflare {
    pub(super) fn scope(&mut self, place: &Place, scopes: Vec<String>) {
        self.0
            .insert((place.holder.clone(), place.name.clone()), scopes);
    }
}

/// The store half of a mapping: a store in an account, a secret's name in it,
/// and the services that may use it.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Side {
    account: String,
    store: String,
    name: String,
    scopes: Vec<String>,
}

/// The envelope every answer has.
#[derive(Deserialize)]
struct Envelope {
    success: bool,
    #[serde(default)]
    errors: Vec<Problem>,
    result: Option<Vec<Listed>>,
    result_info: Option<Info>,
}

#[derive(Deserialize)]
struct Problem {
    code: u64,
    message: String,
}

#[derive(Deserialize)]
struct Listed {
    name: String,
    status: String,
}

#[derive(Deserialize)]
struct Info {
    total_pages: Option<u64>,
}

impl Service for Cloudflare {
    const TARGET: StoreTarget = StoreTarget::Cloudflare;
    const API: &'static str = "https://api.cloudflare.com";
    const TOKEN: &'static str = "CLOUDFLARE_API_TOKEN";
    const PACE: Duration = Duration::ZERO;
    const WITHHELD: &'static str = "Cloudflare never returns a stored value, so safix can neither \
                                    compare before replacing one nor pull one";

    fn place(&mut self, mapping: &StoreMapping) -> Result<std::result::Result<Place, String>> {
        let side: Side = mapping.side(Self::TARGET)?;
        if !is_id(&side.account) || !is_id(&side.store) {
            return Ok(Err(String::from(
                "the account or the store is not an id of 32 lowercase hexadecimal digits",
            )));
        }
        if !is_name(&side.name) {
            return Ok(Err(String::from(
                "the name is not letters, digits, hyphens and underscores",
            )));
        }
        let place = Place {
            holder: format!("{}/{}", side.account, side.store),
            name: side.name,
        };
        self.scope(&place, side.scopes);
        Ok(Ok(place))
    }

    fn login(_holder: &str) -> String {
        String::from(
            "export CLOUDFLARE_API_TOKEN=<a token with the Account Secrets Store Edit permission>",
        )
    }

    fn replacing(place: &Place) -> String {
        let (_, store) = halves(&place.holder);
        format!(
            "safix get <entry> | wrangler secrets-store secret update {store} --secret-id <id> --remote"
        )
    }

    fn unauthorized(reply: &Reply) -> bool {
        matches!(reply.status.as_str(), "401" | "403")
    }

    fn listing(holder: &str, page: u64) -> String {
        format!(
            "{}?per_page={PER_PAGE}&page={page}&order=name&direction=asc",
            secrets(holder)
        )
    }

    fn listed(reply: &Reply, page: u64) -> std::result::Result<Page, String> {
        let envelope = read(reply)?;
        let found = match envelope.result {
            Some(found) if envelope.success && reply.status == "200" => found,
            _ => {
                return Err(format!(
                    "listing the store's secrets was answered with status {}: {}",
                    reply.status,
                    envelope
                        .errors
                        .iter()
                        .map(|problem| format!("{} (code {})", problem.message, problem.code))
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
            }
        };
        let more = !found.is_empty()
            && envelope
                .result_info
                .and_then(|info| info.total_pages)
                .map_or(found.len() == PER_PAGE, |pages| page < pages);
        Ok(Page {
            names: found
                .into_iter()
                .filter(|secret| secret.status != "deleted")
                .map(|secret| secret.name)
                .collect(),
            more,
        })
    }

    fn creation(&self, place: &Place) -> Creation {
        let scopes = self.0.get(&(place.holder.clone(), place.name.clone()));
        Creation {
            path: secrets(&place.holder),
            before: format!(
                "[{{\"name\":{},\"scopes\":{},\"value\":",
                serde_json::json!(place.name),
                serde_json::json!(scopes)
            ),
            after: "}]",
        }
    }

    fn created(place: &Place, _value: &Secret, reply: &Reply) -> Created {
        let envelope = match read(reply) {
            Ok(envelope) => envelope,
            Err(reason) => return Created::Refused(reason),
        };
        if envelope.success
            && reply.status == "200"
            && envelope
                .result
                .is_some_and(|created| created.iter().any(|secret| secret.name == place.name))
        {
            return Created::Done;
        }
        if !envelope.success
            && envelope
                .errors
                .iter()
                .any(|problem| problem.message.starts_with(TAKEN))
        {
            return Created::Taken;
        }
        Created::Refused(format!(
            "the create was answered with status {} and the error codes {:?}. The answer itself is \
             not shown, because an answer to a create can carry what was sent",
            reply.status,
            envelope
                .errors
                .iter()
                .map(|problem| problem.code)
                .collect::<Vec<_>>()
        ))
    }
}

/// The path of a store's secrets.
fn secrets(holder: &str) -> String {
    let (account, store) = halves(holder);
    format!("/client/v4/accounts/{account}/secrets_store/stores/{store}/secrets")
}

fn halves(holder: &str) -> (&str, &str) {
    holder.split_once('/').unwrap_or((holder, ""))
}

fn read(reply: &Reply) -> std::result::Result<Envelope, String> {
    serde_json::from_slice(&reply.body).map_err(|_| {
        format!(
            "the answer, with status {}, is not in the shape Cloudflare documents",
            reply.status
        )
    })
}

fn is_id(id: &str) -> bool {
    id.len() == 32
        && id
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn is_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secret_store::create_only::tests::{reply, value};

    fn answer(status: &str, success: bool, code: u64, message: &str) -> Reply {
        reply(
            status,
            &serde_json::json!({
                "success": success,
                "errors": [{ "code": code, "message": message }],
                "messages": [],
                "result": null,
            })
            .to_string(),
        )
    }

    #[test]
    fn only_the_named_error_is_a_taken_name() {
        let place = Place {
            holder: String::from("a/s"),
            name: String::from("DB"),
        };
        let said = |reply: &Reply| Cloudflare::created(&place, &value("s3cret"), reply);

        assert!(matches!(
            said(&answer(
                "400",
                false,
                1003,
                "secret_name_already_exists: DB"
            )),
            Created::Taken
        ));
        for refused in [
            answer("400", false, 1003, "maximum_secrets_exceeded: s3cret"),
            answer("409", false, 1003, "s3cret"),
            answer(
                "400",
                false,
                1001,
                "invalid: secret_name_already_exists s3cret",
            ),
            answer("200", true, 1000, "no result"),
            reply("502", "<html>s3cret</html>"),
        ] {
            let Created::Refused(output) = said(&refused) else {
                unreachable!("status {} was not a refusal", refused.status)
            };
            assert!(!output.contains("s3cret"), "{output}");
        }
    }

    #[test]
    fn a_create_is_done_only_when_the_answer_names_the_secret() {
        let place = Place {
            holder: String::from("a/s"),
            name: String::from("DB"),
        };
        let created = |name: &str| {
            Cloudflare::created(
                &place,
                &value("s3cret"),
                &reply(
                    "200",
                    &serde_json::json!({
                        "success": true, "errors": [], "messages": [],
                        "result": [{ "id": "1", "name": name, "status": "pending" }],
                    })
                    .to_string(),
                ),
            )
        };
        assert!(matches!(created("DB"), Created::Done));
        assert!(matches!(created("OTHER"), Created::Refused(_)));
    }

    #[test]
    fn a_deleted_secret_does_not_hold_its_name_and_pages_are_followed() {
        let page = |pages: u64| {
            reply(
                "200",
                &serde_json::json!({
                    "success": true, "errors": [], "messages": [],
                    "result": [
                        { "name": "LIVE", "status": "active" },
                        { "name": "NEW", "status": "pending" },
                        { "name": "GONE", "status": "deleted" },
                    ],
                    "result_info": { "total_pages": pages },
                })
                .to_string(),
            )
        };
        let first = Cloudflare::listed(&page(2), 1).ok().unwrap();
        assert_eq!(first.names, ["LIVE", "NEW"]);
        assert!(first.more);
        assert!(!Cloudflare::listed(&page(2), 2).ok().unwrap().more);
    }

    #[test]
    fn an_id_or_a_name_that_could_leave_its_place_is_refused() {
        assert!(is_id("023e105f4ecef8ad9ca31a8372d0c353"));
        for id in [
            "",
            "023e",
            "023E105F4ECEF8AD9CA31A8372D0C353",
            "../../../../../../user/tokens/ab",
        ] {
            assert!(!is_id(id), "{id:?}");
        }
        assert!(is_name("MY_API-KEY2"));
        for name in ["", "a b", "a\nb", "a/b", "a\"b", "\u{e9}"] {
            assert!(!is_name(name), "{name:?}");
        }
    }
}
