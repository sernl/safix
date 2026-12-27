//! Fly.io app secrets, through the Machines API.
//!
//! The create is `POST /v1/apps/{app}/secrets/{name}/create`, "Create a secret
//! without replacing an existing value", which answers 409 where the name is
//! taken. Fly returns a stored value only to the app's own Machines.
//!
//! Read on 2026-12-25 from the Machines API's `OpenAPI` document,
//! <https://docs.fly.io/api/machines/openapi.json> (`info.version` 1.0, last
//! modified 2026-12-21; commit `0d96a684` of `superfly/docs`). The service
//! itself is unobserved.
//!
//! # Why not `flyctl`
//!
//! `fly secrets set` and `fly secrets import` replace silently, in flyctl
//! 0.4.123 through `internal/appsecrets/secrets.go`'s `Update`, and no command
//! of it reaches the create-only endpoint. The digest `fly secrets list` prints
//! is the server's own, documented as a "short fingerprint of the value" with
//! no algorithm, so safix cannot compute it and compares nothing with it.

use std::time::Duration;

use serde::Deserialize;

use super::create_only::{self, Created, Creation, Page, Place, Service};
use super::curl::Reply;
use super::json;
use crate::error::{Error, Result};
use crate::secret::Secret;
use crate::target_report::{StoreDeclared, StoreEndpoint, StoreMapping, StoreTarget};

/// Open the target; see [`create_only::open`] for what it refuses.
pub(crate) fn open<'p>(declared: &StoreDeclared) -> Result<Box<dyn StoreEndpoint + 'p>> {
    create_only::open(Fly, declared)
}

pub(super) struct Fly;

/// The store half of a mapping: an app, and a secret's name in it.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Side {
    app: String,
    name: String,
}

impl Service for Fly {
    const TARGET: StoreTarget = StoreTarget::Fly;
    const API: &'static str = "https://api.machines.dev";
    const TOKEN: &'static str = "FLY_API_TOKEN";
    /// Fly's documented limit is one request a second per action and app.
    const PACE: Duration = Duration::from_secs(1);
    const WITHHELD: &'static str = "Fly never returns a stored value, so safix can neither \
                                    compare before replacing one nor pull one";

    fn place(&mut self, mapping: &StoreMapping) -> Result<std::result::Result<Place, String>> {
        let side: Side = mapping.side(Self::TARGET)?;
        Ok(if is_app(&side.app) && is_name(&side.name) {
            Ok(Place {
                holder: side.app,
                name: side.name,
            })
        } else {
            Err(String::from(
                "the app is not lowercase letters, digits and hyphens, or the name is not \
                 letters, digits and underscores",
            ))
        })
    }

    fn login(app: &str) -> String {
        format!("export FLY_API_TOKEN=\"$(fly tokens create deploy --app {app} --expiry 1h)\"")
    }

    fn replacing(place: &Place) -> String {
        format!(
            "safix get <entry> | fly secrets set {}=- --app {} --stage",
            place.name, place.holder
        )
    }

    fn unauthorized(reply: &Reply) -> bool {
        reply.status == "401"
    }

    fn listing(app: &str, _page: u64) -> String {
        format!("/v1/apps/{app}/secrets")
    }

    fn listed(reply: &Reply, _page: u64) -> std::result::Result<Page, String> {
        #[derive(Deserialize)]
        struct Listing {
            secrets: Vec<Listed>,
        }
        #[derive(Deserialize)]
        struct Listed {
            name: String,
        }
        if reply.status != "200" {
            return Err(format!(
                "listing the app's secrets was answered with status {}",
                reply.status
            ));
        }
        serde_json::from_slice::<Listing>(&reply.body)
            .map(|listing| Page {
                names: listing.secrets.into_iter().map(|one| one.name).collect(),
                more: false,
            })
            .map_err(|cause| {
                format!("the list of the app's secrets is not one safix reads: {cause}")
            })
    }

    fn creation(&self, place: &Place) -> Creation {
        Creation {
            path: format!("/v1/apps/{}/secrets/{}/create", place.holder, place.name),
            before: String::from("{\"value\":"),
            after: "}",
        }
    }

    fn created(_place: &Place, value: &Secret, reply: &Reply) -> Created {
        match reply.status.as_str() {
            "201" => match json::text(&reply.body, &["value"]) {
                Ok(Some(stored)) if !stored.equals(value) => Created::Refused(String::from(
                    "Fly created the secret, and the value in its answer is not the one safix \
                     sent. Replace or remove the secret yourself",
                )),
                _ => Created::Done,
            },
            "409" => Created::Taken,
            status => Created::Refused(format!(
                "the create was answered with status {status}. The answer itself is not shown, \
                 because an answer to a create can carry the value"
            )),
        }
    }

    fn unfit(address: &str, value: &Secret) -> Option<Error> {
        value
            .contains_nul()
            .then(|| Error::SecretStoreValueAltered {
                target: Self::TARGET.word(),
                address: address.to_owned(),
                channel: "the environment variable an app reads it from",
                bytes: "a NUL byte",
            })
    }
}

fn is_app(app: &str) -> bool {
    !app.is_empty()
        && !app.starts_with('-')
        && app
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

fn is_name(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secret_store::create_only::tests::{reply, value};

    #[test]
    fn a_name_or_app_that_could_leave_its_place_in_the_url_is_no_name() {
        assert!(is_app("web-1") && is_name("DB_password2"));
        for app in ["", "-web", "Web", "a/b", "a\"", "a\nurl"] {
            assert!(!is_app(app), "{app:?}");
        }
        for name in ["", "a-b", "a/b", "a?b", "a\"\nurl"] {
            assert!(!is_name(name), "{name:?}");
        }
    }

    #[test]
    fn a_listing_without_secrets_is_refused_rather_than_read_as_empty() {
        let page = Fly::listed(
            &reply(
                "200",
                r#"{"secrets":[{"name":"A","digest":"x"},{"name":"B"}]}"#,
            ),
            1,
        );
        assert_eq!(page.ok().unwrap().names, ["A", "B"]);
        assert!(Fly::listed(&reply("200", r#"{"error":"no"}"#), 1).is_err());
        assert!(Fly::listed(&reply("404", r#"{"secrets":[]}"#), 1).is_err());
    }

    #[test]
    fn only_a_conflict_is_a_taken_name_and_only_a_201_is_a_create() {
        let place = Place {
            holder: String::from("web"),
            name: String::from("DB"),
        };
        let said = |status: &str, body: &str| {
            Fly::created(&place, &value("s3cret\n"), &reply(status, body))
        };
        assert!(matches!(said("409", "{}"), Created::Taken));
        assert!(matches!(said("201", "{}"), Created::Done));
        assert!(matches!(
            said("201", r#"{"value":"s3cret\n"}"#),
            Created::Done
        ));
        assert!(matches!(
            said("201", r#"{"value":"s3cret"}"#),
            Created::Refused(_)
        ));
        for status in ["200", "400", "422", "429", "500"] {
            let Created::Refused(output) = said(status, r#"{"error":"s3cret"}"#) else {
                unreachable!("{status} was not a refusal")
            };
            assert!(!output.contains("s3cret"), "{output}");
        }
    }
}
