//! Stores that never return a value and offer a create that refuses a name
//! they already have, reached over HTTPS through `curl`.
//!
//! A value here can be neither compared before a write nor read back after
//! one. What makes a write safe anyway is the service's own create: it answers
//! that a name is taken rather than replacing it, so a name another writer
//! takes between this run's listing and its create keeps their value. `backup`
//! is therefore the only mode, that create the only write, and presence the
//! only thing an audit can claim. What differs per service is a [`Service`].
//!
//! How a request, its value and its token travel is [`super::curl`]'s.
//!
//! An answer to a create can carry the value, so a refused one is reported by
//! its status and never quoted.

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

use super::curl::{self, Curl, Failure, Piece, Reply};
use super::{Backend, Held, Store};
use crate::error::{Error, Result};
use crate::secret::Secret;
use crate::target_report::{StoreDeclared, StoreEndpoint, StoreMapping, StoreTarget};

/// One page of a listing: its names, and whether another page follows.
pub(super) struct Page {
    pub(super) names: Vec<String>,
    pub(super) more: bool,
}

/// What a service answered to a create.
pub(super) enum Created {
    /// The name was absent and now holds the value.
    Done,
    /// The name exists, and what it holds is unchanged.
    Taken,
    /// Anything else, in words that quote nothing of the answer's body.
    Refused(String),
}

/// A create's path, and the JSON its value sits between.
pub(super) struct Creation {
    pub(super) path: String,
    pub(super) before: String,
    pub(super) after: &'static str,
}

/// Where a mapping's secret is: what holds the names, and its name there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Place {
    /// The app or store, as an address and the service's paths spell it.
    pub(super) holder: String,
    pub(super) name: String,
}

impl Place {
    fn address(&self) -> String {
        format!("{}/{}", self.holder, self.name)
    }
}

/// What differs between two such services.
pub(super) trait Service {
    const TARGET: StoreTarget;
    /// The one origin a token is sent to.
    const API: &'static str;
    /// The environment variable curl reads the operator's token from.
    const TOKEN: &'static str;
    /// The least time between two creates in one holder.
    const PACE: Duration;
    /// Why no mode but `backup` is served.
    const WITHHELD: &'static str;
    /// Whether two listed names that take one place are a listing safix does
    /// not understand, rather than two scopes of one name.
    const ONE_PER_NAME: bool = true;

    /// Read a mapping's store half, or say what is wrong with it.
    fn place(&mut self, mapping: &StoreMapping) -> Result<std::result::Result<Place, String>>;

    /// The command that gives the operator a token for `holder`.
    fn login(holder: &str) -> String;

    /// The command that replaces the value at a place, overwriting it.
    fn replacing(place: &Place) -> String;

    /// Whether an answer says the token was not accepted.
    fn unauthorized(reply: &Reply) -> bool;

    /// The path of one page of a holder's names, counting from one.
    fn listing(holder: &str, page: u64) -> String;

    /// The names in one page's answer.
    fn listed(reply: &Reply, page: u64) -> std::result::Result<Page, String>;

    /// The create for a place.
    fn creation(&self, place: &Place) -> Creation;

    /// What an answer to that create says.
    fn created(place: &Place, value: &Secret, reply: &Reply) -> Created;

    /// Whether a name the listing holds takes this place's: the same name,
    /// except where the service files one name under several scopes.
    fn occupies(listed: &str, place: &Place) -> bool {
        listed == place.name
    }

    /// Why the service could not hand this value over whole, if it could not.
    fn unfit(_address: &str, _value: &Secret) -> Option<Error> {
        None
    }
}

/// Open a target: refuse a mode or a store half it cannot serve, check curl,
/// and list the names every declared holder has.
///
/// # Errors
///
/// [`Error::StoreModeRefused`] for any mode but `backup`,
/// [`Error::StoreDeclarationUnreadable`] for a store half the service cannot
/// have, [`Error::SecretStoreUnavailable`] and
/// [`Error::SecretStoreClientTooOld`] for curl, and
/// [`Error::SecretStoreSignedOut`] where there is no token or it is refused.
pub(super) fn open<'p, S: Service + 'static>(
    mut service: S,
    declared: &StoreDeclared,
) -> Result<Box<dyn StoreEndpoint + 'p>> {
    let mut addresses = BTreeMap::new();
    let mut places = BTreeMap::new();
    for mapping in &declared.mappings {
        if mapping.mode != "backup" {
            return Err(Error::StoreModeRefused {
                target: S::TARGET.word(),
                mapping: mapping.id.clone(),
                mode: S::TARGET.mode(&mapping.mode),
                reason: format!(
                    "{}; declare backup, which creates a name the store does not have",
                    S::WITHHELD
                ),
            });
        }
        let place = service
            .place(mapping)?
            .map_err(|cause| Error::StoreDeclarationUnreadable {
                option: S::TARGET.option(),
                mapping: Some(mapping.id.clone()),
                cause,
            })?;
        addresses.insert(mapping.id.clone(), place.address());
        places.insert(place.address(), place);
    }
    let mut store =
        CreateOnly::through(service, Curl::open(S::TARGET, S::API.to_owned(), S::TOKEN)?);
    let holders: BTreeSet<String> = places.values().map(|place| place.holder.clone()).collect();
    for holder in holders {
        store.survey(holder)?;
    }
    store.places = places;
    Ok(Box::new(Store {
        kind: S::TARGET,
        backend: Box::new(store),
        addresses,
    }))
}

struct CreateOnly<S> {
    service: S,
    curl: Curl,
    /// Each declared address's place.
    places: BTreeMap<String, Place>,
    /// What each declared holder's listing answered: its names, or why it was
    /// refused.
    listed: BTreeMap<String, std::result::Result<Vec<String>, String>>,
    /// When a create was last sent to each holder.
    sent: BTreeMap<String, Instant>,
    /// Set by a create that failed for any reason but a taken name, after
    /// which this run sends no other.
    stopped: bool,
}

impl<S: Service> CreateOnly<S> {
    fn through(service: S, curl: Curl) -> Self {
        Self {
            service,
            curl,
            places: BTreeMap::new(),
            listed: BTreeMap::new(),
            sent: BTreeMap::new(),
            stopped: false,
        }
    }

    /// Make one request, reading an answer that refuses the token as that
    /// refusal.
    fn request(&self, path: &str, lines: &[u8]) -> std::result::Result<Reply, Failure> {
        let reply = self.curl.request(path, lines)?;
        if S::unauthorized(&reply) {
            return Err(Failure::refused(&reply));
        }
        Ok(reply)
    }

    /// List one holder's names. A holder the service will not list leaves its
    /// own mappings unjudged and the others' alone.
    fn survey(&mut self, holder: String) -> Result<()> {
        let mut names = Vec::new();
        let mut page = 1;
        let found = loop {
            let reply = match self.request(&S::listing(&holder, page), b"") {
                Ok(reply) => reply,
                Err(Failure::Curl(output)) => break Err(output),
                Err(failure) => return Err(refusal::<S>(&holder, &holder, failure)),
            };
            match S::listed(&reply, page) {
                Ok(found) => {
                    names.extend(found.names);
                    if !found.more {
                        break Ok(names);
                    }
                }
                Err(output) => break Err(output),
            }
            page = page.saturating_add(1);
        };
        self.listed.insert(holder, found);
        Ok(())
    }

    fn place(&self, address: &str) -> Result<&Place> {
        self.places
            .get(address)
            .ok_or_else(|| failed::<S>(address, String::from("no declared mapping names it")))
    }

    /// How many names the listing holds that take this place's.
    fn held(&self, place: &Place) -> Result<usize> {
        match self.listed.get(&place.holder) {
            Some(Ok(names)) => Ok(names.iter().filter(|name| S::occupies(name, place)).count()),
            Some(Err(output)) => Err(failed::<S>(&place.address(), output.clone())),
            None => Err(failed::<S>(
                &place.address(),
                String::from("its names were not listed"),
            )),
        }
    }

    /// Send the create and read its answer.
    fn create(&self, place: &Place, value: &Secret) -> Result<()> {
        let creation = self.service.creation(place);
        let lines = curl::sending(
            "POST",
            &[],
            &[
                Piece::Text(&creation.before),
                Piece::Value(value),
                Piece::Text(creation.after),
            ],
        )?;
        let address = place.address();
        let reply = self
            .request(&creation.path, &lines)
            .map_err(|failure| refusal::<S>(&address, &place.holder, failure))?;
        match S::created(place, value, &reply) {
            Created::Done => Ok(()),
            Created::Taken => Err(exists::<S>(place, true)),
            Created::Refused(output) => Err(failed::<S>(&address, output)),
        }
    }
}

impl<S: Service> Backend for CreateOnly<S> {
    fn location(&self) -> String {
        self.curl.base().to_owned()
    }

    fn read(&self, address: &str) -> Result<Option<Held>> {
        match self.held(self.place(address)?)? {
            0 => Ok(None),
            matched if matched > 1 && S::ONE_PER_NAME => Err(Error::SecretStoreAddressAmbiguous {
                target: S::TARGET.word(),
                address: address.to_owned(),
                matched,
            }),
            _ => Ok(Some(Held { value: None })),
        }
    }

    fn write(&mut self, address: &str, value: &Secret) -> Result<()> {
        let place = self.place(address)?.clone();
        if self.held(&place)? != 0 {
            return Err(exists::<S>(&place, false));
        }
        if value.is_empty() {
            return Err(Error::EmptyValue);
        }
        if !value.is_utf8() {
            return Err(Error::SecretStoreValueNotText {
                target: S::TARGET.word(),
                address: address.to_owned(),
            });
        }
        if let Some(unfit) = S::unfit(address, value) {
            return Err(unfit);
        }
        if self.stopped {
            return Err(failed::<S>(
                address,
                String::from(
                    "nothing was sent for this mapping: an earlier create in this run failed, and \
                     safix sends no other after one that did",
                ),
            ));
        }
        if let Some(last) = self.sent.get(&place.holder) {
            std::thread::sleep(S::PACE.saturating_sub(last.elapsed()));
        }
        let created = self.create(&place, value);
        self.sent.insert(place.holder.clone(), Instant::now());
        if let (Ok(()), Some(Ok(names))) = (&created, self.listed.get_mut(&place.holder)) {
            names.push(place.name);
        }
        self.stopped = matches!(
            &created,
            Err(refusal) if !matches!(refusal, Error::SecretStoreNameExists { .. })
        );
        created
    }

    /// No such target remembers an agreement.
    fn companion(&self, address: &str) -> String {
        address.to_owned()
    }

    fn is_companion(&self, _listed: &str) -> bool {
        false
    }

    fn list(&self) -> Result<Vec<String>> {
        Ok(self
            .listed
            .iter()
            .filter_map(|(holder, names)| names.as_ref().ok().map(|names| (holder, names)))
            .flat_map(|(holder, names)| names.iter().map(move |name| format!("{holder}/{name}")))
            .collect())
    }

    fn claimed(&self, address: &str) -> Vec<String> {
        let mut claimed = vec![address.to_owned()];
        if let Some(place) = self.places.get(address)
            && let Some(Ok(names)) = self.listed.get(&place.holder)
        {
            claimed.extend(
                names
                    .iter()
                    .filter(|name| S::occupies(name, place))
                    .map(|name| format!("{}/{name}", place.holder)),
            );
        }
        claimed
    }

    fn withheld(&self, address: &str) -> Option<Error> {
        self.places
            .get(address)
            .map(|place| exists::<S>(place, false))
    }
}

/// The refusal for a name that exists.
fn exists<S: Service>(place: &Place, raced: bool) -> Error {
    Error::SecretStoreNameExists {
        target: S::TARGET.word(),
        address: place.address(),
        remedy: S::replacing(place),
        raced,
    }
}

/// The service's refusal over one address.
fn failed<S: Service>(address: &str, output: String) -> Error {
    curl::failed(S::TARGET, address, output)
}

fn refusal<S: Service>(address: &str, holder: &str, failure: Failure) -> Error {
    failure.over(S::TARGET, address, || S::login(holder))
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::secret_store::cloudflare::Cloudflare;
    use crate::secret_store::curl::tests::{Served, answered, ready, real_curl};
    use crate::secret_store::fly::Fly;
    use crate::secret_store::vercel::Vercel;
    use zeroize::Zeroizing;

    pub(in crate::secret_store) fn value(text: &str) -> Secret {
        Secret::read_from(&mut text.as_bytes()).unwrap()
    }

    pub(in crate::secret_store) fn reply(status: &str, body: &str) -> Reply {
        Reply {
            status: status.to_owned(),
            etag: String::new(),
            next_page: String::new(),
            body: Zeroizing::new(body.as_bytes().to_vec()),
        }
    }

    /// The real curl over a server of this test's own.
    fn real<S: Service>(service: S, base: String) -> CreateOnly<S> {
        CreateOnly::through(service, real_curl(S::TARGET, base))
    }

    fn web_db() -> Place {
        Place {
            holder: String::from("web"),
            name: String::from("DB"),
        }
    }

    #[test]
    fn a_real_curl_carries_the_value_and_its_own_token_exactly() {
        if !ready(
            module_path!(),
            "a_real_curl_carries_the_value_and_its_own_token_exactly",
        ) {
            return;
        }
        let (base, served) = answered("201 Created", "", r#"{"name":"DB","version":3}"#);
        let fly = real(Fly, base);
        let awkward = "q\"b\\ {{PATH}} \\{{PATH}} %{http_code} @x #\t\r\n\u{1} \u{e9}\n";

        fly.create(&web_db(), &value(awkward)).unwrap();

        let Served {
            request,
            authorization,
            body,
            ..
        } = served.join().unwrap();
        assert_eq!(request, "POST /v1/apps/web/secrets/DB/create HTTP/1.1");
        assert_eq!(
            authorization,
            format!("Bearer {}", std::env::var("PATH").unwrap().trim())
        );
        let sent: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(sent, serde_json::json!({ "value": awkward }));
    }

    #[test]
    fn a_real_curl_asks_vercel_for_a_sensitive_variable_and_never_a_replacement() {
        if !ready(
            module_path!(),
            "a_real_curl_asks_vercel_for_a_sensitive_variable_and_never_a_replacement",
        ) {
            return;
        }
        let (base, served) = answered(
            "403 Forbidden",
            "",
            r#"{"error":{"code":"ENV_ALREADY_EXISTS","message":"s3cret"}}"#,
        );
        let place = Place {
            holder: String::from("team_a1/web"),
            name: String::from("DB@preview:feature-1"),
        };

        let refusal = real(Vercel, base)
            .create(&place, &value("s3cret\n"))
            .unwrap_err();

        let Served { request, body, .. } = served.join().unwrap();
        assert_eq!(
            request,
            "POST /v10/projects/web/env?teamId=team_a1 HTTP/1.1"
        );
        let sent: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            sent,
            serde_json::json!({
                "key": "DB", "type": "sensitive", "target": ["preview"],
                "gitBranch": "feature-1", "value": "s3cret\n",
            })
        );
        assert!(matches!(
            refusal,
            Error::SecretStoreNameExists { raced: true, .. }
        ));
    }

    #[test]
    fn a_real_curl_carries_a_list_body_and_its_answer() {
        if !ready(
            module_path!(),
            "a_real_curl_carries_a_list_body_and_its_answer",
        ) {
            return;
        }
        let (base, served) = answered(
            "400 Bad Request",
            "",
            r#"{"success":false,"errors":[{"code":1003,"message":"secret_name_already_exists: DB"}],"messages":[],"result":null}"#,
        );
        let place = Place {
            holder: String::from("acc/store"),
            name: String::from("DB"),
        };
        let mut service = Cloudflare::default();
        service.scope(&place, vec![String::from("workers")]);
        let refusal = real(service, base)
            .create(&place, &value("s3cret\n"))
            .unwrap_err();

        let Served { request, body, .. } = served.join().unwrap();
        assert_eq!(
            request,
            "POST /client/v4/accounts/acc/secrets_store/stores/store/secrets HTTP/1.1"
        );
        let sent: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            sent,
            serde_json::json!([{ "name": "DB", "scopes": ["workers"], "value": "s3cret\n" }])
        );
        assert!(matches!(
            refusal,
            Error::SecretStoreNameExists { raced: true, .. }
        ));
    }
}
