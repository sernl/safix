//! Config vars of Heroku apps, through the Platform API.
//!
//! Four requests and no others, all under `/apps/{app}`:
//!
//! - `GET /config-vars`, every var of the app and an `ETag`;
//! - `PATCH /config-vars` with `If-Match`, which sets the vars it names and
//!   leaves the rest;
//! - `GET /releases`, asked for the newest alone;
//! - `GET /releases/{version}/config-vars`, the vars an earlier release had.
//!
//! `null`, which removes a var, is never sent. Read from
//! <https://devcenter.heroku.com/articles/platform-api-reference> and
//! <https://devcenter.heroku.com/articles/config-vars>. Heroku is observed by no
//! check.
//!
//! # What makes a write safe
//!
//! The reference says of the API as a whole that `If-Match` is answered with
//! 412 where the resource has changed, and shows no conditional `PATCH` of
//! config vars. So nothing here rests on that sentence:
//!
//! - Before the first change to an app, a `PATCH` that names no var is sent
//!   with an `ETag` Heroku never gave. Only 412 lets the run go on: any other
//!   answer means that the condition is not enforced, and nothing is written.
//! - Heroku makes one release for each change to the vars and keeps the vars
//!   each had. Just before a change, the newest release has to hold the var as
//!   this run read it. Afterwards one release more means that the change
//!   replaced that and nothing else. Where there are more, each one's record of
//!   the var is read, and one that held neither the value read nor the one sent
//!   is a change that was replaced, reported with the release that still has it.
//!
//! # What is held
//!
//! A read returns every var of the app. The answer is kept in memory as it
//! came, wiped when it is dropped, and only a mapped name is taken from it; no
//! other name is reported.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};

use serde::Deserialize;
use zeroize::Zeroizing;

use super::curl::{self, Curl, Failure, Piece, Reply};
use super::{Backend, Held, Store, json};
use crate::error::{Error, Result};
use crate::secret::Secret;
use crate::target_report::{StoreDeclared, StoreEndpoint, StoreTarget, same};

const TARGET: StoreTarget = StoreTarget::Heroku;

const API: &str = "https://api.heroku.com";

/// What follows a var's name in the name of the one remembering its two-way
/// agreement.
pub(crate) const STATE_SUFFIX: &str = "_SAFIX_SYNC_STATE";

const ACCEPT: &str = "Accept: application/vnd.heroku+json; version=3";

const NEWEST: &str = "Range: version ..; order=desc,max=1";

/// An `ETag` in the shape Heroku documents that no answer of Heroku's carried.
const NEVER_GIVEN: &str = "If-Match: \"00000000000000000000000000000000\"";

/// The most releases a run looks through for a change its own replaced.
const RELEASES: u64 = 20;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Side {
    app: String,
    name: String,
}

/// Why Heroku could not have a var at a store half, completing "which …", or
/// nothing where it could.
pub(crate) fn problem(app: &str, name: &str) -> Option<&'static str> {
    let app = !app.is_empty()
        && !app.starts_with('-')
        && app
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-');
    let var = !name.is_empty()
        && !name.starts_with(|first: char| first.is_ascii_digit())
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_');
    if !app {
        Some("names an app that is not lowercase letters, digits and hyphens")
    } else if !var {
        Some("names a var that is not letters, digits and underscores, beginning with no digit")
    } else if name.starts_with("__") || name.starts_with("HEROKU_") {
        Some("names a var beginning with '__' or 'HEROKU_', which Heroku reserves")
    } else if name.ends_with(STATE_SUFFIX) {
        Some(
            "ends in '_SAFIX_SYNC_STATE', which is where safix keeps a two-way mapping's last agreement",
        )
    } else {
        None
    }
}

/// Open the target: refuse a store half it cannot serve, check curl, and read
/// the vars of every app a mapping names.
///
/// # Errors
///
/// [`Error::StoreDeclarationUnreadable`] for a store half evaluation refuses
/// too, [`Curl::open`]'s refusals, and [`Error::SecretStoreSignedOut`] where
/// there is no token or Heroku does not accept it.
pub(super) fn open<'p>(declared: &StoreDeclared) -> Result<Box<dyn StoreEndpoint + 'p>> {
    let mut addresses = BTreeMap::new();
    let mut apps = BTreeSet::new();
    for mapping in &declared.mappings {
        let side: Side = mapping.side(TARGET)?;
        if let Some(wrong) = problem(&side.app, &side.name) {
            return Err(Error::StoreDeclarationUnreadable {
                option: TARGET.option(),
                mapping: Some(mapping.id.clone()),
                cause: format!("the store half {wrong}"),
            });
        }
        addresses.insert(mapping.id.clone(), format!("{}/{}", side.app, side.name));
        apps.insert(side.app);
    }
    let store = Heroku::through(Curl::open(TARGET, API.to_owned(), "HEROKU_API_KEY")?);
    for app in &apps {
        store.survey(app)?;
    }
    Ok(Box::new(Store {
        kind: TARGET,
        backend: Box::new(store),
        addresses,
    }))
}

/// The config vars of one app as Heroku last answered with them.
struct Vars {
    etag: String,
    document: Zeroizing<Vec<u8>>,
}

impl Vars {
    fn of(reply: Reply) -> std::result::Result<Self, Failure> {
        let object = reply.body.trim_ascii_start().starts_with(b"{")
            && matches!(json::leaf(&reply.body, &[]), Ok(json::Leaf::Other));
        if object {
            return Ok(Self {
                etag: reply.etag,
                document: reply.body,
            });
        }
        Err(Failure::Curl(String::from(
            "the app's config vars are not an object of names and values",
        )))
    }

    fn value(&self, name: &str) -> std::result::Result<Option<Secret>, String> {
        json::text(&self.document, &[name])
    }
}

/// Why a write that was sent is not reported as done.
struct Doubt {
    reason: String,
    /// The release that still has a value the write replaced.
    kept_by: Option<u64>,
}

impl From<String> for Doubt {
    fn from(reason: String) -> Self {
        Self {
            reason,
            kept_by: None,
        }
    }
}

struct Heroku {
    curl: Curl,
    /// Each app's vars, or why Heroku would not give them. An app is taken out
    /// once a change was sent to it, so the next look asks again.
    vars: RefCell<BTreeMap<String, std::result::Result<Vars, String>>>,
    /// What this run's own read found at each address.
    judged: RefCell<BTreeMap<String, Option<Secret>>>,
    /// The apps that refused a change made against an `ETag` never given.
    guarded: BTreeSet<String>,
    /// The apps this run changes no further, each with the reason.
    closed: BTreeMap<String, String>,
}

impl Heroku {
    fn through(curl: Curl) -> Self {
        Self {
            curl,
            vars: RefCell::new(BTreeMap::new()),
            judged: RefCell::new(BTreeMap::new()),
            guarded: BTreeSet::new(),
            closed: BTreeMap::new(),
        }
    }

    fn get(&self, path: &str, headers: &[&str]) -> std::result::Result<Reply, Failure> {
        let mut every = vec![ACCEPT];
        every.extend_from_slice(headers);
        let reply = self.curl.request(path, &curl::headers(&every))?;
        match reply.status.as_str() {
            "200" | "206" => Ok(reply),
            "401" => Err(Failure::refused(&reply)),
            status => Err(Failure::Curl(format!(
                "Heroku answered with status {status}{}",
                identified(&reply)
            ))),
        }
    }

    /// Read one app's vars unless this run holds them. An app Heroku will not
    /// give leaves its own mappings unjudged.
    fn survey(&self, app: &str) -> Result<()> {
        if self.vars.borrow().contains_key(app) {
            return Ok(());
        }
        let found = match self
            .get(&format!("/apps/{app}/config-vars"), &[])
            .and_then(Vars::of)
        {
            Ok(vars) => Ok(vars),
            Err(Failure::Curl(output)) => Err(output),
            Err(failure) => return Err(failure.over(TARGET, app, login)),
        };
        self.vars.borrow_mut().insert(app.to_owned(), found);
        Ok(())
    }

    /// What `look` finds in the vars of the app an address names.
    fn with_vars<T>(
        &self,
        address: &str,
        look: impl FnOnce(&Vars, &str) -> Result<T>,
    ) -> Result<T> {
        let (app, name) = halves(address);
        self.survey(app)?;
        match self.vars.borrow().get(app) {
            Some(Ok(vars)) => look(vars, name),
            Some(Err(output)) => Err(curl::failed(TARGET, address, output.clone())),
            None => Err(curl::failed(
                TARGET,
                address,
                String::from("the app's config vars were not read"),
            )),
        }
    }

    fn value(&self, address: &str) -> Result<Option<Secret>> {
        self.with_vars(address, |vars, name| {
            vars.value(name)
                .map_err(|reason| Error::SecretStoreAnswerUnreadable {
                    target: TARGET.word(),
                    address: address.to_owned(),
                    reason,
                })
        })
    }

    /// The number of the app's newest release.
    fn newest_release(&self, app: &str) -> std::result::Result<u64, Failure> {
        #[derive(Deserialize)]
        struct Release {
            version: u64,
        }
        let reply = self.get(&format!("/apps/{app}/releases"), &[NEWEST])?;
        let releases: Vec<Release> = serde_json::from_slice(&reply.body)
            .map_err(|_| Failure::Curl(String::from("the app's releases are not a list")))?;
        match releases.as_slice() {
            [one] => Ok(one.version),
            _ => Err(Failure::Curl(String::from(
                "Heroku did not answer with the app's newest release alone",
            ))),
        }
    }

    /// What one release of the app held at a var.
    fn at_release(
        &self,
        app: &str,
        version: u64,
        name: &str,
    ) -> std::result::Result<Option<Secret>, Failure> {
        self.get(&format!("/apps/{app}/releases/{version}/config-vars"), &[])
            .and_then(Vars::of)?
            .value(name)
            .map_err(Failure::Curl)
    }

    /// Hold the app's endpoint to refusing a change whose condition fails.
    fn guard(&mut self, address: &str) -> Result<()> {
        let (app, _) = halves(address);
        if self.guarded.contains(app) {
            return Ok(());
        }
        let lines = curl::sending("PATCH", &[ACCEPT, NEVER_GIVEN], &[Piece::Text("{}")])?;
        let reply = self
            .curl
            .request(&format!("/apps/{app}/config-vars"), &lines)
            .map_err(|failure| failure.over(TARGET, address, login))?;
        match reply.status.as_str() {
            "412" => {
                self.guarded.insert(app.to_owned());
                Ok(())
            }
            "401" => Err(Failure::refused(&reply).over(TARGET, address, login)),
            status => {
                let reason = format!(
                    "Heroku answered with status {status} to a change that carried an ETag it \
                     never gave, where 412 says that the condition is enforced, so safix cannot \
                     tell it to keep another writer's change"
                );
                self.closed.insert(app.to_owned(), reason.clone());
                Err(refused(address, reason))
            }
        }
    }

    /// Set the var at `address`, and the memory of the agreement beside it, in
    /// one change made only on top of what this run read.
    fn change(&mut self, address: &str, value: &Secret, memory: Option<&Secret>) -> Result<()> {
        curl::variable(TARGET, address, value)?;
        let (app, name) = halves(address);
        if let Some(reason) = self.closed.get(app) {
            return Err(refused(address, reason.clone()));
        }
        let seen = self.value(address)?;
        let moved = self
            .judged
            .borrow()
            .get(address)
            .is_some_and(|judged| !same(judged.as_ref(), seen.as_ref()));
        if moved {
            return Err(self::moved(
                address,
                "the var was changed or removed after this run read it",
            ));
        }
        let etag = self.with_vars(address, |vars, _| Ok(vars.etag.clone()))?;
        if etag.is_empty() || !etag.bytes().all(|byte| (b' '..=b'~').contains(&byte)) {
            return Err(refused(
                address,
                String::from(
                    "Heroku gave no ETag with the app's config vars, so a change cannot be made \
                     conditional on them",
                ),
            ));
        }
        self.guard(address)?;
        let (before, held) = self
            .newest_release(app)
            .and_then(|version| Ok((version, self.at_release(app, version, name)?)))
            .map_err(|failure| failure.over(TARGET, address, login))?;
        if !same(held.as_ref(), seen.as_ref()) {
            return Err(self::moved(
                address,
                "the app's newest release does not hold the var as this run read it",
            ));
        }

        let named = format!("{{{}:", serde_json::json!(name));
        let beside = format!(",{}:", serde_json::json!(companion(name)));
        let mut body = vec![Piece::Text(&named), Piece::Value(value)];
        if let Some(memory) = memory {
            body.extend([Piece::Text(&beside), Piece::Value(memory)]);
        }
        body.push(Piece::Text("}"));
        let lines = curl::sending("PATCH", &[ACCEPT, &format!("If-Match: {etag}")], &body)?;
        let sent = self
            .curl
            .request(&format!("/apps/{app}/config-vars"), &lines);
        self.vars.borrow_mut().remove(app);
        let reply = sent.map_err(|failure| {
            let failure = match failure {
                Failure::Curl(output) => Failure::Curl(format!(
                    "{output}\nWhether Heroku made the change is not known; the next run reads it"
                )),
                other => other,
            };
            failure.over(TARGET, address, login)
        })?;
        match reply.status.as_str() {
            "200" => {}
            "401" => return Err(Failure::refused(&reply).over(TARGET, address, login)),
            "412" => {
                return Err(self::moved(
                    address,
                    "the app's config vars changed after this run read them, and Heroku refused \
                     safix's change",
                ));
            }
            status => {
                return Err(curl::failed(
                    TARGET,
                    address,
                    format!(
                        "the change was answered with status {status}{}. The answer's own message \
                         is not shown, because it can carry the value",
                        identified(&reply)
                    ),
                ));
            }
        }
        self.settle(app, name, before, seen.as_ref(), value)
            .and_then(|()| self.confirm(address, value, memory))
            .map_err(|doubt| {
                self.closed.insert(
                    app.to_owned(),
                    String::from(
                        "an earlier change to this app in this run could not be shown to have \
                         replaced nobody's, so safix makes no other",
                    ),
                );
                contested(app, address, doubt)
            })
    }

    /// Hold a change that was made to having replaced nobody else's.
    ///
    /// Every release from the one after `before` is safix's own or another
    /// writer's, and `seen` is what the change was to be made on top of.
    fn settle(
        &self,
        app: &str,
        name: &str,
        before: u64,
        seen: Option<&Secret>,
        sent: &Secret,
    ) -> std::result::Result<(), Doubt> {
        let after = self.newest_release(app).map_err(|failure| {
            format!(
                "the app's releases could not be read after it: {}",
                why(failure)
            )
        })?;
        let made = after.saturating_sub(before);
        match made {
            0 => {
                return Err(Doubt::from(String::from(
                    "Heroku lists no release made by it, so safix cannot tell whether it replaced \
                     another writer's",
                )));
            }
            1 => return Ok(()),
            2..=RELEASES => {}
            _ => {
                return Err(Doubt::from(format!(
                    "{made} releases of the app were made meanwhile, more than safix looks through \
                     for a change it replaced"
                )));
            }
        }
        for version in before.saturating_add(1)..=after {
            let held = self.at_release(app, version, name).map_err(|failure| {
                format!(
                    "another release was made meanwhile, and release v{version} could not be read: \
                     {}",
                    why(failure)
                )
            })?;
            if !same(held.as_ref(), seen) && !same(held.as_ref(), Some(sent)) {
                return Err(Doubt {
                    reason: format!(
                        "another writer changed the var at the same time: release v{version} {}",
                        if held.is_some() {
                            "holds a value that is neither the one safix read nor the one it sent"
                        } else {
                            "holds no such var"
                        }
                    ),
                    kept_by: Some(version),
                });
            }
        }
        Ok(())
    }

    /// Read a change back.
    fn confirm(
        &self,
        address: &str,
        value: &Secret,
        memory: Option<&Secret>,
    ) -> std::result::Result<(), Doubt> {
        let held = |address: &str| {
            self.value(address)
                .map_err(|error| Doubt::from(format!("it could not be read back: {error}")))
        };
        let kept = same(held(address)?.as_ref(), Some(value))
            && (memory.is_none() || same(held(&companion(address))?.as_ref(), memory));
        if kept {
            return Ok(());
        }
        Err(Doubt::from(String::from(
            "reading it back did not return what was sent",
        )))
    }
}

impl Backend for Heroku {
    fn location(&self) -> String {
        self.curl.base().to_owned()
    }

    fn read(&self, address: &str) -> Result<Option<Held>> {
        let found = self.value(address)?;
        self.judged
            .borrow_mut()
            .insert(address.to_owned(), found.as_ref().map(Secret::duplicate));
        Ok(found.map(|value| Held {
            value: (!value.is_empty()).then_some(value),
        }))
    }

    fn write(&mut self, address: &str, value: &Secret) -> Result<()> {
        self.change(address, value, None)
    }

    /// Both in one change, because each change restarts the app.
    fn agree(&mut self, address: &str, value: &Secret, memory: &Secret) -> Result<()> {
        self.change(address, value, Some(memory))
    }

    fn companion(&self, address: &str) -> String {
        companion(address)
    }

    fn is_companion(&self, listed: &str) -> bool {
        listed.ends_with(STATE_SUFFIX)
    }

    /// Nothing: an app's other vars are its own business.
    fn list(&self) -> Result<Vec<String>> {
        Ok(Vec::new())
    }

    fn claimed(&self, address: &str) -> Vec<String> {
        vec![address.to_owned()]
    }
}

fn companion(name: &str) -> String {
    format!("{name}{STATE_SUFFIX}")
}

/// The app and the var an address names.
fn halves(address: &str) -> (&str, &str) {
    address.split_once('/').unwrap_or((address, ""))
}

fn login() -> String {
    String::from("export HEROKU_API_KEY=\"$(heroku auth:token)\"")
}

fn why(failure: Failure) -> String {
    match failure {
        Failure::Token(output) | Failure::Curl(output) => output,
        Failure::Run(error) => error.to_string(),
    }
}

fn moved(address: &str, reason: &str) -> Error {
    Error::StoreMoved {
        target: TARGET.word(),
        address: address.to_owned(),
        reason: reason.to_owned(),
    }
}

fn refused(address: &str, reason: String) -> Error {
    Error::StoreWriteRefused {
        target: TARGET.word(),
        address: address.to_owned(),
        reason,
        remedy: String::from(
            "Set the var yourself in the app's settings on Heroku's dashboard. Reading is not \
             affected: heroku-to-safix and safix audit heroku still work.",
        ),
    }
}

fn contested(app: &str, address: &str, doubt: Doubt) -> Error {
    Error::StoreWriteContested {
        target: TARGET.word(),
        address: address.to_owned(),
        reason: doubt.reason,
        remedy: doubt.kept_by.map_or_else(
            || {
                format!(
                    "Compare the var with heroku releases --app {app} before you run safix again. \
                     Every release keeps the config vars it had."
                )
            },
            |version| {
                format!(
                    "Every release keeps the config vars it had: heroku releases:info v{version} \
                     --app {app} --shell prints all of that release's, on your screen. Settle \
                     which value is right before you run safix again."
                )
            },
        ),
    }
}

/// The word Heroku gives an error, which is one of a fixed set, for a refusal
/// that leaves out the message beside it.
fn identified(reply: &Reply) -> String {
    #[derive(Deserialize)]
    struct Problem {
        id: String,
    }
    serde_json::from_slice::<Problem>(&reply.body)
        .ok()
        .filter(|problem| {
            problem.id.len() <= 40
                && problem
                    .id
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte == b'_')
        })
        .map_or_else(String::new, |problem| format!(" ({})", problem.id))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secret_store::create_only::tests::reply;

    #[test]
    fn a_store_half_names_an_app_and_a_var_heroku_would_keep() {
        assert_eq!(problem("web-1", "DATABASE_URL"), None);
        assert_eq!(problem("01234567-89ab-cdef-0123-456789abcdef", "_x1"), None);
        for (app, name) in [
            ("", "A"),
            ("-web", "A"),
            ("Web", "A"),
            ("a/b", "A"),
            ("web", ""),
            ("web", "1A"),
            ("web", "A-B"),
            ("web", "A\"B"),
            ("web", "__A"),
            ("web", "HEROKU_APP_ID"),
            ("web", "A_SAFIX_SYNC_STATE"),
        ] {
            assert!(problem(app, name).is_some(), "{app}/{name}");
        }
    }

    #[test]
    fn an_answer_that_is_no_object_is_not_an_app_without_vars() {
        assert!(Vars::of(reply("200", r#"{"A":"b"}"#)).is_ok());
        assert!(Vars::of(reply("200", "{}")).is_ok());
        for other in ["", "[]", "null", "\"x\"", "{", "<html>"] {
            assert!(Vars::of(reply("200", other)).is_err(), "{other}");
        }
    }

    #[test]
    fn an_error_is_named_by_its_id_and_never_quoted() {
        assert_eq!(
            identified(&reply(
                "422",
                r#"{"id":"invalid_params","message":"s3cret"}"#
            )),
            " (invalid_params)"
        );
        assert_eq!(identified(&reply("422", r#"{"id":"S3cret!"}"#)), "");
        assert_eq!(identified(&reply("502", "s3cret")), "");
    }
}
