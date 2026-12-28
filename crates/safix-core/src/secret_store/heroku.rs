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
//! config vars. Asking Heroku whether it enforces one would take a write, so a
//! change carries the condition and is held afterwards to not having needed it.
//! Heroku makes one release for each change and keeps the vars each had. The
//! number of the newest is read before the vars are read again and the change is
//! made; one release more afterwards means that the change replaced what this
//! run read and nothing else. Where there are more, each one's record of the var
//! is read, and one that held neither the value read nor the one sent is a
//! change that was replaced, reported with the release that still has it.
//!
//! Each change restarts the app, so every push of a run to one app is one
//! change, and each var in it is held to all of the above by itself.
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
use super::json;
use crate::endpoint::{
    Capabilities, Channel, Endpoint, Existing, Reading, Record, ResolvedFields, Write,
};
use crate::error::{Error, Result};
use crate::secret::Secret;
use crate::target_report::{self, StoreDeclared, StoreEndpoint, StoreMapping, StoreTarget, same};

const TARGET: StoreTarget = StoreTarget::Heroku;

const API: &str = "https://api.heroku.com";

/// What follows a var's name in the name of the one remembering its two-way
/// agreement.
pub(crate) const STATE_SUFFIX: &str = "_SAFIX_SYNC_STATE";

const ACCEPT: &str = "Accept: application/vnd.heroku+json; version=3";

const NEWEST: &str = "Range: version ..; order=desc,max=1";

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
    let store = Heroku {
        curl: Curl::open(TARGET, API.to_owned(), "HEROKU_API_KEY")?,
        vars: RefCell::new(BTreeMap::new()),
        judged: RefCell::new(BTreeMap::new()),
        closed: BTreeSet::new(),
        addresses,
    };
    for app in &apps {
        store.survey(app)?;
    }
    Ok(Box::new(store))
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
        match json::leaf(&self.document, &[name])? {
            json::Leaf::Text(value) => Ok(Some(value)),
            json::Leaf::Missing => Ok(None),
            // Listed, so not absent: a pull or a delivery that took it for a
            // var that is not there would go on to another source.
            json::Leaf::Null | json::Leaf::Number(_) | json::Leaf::Flag | json::Leaf::Other => {
                Err(format!("Heroku lists {name} and gives no text for it"))
            }
        }
    }
}

/// One var a change sets, and the memory of an agreement beside it.
struct Set<'a> {
    address: &'a str,
    value: &'a Secret,
    memory: Option<&'a Secret>,
}

/// Why a var was not set, or is not reported as set.
///
/// Apart from [`Error`] because one answer of Heroku's can be about every var of
/// a change, and each mapping is told in its own name.
#[derive(Clone)]
enum Halt {
    SignedOut(String),
    Failed(String),
    Moved(&'static str),
    Refused(&'static str),
    Contested {
        reason: String,
        /// The release that still has a value the change replaced.
        kept_by: Option<u64>,
    },
}

impl Halt {
    fn contested(reason: impl Into<String>) -> Self {
        Self::Contested {
            reason: reason.into(),
            kept_by: None,
        }
    }

    fn over(self, address: &str) -> Error {
        match self {
            Self::SignedOut(output) => Failure::Token(output).over(TARGET, address, login),
            Self::Failed(output) => curl::failed(TARGET, address, output),
            Self::Moved(reason) => Error::StoreMoved {
                target: TARGET.word(),
                address: address.to_owned(),
                reason: reason.to_owned(),
            },
            Self::Refused(reason) => Error::StoreWriteRefused {
                target: TARGET.word(),
                address: address.to_owned(),
                reason: reason.to_owned(),
                remedy: String::from(
                    "Set the var yourself in the app's settings on Heroku's dashboard. Reading is \
                     not affected: heroku-to-safix and safix audit heroku still work.",
                ),
            },
            Self::Contested { reason, kept_by } => contested(address, reason, kept_by),
        }
    }
}

impl From<Failure> for Halt {
    fn from(failure: Failure) -> Self {
        match failure {
            Failure::Token(output) => Self::SignedOut(output),
            Failure::Curl(output) => Self::Failed(output),
            Failure::Run(error) => Self::Failed(error.to_string()),
        }
    }
}

struct Heroku {
    curl: Curl,
    /// Each app's vars, or why Heroku would not give them. An app is taken out
    /// around a change to it, so the next look asks again.
    vars: RefCell<BTreeMap<String, std::result::Result<Vars, String>>>,
    /// What this run's own read found at each address.
    judged: RefCell<BTreeMap<String, Option<Secret>>>,
    /// The apps this run changes no further, because a change to them could not
    /// be shown to have replaced nobody's.
    closed: BTreeSet<String>,
    /// Each mapping's address.
    addresses: BTreeMap<String, String>,
}

impl Heroku {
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
        let found = match self.fresh(app) {
            Ok(vars) => Ok(vars),
            Err(Failure::Curl(output)) => Err(output),
            Err(failure) => return Err(failure.over(TARGET, app, login)),
        };
        self.vars.borrow_mut().insert(app.to_owned(), found);
        Ok(())
    }

    fn value(&self, address: &str) -> Result<Option<Secret>> {
        let (app, name) = halves(address);
        self.survey(app)?;
        let read = match self.vars.borrow().get(app) {
            Some(Ok(vars)) => return vars.value(name).map_err(|reason| unusable(address, reason)),
            Some(Err(output)) => output.clone(),
            None => String::from("the app's config vars were not read"),
        };
        Err(curl::failed(TARGET, address, read))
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

    /// The vars of one app, asked for now.
    fn fresh(&self, app: &str) -> std::result::Result<Vars, Failure> {
        self.get(&format!("/apps/{app}/config-vars"), &[])
            .and_then(Vars::of)
    }

    /// Set vars of one app in one change, and say what became of each.
    fn change(&mut self, app: &str, sets: &[Set<'_>]) -> Vec<Result<()>> {
        let mut unsendable: Vec<Option<Error>> = sets
            .iter()
            .map(|set| curl::variable(TARGET, set.address, set.value).err())
            .collect();
        let sendable: Vec<&Set<'_>> = sets
            .iter()
            .zip(&unsendable)
            .filter_map(|(set, refusal)| refusal.is_none().then_some(set))
            .collect();
        let mut attempted = if sendable.is_empty() {
            Vec::new()
        } else {
            self.attempt(app, &sendable)
                .unwrap_or_else(|halt| vec![Some(halt); sendable.len()])
        }
        .into_iter();
        self.vars.borrow_mut().remove(app);
        sets.iter()
            .zip(&mut unsendable)
            .map(|(set, refusal)| {
                let refusal = refusal
                    .take()
                    .or_else(|| Some(attempted.next()??.over(set.address)));
                refusal.map_or(Ok(()), Err)
            })
            .collect()
    }

    /// Why each var was not set, or is not reported as set; an error where that
    /// is one reason for all of them.
    fn attempt(
        &mut self,
        app: &str,
        sets: &[&Set<'_>],
    ) -> std::result::Result<Vec<Option<Halt>>, Halt> {
        if self.closed.contains(app) {
            return Err(Halt::Refused(
                "an earlier change to this app in this run could not be shown to have replaced \
                 nobody's, so safix makes no other",
            ));
        }
        // Before the vars, so that a change made between the two reads is in a
        // release this number leaves out.
        let before = self.newest_release(app)?;
        let vars = self.fresh(app)?;
        let mut halts = Vec::with_capacity(sets.len());
        let mut going = Vec::with_capacity(sets.len());
        for set in sets {
            let seen = vars.value(halves(set.address).1).map_err(Halt::Failed)?;
            let judged = self.judged.borrow();
            let moved = judged
                .get(set.address)
                .is_some_and(|judged| !same(judged.as_ref(), seen.as_ref()));
            halts.push(moved.then_some(Halt::Moved(
                "the var was changed, created or removed after this run read it",
            )));
            if !moved {
                going.push((*set, seen));
            }
        }
        if going.is_empty() {
            return Ok(halts);
        }
        if vars.etag.is_empty() || !vars.etag.bytes().all(|byte| (b' '..=b'~').contains(&byte)) {
            return Err(Halt::Refused(
                "Heroku gave no ETag with the app's config vars, so a change cannot be made \
                 conditional on them",
            ));
        }
        self.send(app, &vars.etag, &going)?;

        let mut settled = match self.settle(app, before, &going) {
            Ok(settled) => settled,
            Err(halt) => vec![Some(halt); going.len()],
        };
        self.confirm(app, &going, &mut settled);
        if settled.iter().any(Option::is_some) {
            self.closed.insert(app.to_owned());
        }
        let mut settled = settled.into_iter();
        for halt in halts.iter_mut().filter(|halt| halt.is_none()) {
            *halt = settled.next().flatten();
        }
        Ok(halts)
    }

    /// Send the one change, on the condition that the vars are as `etag` had
    /// them.
    fn send(
        &self,
        app: &str,
        etag: &str,
        going: &[(&Set<'_>, Option<Secret>)],
    ) -> std::result::Result<(), Halt> {
        let names: Vec<(String, String)> = going
            .iter()
            .enumerate()
            .map(|(index, (set, _))| {
                let name = halves(set.address).1;
                (
                    format!(
                        "{}{}:",
                        if index == 0 { "{" } else { "," },
                        serde_json::json!(name)
                    ),
                    format!(",{}:", serde_json::json!(companion(name))),
                )
            })
            .collect();
        let mut body = Vec::new();
        for ((set, _), (name, beside)) in going.iter().zip(&names) {
            body.extend([Piece::Text(name), Piece::Value(set.value)]);
            if let Some(memory) = set.memory {
                body.extend([Piece::Text(beside), Piece::Value(memory)]);
            }
        }
        body.push(Piece::Text("}"));
        let lines = curl::sending("PATCH", &[ACCEPT, &format!("If-Match: {etag}")], &body)
            .map_err(|error| Halt::Failed(error.to_string()))?;
        let reply = self
            .curl
            .request(&format!("/apps/{app}/config-vars"), &lines)
            .map_err(|failure| match Halt::from(failure) {
                Halt::Failed(output) => Halt::Failed(format!(
                    "{output}\nWhether Heroku made the change is not known; the next run reads it"
                )),
                other => other,
            })?;
        match reply.status.as_str() {
            "200" => Ok(()),
            "401" => Err(Failure::refused(&reply).into()),
            "412" => Err(Halt::Moved(
                "the app's config vars changed after this run read them, and Heroku refused \
                 safix's change",
            )),
            status => Err(Halt::Failed(format!(
                "the change was answered with status {status}{}. The answer's own message is not \
                 shown, because it can carry the value",
                identified(&reply)
            ))),
        }
    }

    /// Hold each var of a change that was made to having replaced nobody else's.
    ///
    /// Every release from the one after `before` is safix's own or another
    /// writer's.
    fn settle(
        &self,
        app: &str,
        before: u64,
        going: &[(&Set<'_>, Option<Secret>)],
    ) -> std::result::Result<Vec<Option<Halt>>, Halt> {
        let after = self.newest_release(app).map_err(|failure| {
            Halt::contested(format!(
                "the app's releases could not be read after it: {}",
                why(failure)
            ))
        })?;
        let mut halts = vec![None; going.len()];
        let made = after.saturating_sub(before);
        match made {
            0 => {
                return Err(Halt::contested(
                    "Heroku lists no release made by it, so safix cannot tell whether it replaced \
                     another writer's",
                ));
            }
            1 => return Ok(halts),
            2..=RELEASES => {}
            _ => {
                return Err(Halt::contested(format!(
                    "{made} releases of the app were made meanwhile, more than safix looks through \
                     for a change it replaced"
                )));
            }
        }
        for version in before.saturating_add(1)..=after {
            let unread = |failure| {
                Halt::contested(format!(
                    "another release was made meanwhile, and release v{version} could not be read: \
                     {}",
                    why(failure)
                ))
            };
            let vars = self
                .get(&format!("/apps/{app}/releases/{version}/config-vars"), &[])
                .and_then(Vars::of)
                .map_err(unread)?;
            for (halt, (set, seen)) in halts.iter_mut().zip(going) {
                let held = vars
                    .value(halves(set.address).1)
                    .map_err(|reason| unread(Failure::Curl(reason)))?;
                let known =
                    same(held.as_ref(), seen.as_ref()) || same(held.as_ref(), Some(set.value));
                if halt.is_none() && !known {
                    *halt = Some(Halt::Contested {
                        reason: format!(
                            "another writer changed the var at the same time: release v{version} {}",
                            if held.is_some() {
                                "holds a value that is neither the one safix read nor the one it \
                                 sent"
                            } else {
                                "holds no such var"
                            }
                        ),
                        kept_by: Some(version),
                    });
                }
            }
        }
        Ok(halts)
    }

    /// Read each var of a change back.
    fn confirm(&self, app: &str, going: &[(&Set<'_>, Option<Secret>)], halts: &mut [Option<Halt>]) {
        let read = self.fresh(app).map_err(why);
        for (halt, (set, _)) in halts.iter_mut().zip(going) {
            if halt.is_some() {
                continue;
            }
            let name = halves(set.address).1;
            let kept = read.as_ref().map_err(String::clone).and_then(|vars| {
                Ok(same(vars.value(name)?.as_ref(), Some(set.value))
                    && (set.memory.is_none()
                        || same(vars.value(&companion(name))?.as_ref(), set.memory)))
            });
            *halt = match kept {
                Ok(true) => None,
                Ok(false) => Some(Halt::contested(
                    "reading it back did not return what was sent",
                )),
                Err(output) => Some(Halt::contested(format!(
                    "it could not be read back: {output}"
                ))),
            };
        }
    }

    /// Set one var.
    fn set(&mut self, set: Set<'_>) -> Result<()> {
        self.change(halves(set.address).0, &[set])
            .pop()
            .unwrap_or(Err(Error::NoValueRead))
    }
}

impl StoreEndpoint for Heroku {
    fn address_of(&self, mapping: &StoreMapping) -> String {
        self.addresses.get(&mapping.id).cloned().unwrap_or_default()
    }

    fn location(&self) -> String {
        self.curl.base().to_owned()
    }

    fn is_companion(&self, listed: &str) -> bool {
        listed.ends_with(STATE_SUFFIX)
    }
}

impl Endpoint for Heroku {
    fn target(&self) -> &'static str {
        TARGET.word()
    }

    fn capabilities(&self) -> Capabilities {
        Capabilities {
            username: Channel::Unsupported,
            url: Channel::Unsupported,
            notes: Channel::Unsupported,
            tags: Channel::Unsupported,
            multiline: true,
        }
    }

    fn read(&self, address: &str, _declared: &ResolvedFields) -> Result<Option<Reading>> {
        let found = self.value(address)?;
        self.judged
            .borrow_mut()
            .insert(address.to_owned(), found.as_ref().map(Secret::duplicate));
        Ok(found.map(|value| Reading {
            record: Record {
                value: (!value.is_empty()).then_some(value),
                fields: ResolvedFields::default(),
            },
            memory: None,
        }))
    }

    fn recall(&self, address: &str) -> Option<Secret> {
        self.value(&companion(address)).ok().flatten()
    }

    fn write(
        &mut self,
        address: &str,
        record: &Record,
        _existing: Existing,
        memory: Option<&Secret>,
    ) -> Result<()> {
        let value = record.value.as_ref().ok_or(Error::NoValueRead)?;
        self.set(Set {
            address,
            value,
            memory,
        })
    }

    fn together<'a>(&self, address: &'a str) -> Option<&'a str> {
        Some(halves(address).0)
    }

    fn write_together(&mut self, writes: &[Write<'_>]) -> Vec<Result<()>> {
        let sets: Option<Vec<Set<'_>>> = writes
            .iter()
            .map(|write| {
                Some(Set {
                    address: write.address,
                    value: write.record.value.as_ref()?,
                    memory: write.memory,
                })
            })
            .collect();
        match (sets, writes.first()) {
            (Some(sets), Some(first)) => self.change(halves(first.address).0, &sets),
            _ => writes.iter().map(|_| Err(Error::NoValueRead)).collect(),
        }
    }

    fn remember(
        &mut self,
        address: &str,
        memory: &Secret,
        _declared: ResolvedFields,
    ) -> Result<()> {
        self.set(Set {
            address: &companion(address),
            value: memory,
            memory: None,
        })
    }

    /// Nothing: an app's other vars are its own business.
    fn list(&self) -> Result<Vec<String>> {
        Ok(Vec::new())
    }

    fn claims(&self, address: &str) -> Vec<String> {
        vec![address.to_owned(), companion(address)]
    }

    fn absent(
        &self,
        mapping: &str,
        address: &str,
        mode: &'static str,
        existing: Existing,
    ) -> Error {
        target_report::absent(TARGET.word(), mapping, address, mode, existing)
    }

    fn refuses(&self, error: &Error) -> bool {
        target_report::refuses(error)
    }

    fn failed(&self, address: &str, output: String) -> Error {
        curl::failed(TARGET, address, output)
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

fn unusable(address: &str, reason: String) -> Error {
    Error::StoreUnusable {
        target: TARGET.word(),
        place: address.to_owned(),
        reason,
        remedy: String::from("Look at the var in the app's settings on Heroku's dashboard."),
    }
}

fn contested(address: &str, reason: String, kept_by: Option<u64>) -> Error {
    let app = halves(address).0;
    Error::StoreWriteContested {
        target: TARGET.word(),
        address: address.to_owned(),
        reason,
        remedy: kept_by.map_or_else(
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
    fn only_a_var_that_is_not_listed_is_absent() {
        let vars = Vars::of(reply("200", r#"{"A":"b","N":null,"E":""}"#))
            .ok()
            .unwrap();
        assert_eq!(vars.value("A").unwrap().unwrap().expose(), b"b");
        assert!(vars.value("E").unwrap().unwrap().is_empty());
        assert!(vars.value("X").unwrap().is_none());
        assert!(vars.value("N").is_err());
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
