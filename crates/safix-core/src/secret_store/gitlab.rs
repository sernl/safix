//! GitLab CI/CD variables of a project or a group, through GitLab's REST API.
//!
//! Three requests and no others, all under `/api/v4/projects/{id}/variables`
//! or `/api/v4/groups/{id}/variables`:
//!
//! - `GET …/{key}?filter[environment_scope]={scope}`, one variable;
//! - `POST …`, which creates one and is refused where the key and scope are
//!   taken: the model validates the pair and the database has a unique index
//!   over it, so of two creates one fails;
//! - `GET …?per_page=100&page={n}`, for the names under a declared prefix.
//!
//! `PUT` and `DELETE` are never sent. An update has no condition, a variable has
//! no version, and GitLab keeps no earlier value, so a value another writer
//! stored just before one would be lost for good.
//!
//! Read from GitLab's own source on its default branch: `lib/api/ci/variables.rb`,
//! `lib/api/group_variables.rb`, `lib/api/entities/ci/variable.rb`,
//! `app/models/ci/variable.rb`, `app/models/concerns/ci/maskable.rb` and
//! `ee/lib/ee/api/helpers/variables_helpers.rb`. No GitLab is observed by any
//! check.
//!
//! # What says that a variable is absent
//!
//! Status 404 alone does not: a project the token may not see is answered the
//! same way. Only the message GitLab gives for a variable that is not there is
//! read as absence.
//!
//! # What an answer can drop
//!
//! A GitLab that does not know `masked_and_hidden` or `raw`, and a group below
//! the tier that has environment scopes, drops the parameter and creates the
//! variable all the same. So the answer to a create is held to the declaration
//! before the value is read back.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};

use serde::Deserialize;

use super::curl::{self, Curl, Failure, Piece, Reply};
use super::{Backend, Held, Location, Store, json};
use crate::error::{Error, Result};
use crate::secret::Secret;
use crate::target_report::{StoreDeclared, StoreEndpoint, StoreTarget};

const TARGET: StoreTarget = StoreTarget::Gitlab;

/// The instance a declaration that names none reaches.
pub(crate) const DEFAULT_ADDRESS: &str = "https://gitlab.com";

/// The scope that covers every environment, which GitLab gives a variable
/// created without one.
pub(crate) const EVERY_ENVIRONMENT: &str = "*";

/// Why `safix-to-gitlab` is not served.
pub(crate) const NO_PUSH: &str = "GitLab replaces a variable's value without a condition and keeps no earlier one, so a change another writer made just before would be lost for good; declare backup, which creates a variable that is not there and replaces none, or gitlab-to-safix";

/// Why `two-way` is not served.
pub(crate) const NO_TWO_WAY: &str = "a run that found safix's side changed would replace GitLab's value, which GitLab does without a condition and without keeping the earlier one; declare backup, which creates a variable that is not there and replaces none, or gitlab-to-safix";

/// What is wrong with a pull of a variable declared hidden.
pub(crate) const HIDDEN_PULL: &str =
    "asks for a hidden variable, and GitLab never returns the value of one";

/// The fewest characters GitLab masks.
const MASKED_LENGTH: usize = 8;

const PER_PAGE: usize = 100;

/// The most pages one listing follows, so a proxy that answers every page alike
/// ends in a refusal.
const PAGES: usize = 100;

/// The store half of a mapping.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each is one of GitLab's own switches on a variable"
)]
struct Side {
    project: Option<String>,
    group: Option<String>,
    key: String,
    environment: String,
    protected: bool,
    masked: bool,
    hidden: bool,
}

/// Where a mapping's variable is, and what it is created as.
struct Place {
    side: Side,
    /// The path of its project's or group's variables, under the API's root.
    path: String,
    /// The project or the group, as an address spells it.
    holder: String,
    /// Whether the mapping takes its value from GitLab.
    pulls: bool,
}

/// What GitLab says about a variable beside its value.
#[derive(Debug, Deserialize)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each is one of GitLab's own switches on a variable"
)]
struct Facts {
    key: String,
    #[serde(default = "every_environment")]
    environment_scope: String,
    #[serde(default)]
    variable_type: String,
    #[serde(default)]
    protected: bool,
    #[serde(default)]
    masked: bool,
    #[serde(default)]
    hidden: bool,
    #[serde(default)]
    raw: bool,
}

fn every_environment() -> String {
    EVERY_ENVIRONMENT.to_owned()
}

struct Variable {
    facts: Facts,
    /// None where GitLab holds the value back.
    value: Option<Secret>,
}

/// What a read found, or why it found nothing out.
type Found = std::result::Result<Option<Variable>, String>;

/// The project or the group a store half names, as the API's path and an
/// address spell it.
pub(crate) fn holder(project: Option<&str>, group: Option<&str>) -> String {
    match (project, group) {
        (Some(project), None) => format!("projects/{project}"),
        (None, Some(group)) => format!("groups/{group}"),
        _ => String::new(),
    }
}

/// The address one store half names.
pub(crate) fn address(holder: &str, key: &str, environment: &str) -> String {
    format!("{holder}#{key}@{environment}")
}

/// Whether an instance is one safix sends a token to: `https`, a host, and
/// nothing that could end the URL or a line of curl's configuration.
pub(crate) fn is_instance(address: &str) -> bool {
    address.strip_prefix("https://").is_some_and(|rest| {
        !rest.is_empty()
            && !rest.starts_with(['/', ':', '.'])
            && !rest.ends_with('/')
            && rest
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b".:/_-".contains(&byte))
    })
}

/// Why GitLab could not have a variable at a store half, completing "which …",
/// or nothing where it could.
pub(crate) fn problem(
    project: Option<&str>,
    group: Option<&str>,
    key: &str,
    environment: &str,
) -> Option<&'static str> {
    let segments = |path: &str| {
        path.split('/').all(|part| {
            !matches!(part, "" | "." | "..")
                && part
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"_.-".contains(&byte))
        })
    };
    let number = |id: &str| !id.is_empty() && id.bytes().all(|byte| byte.is_ascii_digit());
    let sound = match (project, group) {
        (Some(project), None) => number(project) || (project.contains('/') && segments(project)),
        (None, Some(group)) => segments(group),
        _ => return Some("names both a project and a group, or neither"),
    };
    if !sound {
        Some("names a project or a group that is neither an id nor a full path")
    } else if key.is_empty()
        || key.len() > 255
        || !key
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
    {
        Some("names a key that is not 1 to 255 letters, digits and underscores")
    } else if environment.is_empty()
        || environment.len() > 255
        || environment.trim() != environment
        || !environment
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"_/${}. *-".contains(&byte))
    {
        Some("names an environment scope GitLab does not accept")
    } else {
        None
    }
}

/// Open the target: refuse a mode, a store half or an instance it cannot
/// serve, check curl, and read every declared variable once.
///
/// # Errors
///
/// [`Error::StoreModeRefused`] and [`Error::StoreDeclarationUnreadable`] for a
/// declaration evaluation refuses too, [`Curl::open`]'s refusals, and
/// [`Error::SecretStoreSignedOut`] where there is no token or GitLab does not
/// accept it.
pub(super) fn open<'p>(declared: &StoreDeclared) -> Result<Box<dyn StoreEndpoint + 'p>> {
    let location: Location = declared.settings(TARGET)?;
    let instance = location
        .address
        .unwrap_or_else(|| DEFAULT_ADDRESS.to_owned());
    let unreadable = |mapping: Option<&str>, cause: String| Error::StoreDeclarationUnreadable {
        option: TARGET.option(),
        mapping: mapping.map(str::to_owned),
        cause,
    };
    if !is_instance(&instance) {
        return Err(unreadable(
            None,
            String::from("the address is not an https:// URL of a host"),
        ));
    }
    let mut addresses = BTreeMap::new();
    let mut places = BTreeMap::new();
    for mapping in &declared.mappings {
        let refused = match mapping.mode.as_str() {
            "safix-to-gitlab" => Some(NO_PUSH),
            "two-way" => Some(NO_TWO_WAY),
            _ => None,
        };
        if let Some(reason) = refused {
            return Err(Error::StoreModeRefused {
                target: TARGET.word(),
                mapping: mapping.id.clone(),
                mode: TARGET.mode(&mapping.mode),
                reason: reason.to_owned(),
            });
        }
        let side: Side = mapping.side(TARGET)?;
        let pulls = mapping.mode == "gitlab-to-safix";
        let wrong = problem(
            side.project.as_deref(),
            side.group.as_deref(),
            &side.key,
            &side.environment,
        )
        .or_else(|| (pulls && side.hidden).then_some(HIDDEN_PULL));
        if let Some(wrong) = wrong {
            return Err(unreadable(
                Some(&mapping.id),
                format!("the store half {wrong}"),
            ));
        }
        let place = Place::of(side, pulls);
        addresses.insert(mapping.id.clone(), place.address());
        places.insert(place.address(), place);
    }
    let mut store = Gitlab {
        curl: Curl::open(TARGET, instance, "GITLAB_TOKEN")?,
        prefix: location.prefix,
        places,
        found: RefCell::new(BTreeMap::new()),
    };
    store.survey()?;
    Ok(Box::new(Store {
        kind: TARGET,
        backend: Box::new(store),
        addresses,
    }))
}

impl Place {
    fn of(side: Side, pulls: bool) -> Self {
        let holder = holder(side.project.as_deref(), side.group.as_deref());
        let (kind, id) = holder.split_once('/').unwrap_or((&holder, ""));
        Self {
            path: format!("/api/v4/{kind}/{}/variables", curl::encoded(id)),
            holder,
            side,
            pulls,
        }
    }

    fn address(&self) -> String {
        address(&self.holder, &self.side.key, &self.side.environment)
    }

    /// The document a create sends, on both sides of the value.
    ///
    /// `masked` goes beside `masked_and_hidden`, so a GitLab that does not know
    /// the second still masks the value.
    fn creation(&self) -> (String, String) {
        let masked = self.side.masked || self.side.hidden;
        let hidden = if self.side.hidden {
            ",\"masked_and_hidden\":true"
        } else {
            ""
        };
        (
            format!(
                "{{\"key\":{},\"environment_scope\":{},\"variable_type\":\"env_var\",\"raw\":true,\"protected\":{},\"masked\":{masked}{hidden},\"value\":",
                serde_json::json!(self.side.key),
                serde_json::json!(self.side.environment),
                self.side.protected,
            ),
            String::from("}"),
        )
    }

    /// How a variable GitLab created differs from the declared one, each part
    /// completing "GitLab created it …".
    fn differences(&self, facts: &Facts) -> Vec<String> {
        let mut found = Vec::new();
        if facts.key != self.side.key {
            found.push(format!("under the key '{}'", facts.key));
        }
        if facts.environment_scope != self.side.environment {
            found.push(format!(
                "for the environment scope '{}'",
                facts.environment_scope
            ));
        }
        if facts.variable_type != "env_var" {
            found.push(format!("as the type '{}'", facts.variable_type));
        }
        if self.side.hidden && !facts.hidden {
            found.push(String::from("with its value readable"));
        }
        if (self.side.masked || self.side.hidden) && !facts.masked {
            found.push(String::from("unmasked in job logs"));
        }
        if self.side.protected && !facts.protected {
            found.push(String::from("for unprotected branches and tags as well"));
        }
        if !facts.raw {
            found.push(String::from("with the $ references in it expanded"));
        }
        found
    }
}

struct Gitlab {
    curl: Curl,
    prefix: Option<String>,
    places: BTreeMap<String, Place>,
    /// What this run last read at each declared address.
    found: RefCell<BTreeMap<String, Found>>,
}

impl Gitlab {
    /// Read every declared variable. One GitLab will not give leaves its own
    /// mapping unjudged.
    fn survey(&mut self) -> Result<()> {
        for (address, place) in &self.places {
            let found = match self.look(place) {
                Ok(found) => Ok(found),
                Err(Failure::Curl(output)) => Err(output),
                Err(failure) => return Err(failure.over(TARGET, address, login)),
            };
            self.found.borrow_mut().insert(address.clone(), found);
        }
        Ok(())
    }

    /// The variable at a place, or none where GitLab says that there is none.
    fn look(&self, place: &Place) -> std::result::Result<Option<Variable>, Failure> {
        let reply = self.curl.request(
            &format!(
                "{}/{}?filter%5Benvironment_scope%5D={}",
                place.path,
                place.side.key,
                curl::encoded(&place.side.environment)
            ),
            b"",
        )?;
        match reply.status.as_str() {
            "200" => {
                let variable = variable(&reply).map_err(Failure::Curl)?;
                let facts = &variable.facts;
                if facts.key == place.side.key && facts.environment_scope == place.side.environment
                {
                    return Ok(Some(variable));
                }
                Err(Failure::Curl(format!(
                    "GitLab answered about the variable '{}' in the environment scope '{}'",
                    facts.key, facts.environment_scope
                )))
            }
            "401" => Err(Failure::refused(&reply)),
            "404" if is_absent(&reply) => Ok(None),
            status => Err(Failure::Curl(format!(
                "reading the variable was answered with status {status}{}",
                message(&reply).map_or_else(String::new, |said| format!(": {said}"))
            ))),
        }
    }

    fn place(&self, address: &str) -> Result<&Place> {
        self.places.get(address).ok_or_else(|| {
            curl::failed(
                TARGET,
                address,
                String::from("no declared mapping names it"),
            )
        })
    }

    /// Send the create, and hold what GitLab says it made to the declaration.
    fn create(&self, place: &Place, value: &Secret) -> Result<()> {
        let address = place.address();
        let (before, after) = place.creation();
        let lines = curl::sending(
            "POST",
            &[],
            &[
                Piece::Text(&before),
                Piece::Value(value),
                Piece::Text(&after),
            ],
        )?;
        let reply = self.curl.request(&place.path, &lines).map_err(|failure| {
            let failure = match failure {
                Failure::Curl(output) => Failure::Curl(format!(
                    "{output}\nWhether GitLab created the variable is not known; the next run \
                     reads it"
                )),
                other => other,
            };
            failure.over(TARGET, &address, login)
        })?;
        match reply.status.as_str() {
            "201" => {}
            "401" => return Err(Failure::refused(&reply).over(TARGET, &address, login)),
            "400" if is_taken(&reply) => {
                return Err(Error::StoreMoved {
                    target: TARGET.word(),
                    address,
                    reason: String::from(
                        "it was not there when this run read it, another writer has created it \
                         since, and GitLab refused safix's create and kept theirs",
                    ),
                });
            }
            status => {
                let named = refused_fields(&reply);
                return Err(curl::failed(
                    TARGET,
                    &address,
                    format!(
                        "the create was answered with status {status}{}. The answer itself is not \
                         shown, because an answer to a create can carry the value",
                        if named.is_empty() {
                            String::new()
                        } else {
                            format!(", about {}", named.join(", "))
                        }
                    ),
                ));
            }
        }
        let made = variable(&reply)
            .map_err(|reason| contested(&address, format!("its answer is unreadable: {reason}")))?;
        let differences = place.differences(&made.facts);
        if differences.is_empty() {
            Ok(())
        } else {
            Err(contested(
                &address,
                format!(
                    "GitLab created it {}, which is not what the mapping declares",
                    differences.join(" and ")
                ),
            ))
        }
    }

    /// The addresses under the declared prefix in one project or group.
    fn listed(&self, place: &Place, prefix: &str) -> std::result::Result<Vec<String>, String> {
        #[derive(Deserialize)]
        struct Listed {
            key: String,
            #[serde(default = "every_environment")]
            environment_scope: String,
        }
        let mut addresses = Vec::new();
        for page in 1..=PAGES {
            let reply = self
                .curl
                .request(
                    &format!("{}?per_page={PER_PAGE}&page={page}", place.path),
                    b"",
                )
                .map_err(|failure| match failure {
                    Failure::Token(output) | Failure::Curl(output) => output,
                    Failure::Run(error) => error.to_string(),
                })?;
            if reply.status != "200" {
                return Err(format!(
                    "page {page} of the variables was answered with status {}",
                    reply.status
                ));
            }
            let found: Vec<Listed> = serde_json::from_slice(&reply.body)
                .map_err(|_| format!("page {page} of the variables is not a list of them"))?;
            let more = !reply.next_page.is_empty() || found.len() == PER_PAGE;
            let last = found.is_empty() || !more;
            addresses.extend(
                found
                    .into_iter()
                    .filter(|one| one.key.starts_with(prefix))
                    .map(|one| address(&place.holder, &one.key, &one.environment_scope)),
            );
            if last {
                return Ok(addresses);
            }
        }
        Err(format!("the list of variables goes on past page {PAGES}"))
    }
}

impl Backend for Gitlab {
    fn location(&self) -> String {
        self.curl.base().to_owned()
    }

    fn read(&self, address: &str) -> Result<Option<Held>> {
        let place = self.place(address)?;
        match self.found.borrow().get(address) {
            Some(Ok(Some(variable))) => match &variable.value {
                None if place.pulls => Err(withheld(address)),
                held => Ok(Some(Held {
                    value: held
                        .as_ref()
                        .filter(|value| !value.is_empty())
                        .map(Secret::duplicate),
                })),
            },
            Some(Ok(None)) => Ok(None),
            Some(Err(output)) => Err(curl::failed(TARGET, address, output.clone())),
            None => Err(curl::failed(
                TARGET,
                address,
                String::from("it was not read"),
            )),
        }
    }

    fn write(&mut self, address: &str, value: &Secret) -> Result<()> {
        let place = self.place(address)?;
        let refused = |reason: &str, remedy: &str| Error::StoreWriteRefused {
            target: TARGET.word(),
            address: address.to_owned(),
            reason: reason.to_owned(),
            remedy: remedy.to_owned(),
        };
        if self.read(address)?.is_some() {
            return Err(refused(
                "the variable is there, hidden or holding an empty value, and safix creates a \
                 variable in GitLab and replaces none",
                "If it is the one you want, remove the mapping. Otherwise delete it in GitLab's \
                 CI/CD settings, and the next run creates it.",
            ));
        }
        curl::variable(TARGET, address, value)?;
        if (place.side.masked || place.side.hidden) && !is_maskable(value) {
            return Err(refused(
                "GitLab masks only a value of at least 8 characters without white space, a final \
                 newline included, and safix's is not one",
                "Give the entry such a value, or declare the mapping without masked and hidden.",
            ));
        }
        self.create(place, value)?;
        let held = match self.look(place) {
            Ok(Some(held)) => held,
            Ok(None) => return Err(contested(address, String::from("it is no longer there"))),
            Err(Failure::Token(output) | Failure::Curl(output)) => {
                return Err(contested(
                    address,
                    format!("it could not be read back: {output}"),
                ));
            }
            Err(Failure::Run(error)) => return Err(error),
        };
        let kept = match &held.value {
            None => place.side.hidden,
            Some(kept) => !place.side.hidden && kept.equals(value),
        };
        self.found
            .borrow_mut()
            .insert(address.to_owned(), Ok(Some(held)));
        if kept {
            Ok(())
        } else {
            Err(contested(
                address,
                String::from("reading it back did not return what was sent"),
            ))
        }
    }

    /// No mode this target serves remembers an agreement.
    fn companion(&self, address: &str) -> String {
        address.to_owned()
    }

    fn is_companion(&self, _listed: &str) -> bool {
        false
    }

    /// The variables under the declared prefix in every project and group a
    /// mapping names. A list that breaks off is refused whole.
    fn list(&self) -> Result<Vec<String>> {
        let Some(prefix) = &self.prefix else {
            return Ok(Vec::new());
        };
        let mut seen = BTreeSet::new();
        let mut addresses = Vec::new();
        for place in self.places.values() {
            if seen.insert(&place.path) {
                addresses.extend(
                    self.listed(place, prefix)
                        .map_err(|output| curl::failed(TARGET, &place.holder, output))?,
                );
            }
        }
        Ok(addresses)
    }

    fn claimed(&self, address: &str) -> Vec<String> {
        vec![address.to_owned()]
    }

    fn withheld(&self, address: &str) -> Option<Error> {
        matches!(
            self.found.borrow().get(address),
            Some(Ok(Some(Variable { value: None, .. })))
        )
        .then(|| withheld(address))
    }
}

fn login() -> String {
    String::from(
        "export GITLAB_TOKEN=<an access token with the api scope, of a role that manages the variables>",
    )
}

fn withheld(address: &str) -> Error {
    Error::StoreUnusable {
        target: TARGET.word(),
        place: address.to_owned(),
        reason: String::from("the variable is hidden, and GitLab never returns the value of one"),
        remedy: String::from(
            "That the variable is there is all safix can say about it. To keep the two sides \
             comparable, replace it in GitLab with one that is masked and not hidden.",
        ),
    }
}

fn contested(address: &str, reason: String) -> Error {
    Error::StoreWriteContested {
        target: TARGET.word(),
        address: address.to_owned(),
        reason,
        remedy: String::from(
            "Look at the variable in GitLab's CI/CD settings before a pipeline uses it. If it is \
             not as you declared it, delete it there and correct the mapping.",
        ),
    }
}

/// Whether GitLab masks a raw variable holding this value.
fn is_maskable(value: &Secret) -> bool {
    let text = String::from_utf8_lossy(value.expose());
    text.chars().count() >= MASKED_LENGTH
        && !text
            .bytes()
            .any(|byte| matches!(byte, b' ' | b'\t'..=b'\r'))
}

fn variable(reply: &Reply) -> std::result::Result<Variable, String> {
    let unreadable = || String::from("the answer is not a variable safix reads");
    Ok(Variable {
        facts: serde_json::from_slice(&reply.body).map_err(|_| unreadable())?,
        value: json::text(&reply.body, &["value"]).map_err(|_| unreadable())?,
    })
}

/// The document every refusal of GitLab's is.
#[derive(Default, Deserialize)]
struct Refusal {
    #[serde(default)]
    message: serde_json::Value,
    error: Option<String>,
}

fn refusal(reply: &Reply) -> Refusal {
    serde_json::from_slice(&reply.body).unwrap_or_default()
}

/// What GitLab says about a refused read, which carries no value.
fn message(reply: &Reply) -> Option<String> {
    let refusal = refusal(reply);
    refusal
        .message
        .as_str()
        .map(str::to_owned)
        .or(refusal.error)
}

fn is_absent(reply: &Reply) -> bool {
    matches!(
        refusal(reply).message.as_str(),
        Some("404 Variable Not Found" | "404 GroupVariable Not Found")
    )
}

fn is_taken(reply: &Reply) -> bool {
    refusal(reply)
        .message
        .get("key")
        .and_then(serde_json::Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(serde_json::Value::as_str)
        .any(|said| said.ends_with("has already been taken"))
}

/// The parameters a refused create is about, by the names GitLab gives them.
fn refused_fields(reply: &Reply) -> Vec<String> {
    refusal(reply)
        .message
        .as_object()
        .into_iter()
        .flat_map(|fields| fields.keys().cloned())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secret_store::create_only::tests::{reply, value};

    fn place(side: serde_json::Value) -> Place {
        Place::of(serde_json::from_value(side).unwrap(), false)
    }

    fn shop(hidden: bool) -> Place {
        place(serde_json::json!({
            "project": "acme/shop", "group": null, "key": "DB", "environment": "review/*",
            "protected": true, "masked": false, "hidden": hidden,
        }))
    }

    #[test]
    fn only_gitlabs_own_word_for_a_missing_variable_is_absence() {
        for absent in ["404 Variable Not Found", "404 GroupVariable Not Found"] {
            assert!(is_absent(&reply(
                "404",
                &serde_json::json!({ "message": absent }).to_string()
            )));
        }
        for other in [
            r#"{"message":"404 Project Not Found"}"#,
            r#"{"error":"404 Not Found"}"#,
            "<html>404 Variable Not Found</html>",
            "",
        ] {
            assert!(!is_absent(&reply("404", other)), "{other}");
        }
    }

    #[test]
    fn only_a_taken_key_is_read_as_taken() {
        assert!(is_taken(&reply(
            "400",
            r#"{"message":{"key":["(DB) has already been taken"]}}"#
        )));
        let other = reply("400", r#"{"message":{"value":["is invalid s3cret"]}}"#);
        assert!(!is_taken(&other));
        assert_eq!(refused_fields(&other), ["value"]);
    }

    #[test]
    fn a_dropped_parameter_is_a_difference() {
        let facts =
            |document: serde_json::Value| serde_json::from_value::<Facts>(document).unwrap();
        let sound = serde_json::json!({
            "key": "DB", "environment_scope": "review/*", "variable_type": "env_var",
            "protected": true, "masked": true, "hidden": true, "raw": true,
        });
        assert!(shop(true).differences(&facts(sound.clone())).is_empty());
        for (dropped, said) in [
            ("environment_scope", "scope '*'"),
            ("variable_type", "type ''"),
            ("protected", "unprotected"),
            ("masked", "unmasked"),
            ("hidden", "readable"),
            ("raw", "expanded"),
        ] {
            let mut document = sound.clone();
            document.as_object_mut().unwrap().remove(dropped);
            let differences = shop(true).differences(&facts(document));
            assert_eq!(differences.len(), 1, "{dropped}");
            assert!(differences[0].contains(said), "{differences:?}");
        }
    }

    #[test]
    fn a_create_names_every_switch_and_ends_as_json() {
        let (before, after) = shop(true).creation();
        let sent: serde_json::Value =
            serde_json::from_str(&format!("{before}\"x\"{after}")).unwrap();
        assert_eq!(
            sent,
            serde_json::json!({
                "key": "DB", "environment_scope": "review/*", "variable_type": "env_var",
                "raw": true, "protected": true, "masked": true, "masked_and_hidden": true,
                "value": "x",
            })
        );
        assert_eq!(shop(true).path, "/api/v4/projects/acme%2Fshop/variables");
        assert_eq!(shop(true).address(), "projects/acme/shop#DB@review/*");
    }

    #[test]
    fn masking_counts_characters_and_refuses_any_white_space() {
        for sound in [
            "12345678",
            "$p\u{e4}ssw0rd",
            "\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}",
        ] {
            assert!(is_maskable(&value(sound)), "{sound}");
        }
        for unsound in [
            "1234567",
            "\u{e9}\u{e9}\u{e9}\u{e9}",
            "12345678\n",
            "1234 5678",
            "1234\u{b}5678",
        ] {
            assert!(!is_maskable(&value(unsound)), "{unsound:?}");
        }
    }

    #[test]
    fn an_instance_is_an_https_host() {
        for sound in [
            DEFAULT_ADDRESS,
            "https://git.example.com:8443",
            "https://example.com/gitlab",
        ] {
            assert!(is_instance(sound), "{sound}");
        }
        for unsound in [
            "http://gitlab.com",
            "https://",
            "https://gitlab.com/",
            "https://user@evil.example",
            "https://gitlab.com\"\ninsecure",
            "https://gitlab.com?x",
            "gitlab.com",
        ] {
            assert!(!is_instance(unsound), "{unsound:?}");
        }
    }

    #[test]
    fn a_store_half_names_one_holder_a_key_and_a_scope() {
        assert_eq!(problem(Some("acme/shop"), None, "DB", "*"), None);
        assert_eq!(problem(Some("42"), None, "DB", "review/*"), None);
        assert_eq!(problem(None, Some("acme"), "DB", "production"), None);
        for (project, group, key, scope) in [
            (None, None, "DB", "*"),
            (Some("a/b"), Some("a"), "DB", "*"),
            (Some("shop"), None, "DB", "*"),
            (Some("a/../b"), None, "DB", "*"),
            (Some("a/b"), None, "D-B", "*"),
            (Some("a/b"), None, "DB", ""),
            (Some("a/b"), None, "DB", " x"),
            (Some("a/b"), None, "DB", "a\"b"),
        ] {
            assert!(problem(project, group, key, scope).is_some());
        }
    }
}
