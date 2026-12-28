//! Vercel's sensitive environment variables, through Vercel's REST API.
//!
//! The create is `POST /v10/projects/{idOrName}/env` with `"type":"sensitive"`.
//! Without `upsert=true`, which safix never sends, it refuses a variable that
//! exists. A sensitive value is "write-only after saving".
//!
//! Read on 2026-12-28 from Vercel's `OpenAPI` document,
//! <https://openapi.vercel.sh/>, and
//! <https://vercel.com/docs/environment-variables/sensitive-environment-variables>.
//! The service itself is unobserved.
//!
//! # What is one variable
//!
//! A key, the environments it applies to and a Git branch, together: a project
//! can hold one key several times. So a place's name is
//! `<key>@<environments>[:<branch>]`, and a listed variable takes it where the
//! key and the branch are the same and one environment is in both.
//!
//! # What says that a variable is taken
//!
//! The document gives a taken variable status 403, which a refused token has
//! as well, and no error code. Vercel's own Terraform provider reads
//! `ENV_CONFLICT` under status 400 (`client/error.go`), and people who met the
//! refusal quote `ENV_ALREADY_EXISTS`
//! (<https://github.com/vercel/terraform-provider-vercel/issues/193>). So those
//! two codes are what is read, and never a status: every other refusal is an
//! error, and none can have replaced a variable.

use std::time::Duration;

use serde::Deserialize;

use super::create_only::{self, Created, Creation, Page, Place, Service};
use super::curl::{self, Reply, encoded};
use crate::error::{Error, Result};
use crate::secret::Secret;
use crate::target_report::{StoreDeclared, StoreEndpoint, StoreMapping, StoreTarget};

/// The environments every project has, in the order an address names them.
pub(crate) const ENVIRONMENTS: [&str; 3] = ["production", "preview", "development"];

/// The error codes that say a variable exists.
const TAKEN: [&str; 2] = ["ENV_CONFLICT", "ENV_ALREADY_EXISTS"];

/// The error codes that say the token may not do this.
const FORBIDDEN: [&str; 2] = ["forbidden", "not_authorized"];

/// What a listed variable that names no environment is filed under.
const ANYWHERE: &str = "?";

/// Open the target; see [`create_only::open`] for what it refuses.
pub(crate) fn open<'p>(declared: &StoreDeclared) -> Result<Box<dyn StoreEndpoint + 'p>> {
    create_only::open(Vercel, declared)
}

pub(super) struct Vercel;

/// The store half of a mapping: a project, the team that owns it where one
/// does, and what identifies a variable in it.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Side {
    team: Option<String>,
    project: String,
    name: String,
    targets: Vec<String>,
    branch: Option<String>,
}

/// A variable's environments in one order, each named once.
pub(crate) fn environments<'t>(targets: impl Iterator<Item = &'t str>) -> String {
    let targets: Vec<&str> = targets.collect();
    ENVIRONMENTS
        .into_iter()
        .filter(|environment| targets.contains(environment))
        .collect::<Vec<_>>()
        .join(",")
}

fn spelled(key: &str, environments: &str, branch: Option<&str>) -> String {
    match branch {
        Some(branch) => format!("{key}@{environments}:{branch}"),
        None => format!("{key}@{environments}"),
    }
}

/// The key, the environments and the branch of a name [`spelled`] made.
fn parts(name: &str) -> (&str, &str, Option<&str>) {
    let (key, scope) = name.split_once('@').unwrap_or((name, ""));
    match scope.split_once(':') {
        Some((environments, branch)) => (key, environments, Some(branch)),
        None => (key, scope, None),
    }
}

/// The team and the project of a holder.
fn owner(holder: &str) -> (Option<&str>, &str) {
    match holder.split_once('/') {
        Some((team, project)) => (Some(team), project),
        None => (None, holder),
    }
}

fn path(holder: &str) -> String {
    match owner(holder) {
        (Some(team), project) => {
            format!(
                "/v10/projects/{}/env?teamId={}",
                encoded(project),
                encoded(team)
            )
        }
        (None, project) => format!("/v10/projects/{}/env", encoded(project)),
    }
}

/// The environments an answer gives a variable: a list, or one by itself.
#[derive(Deserialize)]
#[serde(untagged)]
enum Targets {
    One(String),
    Many(Vec<String>),
}

impl Targets {
    fn named(&self) -> &[String] {
        match self {
            Self::One(one) => std::slice::from_ref(one),
            Self::Many(many) => many,
        }
    }
}

/// A variable as an answer describes it. Its value is skipped.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Variable {
    key: String,
    #[serde(rename = "type")]
    kind: String,
    target: Option<Targets>,
    git_branch: Option<String>,
    custom_environment_ids: Option<Vec<String>>,
}

impl Variable {
    fn branch(&self) -> Option<&str> {
        self.git_branch
            .as_deref()
            .filter(|branch| !branch.is_empty())
    }

    fn name(&self) -> String {
        let targets = self.target.as_ref().map(Targets::named).unwrap_or_default();
        let environments = if targets
            .iter()
            .any(|target| !ENVIRONMENTS.contains(&target.as_str()))
        {
            targets.join(",")
        } else if !targets.is_empty() {
            environments(targets.iter().map(String::as_str))
        } else {
            match &self.custom_environment_ids {
                Some(custom) if !custom.is_empty() => custom.join(","),
                _ => ANYWHERE.to_owned(),
            }
        };
        spelled(&self.key, &environments, self.branch())
    }
}

#[derive(Deserialize)]
struct Problem {
    #[serde(default)]
    code: String,
}

#[derive(Deserialize)]
struct Failed {
    error: Problem,
}

/// An answer that refuses, or that refuses in part.
#[derive(Deserialize)]
struct Refusal {
    error: Option<Problem>,
    #[serde(default)]
    failed: Vec<Failed>,
}

/// The error codes an answer carries, with nothing else of it: a word that is
/// not shaped like a code is left out, because an answer can quote what was
/// sent.
fn codes(reply: &Reply) -> Vec<String> {
    let Ok(refusal) = serde_json::from_slice::<Refusal>(&reply.body) else {
        return Vec::new();
    };
    refusal
        .error
        .into_iter()
        .chain(refusal.failed.into_iter().map(|failed| failed.error))
        .map(|problem| problem.code)
        .filter(|code| {
            (1..=64).contains(&code.len())
                && code
                    .bytes()
                    .all(|byte| byte.is_ascii_alphabetic() || byte == b'_')
        })
        .collect()
}

fn among(code: &str, codes: &[&str]) -> bool {
    codes.iter().any(|known| code.eq_ignore_ascii_case(known))
}

impl Service for Vercel {
    const TARGET: StoreTarget = StoreTarget::Vercel;
    const API: &'static str = "https://api.vercel.com";
    const TOKEN: &'static str = "VERCEL_TOKEN";
    const PACE: Duration = Duration::ZERO;
    const WITHHELD: &'static str = "Vercel never returns a sensitive value, so safix can neither \
                                    compare before replacing one nor pull one";
    /// Two variables with one key can each hold one of a place's environments.
    const ONE_PER_NAME: bool = false;

    fn place(&mut self, mapping: &StoreMapping) -> Result<std::result::Result<Place, String>> {
        let side: Side = mapping.side(Self::TARGET)?;
        Ok(
            match refused(
                side.team.as_deref(),
                &side.project,
                &side.name,
                &side.targets.iter().map(String::as_str).collect::<Vec<_>>(),
                side.branch.as_deref(),
            ) {
                Some(why) => Err(format!("the mapping {why}")),
                None => Ok(Place {
                    holder: match side.team {
                        Some(team) => format!("{team}/{}", side.project),
                        None => side.project,
                    },
                    name: spelled(
                        &side.name,
                        &environments(side.targets.iter().map(String::as_str)),
                        side.branch.as_deref(),
                    ),
                }),
            },
        )
    }

    fn login(_holder: &str) -> String {
        String::from("export VERCEL_TOKEN=<a token of an account that may change this project>")
    }

    fn replacing(place: &Place) -> String {
        let (team, project) = owner(&place.holder);
        let (key, environments, branch) = parts(&place.name);
        let environment = environments.split(',').next().unwrap_or_default();
        let branch = branch.map_or_else(String::new, |branch| format!(" --git-branch {branch}"));
        let scope = team.map_or_else(String::new, |team| format!(" --scope {team}"));
        format!(
            "safix get <entry> | vercel env update {key} --environment {environment}{branch} \
             --project {project}{scope} --yes"
        )
    }

    fn unauthorized(reply: &Reply) -> bool {
        reply.status == "401"
            || (reply.status == "403" && codes(reply).iter().any(|code| among(code, &FORBIDDEN)))
    }

    fn listing(holder: &str, _page: u64) -> String {
        path(holder)
    }

    fn listed(reply: &Reply, _page: u64) -> std::result::Result<Page, String> {
        #[derive(Deserialize)]
        struct Pagination {
            next: serde_json::Value,
        }
        #[derive(Deserialize)]
        #[serde(rename_all = "camelCase")]
        struct Listing {
            envs: Vec<Variable>,
            pagination: Option<Pagination>,
            hidden_production_env_count: Option<u64>,
        }
        if reply.status != "200" {
            return Err(format!(
                "listing the project's variables was answered with status {} and the error codes \
                 {:?}",
                reply.status,
                codes(reply)
            ));
        }
        let listing: Listing = serde_json::from_slice(&reply.body).map_err(|_| {
            String::from("the list of the project's variables is not in the shape Vercel documents")
        })?;
        let hidden = listing.hidden_production_env_count;
        if hidden.is_some_and(|hidden| hidden > 0) {
            return Err(String::from(
                "Vercel left production variables out of the list, because this token may not see \
                 them, so safix cannot tell whether the variable exists. Use a token that may",
            ));
        }
        if listing
            .pagination
            .as_ref()
            .is_some_and(|pagination| !pagination.next.is_null())
        {
            return Err(String::from(
                "Vercel answered with a part of the project's variables, and documents no way to \
                 ask for the rest, so safix cannot tell whether the variable exists",
            ));
        }
        if hidden.is_none() && listing.pagination.is_none() {
            return Err(String::from(
                "the list of the project's variables does not say whether it is complete, so safix \
                 cannot tell whether the variable exists",
            ));
        }
        Ok(Page {
            names: listing.envs.iter().map(Variable::name).collect(),
            more: false,
        })
    }

    fn creation(&self, place: &Place) -> Creation {
        let (key, environments, branch) = parts(&place.name);
        let targets: Vec<&str> = environments.split(',').collect();
        let branch = branch.map_or_else(String::new, |branch| {
            format!("\"gitBranch\":{},", serde_json::json!(branch))
        });
        Creation {
            path: path(&place.holder),
            before: format!(
                "{{\"key\":{},\"type\":\"sensitive\",\"target\":{},{branch}\"value\":",
                serde_json::json!(key),
                serde_json::json!(targets),
            ),
            after: "}",
        }
    }

    fn created(place: &Place, _value: &Secret, reply: &Reply) -> Created {
        #[derive(Deserialize)]
        struct Answer {
            created: Option<Variable>,
            #[serde(default)]
            failed: Vec<Failed>,
        }
        let codes = codes(reply);
        let taken = codes.iter().any(|code| among(code, &TAKEN));
        if reply.status != "201" {
            return if taken && reply.status.starts_with('4') {
                Created::Taken
            } else {
                Created::Refused(format!(
                    "the create was answered with status {} and the error codes {codes:?}, none of \
                     which safix knows to mean that the variable exists. The answer itself is not \
                     shown, because an answer to a create can carry the value",
                    reply.status
                ))
            };
        }
        let answer: Answer = match serde_json::from_slice(&reply.body) {
            Ok(answer) => answer,
            Err(_) => {
                return Created::Refused(String::from(
                    "Vercel answered that it created the variable, in a shape safix does not read. \
                     Look at the variable before anything uses it",
                ));
            }
        };
        match (answer.created, answer.failed.is_empty()) {
            (Some(created), true)
                if created.kind == "sensitive" && created.name() == place.name =>
            {
                Created::Done
            }
            (None, false) if taken => Created::Taken,
            _ => Created::Refused(String::from(
                "Vercel answered that it created a variable, and the one it describes is not the \
                 sensitive one safix asked for. Look at the project's variables before anything \
                 uses this one",
            )),
        }
    }

    fn occupies(listed: &str, place: &Place) -> bool {
        let (key, environments, branch) = parts(listed);
        let (wanted, targets, on) = parts(&place.name);
        key == wanted
            && (environments == ANYWHERE
                || (branch == on
                    && environments
                        .split(',')
                        .any(|one| targets.split(',').any(|target| one == target))))
    }

    fn unfit(address: &str, value: &Secret) -> Option<Error> {
        curl::variable(Self::TARGET, address, value).err()
    }
}

/// Why Vercel would not take a mapping's store half, completing "which ...", or
/// nothing where it would.
pub(crate) fn refused(
    team: Option<&str>,
    project: &str,
    name: &str,
    targets: &[&str],
    branch: Option<&str>,
) -> Option<&'static str> {
    let made_of = |text: &str, others: &[u8]| {
        !text.is_empty()
            && text
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || others.contains(&byte))
    };
    if team.is_some_and(|team| {
        !team
            .strip_prefix("team_")
            .is_some_and(|id| made_of(id, b""))
    }) {
        Some("names a team that is not an id, 'team_' and letters and digits")
    } else if !made_of(project, b"._-") || project.starts_with(['.', '-']) {
        Some(
            "names a project that is not letters, digits and '._-', beginning with none of '.' and '-'",
        )
    } else if !made_of(name, b"_") || name.starts_with(|first: char| first.is_ascii_digit()) {
        Some("names a variable that is not letters, digits and underscores, or begins with a digit")
    } else if targets.is_empty() || targets.iter().any(|target| !ENVIRONMENTS.contains(target)) {
        Some("names no environment, or one that is not production, preview or development")
    } else if branch.is_some() && targets.iter().any(|target| *target != "preview") {
        Some("names a branch, which Vercel takes only where preview is the one environment")
    } else if branch.is_some_and(|branch| {
        !made_of(branch, b"._/#+=@-") || branch.starts_with('-') || branch.len() > 250
    }) {
        Some(
            "names a branch that is not at most 250 letters, digits and '._/#+=@-', or begins with '-'",
        )
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secret_store::create_only::tests::{reply, value};

    fn place(name: &str) -> Place {
        Place {
            holder: String::from("team_a1/web"),
            name: name.to_owned(),
        }
    }

    #[test]
    fn a_variable_is_taken_by_key_environment_and_branch_together() {
        let general = place("DB@production,preview");
        for listed in ["DB@preview", "DB@production,development", "DB@?"] {
            assert!(Vercel::occupies(listed, &general), "{listed}");
        }
        for listed in [
            "DB@development",
            "DB@preview:feature-1",
            "OTHER@production,preview",
            "DB@env_1",
        ] {
            assert!(!Vercel::occupies(listed, &general), "{listed}");
        }
        let branch = place("DB@preview:feature-1");
        assert!(Vercel::occupies("DB@preview:feature-1", &branch));
        assert!(!Vercel::occupies("DB@preview:feature-2", &branch));
        assert!(!Vercel::occupies("DB@preview", &branch));
    }

    #[test]
    fn a_list_that_may_not_be_whole_is_refused() {
        let listed = |body: &str| Vercel::listed(&reply("200", body), 1);
        let one = r#"{"key":"DB","type":"sensitive","target":"preview","gitBranch":""}"#;
        let whole = listed(&format!(
            r#"{{"envs":[{one}],"hiddenProductionEnvCount":0}}"#
        ));
        assert_eq!(whole.ok().unwrap().names, ["DB@preview"]);
        let whole = listed(&format!(
            r#"{{"envs":[{one}],"pagination":{{"count":1,"next":null,"prev":null}}}}"#
        ));
        assert_eq!(whole.ok().unwrap().names, ["DB@preview"]);
        for partial in [
            r#"{"envs":[],"hiddenProductionEnvCount":2}"#,
            r#"{"envs":[],"pagination":{"count":0,"next":1700000000,"prev":null}}"#,
            r#"{"envs":[]}"#,
            "[]",
            r#"{"error":{"code":"x"}}"#,
        ] {
            assert!(listed(partial).is_err(), "{partial}");
        }
        assert!(Vercel::listed(&reply("404", r#"{"envs":[]}"#), 1).is_err());
    }

    #[test]
    fn a_403_is_a_refused_token_a_taken_variable_or_neither_by_its_code_alone() {
        let said = |status: &str, body: &str| {
            Vercel::created(
                &place("DB@production"),
                &value("s3cret"),
                &reply(status, body),
            )
        };
        for (status, code) in [("403", "ENV_ALREADY_EXISTS"), ("400", "ENV_CONFLICT")] {
            let body = format!(r#"{{"error":{{"code":"{code}","message":"s3cret"}}}}"#);
            assert!(matches!(said(status, &body), Created::Taken), "{code}");
            assert!(!Vercel::unauthorized(&reply(status, &body)));
        }
        assert!(matches!(
            said(
                "400",
                r#"{"error":{"code":"BAD_REQUEST"},"failed":[{"error":{"code":"ENV_CONFLICT","message":"m"}}]}"#
            ),
            Created::Taken
        ));
        assert!(Vercel::unauthorized(&reply(
            "403",
            r#"{"error":{"code":"forbidden","message":"Not authorized"}}"#
        )));
        for (status, body) in [
            (
                "403",
                r#"{"error":{"code":"brand_new","message":"already exists s3cret"}}"#,
            ),
            ("403", r#"{"error":{"code":"s3cret value"}}"#),
            ("403", "<html>s3cret</html>"),
            ("500", r#"{"error":{"code":"ENV_CONFLICT"}}"#),
        ] {
            assert!(!Vercel::unauthorized(&reply(status, body)));
            let Created::Refused(output) = said(status, body) else {
                unreachable!("{body} was not a refusal")
            };
            assert!(!output.contains("s3cret"), "{output}");
        }
    }

    #[test]
    fn a_create_is_done_only_where_the_answer_describes_the_variable_asked_for() {
        let said = |created: &str, failed: &str| {
            Vercel::created(
                &place("DB@production,preview"),
                &value("s3cret"),
                &reply(
                    "201",
                    &format!(r#"{{"created":{created},"failed":{failed}}}"#),
                ),
            )
        };
        let variable = |key: &str, kind: &str, target: &str| {
            format!(r#"{{"key":"{key}","type":"{kind}","value":"s3cret","target":{target}}}"#)
        };
        let both = r#"["preview","production"]"#;
        assert!(matches!(
            said(&variable("DB", "sensitive", both), "[]"),
            Created::Done
        ));
        for other in [
            variable("DB", "encrypted", both),
            variable("OTHER", "sensitive", both),
            variable("DB", "sensitive", r#""preview""#),
        ] {
            assert!(matches!(said(&other, "[]"), Created::Refused(_)), "{other}");
        }
        let conflict = r#"[{"error":{"code":"ENV_CONFLICT","message":"m"}}]"#;
        assert!(matches!(said("null", conflict), Created::Taken));
        assert!(matches!(
            said(&variable("DB", "sensitive", both), conflict),
            Created::Refused(_)
        ));
    }

    #[test]
    fn a_store_half_that_could_leave_its_place_is_refused() {
        let refused = |project: &str, name: &str, targets: &[&str], branch: Option<&str>| {
            refused(Some("team_a1"), project, name, targets, branch)
        };
        assert_eq!(refused("web-1", "DB_URL", &["production"], None), None);
        assert_eq!(refused("web", "DB", &["preview"], Some("fix/a#1")), None);
        assert!(super::refused(Some("acme"), "web", "DB", &["preview"], None).is_some());
        for (project, name, targets, branch) in [
            ("..", "DB", &["preview"][..], None),
            ("web/x", "DB", &["preview"], None),
            ("web?upsert=true", "DB", &["preview"], None),
            ("web", "9DB", &["preview"], None),
            ("web", "A@B", &["preview"], None),
            ("web", "DB", &[], None),
            ("web", "DB", &["staging"], None),
            ("web", "DB", &["production", "preview"], Some("a")),
            ("web", "DB", &["preview"], Some("a b")),
            ("web", "DB", &["preview"], Some("a;b")),
            ("web", "DB", &["preview"], Some("")),
        ] {
            assert!(
                refused(project, name, targets, branch).is_some(),
                "{project} {name} {targets:?} {branch:?}"
            );
        }
    }
}
