//! One Cloudflare Worker's own secret, staged in a version nobody has deployed.
//!
//! The endpoints `wrangler secret put` uses replace a secret unconditionally
//! and deploy the result. A Worker's versions are another route: `PATCH
//! /accounts/{account}/workers/workers/{worker}/versions/latest` "Creates a new
//! Worker version by applying a JSON Merge Patch to the latest version", and
//! deploys nothing unless `deploy=true` asks it to, which safix never does. No
//! version that exists is changed by it, so a value another writer set is
//! never lost, and what the patch was applied to can be read afterwards.
//!
//! Read on 2026-12-28 from Cloudflare's schema (`info.version` 4.0.0,
//! <https://github.com/cloudflare/api-schemas> at `194ec6f3`) and from
//! wrangler's `src/versions/secrets/index.ts`
//! (<https://github.com/cloudflare/workers-sdk> at `acc1aba9`), whose `versions
//! secret put` sends the same patch. The service itself is unobserved.
//!
//! # What safix requires before it calls a secret staged
//!
//! - Before: the latest version is the only one deployed, and holds no binding
//!   of any kind with the name. A staged version is built on the latest, so
//!   anything undeployed in it would be deployed along with the secret.
//! - After: the new version, read by its id, holds the name as `secret_text`
//!   and otherwise the base's bindings, and its number follows the base's.
//! - At the end of the run: the Worker's list of versions shows the base and
//!   every version of this run directly after one another, and the base is
//!   still the only version deployed.
//!
//! Anything else is a conflict that names the version. safix deletes nothing,
//! so the version stays for the operator to look at.
//!
//! # Several secrets of one Worker
//!
//! Each is a version built on the one before it, the first on the deployed one.
//! The last therefore holds them all, and its deployment is the one a report
//! names. The checks above are what tell a version of this run from another
//! writer's.
//!
//! # A list that lags
//!
//! A version is read by its id straight away, while the list of versions can
//! trail a write by minutes: 1.5 to 4 were measured by the authors of
//! <https://github.com/voidzero-dev/void>, whose waits [`LIST_WAITS`] are. So
//! the list is read once for all of a run's versions, after the last, and a
//! list that never catches up is an unknown rather than either answer.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use serde::Deserialize;
use serde::de::DeserializeOwned;

use super::curl::{self, Curl, Failure, Piece, Reply, sending};
use super::{Backend, Held, Store};
use crate::error::{Error, Result};
use crate::progress::{Progress, log};
use crate::secret::Secret;
use crate::target_report::{Staged, StoreDeclared, StoreEndpoint, StoreTarget};

const TARGET: StoreTarget = StoreTarget::CloudflareWorker;

/// The type of the binding a secret is.
const SECRET: &str = "secret_text";

/// The most versions the API lists on one page.
const PER_PAGE: usize = 100;

/// The waits between reads of a version by its id.
const VERSION_WAITS: [Duration; 4] = [
    Duration::from_millis(250),
    Duration::from_millis(500),
    Duration::from_secs(1),
    Duration::from_secs(2),
];

/// The waits between reads of a list that does not show this run's versions
/// yet, five and a half minutes in all.
const LIST_WAITS: [Duration; 17] = {
    let mut waits = [Duration::from_secs(30); 17];
    waits[0] = Duration::from_millis(250);
    waits[1] = Duration::from_millis(500);
    waits[2] = Duration::from_secs(1);
    waits[3] = Duration::from_secs(2);
    waits[4] = Duration::from_secs(4);
    waits[5] = Duration::from_secs(8);
    waits[6] = Duration::from_secs(16);
    waits
};

/// How often a list that cannot be read at all is asked for again.
const FAILED_READS: usize = 2;

/// The store half of a mapping: a Worker in an account, and a secret's name.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(deny_unknown_fields)]
struct Place {
    account: String,
    worker: String,
    name: String,
}

impl Place {
    fn worker(&self) -> Worker {
        Worker {
            account: self.account.clone(),
            name: self.worker.clone(),
        }
    }
}

/// One Worker script.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Worker {
    account: String,
    name: String,
}

impl Worker {
    fn address(&self) -> String {
        format!("{}/{}", self.account, self.name)
    }

    fn deployments(&self) -> String {
        format!(
            "/client/v4/accounts/{}/workers/scripts/{}/deployments",
            self.account, self.name
        )
    }

    fn versions(&self) -> String {
        format!(
            "/client/v4/accounts/{}/workers/workers/{}/versions",
            self.account, self.name
        )
    }

    /// The command that sends all traffic to one version.
    fn deploy(&self, version: &str) -> String {
        format!(
            "wrangler versions deploy {version}@100 --name {}",
            self.name
        )
    }
}

/// The envelope every answer has.
#[derive(Deserialize)]
struct Envelope<T> {
    success: bool,
    #[serde(default)]
    errors: Vec<Problem>,
    result: Option<T>,
}

#[derive(Deserialize)]
struct Problem {
    code: u64,
    message: String,
}

#[derive(Deserialize)]
struct Deployments {
    deployments: Vec<Deployment>,
}

#[derive(Deserialize)]
struct Deployment {
    versions: Vec<Share>,
}

/// One deployed version, and the traffic it is given.
#[derive(Deserialize)]
struct Share {
    version_id: String,
    percentage: f64,
}

/// A version's place among a Worker's versions.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
struct Numbered {
    id: String,
    number: u64,
}

/// A version as the API describes it, which gives each binding twice.
#[derive(Deserialize)]
struct Described {
    #[serde(flatten)]
    numbered: Numbered,
    bindings: Option<Vec<Binding>>,
    env: Option<BTreeMap<String, Kind>>,
}

#[derive(Deserialize)]
struct Binding {
    name: String,
    #[serde(rename = "type")]
    kind: String,
}

#[derive(Deserialize)]
struct Kind {
    #[serde(rename = "type")]
    kind: String,
}

/// A version, and the type of each binding it holds, by name.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Version {
    numbered: Numbered,
    bindings: BTreeMap<String, String>,
}

impl Version {
    fn of(described: Described) -> std::result::Result<Self, String> {
        let Described {
            numbered,
            bindings,
            env,
        } = described;
        if !is_version(&numbered.id) {
            return Err(String::from("a version's id is not a UUID"));
        }
        if bindings.is_none() && env.is_none() {
            return Err(format!(
                "Cloudflare described version {} without its bindings, so safix cannot tell which \
                 names it holds",
                numbered.id
            ));
        }
        Ok(Self {
            bindings: bindings
                .into_iter()
                .flatten()
                .map(|binding| (binding.name, binding.kind))
                .chain(
                    env.into_iter()
                        .flatten()
                        .map(|(name, binding)| (name, binding.kind)),
                )
                .collect(),
            numbered,
        })
    }
}

/// What a Worker looks like: its deployed versions and its latest.
struct Look {
    /// The deployed versions, each with its share of the traffic.
    deployed: Vec<(Version, f64)>,
    latest: Version,
}

impl Look {
    /// Whether all traffic goes to the latest version.
    fn settled(&self) -> bool {
        matches!(
            self.deployed.as_slice(),
            [(version, share)]
                if *share >= 100.0 && version.numbered.id == self.latest.numbered.id
        )
    }

    /// Why a name cannot be staged: a version has it already.
    fn holding(&self, place: &Place) -> Option<Error> {
        let worker = place.worker();
        let held = |version: &Version| version.bindings.get(&place.name).cloned();
        let deployed = self
            .deployed
            .iter()
            .find_map(|(version, _)| Some((version, held(version)?)));
        let found = deployed
            .map(|(version, kind)| (version, kind, true))
            .or_else(|| Some((&self.latest, held(&self.latest)?, false)));
        let (version, kind, deployed) = found?;
        Some(if kind != SECRET {
            Error::WorkerBindingExists {
                address: address(place),
                kind,
                version: version.numbered.id.clone(),
            }
        } else if deployed {
            Error::SecretStoreNameExists {
                target: "the Worker's deployed version",
                address: address(place),
                remedy: format!(
                    "safix get <entry> | wrangler versions secret put {} --name {}",
                    place.name, place.worker
                ),
                raced: false,
            }
        } else {
            Error::WorkerSecretStaged {
                address: address(place),
                version: version.numbered.id.clone(),
                deploy: worker.deploy(&version.numbered.id),
            }
        })
    }
}

/// One secret this run put in a version of its own.
struct Link {
    address: String,
    version: Version,
}

/// What this run did in one Worker.
#[derive(Default)]
struct Chain {
    /// The deployed version the first link was built on.
    base: Option<Version>,
    links: Vec<Link>,
    /// Set by a stage that did not end as it should, after which this run
    /// stages nothing else in the Worker.
    stopped: bool,
    /// Whether the end of the run confirmed the links.
    confirmed: bool,
}

/// The two ways a staged version is not one safix vouches for.
enum Doubt {
    /// What is there is not what safix asked for.
    Conflict(String),
    /// What is there could not be established.
    Unknown(String),
}

impl Doubt {
    fn over(&self, address: &str, version: &str) -> Error {
        match self {
            Self::Conflict(reason) => Error::WorkerStageConflict {
                address: address.to_owned(),
                version: version.to_owned(),
                reason: reason.clone(),
            },
            Self::Unknown(reason) => Error::WorkerStageUnconfirmed {
                address: address.to_owned(),
                version: Some(version.to_owned()),
                reason: reason.clone(),
            },
        }
    }
}

/// Open the target: refuse a mode or a store half it cannot serve, check curl,
/// and look at every declared Worker.
///
/// # Errors
///
/// Those of [`super::create_only::open`].
pub(crate) fn open<'p>(
    declared: &StoreDeclared,
    progress: &'p dyn Progress,
) -> Result<Box<dyn StoreEndpoint + 'p>> {
    let mut addresses = BTreeMap::new();
    let mut places = BTreeMap::new();
    for mapping in &declared.mappings {
        if mapping.mode != "backup" {
            return Err(Error::StoreModeRefused {
                target: TARGET.word(),
                mapping: mapping.id.clone(),
                mode: TARGET.mode(&mapping.mode),
                reason: String::from(
                    "Cloudflare never returns a stored value, so safix can neither compare before \
                     replacing one nor pull one; declare backup, which stages a secret the Worker \
                     does not have",
                ),
            });
        }
        let place: Place = mapping.side(TARGET)?;
        if let Some(why) = refused(&place.account, &place.worker, &place.name) {
            return Err(Error::StoreDeclarationUnreadable {
                option: TARGET.option(),
                mapping: Some(mapping.id.clone()),
                cause: format!("the mapping {why}"),
            });
        }
        addresses.insert(mapping.id.clone(), address(&place));
        places.insert(address(&place), place);
    }
    let curl = Curl::open(
        TARGET,
        String::from("https://api.cloudflare.com"),
        "CLOUDFLARE_API_TOKEN",
    )?;
    let mut workers = Workers {
        curl,
        progress,
        places,
        looks: BTreeMap::new(),
        chains: BTreeMap::new(),
    };
    let declared: BTreeSet<Worker> = workers.places.values().map(Place::worker).collect();
    for worker in declared {
        let look = match workers.look(&worker) {
            Ok(look) => Ok(look),
            Err(Failure::Curl(output)) => Err(output),
            Err(failure) => return Err(failure.over(TARGET, &worker.address(), login)),
        };
        workers.looks.insert(worker, look);
    }
    Ok(Box::new(Store {
        kind: TARGET,
        backend: Box::new(workers),
        addresses,
    }))
}

struct Workers<'p> {
    curl: Curl,
    progress: &'p dyn Progress,
    /// Each declared address's place.
    places: BTreeMap<String, Place>,
    /// What each declared Worker looked like, or why it could not be read.
    looks: BTreeMap<Worker, std::result::Result<Look, String>>,
    chains: BTreeMap<Worker, Chain>,
}

impl Workers<'_> {
    /// Make one request, reading a status that refuses the token as that.
    fn request(&self, path: &str, lines: &[u8]) -> std::result::Result<Reply, Failure> {
        let reply = self.curl.request(path, lines)?;
        if matches!(reply.status.as_str(), "401" | "403") {
            return Err(Failure::refused(&reply));
        }
        Ok(reply)
    }

    /// Read one answer's result. An answer that is not a success is a
    /// [`Failure::Curl`] in Cloudflare's own words, which quote no value
    /// because nothing but a patch carries one.
    fn get<T: DeserializeOwned>(&self, path: &str) -> std::result::Result<T, Failure> {
        let reply = self.request(path, b"")?;
        let envelope: Envelope<T> = serde_json::from_slice(&reply.body).map_err(|_| {
            Failure::Curl(format!(
                "the answer, with status {}, is not in the shape Cloudflare documents",
                reply.status
            ))
        })?;
        match envelope.result {
            Some(result) if envelope.success && reply.status == "200" => Ok(result),
            _ => Err(Failure::Curl(format!(
                "reading the Worker was answered with status {}: {}",
                reply.status,
                envelope
                    .errors
                    .iter()
                    .map(|problem| format!("{} (code {})", problem.message, problem.code))
                    .collect::<Vec<_>>()
                    .join(", ")
            ))),
        }
    }

    fn version(&self, worker: &Worker, id: &str) -> std::result::Result<Version, Failure> {
        if id != "latest" && !is_version(id) {
            return Err(Failure::Curl(String::from("a version's id is not a UUID")));
        }
        let described = self.get(&format!("{}/{id}", worker.versions()))?;
        Version::of(described).map_err(Failure::Curl)
    }

    /// The versions the Worker's latest deployment sends traffic to.
    fn shares(&self, worker: &Worker) -> std::result::Result<Vec<Share>, Failure> {
        let listed: Deployments = self.get(&worker.deployments())?;
        Ok(listed
            .deployments
            .into_iter()
            .next()
            .map(|latest| latest.versions)
            .unwrap_or_default())
    }

    fn look(&self, worker: &Worker) -> std::result::Result<Look, Failure> {
        let shares = self.shares(worker)?;
        let latest = self.version(worker, "latest")?;
        let deployed = shares
            .into_iter()
            .map(|share| {
                let version = if share.version_id == latest.numbered.id {
                    latest.clone()
                } else {
                    self.version(worker, &share.version_id)?
                };
                Ok((version, share.percentage))
            })
            .collect::<std::result::Result<_, Failure>>()?;
        Ok(Look { deployed, latest })
    }

    fn place(&self, address: &str) -> Result<&Place> {
        self.places
            .get(address)
            .ok_or_else(|| failed(address, String::from("no declared mapping names it")))
    }

    fn looked(&self, place: &Place) -> Result<&Look> {
        match self.looks.get(&place.worker()) {
            Some(Ok(look)) => Ok(look),
            Some(Err(output)) => Err(failed(&address(place), output.clone())),
            None => Err(failed(
                &address(place),
                String::from("its Worker was not read"),
            )),
        }
    }

    /// The version the next secret is built on: this run's last one in the
    /// Worker, or the deployed one, read again now.
    fn base(&mut self, place: &Place) -> Result<Version> {
        let worker = place.worker();
        if let Some(last) = self
            .chains
            .get(&worker)
            .and_then(|chain| chain.links.last())
        {
            if last.version.bindings.contains_key(&place.name) {
                return Err(Error::WorkerSecretStaged {
                    address: address(place),
                    version: last.version.numbered.id.clone(),
                    deploy: worker.deploy(&last.version.numbered.id),
                });
            }
            return Ok(last.version.clone());
        }
        let look = self
            .look(&worker)
            .map_err(|failure| failure.over(TARGET, &address(place), login))?;
        if let Some(exists) = look.holding(place) {
            return Err(exists);
        }
        if !look.settled() {
            return Err(Error::WorkerVersionUndeployed {
                address: address(place),
                version: look.latest.numbered.id.clone(),
                deployed: look
                    .deployed
                    .iter()
                    .map(|(version, share)| format!("{} at {share}%", version.numbered.id))
                    .collect(),
                deploy: worker.deploy(&look.latest.numbered.id),
            });
        }
        let base = look.latest.clone();
        self.looks.insert(worker, Ok(look));
        Ok(base)
    }

    /// Send the patch and read which version it made.
    fn patch(&self, place: &Place, value: &Secret) -> Result<String> {
        let at = address(place);
        let unknown = |reason: String| Error::WorkerStageUnconfirmed {
            address: at.clone(),
            version: None,
            reason,
        };
        let lines = sending(
            "PATCH",
            &["Content-Type: application/merge-patch+json"],
            &[
                Piece::Text(&format!(
                    "{{\"env\":{{{}:{{\"type\":\"{SECRET}\",\"text\":",
                    serde_json::json!(place.name)
                )),
                Piece::Value(value),
                Piece::Text("}}}"),
            ],
        )?;
        let path = format!("{}/latest", place.worker().versions());
        let reply = match self.request(&path, &lines) {
            Ok(reply) => reply,
            Err(Failure::Curl(output)) => {
                return Err(unknown(format!(
                    "the request was sent and no answer came: {output}"
                )));
            }
            Err(failure) => return Err(failure.over(TARGET, &at, login)),
        };
        let answered = serde_json::from_slice::<Envelope<Made>>(&reply.body);
        match answered {
            Ok(Envelope {
                success: true,
                result: Some(made),
                ..
            }) if reply.status == "200" && is_version(&made.id) => Ok(made.id),
            Ok(Envelope {
                success: false,
                errors,
                ..
            }) if reply.status.starts_with('4') => Err(failed(
                &at,
                format!(
                    "the patch was answered with status {} and the error codes {:?}. The answer \
                     itself is not shown, because it can carry what was sent",
                    reply.status,
                    errors
                        .iter()
                        .map(|problem| problem.code)
                        .collect::<Vec<_>>()
                ),
            )),
            _ => Err(unknown(format!(
                "the answer, with status {}, does not name the version it made",
                reply.status
            ))),
        }
    }

    /// Stage one secret on `base`, and hold the version made to being that.
    fn stage(&self, place: &Place, value: &Secret, base: &Version) -> Result<Version> {
        let at = address(place);
        let id = self.patch(place, value)?;
        let mut waits = VERSION_WAITS.iter();
        let made = loop {
            match self.version(&place.worker(), &id) {
                Ok(made) => break made,
                Err(Failure::Curl(output)) => match waits.next() {
                    Some(wait) => std::thread::sleep(*wait),
                    None => return Err(Doubt::Unknown(output).over(&at, &id)),
                },
                Err(Failure::Token(output)) => return Err(Doubt::Unknown(output).over(&at, &id)),
                Err(Failure::Run(error)) => {
                    return Err(Doubt::Unknown(error.to_string()).over(&at, &id));
                }
            }
        };
        match strayed(base, &made, &id, &place.name) {
            Some(reason) => Err(Doubt::Conflict(reason).over(&at, &id)),
            None => Ok(made),
        }
    }

    /// One read of the Worker's list of versions, as far as it takes to find
    /// every version of a run.
    fn lineage(
        &self,
        worker: &Worker,
        expected: &[&Numbered],
    ) -> std::result::Result<Lineage, Failure> {
        let mut listed: Vec<Numbered> = Vec::new();
        for page in 1_u64.. {
            let found: Vec<Numbered> = self.get(&format!(
                "{}?per_page={PER_PAGE}&page={page}",
                worker.versions()
            ))?;
            let last = found.len() < PER_PAGE;
            listed.extend(found);
            let seen = lineage(&listed, expected);
            if last || !matches!(seen, Lineage::Behind) {
                return Ok(seen);
            }
        }
        Ok(Lineage::Behind)
    }

    /// What the end of a run says of the versions it staged in one Worker.
    fn confirm(&self, worker: &Worker, chain: &Chain) -> std::result::Result<(), Doubt> {
        let Some(base) = &chain.base else {
            return Ok(());
        };
        let expected: Vec<&Numbered> = std::iter::once(&base.numbered)
            .chain(chain.links.iter().map(|link| &link.version.numbered))
            .collect();
        caught_up(
            &LIST_WAITS,
            || self.lineage(worker, &expected),
            || {
                log(
                    self.progress,
                    &format!(
                        "safix: waiting for Cloudflare's list of the versions of {} to show the \
                         ones this run staged; it can take minutes",
                        worker.name
                    ),
                );
            },
        )?;
        let shares = self.shares(worker).map_err(|failure| {
            Doubt::Unknown(format!(
                "safix could not read again what is deployed: {}",
                said(failure)
            ))
        })?;
        match shares.as_slice() {
            [only] if only.percentage >= 100.0 && only.version_id == base.numbered.id => Ok(()),
            _ => Err(Doubt::Conflict(format!(
                "version {}, which it was built on, is no longer the only one deployed: another \
                 deployment was made during this run",
                base.numbered.id
            ))),
        }
    }
}

/// The version a patch made.
#[derive(Deserialize)]
struct Made {
    id: String,
}

impl Backend for Workers<'_> {
    fn location(&self) -> String {
        self.curl.base().to_owned()
    }

    fn read(&self, address: &str) -> Result<Option<Held>> {
        let place = self.place(address)?;
        Ok(self
            .looked(place)?
            .holding(place)
            .map(|_| Held { value: None }))
    }

    fn write(&mut self, address: &str, value: &Secret) -> Result<()> {
        let place = self.place(address)?.clone();
        if let Some(exists) = self.looked(&place)?.holding(&place) {
            return Err(exists);
        }
        if value.is_empty() {
            return Err(Error::EmptyValue);
        }
        if !value.is_utf8() {
            return Err(Error::SecretStoreValueNotText {
                target: TARGET.word(),
                address: address.to_owned(),
            });
        }
        let worker = place.worker();
        if self.chains.get(&worker).is_some_and(|chain| chain.stopped) {
            return Err(failed(
                address,
                String::from(
                    "nothing was sent for this mapping: an earlier one of this run did not end \
                     with a version safix vouches for, and safix builds nothing on top of it",
                ),
            ));
        }
        let base = self.base(&place)?;
        let staged = self.stage(&place, value, &base);
        let chain = self.chains.entry(worker).or_default();
        match staged {
            Ok(version) => {
                chain.base.get_or_insert(base);
                chain.links.push(Link {
                    address: address.to_owned(),
                    version,
                });
                Ok(())
            }
            Err(refusal) => {
                chain.stopped = true;
                Err(refusal)
            }
        }
    }

    fn unconfirmed(&mut self) -> Vec<(String, Error)> {
        let mut chains = std::mem::take(&mut self.chains);
        let mut doubted = Vec::new();
        for (worker, chain) in &mut chains {
            match self.confirm(worker, chain) {
                Ok(()) => chain.confirmed = true,
                Err(doubt) => doubted.extend(chain.links.iter().map(|link| {
                    (
                        link.address.clone(),
                        doubt.over(&link.address, &link.version.numbered.id),
                    )
                })),
            }
        }
        self.chains = chains;
        doubted
    }

    fn staged(&self, address: &str) -> Option<Staged> {
        let worker = self.places.get(address)?.worker();
        let chain = self.chains.get(&worker).filter(|chain| chain.confirmed)?;
        let link = chain.links.iter().find(|link| link.address == address)?;
        let last = chain.links.last()?;
        Some(Staged {
            version: link.version.numbered.id.clone(),
            number: link.version.numbered.number,
            deploy: worker.deploy(&last.version.numbered.id),
        })
    }

    /// This target remembers no agreement.
    fn companion(&self, address: &str) -> String {
        address.to_owned()
    }

    fn is_companion(&self, _listed: &str) -> bool {
        false
    }

    fn list(&self) -> Result<Vec<String>> {
        let mut listed = BTreeSet::new();
        for (worker, look) in &self.looks {
            let Ok(look) = look else { continue };
            for version in look
                .deployed
                .iter()
                .map(|(version, _)| version)
                .chain([&look.latest])
            {
                listed.extend(
                    version
                        .bindings
                        .iter()
                        .filter(|(_, kind)| *kind == SECRET)
                        .map(|(name, _)| format!("{}/{name}", worker.address())),
                );
            }
        }
        Ok(listed.into_iter().collect())
    }

    fn claimed(&self, address: &str) -> Vec<String> {
        vec![address.to_owned()]
    }

    fn withheld(&self, address: &str) -> Option<Error> {
        let place = self.places.get(address)?;
        self.looked(place).ok()?.holding(place)
    }
}

/// What a list of versions says about a run's.
#[derive(Debug, PartialEq, Eq)]
enum Lineage {
    /// Every one of them, directly after one another.
    Shown,
    /// Not all of them yet.
    Behind,
    /// Another version where one of them should be.
    Broken(String),
}

/// Read `expected`, whose numbers follow one another, against a list.
fn lineage(listed: &[Numbered], expected: &[&Numbered]) -> Lineage {
    let mut behind = false;
    for version in expected {
        match listed.iter().find(|other| other.number == version.number) {
            Some(other) if other.id == version.id => {}
            Some(other) => {
                return Lineage::Broken(format!(
                    "the Worker's list of versions has {} as number {}, where safix expected {}",
                    other.id, other.number, version.id
                ));
            }
            None => behind = true,
        }
    }
    if behind {
        Lineage::Behind
    } else {
        Lineage::Shown
    }
}

/// Read a list until it shows a run's versions, for as long as `waits` last.
fn caught_up(
    waits: &[Duration],
    mut read: impl FnMut() -> std::result::Result<Lineage, Failure>,
    mut waiting: impl FnMut(),
) -> std::result::Result<(), Doubt> {
    let mut waits = waits.iter();
    let mut failures = 0_usize;
    let mut behind = false;
    loop {
        let why = match read() {
            Ok(Lineage::Shown) => return Ok(()),
            Ok(Lineage::Broken(reason)) => return Err(Doubt::Conflict(reason)),
            Ok(Lineage::Behind) => {
                if !behind {
                    waiting();
                }
                behind = true;
                String::from("the Worker's list of versions still does not show it")
            }
            Err(failure) => {
                failures = failures.saturating_add(1);
                let why = format!(
                    "the Worker's list of versions could not be read: {}",
                    said(failure)
                );
                if failures > FAILED_READS {
                    return Err(Doubt::Unknown(why));
                }
                why
            }
        };
        match waits.next() {
            Some(wait) => std::thread::sleep(*wait),
            None => return Err(Doubt::Unknown(why)),
        }
    }
}

/// What the version a patch made has that it should not, or lacks.
fn strayed(base: &Version, made: &Version, id: &str, name: &str) -> Option<String> {
    let Numbered { id: from, number } = &base.numbered;
    if made.numbered.id != id || Some(made.numbered.number) != number.checked_add(1) {
        return Some(format!(
            "it is number {}, and version {from}, which it should have been built on, is number \
             {number}: another version came in between, and safix cannot say what this one holds",
            made.numbered.number
        ));
    }
    let mut expected = base.bindings.clone();
    expected.insert(name.to_owned(), SECRET.to_owned());
    if made.bindings.get(name).map(String::as_str) != Some(SECRET) {
        return Some(format!("it does not hold {name} as a secret"));
    }
    (made.bindings != expected)
        .then(|| format!("its other bindings are not the ones of version {from}"))
}

fn said(failure: Failure) -> String {
    match failure {
        Failure::Token(output) | Failure::Curl(output) => output,
        Failure::Run(error) => error.to_string(),
    }
}

fn login() -> String {
    String::from("export CLOUDFLARE_API_TOKEN=<a token with the Workers Scripts Edit permission>")
}

fn failed(address: &str, output: String) -> Error {
    curl::failed(TARGET, address, output)
}

fn address(place: &Place) -> String {
    format!("{}/{}/{}", place.account, place.worker, place.name)
}

/// Whether an id is a UUID, which is what Cloudflare names a version by and
/// what may stand in a path or a command safix prints.
fn is_version(id: &str) -> bool {
    id.split('-').map(str::len).eq([8, 4, 4, 4, 12])
        && id
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit() || byte == b'-')
}

/// Why Cloudflare would not take a mapping's store half, completing "which
/// ...", or nothing where it would.
pub(crate) fn refused(account: &str, worker: &str, name: &str) -> Option<&'static str> {
    let word = |text: &str, others: &[u8]| {
        !text.is_empty()
            && text
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || others.contains(&byte))
    };
    let lower = |text: &str| !text.bytes().any(|byte| byte.is_ascii_uppercase());
    if account.len() != 32
        || !lower(account)
        || !account.bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        Some("names an account that is not an id of 32 lowercase hexadecimal digits")
    } else if !word(worker, b"_-") || !lower(worker) || worker.starts_with('-') {
        Some(
            "names a Worker that is not lowercase letters, digits, '_' and '-', or begins with '-'",
        )
    } else if !word(name, b"_") || name.starts_with(|first: char| first.is_ascii_digit()) {
        Some("names a secret that is not letters, digits and underscores, or begins with a digit")
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const IDS: [&str; 4] = [
        "00000000-0000-4000-8000-000000000001",
        "00000000-0000-4000-8000-000000000002",
        "00000000-0000-4000-8000-000000000003",
        "00000000-0000-4000-8000-000000000004",
    ];

    fn numbered(id: usize, number: u64) -> Numbered {
        Numbered {
            id: (*IDS.get(id).unwrap()).to_owned(),
            number,
        }
    }

    fn version(id: usize, number: u64, bindings: &[(&str, &str)]) -> Version {
        Version {
            numbered: numbered(id, number),
            bindings: bindings
                .iter()
                .map(|(name, kind)| ((*name).to_owned(), (*kind).to_owned()))
                .collect(),
        }
    }

    #[test]
    fn a_version_is_the_one_asked_for_only_directly_after_its_base_and_with_its_bindings() {
        let base = version(0, 7, &[("KV", "kv_namespace"), ("OLD", SECRET)]);
        let whole = [("KV", "kv_namespace"), ("OLD", SECRET), ("DB", SECRET)];
        let said = |made: &Version| strayed(&base, made, IDS[1], "DB");

        assert_eq!(said(&version(1, 8, &whole)), None);
        assert!(said(&version(1, 9, &whole)).unwrap().contains("in between"));
        assert!(said(&version(1, 7, &whole)).is_some());
        assert!(said(&version(2, 8, &whole)).is_some());
        assert!(
            said(&version(1, 8, &[("DB", "plain_text")]))
                .unwrap()
                .contains("as a secret")
        );
        // A patch that replaced the bindings rather than merging into them.
        assert!(
            said(&version(1, 8, &[("DB", SECRET)]))
                .unwrap()
                .contains("other bindings")
        );
    }

    #[test]
    fn a_list_shows_a_run_only_with_every_version_under_its_own_number() {
        let run = [numbered(0, 7), numbered(1, 8), numbered(2, 9)];
        let expected: Vec<&Numbered> = run.iter().collect();
        let descending: Vec<Numbered> = run.iter().rev().cloned().collect();
        assert_eq!(lineage(&descending, &expected), Lineage::Shown);
        assert_eq!(lineage(&run, &expected), Lineage::Shown);
        assert_eq!(lineage(&run[..2], &expected), Lineage::Behind);
        assert_eq!(lineage(&[], &expected), Lineage::Behind);
        let other = [numbered(0, 7), numbered(3, 8), numbered(2, 9)];
        assert!(matches!(lineage(&other, &expected), Lineage::Broken(_)));
    }

    #[test]
    fn a_list_that_never_catches_up_is_unknown_and_one_that_does_is_waited_for() {
        let waits = [Duration::ZERO; 3];
        let mut reads = 0;
        let mut told = 0;
        let never = caught_up(
            &waits,
            || {
                reads += 1;
                Ok(Lineage::Behind)
            },
            || told += 1,
        );
        assert!(matches!(never, Err(Doubt::Unknown(_))));
        assert_eq!((reads, told), (4, 1));

        let mut answers = vec![Lineage::Shown, Lineage::Behind, Lineage::Behind];
        assert!(caught_up(&waits, || Ok(answers.pop().unwrap()), || ()).is_ok());

        let mut reads = 0;
        let unread = caught_up(
            &waits,
            || {
                reads += 1;
                Err(Failure::Curl(String::from("status 500")))
            },
            || (),
        );
        assert!(matches!(unread, Err(Doubt::Unknown(reason)) if reason.contains("status 500")));
        assert_eq!(reads, FAILED_READS + 1);

        let broken = caught_up(&waits, || Ok(Lineage::Broken(String::from("other"))), || ());
        assert!(matches!(broken, Err(Doubt::Conflict(_))));
    }

    #[test]
    fn a_version_described_without_its_bindings_is_not_one_without_any() {
        let read = |body: &str| Version::of(serde_json::from_str(body).unwrap());
        let id = IDS[0];
        assert!(read(&format!(r#"{{"id":"{id}","number":1}}"#)).is_err());
        assert!(read(r#"{"id":"../../x","number":1,"bindings":[]}"#).is_err());
        let none = read(&format!(r#"{{"id":"{id}","number":1,"bindings":[]}}"#)).unwrap();
        assert!(none.bindings.is_empty());
        let either = read(&format!(
            r#"{{"id":"{id}","number":1,"bindings":[{{"name":"A","type":"d1"}}],"env":{{"B":{{"type":"plain_text"}}}}}}"#
        ))
        .unwrap();
        assert_eq!(either.bindings.len(), 2);
    }

    #[test]
    fn a_store_half_that_could_leave_its_place_is_refused() {
        let account = "985e105f4ecef8ad9ca31a8372d0c353";
        assert_eq!(refused(account, "web-production", "DB_URL"), None);
        for (account, worker, name) in [
            ("..", "web", "DB"),
            ("985E105F4ECEF8AD9CA31A8372D0C353", "web", "DB"),
            (account, "Web", "DB"),
            (account, "-web", "DB"),
            (account, "web/../x", "DB"),
            (account, "web", "DB-URL"),
            (account, "web", "1DB"),
            (account, "web", ""),
        ] {
            assert!(refused(account, worker, name).is_some(), "{worker} {name}");
        }
    }
}
