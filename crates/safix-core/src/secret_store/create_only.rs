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
//! # What travels where
//!
//! `curl --disable --config -` is every request's argument vector: the URL, the
//! headers and the body are in the configuration curl reads from standard
//! input, the value as a JSON string inside `data-raw`, which curl sends as
//! given. `--disable` keeps a `curlrc` from adding an option such as
//! `insecure` or `trace`. The token is curl's to read: `variable = "%NAME"`
//! imports it from the environment curl inherits, and `expand-header` places
//! it, so safix never looks at it. Both options arrived in curl 8.3.0
//! (<https://curl.se/docs/manpage.html#--variable>), and an older curl is
//! refused. The quoting is `src/tool_parsecfg.c`'s `unslashquote` at 8.22.0,
//! and the tests below hold it to a real curl.
//!
//! An answer to a create can carry the value, so a refused one is reported by
//! its status and never quoted.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::time::{Duration, Instant};

use zeroize::Zeroizing;

use super::{Backend, Held, Store, process};
use crate::error::{Error, Result};
use crate::secret::Secret;
use crate::target_report::{StoreDeclared, StoreEndpoint, StoreMapping, StoreTarget};

/// The environment variable naming the `curl` to run.
pub const CURL_OVERRIDE: &str = "SAFIX_CURL";

/// The first curl with `--variable` and `--expand-<option>`.
const NEEDED: (u32, u32) = (8, 3);

/// The one argument vector a request is made with.
const REQUEST: [&str; 3] = ["--disable", "--config", "-"];

/// One answer: the status and the body, which may hold a value.
pub(super) struct Reply {
    pub(super) status: String,
    pub(super) body: Zeroizing<Vec<u8>>,
}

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

    /// Read a mapping's store half, or say what is wrong with it.
    fn place(&mut self, mapping: &StoreMapping) -> Result<std::result::Result<Place, String>>;

    /// The command that gives the operator a token for `holder`.
    fn login(holder: &str) -> String;

    /// The command that replaces the value at a place, overwriting it.
    fn replacing(place: &Place) -> String;

    /// Whether a status says the token was not accepted.
    fn unauthorized(status: &str) -> bool;

    /// The path of one page of a holder's names, counting from one.
    fn listing(holder: &str, page: u64) -> String;

    /// The names in one page's answer.
    fn listed(reply: &Reply, page: u64) -> std::result::Result<Page, String>;

    /// The create for a place.
    fn creation(&self, place: &Place) -> Creation;

    /// What an answer to that create says.
    fn created(place: &Place, value: &Secret, reply: &Reply) -> Created;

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
    let mut store = CreateOnly::at(service, super::program(CURL_OVERRIDE, "curl"));
    store.check_version()?;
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

/// Why a request got no answer a service can read.
enum Failure {
    /// No token, or one that was not accepted, in the words that said so.
    Token(String),
    /// Curl's own refusal.
    Curl(String),
    /// The program could not be run or written to.
    Run(Error),
}

struct CreateOnly<S> {
    service: S,
    program: PathBuf,
    base: &'static str,
    token: &'static str,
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
    fn at(service: S, program: PathBuf) -> Self {
        Self {
            service,
            program,
            base: S::API,
            token: S::TOKEN,
            places: BTreeMap::new(),
            listed: BTreeMap::new(),
            sent: BTreeMap::new(),
            stopped: false,
        }
    }

    fn run(&self, arguments: &[&str], body: Option<&[u8]>) -> Result<process::Answer> {
        let arguments: Vec<String> = arguments.iter().map(|word| (*word).to_owned()).collect();
        process::run(
            S::TARGET.word(),
            CURL_OVERRIDE,
            &self.program,
            &arguments,
            &[],
            body,
        )
    }

    fn check_version(&self) -> Result<()> {
        let answer = self.run(&["--disable", "--version"], None)?;
        let said = String::from_utf8_lossy(&answer.stdout);
        let found = said.lines().next().unwrap_or_default();
        if version(found).is_some_and(|version| version >= NEEDED) {
            return Ok(());
        }
        Err(Error::SecretStoreClientTooOld {
            target: S::TARGET.word(),
            program: self.program.display().to_string(),
            variable: CURL_OVERRIDE,
            found: found.to_owned(),
            needed: "8.3.0",
            reason: "it is the first that reads the token from the environment by itself \
                     (--variable), so that the token is in no argument vector and safix never \
                     reads it",
        })
    }

    /// Make one request, with the lines every request has and `lines` added.
    fn request(&self, path: &str, lines: &[u8]) -> std::result::Result<Reply, Failure> {
        let mut config = Zeroizing::new(Vec::with_capacity(lines.len().saturating_add(1024)));
        config.extend_from_slice(
            format!(
                "silent\n\
                 show-error\n\
                 max-time = 60\n\
                 variable = \"%{token}\"\n\
                 expand-header = \"Authorization: Bearer {{{{{token}:trim}}}}\"\n\
                 url = \"{base}{path}\"\n\
                 write-out = \"\\n%{{http_code}}\"\n",
                token = self.token,
                base = self.base,
            )
            .as_bytes(),
        );
        config.extend_from_slice(lines);
        let answer = self.run(&REQUEST, Some(&config)).map_err(Failure::Run)?;
        if !answer.success {
            return Err(if answer.stderr.contains("import fail, not set") {
                Failure::Token(answer.stderr)
            } else {
                Failure::Curl(answer.stderr)
            });
        }
        let end = answer
            .stdout
            .iter()
            .rposition(|byte| *byte == b'\n')
            .unwrap_or_default();
        let (body, status) = answer.stdout.split_at(end);
        let status = String::from_utf8_lossy(status).trim().to_owned();
        if S::unauthorized(&status) {
            return Err(Failure::Token(format!(
                "the service answered with status {status}"
            )));
        }
        Ok(Reply {
            status,
            body: Zeroizing::new(body.to_vec()),
        })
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

    /// How many names the listing holds that are this place's.
    fn held(&self, place: &Place) -> Result<usize> {
        match self.listed.get(&place.holder) {
            Some(Ok(names)) => Ok(names.iter().filter(|name| **name == place.name).count()),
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
        let mut body = Zeroizing::new(Vec::with_capacity(
            // JSON spells one byte as at most six, so nothing is reallocated
            // and no copy of the value is left behind.
            value
                .len()
                .saturating_mul(6)
                .saturating_add(creation.before.len())
                .saturating_add(creation.after.len())
                .saturating_add(2),
        ));
        body.extend_from_slice(creation.before.as_bytes());
        value
            .write_json_to(&mut *body)
            .map_err(|cause| Error::SecretRead { cause })?;
        body.extend_from_slice(creation.after.as_bytes());

        let mut lines = Zeroizing::new(Vec::with_capacity(
            body.len().saturating_mul(2).saturating_add(256),
        ));
        lines.extend_from_slice(
            b"request = \"POST\"\nheader = \"Content-Type: application/json\"\ndata-raw = \"",
        );
        // JSON leaves no control character bare, so a quote and a backslash
        // are all that curl's quoting has to protect.
        for byte in body.iter() {
            if matches!(byte, b'"' | b'\\') {
                lines.push(b'\\');
            }
            lines.push(*byte);
        }
        lines.extend_from_slice(b"\"\n");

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
        self.base.to_owned()
    }

    fn read(&self, address: &str) -> Result<Option<Held>> {
        match self.held(self.place(address)?)? {
            0 => Ok(None),
            1 => Ok(Some(Held { value: None })),
            matched => Err(Error::SecretStoreAddressAmbiguous {
                target: S::TARGET.word(),
                address: address.to_owned(),
                matched,
            }),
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
        self.sent.insert(place.holder, Instant::now());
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
        vec![address.to_owned()]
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

/// The client's refusal, or the service's, over one address.
fn failed<S: Service>(address: &str, output: String) -> Error {
    Error::SecretStoreCommandFailed {
        target: S::TARGET.word(),
        address: address.to_owned(),
        arguments: REQUEST.join(" "),
        output,
    }
}

fn refusal<S: Service>(address: &str, holder: &str, failure: Failure) -> Error {
    match failure {
        Failure::Token(output) => Error::SecretStoreSignedOut {
            target: S::TARGET.word(),
            remedy: S::login(holder),
            output,
        },
        Failure::Curl(output) => failed::<S>(address, output),
        Failure::Run(error) => error,
    }
}

/// The major and minor number in `curl --version`'s first line.
fn version(line: &str) -> Option<(u32, u32)> {
    let mut numbers = line.strip_prefix("curl ")?.split('.');
    Some((numbers.next()?.parse().ok()?, numbers.next()?.parse().ok()?))
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::secret_store::cloudflare::Cloudflare;
    use crate::secret_store::fly::Fly;
    use std::io::{BufRead as _, BufReader, Read as _, Write as _};

    pub(in crate::secret_store) fn value(text: &str) -> Secret {
        Secret::read_from(&mut text.as_bytes()).unwrap()
    }

    pub(in crate::secret_store) fn reply(status: &str, body: &str) -> Reply {
        Reply {
            status: status.to_owned(),
            body: Zeroizing::new(body.as_bytes().to_vec()),
        }
    }

    #[test]
    fn the_version_is_read_from_curls_first_line_and_compared_by_number() {
        assert!(version("curl 8.22.0 (x86_64-pc-linux-gnu) libcurl/8.22.0") >= Some(NEEDED));
        assert!(version("curl 10.0.0 (x86_64)") >= Some(NEEDED));
        assert!(version("curl 8.2.1 (x86_64)") < Some(NEEDED));
        assert_eq!(version("something else"), None);
    }

    /// A request's first line, its `Authorization` header and its body.
    type Served = (String, String, Vec<u8>);

    /// One answered request on loopback: its request line, its `Authorization`
    /// header and its body.
    fn answered(
        status: &'static str,
        answer: &'static str,
    ) -> (&'static str, std::thread::JoinHandle<Served>) {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        let served = std::thread::spawn(move || {
            let (stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream);
            let mut request = String::new();
            reader.read_line(&mut request).unwrap();
            let (mut authorization, mut length) = (String::new(), 0);
            loop {
                let mut line = String::new();
                reader.read_line(&mut line).unwrap();
                let line = line.trim_end();
                if line.is_empty() {
                    break;
                }
                let (name, held) = line.split_once(": ").unwrap();
                match name.to_ascii_lowercase().as_str() {
                    "authorization" => held.clone_into(&mut authorization),
                    "content-length" => length = held.parse().unwrap(),
                    _ => {}
                }
            }
            let mut body = vec![0; length];
            reader.read_exact(&mut body).unwrap();
            write!(
                reader.get_mut(),
                "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{answer}",
                answer.len()
            )
            .unwrap();
            (request.trim_end().to_owned(), authorization, body)
        });
        (Box::leak(base.into_boxed_str()), served)
    }

    /// Whether the real curl is here and new enough, and this process holds no
    /// variable of the operator's for it to inherit; a run that requires curl
    /// fails without it. Asked before a test opens a socket.
    ///
    /// A test cannot clean its own environment, so outside a clean one this runs
    /// `test` again with `PATH` alone and holds that run to having passed.
    fn ready(test: &str) -> bool {
        let present = std::process::Command::new("curl")
            .args(["--disable", "--version"])
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap())
            .output()
            .is_ok_and(|ran| {
                let said = String::from_utf8_lossy(&ran.stdout).into_owned();
                version(said.lines().next().unwrap_or_default()) >= Some(NEEDED)
            });
        assert!(
            present || std::env::var_os("SAFIX_TEST_REQUIRE_CURL").is_none(),
            "this run requires curl 8.3.0 or later on the path"
        );
        if !present {
            eprintln!("create_only: no curl 8.3.0 or later; nothing was asserted");
            return false;
        }
        if std::env::var_os("SAFIX_TEST_CLEAN").is_some() {
            return true;
        }
        let name = format!("{}::{test}", module_path!().split_once("::").unwrap().1);
        let ran = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", &name])
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap())
            .env("SAFIX_TEST_CLEAN", "1")
            .output()
            .unwrap();
        let said = String::from_utf8_lossy(&ran.stdout);
        assert!(
            ran.status.success() && said.contains("1 passed"),
            "{said}{}",
            String::from_utf8_lossy(&ran.stderr)
        );
        false
    }

    /// The real curl over a server of this test's own.
    ///
    /// `PATH` stands in for the token variable: it is set in every process, and
    /// what is asserted is that curl, not safix, read it.
    fn real<S: Service>(service: S, base: &'static str) -> CreateOnly<S> {
        CreateOnly {
            base,
            token: "PATH",
            ..CreateOnly::at(service, PathBuf::from("curl"))
        }
    }

    fn web_db() -> Place {
        Place {
            holder: String::from("web"),
            name: String::from("DB"),
        }
    }

    #[test]
    fn a_real_curl_carries_the_value_and_its_own_token_exactly() {
        if !ready("a_real_curl_carries_the_value_and_its_own_token_exactly") {
            return;
        }
        let (base, served) = answered("201 Created", r#"{"name":"DB","version":3}"#);
        let fly = real(Fly, base);
        let awkward = "q\"b\\ {{PATH}} \\{{PATH}} %{http_code} @x #\t\r\n\u{1} \u{e9}\n";

        fly.create(&web_db(), &value(awkward)).unwrap();

        let (request, authorization, body) = served.join().unwrap();
        assert_eq!(request, "POST /v1/apps/web/secrets/DB/create HTTP/1.1");
        assert_eq!(
            authorization,
            format!("Bearer {}", std::env::var("PATH").unwrap().trim())
        );
        let sent: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(sent, serde_json::json!({ "value": awkward }));
    }

    #[test]
    fn a_real_curl_carries_a_list_body_and_its_answer() {
        if !ready("a_real_curl_carries_a_list_body_and_its_answer") {
            return;
        }
        let (base, served) = answered(
            "400 Bad Request",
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

        let (request, _, body) = served.join().unwrap();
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
