//! `safix sync kubernetes` through the real `kubectl`, against an HTTP double of
//! the API server this file runs on a loopback port.
//!
//! The double answers the five requests `kubectl` makes for a Secret: discovery,
//! a read, a create, a merge patch and `/version`. It proves what `kubectl` does
//! with the invocations safix makes: that it takes a manifest and a patch from
//! standard input, sends the merge patch as one, and prints nothing for a Secret
//! that is not there, and that a patch against an older `resourceVersion` or a
//! create of a Secret that exists ends in the words safix reads. The double
//! compares the version as the API's reference says a server does. What a real
//! server decides by itself, such as admission, encryption
//! at rest and immutability, it does not prove.
//!
//! Absent rather than trivially green where kubectl is not installed:
//! `checks.safix-kubernetes-cli` supplies it.

// A test's failure is the point; see the note at the head of `harness/mod.rs`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod harness;

use std::collections::BTreeMap;
use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::net::{TcpListener, TcpStream};
use std::process::Stdio;
use std::sync::{Arc, Mutex};

use harness::{ALICE_FILE, Fixture};
use serde_json::{Value, json};

/// Each Secret's path, and every write as its method, content type and body.
#[derive(Default)]
struct Cluster {
    secrets: BTreeMap<String, Value>,
    writes: Vec<(String, String, Value)>,
    /// The version the last write made.
    version: u64,
    /// Data another writer lays over the first Secret once it was next read.
    meanwhile: Option<Value>,
    /// Whether another writer creates the Secret a read did not find.
    created_meanwhile: bool,
}

impl Cluster {
    fn next_version(&mut self) -> Value {
        self.version = self.version.saturating_add(1);
        json!(self.version.to_string())
    }
}

fn refusal(code: u16, reason: &str, message: &str) -> (u16, Value) {
    (
        code,
        json!({
            "kind": "Status", "apiVersion": "v1", "status": "Failure",
            "reason": reason, "message": message, "code": code,
        }),
    )
}

fn serve(cluster: &Arc<Mutex<Cluster>>) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let cluster = Arc::clone(cluster);
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let cluster = Arc::clone(&cluster);
            std::thread::spawn(move || answer(stream, &cluster));
        }
    });
    port
}

fn answer(stream: TcpStream, cluster: &Mutex<Cluster>) -> std::io::Result<()> {
    let mut reader = BufReader::new(stream);
    let mut request = String::new();
    reader.read_line(&mut request)?;
    let mut length = 0;
    let mut content = String::new();
    loop {
        let mut header = String::new();
        reader.read_line(&mut header)?;
        let Some((name, value)) = header.trim().split_once(": ") else {
            break;
        };
        match name.to_ascii_lowercase().as_str() {
            "content-length" => length = value.parse().unwrap_or(0),
            "content-type" => value.clone_into(&mut content),
            _ => {}
        }
    }
    let mut body = vec![0; length];
    reader.read_exact(&mut body)?;
    let mut words = request.split(' ');
    let method = words.next().unwrap_or_default().to_owned();
    let target = words.next().unwrap_or_default();
    let path = target.split('?').next().unwrap_or_default().to_owned();
    let (status, said) = respond(
        &mut cluster.lock().unwrap(),
        &method,
        &path,
        &content,
        &serde_json::from_slice(&body).unwrap_or(Value::Null),
    );
    let said = said.to_string();
    write!(
        reader.get_mut(),
        "HTTP/1.1 {status} double\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{said}",
        said.len()
    )
}

fn respond(
    cluster: &mut Cluster,
    method: &str,
    path: &str,
    content: &str,
    body: &Value,
) -> (u16, Value) {
    const SECRETS: &str = "/api/v1/namespaces/app/secrets";
    match (method, path) {
        ("GET", "/version") => return (200, json!({ "gitVersion": "v1.37.2" })),
        ("GET", "/api") => {
            return (200, json!({ "kind": "APIVersions", "versions": ["v1"] }));
        }
        ("GET", "/apis") => {
            return (
                200,
                json!({ "kind": "APIGroupList", "apiVersion": "v1", "groups": [] }),
            );
        }
        ("GET", "/api/v1") => {
            return (
                200,
                json!({ "kind": "APIResourceList", "groupVersion": "v1", "resources": [{
                    "name": "secrets", "singularName": "secret", "namespaced": true,
                    "kind": "Secret", "verbs": ["create", "get", "patch"],
                }] }),
            );
        }
        ("GET", "/api/v1/namespaces/app") => {
            return (
                200,
                json!({ "kind": "Namespace", "apiVersion": "v1", "metadata": { "name": "app" } }),
            );
        }
        ("GET", _) => {}
        _ => cluster
            .writes
            .push((method.to_owned(), content.to_owned(), body.clone())),
    }
    let absent = refusal(404, "NotFound", "not found");
    match method {
        "GET" => {
            let found = cluster
                .secrets
                .get(path)
                .map_or(absent, |held| (200, held.clone()));
            let theirs = cluster.meanwhile.take();
            let version = cluster.next_version();
            if let (Some(theirs), Some(held)) = (theirs, cluster.secrets.get_mut(path)) {
                held["data"] = theirs;
                held["metadata"]["resourceVersion"] = version;
            } else if found.0 == 404 && std::mem::take(&mut cluster.created_meanwhile) {
                cluster.secrets.insert(
                    path.to_owned(),
                    json!({
                        "kind": "Secret", "apiVersion": "v1", "type": "Opaque",
                        "metadata": { "name": "web", "namespace": "app", "resourceVersion": version },
                        "data": { "token": "dGhlaXJz" },
                    }),
                );
            }
            found
        }
        "POST" if path == SECRETS => {
            let name = body["metadata"]["name"].as_str().unwrap_or_default();
            let at = format!("{SECRETS}/{name}");
            if cluster.secrets.contains_key(&at) {
                let message = format!("secrets \"{name}\" already exists");
                return refusal(409, "AlreadyExists", &message);
            }
            let mut made = body.clone();
            made["metadata"]["resourceVersion"] = cluster.next_version();
            cluster.secrets.insert(at, made.clone());
            (201, made)
        }
        "PATCH" => {
            let version = cluster.next_version();
            let Some(held) = cluster.secrets.get_mut(path) else {
                return absent;
            };
            if body["metadata"]["resourceVersion"] != held["metadata"]["resourceVersion"] {
                return refusal(
                    409,
                    "Conflict",
                    "Operation cannot be fulfilled on secrets \"web\": the object has been modified; please apply your changes to the latest version and try again",
                );
            }
            held["metadata"]["resourceVersion"] = version;
            for (key, value) in body["data"].as_object().into_iter().flatten() {
                held["data"][key] = value.clone();
            }
            (200, held.clone())
        }
        _ => (405, json!({ "kind": "Status", "code": 405 })),
    }
}

/// A fixture with a two-way mapping to the Secret `web` of the cluster at
/// `port`, and the path of a client configuration naming it.
fn mapped(port: u16) -> (Fixture, String) {
    let mut fixture = Fixture::new();
    let config = fixture.scratch_dir("kube").join("config");
    std::fs::write(
        &config,
        json!({
            "apiVersion": "v1", "kind": "Config",
            "clusters": [{ "name": "c", "cluster": { "server": format!("http://127.0.0.1:{port}") } }],
            "users": [{ "name": "u", "user": {} }],
            "contexts": [{ "name": "fixture", "context": { "cluster": "c", "user": "u" } }],
        })
        .to_string(),
    )
    .unwrap();
    fixture.seed_output("token", ALICE_FILE);
    fixture.seed_store_mapping(
        "kubernetes",
        "web",
        "two-way",
        ("alice", "token"),
        &json!({ "namespace": "app", "secret": "web", "key": "token" }),
        &json!({}),
    );
    fixture.store_settings_are("kubernetes", json!({ "context": "fixture" }));
    (fixture, config.to_string_lossy().into_owned())
}

#[test]
fn kubectl_carries_a_value_both_ways_on_its_standard_streams() {
    let present = harness::confined("kubectl")
        .args(["version", "--client"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .status()
        .is_ok();
    if !present {
        println!("kubectl is not installed; this test asserts nothing about it on this machine");
        return;
    }
    let cluster = Arc::new(Mutex::new(Cluster::default()));
    let port = serve(&cluster);

    let (fixture, config) = mapped(port);
    let env = [
        ("SAFIX_KUBECTL", "kubectl"),
        ("KUBECONFIG", config.as_str()),
    ];
    let secrets = "/api/v1/namespaces/app/secrets";
    let web = format!("{secrets}/web");

    fixture
        .run_with(&["set", "alice", "token"], "first\nvalue\n")
        .expect_success("seeding the safix side");
    fixture
        .run_sync(&["sync", "kubernetes"], "", &env)
        .expect_success("a create")
        .says("updated");
    {
        let mut cluster = cluster.lock().unwrap();
        assert_eq!(
            cluster.secrets[&web]["data"],
            json!({ "token": "Zmlyc3QKdmFsdWUK" })
        );
        assert!(
            cluster
                .secrets
                .contains_key(&format!("{secrets}/web.safix-sync-state"))
        );
        cluster.secrets.get_mut(&web).unwrap()["data"]["password"] = json!("a2VwdA==");
        cluster.writes.clear();
    }
    let read = cluster.lock().unwrap().secrets[&web]["metadata"]["resourceVersion"].clone();

    fixture
        .run_with(&["set", "alice", "token"], "second")
        .expect_success("changing the safix side");
    fixture
        .run_sync(&["sync", "kubernetes"], "", &env)
        .expect_success("a patch")
        .says("updated");
    {
        let mut cluster = cluster.lock().unwrap();
        assert_eq!(
            cluster.writes[0],
            (
                "PATCH".to_owned(),
                "application/merge-patch+json".to_owned(),
                json!({
                    "metadata": { "resourceVersion": read }, "data": { "token": "c2Vjb25k" },
                }),
            )
        );
        assert_eq!(
            cluster.secrets[&web]["data"],
            json!({ "token": "c2Vjb25k", "password": "a2VwdA==" })
        );
        cluster.secrets.get_mut(&web).unwrap()["data"]["token"] = json!("dGhlaXJz");
    }

    fixture
        .run_sync(&["sync", "kubernetes"], "", &env)
        .expect_success("a pull")
        .says("pulled");
    assert_eq!(fixture.exact_value(ALICE_FILE, "token"), "theirs");

    refuses_what_moved(&cluster, &fixture, &web, &env);
}

/// A Secret that another writer changed or created between safix's read and its
/// write is refused through kubectl's own answer, and stays as they left it.
fn refuses_what_moved(
    cluster: &Mutex<Cluster>,
    fixture: &Fixture,
    web: &str,
    env: &[(&str, &str)],
) {
    fixture
        .run_with(&["set", "alice", "token"], "third")
        .expect_success("changing the safix side again");
    cluster.lock().unwrap().meanwhile = Some(json!({ "token": "dGhlaXJz", "other": "eA==" }));
    fixture
        .run_sync(&["sync", "kubernetes"], "", env)
        .expect_refusal("a patch against an older version")
        .says("another writer changed the Secret");
    {
        let mut cluster = cluster.lock().unwrap();
        assert_eq!(
            cluster.secrets[web]["data"],
            json!({ "token": "dGhlaXJz", "other": "eA==" })
        );
        cluster.secrets.clear();
        cluster.created_meanwhile = true;
    }
    fixture
        .run_sync(&["sync", "kubernetes"], "", env)
        .expect_refusal("a create of a Secret that is there by now")
        .says("another writer has created it since");
    assert_eq!(
        cluster.lock().unwrap().secrets[web]["data"],
        json!({ "token": "dGhlaXJz" })
    );
}
