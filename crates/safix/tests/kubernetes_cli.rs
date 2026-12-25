//! `safix sync kubernetes` through the real `kubectl`, against an HTTP double of
//! the API server this file runs on a loopback port.
//!
//! The double answers the five requests `kubectl` makes for a Secret: discovery,
//! a read, a create, a merge patch and `/version`. It proves what `kubectl` does
//! with the invocations safix makes: that it takes a manifest and a patch from
//! standard input, sends the merge patch as one, and prints nothing for a Secret
//! that is not there. What a real server decides, such as admission, encryption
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
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};

use harness::{ALICE_FILE, Fixture};
use serde_json::{Value, json};

/// Each Secret's path, and every write as its method, content type and body.
#[derive(Default)]
struct Cluster {
    secrets: BTreeMap<String, Value>,
    writes: Vec<(String, String, Value)>,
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
        serde_json::from_slice(&body).unwrap_or(Value::Null),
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
    body: Value,
) -> (u16, Value) {
    const SECRETS: &str = "/api/v1/namespaces/app/secrets";
    match (method, path) {
        ("GET", "/version") => return (200, json!({ "gitVersion": "v1.37.4" })),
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
    let absent = (
        404,
        json!({
            "kind": "Status", "apiVersion": "v1", "status": "Failure",
            "reason": "NotFound", "message": "not found", "code": 404,
        }),
    );
    match method {
        "GET" => cluster
            .secrets
            .get(path)
            .map_or(absent, |held| (200, held.clone())),
        "POST" if path == SECRETS => {
            let name = body["metadata"]["name"].as_str().unwrap_or_default();
            cluster
                .secrets
                .insert(format!("{SECRETS}/{name}"), body.clone());
            (201, body)
        }
        "PATCH" => {
            let Some(held) = cluster.secrets.get_mut(path) else {
                return absent;
            };
            for (key, value) in body["data"].as_object().into_iter().flatten() {
                held["data"][key] = value.clone();
            }
            (200, held.clone())
        }
        _ => (405, json!({ "kind": "Status", "code": 405 })),
    }
}

#[test]
fn kubectl_carries_a_value_both_ways_on_its_standard_streams() {
    let present = Command::new("kubectl")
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

    let mut fixture = Fixture::new();
    let home = fixture.scratch_dir("kube");
    let config = home.join("config");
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
    let config = config.to_string_lossy().into_owned();
    let env = [
        ("SAFIX_KUBECTL", "kubectl"),
        ("KUBECONFIG", config.as_str()),
    ];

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
                json!({ "data": { "token": "c2Vjb25k" } }),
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
}
