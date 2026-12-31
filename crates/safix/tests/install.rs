//! `safix install`, driven as an activation drives it.
//!
//! The verb no operator types, so the suite is what types it. Every run here
//! is user-mode or a check mode: a system-scope install mounts a filesystem
//! and chowns to a group, and neither is something a test process may do — the
//! booted-host claim is the VM test's, and what is left to hold here is the
//! part a user scope exercises in full. That is not a narrowing of the claim:
//! the user-mode path runs the same sequence with the three privileged steps
//! omitted by the manifest's own field, so the expansion, the decryption, the
//! generation rotation, the write modes, the symlinks and the dry run are all
//! measured against the real binary and the real sops.

// A test's failure is the point; see the note at the head of `harness/mod.rs`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod harness;

use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};

use harness::{Fixture, mint_identity, recipient_of};
use serde_json::{Value, json};

/// The document the fixture entries are read out of.
const DOCUMENT: &str = "secrets/safix/users/alice/install.yaml";

/// One store, its identity, and the runtime directory a user-mode install
/// expands `%r` against.
///
/// The runtime asks a different source on each platform: `XDG_RUNTIME_DIR` on
/// linux, and `getconf DARWIN_USER_TEMP_DIR` on darwin, where a process inside
/// a nix build has no per-user temporary directory to be told. So a run here is
/// given both, naming the same directory: the variable, and a `getconf` ahead
/// of the system's on `PATH` that answers that one question with it. Each
/// platform reads its own and ignores the other, so every test below holds the
/// installation to the directory on both.
struct Store {
    fixture: Fixture,
    runtime: PathBuf,
    identity: PathBuf,
    search_path: String,
}

impl Store {
    /// A fixture holding one document of two entries, encrypted to an identity
    /// this test minted and nothing else holds.
    fn new(name: &str) -> Self {
        let fixture = Fixture::new();
        let identity = fixture.tmpdir().join(format!("{name}-identity.txt"));
        mint_identity(&identity);
        let recipient = recipient_of(&identity);
        fixture.encrypt_to(
            DOCUMENT,
            &[&recipient],
            "alice-alone: a value\nservices:\n  nginx:\n    token: deep\n",
        );
        let runtime = fixture.tmpdir().join(format!("{name}-runtime"));
        std::fs::create_dir_all(&runtime).unwrap();
        // darwin gives a new file its directory's group rather than the
        // creating process's, and `/private/tmp` is group `wheel`, so a store
        // made under a fixture there is group 0 without anyone chowning it —
        // the second macOS run read `(351, 0)` where the process was
        // `(351, 350)`. The runtime directory takes this process's own group,
        // which an owner may always give a file, so what the installation
        // makes under it carries the group a run that changed nothing leaves.
        std::os::unix::fs::chown(&runtime, None, Some(rustix::process::getgid().as_raw())).unwrap();
        // With the trailing slash the system's own `getconf` prints.
        let answers = getconf(
            &fixture.tmpdir().join("getconf-answers"),
            &format!(
                "[ \"$1\" = DARWIN_USER_TEMP_DIR ] || exit 1\nprintf '%s/\\n' '{}'\n",
                runtime.display()
            ),
        );
        Self {
            fixture,
            runtime,
            identity,
            search_path: answers,
        }
    }

    /// The environment that names this store's runtime directory, on either
    /// platform.
    fn runtime_environment(&self) -> [(&'static str, &str); 2] {
        [
            ("XDG_RUNTIME_DIR", self.runtime.to_str().unwrap()),
            ("PATH", &self.search_path),
        ]
    }

    /// The manifest a user-scope profile would build, as JSON.
    fn manifest(&self) -> Value {
        json!({
            "version": 1,
            "secrets": [
                self.entry("alice-alone", "alice-alone", "%r/safix/alice-alone", "0400"),
                self.entry("team-token", "services/nginx/token", "%r/elsewhere/token", "0440"),
            ],
            "secretsMountPoint": "%r/safix.d",
            "symlinkPath": "%r/safix",
            "keepGenerations": 1,
            "ageKeyFile": self.identity.display().to_string(),
            "ageSshKeyPaths": [],
            "useTmpfs": false,
            "userMode": true,
            "logging": { "keyImport": false, "secretChanges": true },
            "manifestInputHash": null
        })
    }

    fn entry(&self, name: &str, key: &str, path: &str, mode: &str) -> Value {
        json!({
            "name": name,
            "key": key,
            "path": path,
            "owner": null,
            "group": null,
            "uid": 0,
            "gid": 0,
            "sopsFile": self.fixture.repo.join(DOCUMENT).display().to_string(),
            "format": "yaml",
            "mode": mode,
            "restartUnits": [],
            "reloadUnits": []
        })
    }

    /// One manifest written where the run can read it.
    fn write(&self, name: &str, manifest: &Value) -> PathBuf {
        let path = self.fixture.tmpdir().join(format!("{name}.json"));
        std::fs::write(&path, serde_json::to_string_pretty(manifest).unwrap()).unwrap();
        path
    }

    /// One `safix install` run, with the runtime directory and an identity in
    /// its environment.
    ///
    /// An installing run assembles its own identity from the manifest and
    /// reads no such variable; the check modes decrypt nothing and need none
    /// either. It is set because the fixture's own environment names the
    /// fixture's key, and a run here should be reading this store's.
    fn install(&self, arguments: &[&str]) -> harness::Run {
        let identity = self.identity.display().to_string();
        self.fixture.run_env(
            arguments,
            None,
            &[
                self.runtime_environment().as_slice(),
                &[("SOPS_AGE_KEY_FILE", &identity)],
            ]
            .concat(),
        )
    }

    /// The environment of a platform that names no runtime directory: an
    /// empty `XDG_RUNTIME_DIR`, and a `getconf` that answers nothing.
    fn no_runtime_environment(&self) -> [(&'static str, String); 2] {
        [
            ("XDG_RUNTIME_DIR", String::new()),
            (
                "PATH",
                getconf(&self.fixture.tmpdir().join("getconf-silent"), "exit 1\n"),
            ),
        ]
    }

    fn store_root(&self) -> PathBuf {
        self.runtime.join("safix")
    }
}

/// A directory holding one `getconf` script with `body`, ahead of this
/// process's own `PATH`, as a `PATH` value.
fn getconf(directory: &Path, body: &str) -> String {
    std::fs::create_dir_all(directory).unwrap();
    let script = directory.join("getconf");
    std::fs::write(&script, format!("#!/bin/sh\n{body}")).unwrap();
    std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o755)).unwrap();
    format!(
        "{}:{}",
        directory.display(),
        std::env::var("PATH").unwrap_or_default()
    )
}

/// What a path's mode is, without its file type.
fn mode_of(path: &Path) -> u32 {
    std::fs::metadata(path).unwrap().permissions().mode() & 0o777
}

/// Which filesystem a path is on, which is how "nothing was mounted here"
/// is stated without reading the mount table.
fn device_of(path: &Path) -> u64 {
    std::fs::metadata(path).unwrap().dev()
}

#[test]
fn stored_binary_and_intentional_empty_values_install_exactly() {
    let store = Store::new("binary");
    let recipient = recipient_of(&store.identity);
    store.fixture.encrypt_to(
        DOCUMENT,
        &[&recipient],
        "binary:\n  __safix_bytes_v1: [0, 255, 254, 65, 10]\nempty:\n  __safix_bytes_v1: []\n",
    );
    let mut manifest = store.manifest();
    manifest["secrets"] = json!([
        store.entry("binary", "binary", "%r/safix/binary", "0400"),
        store.entry("empty", "empty", "%r/safix/empty", "0400"),
    ]);
    let path = store.write("binary", &manifest);
    store
        .install(&["install", "--check-mode=document", path.to_str().unwrap()])
        .expect_success("binary storage is a value, not a nested selection");
    store
        .install(&["install", path.to_str().unwrap()])
        .expect_success("install exact binary and empty values");
    assert_eq!(
        std::fs::read(store.store_root().join("binary")).unwrap(),
        b"\0\xff\xfeA\n"
    );
    assert_eq!(
        std::fs::read(store.store_root().join("empty")).unwrap(),
        b""
    );
    assert_eq!(mode_of(&store.store_root().join("binary")), 0o400);
    // Activation decrypts for the host, not for a person asking, so it writes
    // no access record.
    assert_eq!(
        std::fs::read(store.fixture.work.join(".local/state/safix/access.jsonl")).unwrap(),
        b"",
        "install wrote an access record"
    );
}

#[test]
fn native_rsa_identity_installs_without_leaking_failed_conversion_input() {
    let store = Store::new("native-rsa");
    let private = store.fixture.tmpdir().join("native-rsa");
    let generated = harness::confined("ssh-keygen")
        .args(["-q", "-t", "rsa", "-b", "2048", "-N", "", "-f"])
        .arg(&private)
        .output()
        .unwrap();
    assert!(generated.status.success());
    let public = std::fs::read_to_string(private.with_extension("pub")).unwrap();
    let ciphertext = store.fixture.tmpdir().join("native-rsa.age");
    let mut encrypt = harness::confined("age")
        .arg("-r")
        .arg(public.trim())
        .arg("-o")
        .arg(&ciphertext)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    std::io::Write::write_all(&mut encrypt.stdin.take().unwrap(), b"\0\xff\xfeA\n").unwrap();
    assert!(encrypt.wait_with_output().unwrap().status.success());
    let mut manifest = store.manifest();
    manifest["ageKeyFile"] = serde_json::Value::Null;
    manifest["ageSshKeyPaths"] = json!([private]);
    let mut entry = store.entry("rsa", "", "%r/safix/rsa", "0400");
    entry["format"] = json!("age");
    entry["sopsFile"] = json!(ciphertext);
    manifest["secrets"] = json!([entry]);
    let path = store.write("native-rsa", &manifest);
    let installed = store.install(&["install", path.to_str().unwrap()]);
    assert!(!installed.combined().contains("BEGIN OPENSSH PRIVATE KEY"));
    installed.expect_success("native SSH identities do not require a converted age identity");
    assert_eq!(
        std::fs::read(store.store_root().join("rsa")).unwrap(),
        b"\0\xff\xfeA\n"
    );
}

#[test]
fn publication_refuses_store_ancestor_destinations_without_deleting_data() {
    let store = Store::new("ancestor");
    let sentinel = store.runtime.join("unrelated-data");
    std::fs::write(&sentinel, b"must survive").unwrap();
    let mut manifest = store.manifest();
    manifest["secrets"] = json!([store.entry(
        "token",
        "alice-alone",
        store.runtime.to_str().unwrap(),
        "0400",
    )]);
    let path = store.write("ancestor", &manifest);
    store
        .install(&["install", path.to_str().unwrap()])
        .expect_refusal("an output cannot replace an ancestor of either store root");
    assert_eq!(std::fs::read(&sentinel).unwrap(), b"must survive");
    assert!(!store.store_root().exists());
}

#[test]
fn publication_failure_preserves_the_previous_generation() {
    let store = Store::new("publication");
    let path = store.write("first", &store.manifest());
    store
        .install(&["install", path.to_str().unwrap()])
        .expect_success("initial generation");
    let original = std::fs::read_link(store.store_root()).unwrap();
    let blocker = store.runtime.join("not-a-directory");
    std::fs::write(&blocker, b"must survive").unwrap();
    let recipient = recipient_of(&store.identity);
    store
        .fixture
        .encrypt_to(DOCUMENT, &[&recipient], "alice-alone: replacement\n");
    let mut manifest = store.manifest();
    manifest["secrets"] = json!([store.entry(
        "alice-alone",
        "alice-alone",
        blocker.join("token").to_str().unwrap(),
        "0400",
    )]);
    let path = store.write("blocked", &manifest);
    store
        .install(&["install", path.to_str().unwrap()])
        .expect_refusal("an unpublishable external path must not promote new values");
    assert_eq!(std::fs::read_link(store.store_root()).unwrap(), original);
    assert_eq!(
        std::fs::read(store.store_root().join("alice-alone")).unwrap(),
        b"a value"
    );
    assert_eq!(std::fs::read(&blocker).unwrap(), b"must survive");
}

#[test]
fn a_manifest_is_accepted_under_the_schema_mode_without_reading_any_ciphertext() {
    let store = Store::new("schema");
    let mut manifest = store.manifest();
    // A document that is not there at all: the schema mode reads none, so its
    // acceptance is evidence that it read none rather than that it happened to
    // find them.
    manifest["secrets"][0]["sopsFile"] = json!("/nowhere/at/all.yaml");
    manifest["secrets"][1]["sopsFile"] = json!("/nowhere/at/all.yaml");
    let path = store.write("schema", &manifest);

    store
        .install(&["install", "--check-mode=manifest", path.to_str().unwrap()])
        .expect_success("a well-formed manifest is accepted under the schema mode");
}

#[test]
fn the_document_mode_refuses_what_the_schema_mode_accepts() {
    let store = Store::new("tiers");
    let mut manifest = store.manifest();
    manifest["secrets"][0]["key"] = json!("services/nginx/absent");
    let path = store.write("tiers", &manifest);

    store
        .install(&["install", "--check-mode=manifest", path.to_str().unwrap()])
        .expect_success("a key absent from its document is not a schema fault");

    store
        .install(&["install", "--check-mode=document", path.to_str().unwrap()])
        .expect_refusal("the document mode resolves every declared key")
        .says("services/nginx/absent");
}

#[test]
fn the_document_mode_needs_no_identity_and_no_sops() {
    let store = Store::new("cleartext");
    let path = store.write("cleartext", &store.manifest());

    // A sops that refuses to be anything: if the document mode reached a
    // subprocess at all, this run would fail. The identity is pointed at a
    // path that does not exist for the same reason — the mode reads the
    // document's cleartext structure, where the key names live.
    let refusing = store.fixture.tmpdir().join("no-sops");
    std::fs::write(
        &refusing,
        "#!/bin/sh\necho 'sops was invoked' >&2\nexit 97\n",
    )
    .unwrap();
    std::fs::set_permissions(&refusing, std::fs::Permissions::from_mode(0o755)).unwrap();

    let sops = refusing.display().to_string();
    let nowhere = store
        .fixture
        .tmpdir()
        .join("no-identity")
        .display()
        .to_string();
    store
        .fixture
        .run_env(
            &["install", "--check-mode=document", path.to_str().unwrap()],
            None,
            &[
                store.runtime_environment().as_slice(),
                &[("SAFIX_SOPS", &sops), ("SOPS_AGE_KEY_FILE", &nowhere)],
            ]
            .concat(),
        )
        .expect_success("the document mode reads cleartext structure and decrypts nothing")
        .silent_about("sops was invoked");
}

#[test]
fn a_user_mode_manifest_checks_with_no_runtime_directory_in_the_environment() {
    let store = Store::new("sandboxed");
    let path = store.write("sandboxed", &store.manifest());

    // What the manifest derivation's check phase is: a build with no session
    // and therefore no runtime directory. An empty `XDG_RUNTIME_DIR` and a
    // `getconf` that answers nothing are how that is reachable from here, since
    // a test process cannot unset a variable in its own environment, and an
    // empty one takes the same path an unset one does. Both modes must validate
    // the manifest as written: `%r` is expanded by the installation and by
    // nothing else.
    let nowhere = store.no_runtime_environment();
    let nowhere: Vec<(&str, &str)> = nowhere
        .iter()
        .map(|(name, value)| (*name, value.as_str()))
        .collect();
    for mode in ["--check-mode=manifest", "--check-mode=document"] {
        store
            .fixture
            .run_env(&["install", mode, path.to_str().unwrap()], None, &nowhere)
            .expect_success("a check mode expands nothing and needs no runtime directory");
    }

    // And the installing path still does expand it, so the omission above is
    // the check modes' and not a capability that quietly went missing.
    store
        .fixture
        .run_env(
            &["install", path.to_str().unwrap()],
            None,
            &store.runtime_environment(),
        )
        .expect_success("the install");
    assert_eq!(
        std::fs::read_link(store.store_root()).unwrap(),
        store.runtime.join("safix.d").join("1")
    );
}

/// The installing half of the same environment refuses, naming the source it
/// asked — `XDG_RUNTIME_DIR` on linux, `getconf DARWIN_USER_TEMP_DIR` on
/// darwin — and writes nothing, rather than expanding `%r` to the empty string
/// and publishing secrets under `/safix`.
///
/// Drill: returning an empty runtime directory instead of the refusal turns
/// this red on the code.
#[test]
fn an_installing_run_with_no_runtime_directory_refuses_naming_what_it_asked() {
    let store = Store::new("unnamed");
    let path = store.write("unnamed", &store.manifest());
    let nowhere = store.no_runtime_environment();
    let nowhere: Vec<(&str, &str)> = nowhere
        .iter()
        .map(|(name, value)| (*name, value.as_str()))
        .collect();

    let refused = store
        .fixture
        .run_graphical_env(&["install", path.to_str().unwrap()], &nowhere)
        .expect_refusal("an install with no runtime directory");
    assert_eq!(refused.refusal_code(), "install_runtime_dir_unknown");
    let asked = if cfg!(target_os = "linux") {
        "XDG_RUNTIME_DIR"
    } else {
        "getconf DARWIN_USER_TEMP_DIR"
    };
    assert!(
        refused.combined().contains(asked),
        "the refusal does not name {asked}:\n{}",
        refused.combined()
    );
    assert_eq!(
        std::fs::read_dir(&store.runtime).unwrap().count(),
        0,
        "a refused install wrote into the runtime directory"
    );
}

#[test]
fn an_unknown_check_mode_is_refused_naming_the_modes() {
    let store = Store::new("mode");
    let path = store.write("mode", &store.manifest());

    store
        .install(&["install", "--check-mode=sopsfile", path.to_str().unwrap()])
        .expect_refusal("an unknown check mode must not install")
        .says("--check-mode=off|manifest|document|signed");
}

#[test]
fn a_signed_check_requires_the_builds_own_verification_inputs() {
    let store = Store::new("signed");
    let path = store.write("manifest", &store.manifest());
    store
        .install(&["install", "--check-mode=signed", path.to_str().unwrap()])
        .expect_refusal("a manifest alone supplies no signing authority")
        .says("verification plan");
    store
        .install(&["install", "-", "--check-mode=signed"])
        .expect_refusal("a public-only check needs the same plan")
        .says("verification plan");
    store
        .install(&["install", "--check-mode=document", "-"])
        .expect_refusal("only a signed public check may omit the manifest")
        .says("usage: safix install");
    assert_eq!(std::fs::read_dir(&store.runtime).unwrap().count(), 0);
}

#[test]
fn a_version_this_binary_does_not_know_is_refused_naming_both() {
    let store = Store::new("version");
    let mut manifest = store.manifest();
    manifest["version"] = json!(2);
    let path = store.write("version", &manifest);

    store
        .install(&["install", "--check-mode=manifest", path.to_str().unwrap()])
        .expect_refusal("version 2 is not a schema this binary reads")
        .says("version 2");
}

#[test]
fn an_unknown_field_is_refused_rather_than_ignored() {
    let store = Store::new("unknown");
    let mut manifest = store.manifest();
    manifest["template"] = json!([]);
    let path = store.write("unknown", &manifest);

    store
        .install(&["install", "--check-mode=manifest", path.to_str().unwrap()])
        .expect_refusal("a field this runtime does not declare is a diagnosis")
        .says("template");
}

#[test]
fn a_user_mode_install_lands_under_the_runtime_directory_and_rotates_its_generations() {
    let store = Store::new("install");
    let path = store.write("install", &store.manifest());

    store
        .install(&["install", path.to_str().unwrap()])
        .expect_success("the first install");

    let root = store.store_root();
    let first = std::fs::read_link(&root).unwrap();
    assert_eq!(
        first,
        store.runtime.join("safix.d").join("1"),
        "%r expanded to the runtime directory and the first generation is 1"
    );

    let held = root.join("alice-alone");
    assert_eq!(std::fs::read_to_string(&held).unwrap(), "a value");
    assert_eq!(mode_of(&held), 0o400, "the declared mode is the file's");

    let nested = root.join("team-token");
    assert_eq!(
        std::fs::read_to_string(&nested).unwrap(),
        "deep",
        "the /-nested key resolved"
    );
    assert_eq!(mode_of(&nested), 0o440);

    let elsewhere = store.runtime.join("elsewhere").join("token");
    assert_eq!(
        std::fs::read_link(&elsewhere).unwrap(),
        root.join("team-token"),
        "an entry whose declared path is outside the store is linked back into it"
    );

    // A second run rotates, and prunes to keepGenerations = 1.
    store
        .install(&["install", path.to_str().unwrap()])
        .expect_success("the second install");
    assert_eq!(
        std::fs::read_link(&root).unwrap(),
        store.runtime.join("safix.d").join("2")
    );
    assert!(
        !store.runtime.join("safix.d").join("1").exists(),
        "keepGenerations = 1 leaves one generation"
    );
}

#[test]
fn a_doubled_per_cent_in_a_declared_path_installs_one_literal_per_cent() {
    let store = Store::new("literal");
    let mut manifest = store.manifest();
    // `%%` is the escape, so a path meaning to carry a per cent of its own
    // writes two. The entry is a third one beside the fixture's two, because
    // the expansion runs over every declared path and the claim is about what
    // reaches the filesystem rather than about the one path the store root is.
    manifest["secrets"]
        .as_array_mut()
        .unwrap()
        .push(store.entry(
            "literal-token",
            "alice-alone",
            "%r/100%% sure/token",
            "0400",
        ));
    let path = store.write("literal", &manifest);

    store
        .install(&["install", path.to_str().unwrap()])
        .expect_success("the install");

    let literal = store.runtime.join("100% sure").join("token");
    assert_eq!(
        std::fs::read_link(&literal).unwrap(),
        store.store_root().join("literal-token"),
        "%% became one literal per cent and %r expanded around it"
    );
    assert!(
        !store.runtime.join("100%% sure").exists(),
        "and the doubled spelling is nowhere on disk"
    );
}

#[test]
fn a_user_mode_install_mounts_nothing_chowns_nothing_and_restarts_nothing() {
    let store = Store::new("omissions");
    // The fixture's entries each declare `restartUnits`, so there is something
    // to propagate and the silence below is a decision rather than an empty
    // set. Both are also written afresh, so every entry reads as changed.
    let path = store.write("omissions", &store.manifest());

    // `systemctl` is resolved off PATH, so a script ahead of the real one on
    // PATH is what turns "no restart" into an observation. The environment
    // variable is the one that selects `systemctl` over the activation lists,
    // set so that the run would reach the shim if it propagated at all —
    // without it the omission could be the unit's registration path instead.
    let calls = store.fixture.tmpdir().join("systemctl-calls");
    let bin = store.fixture.tmpdir().join("omissions-bin");
    std::fs::create_dir_all(&bin).unwrap();
    let systemctl = bin.join("systemctl");
    std::fs::write(
        &systemctl,
        format!("#!/bin/sh\nprintf '%s\\n' \"$*\" >> {}\n", calls.display()),
    )
    .unwrap();
    std::fs::set_permissions(&systemctl, std::fs::Permissions::from_mode(0o755)).unwrap();

    let identity = store.identity.display().to_string();
    let [runtime, (_, ahead)] = store.runtime_environment();
    let search_path = format!("{}:{ahead}", bin.display());
    store
        .fixture
        .run_env(
            &["install", path.to_str().unwrap()],
            None,
            &[
                runtime,
                ("SOPS_AGE_KEY_FILE", &identity),
                ("PATH", &search_path),
                ("SOPS_RESTART_UNITS_VIA_SYSTEMCTL", "1"),
            ],
        )
        .expect_success("an unprivileged user-mode install");

    assert!(
        !calls.exists(),
        "a user-mode install propagated a restart, to units it declared but cannot own"
    );

    // Nothing was mounted over the store's root: a memory-backed filesystem
    // there would give the mount point a device of its own, and the runtime
    // directory it was made under is the device it has.
    let mount_point = store.runtime.join("safix.d");
    assert_eq!(
        device_of(&mount_point),
        device_of(&store.runtime),
        "a user-mode install mounted a filesystem over its store root"
    );

    // Nothing was chowned: the manifest declares uid 0 and gid 0 on every
    // entry, and what is on disk is the account that ran the install. This is
    // the one assertion the runner's own privileges could make vacuous, so the
    // two are compared rather than 0 being asserted absent — under a root
    // runner the claim is the VM test's, which installs system-scope and
    // measures the chown happening.
    let me = (
        rustix::process::getuid().as_raw(),
        rustix::process::getgid().as_raw(),
    );
    let generation = store.runtime.join("safix.d").join("1");
    for path in [generation.clone(), generation.join("alice-alone")] {
        let metadata = std::fs::metadata(&path).unwrap();
        assert_eq!(
            (metadata.uid(), metadata.gid()),
            me,
            "{} changed hands, against a manifest in user mode",
            path.display()
        );
    }
}

#[test]
fn dry_run_preserves_the_live_generation() {
    let store = Store::new("dry");
    let path = store.write("dry", &store.manifest());

    store
        .install(&["install", path.to_str().unwrap()])
        .expect_success("the first install");
    let before = std::fs::read_link(store.store_root()).unwrap();

    store
        .install(&["install", "--dry-run", path.to_str().unwrap()])
        .expect_success("a dry run is a run");

    assert_eq!(
        std::fs::read_link(store.store_root()).unwrap(),
        before,
        "the symlink did not move"
    );
    // The defect a booted host found: with keepGenerations = 1, a dry run
    // that went on to prune deleted generation 1 — the one the symlink still
    // names — so a run promising to change nothing emptied the store.
    assert!(
        store.runtime.join("safix.d").join("1").is_dir(),
        "the live generation survives a dry run"
    );
    assert_eq!(
        std::fs::read_to_string(store.store_root().join("alice-alone")).unwrap(),
        "a value",
        "and is still readable through the symlink"
    );
}

#[test]
fn the_host_s_own_dry_activation_signal_implies_the_switch() {
    let store = Store::new("activation");
    let path = store.write("activation", &store.manifest());

    store
        .install(&["install", path.to_str().unwrap()])
        .expect_success("the first install");
    let before = std::fs::read_link(store.store_root()).unwrap();

    store
        .fixture
        .run_env(
            &["install", path.to_str().unwrap()],
            None,
            &[
                store.runtime_environment().as_slice(),
                &[("NIXOS_ACTION", "dry-activate")],
            ]
            .concat(),
        )
        .expect_success("a dry activation is a run");

    assert_eq!(
        std::fs::read_link(store.store_root()).unwrap(),
        before,
        "NIXOS_ACTION=dry-activate is read by the program, not translated by the script"
    );
}

#[test]
fn two_entries_of_one_document_cost_one_sops_invocation() {
    let store = Store::new("granularity");
    let path = store.write("granularity", &store.manifest());

    // A sops that records that it ran and then is the real sops. Counting is
    // the claim: both entries are read out of one document, so a run that
    // decrypted per entry would be two lines here and the same store on disk.
    let ledger = store.fixture.tmpdir().join("sops-invocations");
    let counting = store.fixture.tmpdir().join("counting-sops");
    std::fs::write(
        &counting,
        format!(
            "#!/bin/sh\necho ran >> {}\nexec {} \"$@\"\n",
            ledger.display(),
            harness::real_sops()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&counting, std::fs::Permissions::from_mode(0o755)).unwrap();

    let sops = counting.display().to_string();
    store
        .fixture
        .run_env(
            &["install", path.to_str().unwrap()],
            None,
            &[
                store.runtime_environment().as_slice(),
                &[("SAFIX_SOPS", &sops)],
            ]
            .concat(),
        )
        .expect_success("the install");

    let ran = std::fs::read_to_string(&ledger).unwrap_or_default();
    assert_eq!(
        ran.lines().count(),
        1,
        "one document, one subprocess, whatever the entry count: {ran}"
    );
}

#[test]
fn publication_preserves_existing_non_symlink_destinations() {
    let store = Store::new("coexistence");
    let path = store.write("coexistence", &store.manifest());

    let root = store.store_root();
    std::fs::create_dir_all(&root).unwrap();
    std::fs::write(root.join("left-behind"), b"retained").unwrap();

    store
        .install(&["install", path.to_str().unwrap()])
        .expect_refusal("publication cannot replace a directory the installer does not own");
    assert_eq!(
        std::fs::read(root.join("left-behind")).unwrap(),
        b"retained"
    );
    assert!(std::fs::symlink_metadata(&root).unwrap().is_dir());
}

/// The committed manifest fixture, carried inside the compiled suite rather
/// than read off the source tree: the per-claim checks run this binary in a
/// derivation that has no source tree at all.
const FIXTURE_MANIFEST: &str = include_str!("support/install-manifest.json");

#[test]
fn the_hand_written_fixture_manifest_is_accepted_and_a_mutation_of_it_is_not() {
    let store = Store::new("fixture");
    let fixture: Value = serde_json::from_str(FIXTURE_MANIFEST).expect("the fixture is json");
    let fixture_path = store.write("fixture", &fixture);

    store
        .install(&[
            "install",
            "--check-mode=manifest",
            fixture_path.to_str().unwrap(),
        ])
        .expect_success("the committed manifest fixture is this schema");

    let mut mutated = fixture;
    mutated["secrets"][0]["mode"] = json!("0o400");
    let path = store.write("mutated", &mutated);
    store
        .install(&["install", "--check-mode=manifest", path.to_str().unwrap()])
        .expect_refusal("a mode that is not octal is refused naming the entry")
        .says("alice-alone");
}

#[test]
fn store_refuses_a_symlinked_mount_without_weakening_its_target() {
    let store = Store::new("linked-mount");
    let protected = store.runtime.join("protected");
    std::fs::create_dir(&protected).unwrap();
    std::fs::set_permissions(&protected, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::write(protected.join("keep"), b"retained").unwrap();
    std::os::unix::fs::symlink(&protected, store.runtime.join("safix.d")).unwrap();
    let path = store.write("linked-mount", &store.manifest());

    store
        .install(&["install", path.to_str().unwrap()])
        .expect_refusal("a mount path must not redirect into another directory");
    assert_eq!(mode_of(&protected), 0o700);
    assert_eq!(std::fs::read(protected.join("keep")).unwrap(), b"retained");
    assert!(!store.store_root().exists());
}

#[test]
fn store_refuses_an_exhausted_counter_without_replacing_live_data() {
    let store = Store::new("exhausted-counter");
    let generation = store.runtime.join("safix.d").join(u64::MAX.to_string());
    std::fs::create_dir_all(&generation).unwrap();
    std::fs::write(generation.join("alice-alone"), b"retained").unwrap();
    std::os::unix::fs::symlink(&generation, store.store_root()).unwrap();
    let path = store.write("exhausted-counter", &store.manifest());

    store
        .install(&["install", path.to_str().unwrap()])
        .expect_refusal("generation exhaustion must not reuse the live directory");
    assert_eq!(std::fs::read_link(store.store_root()).unwrap(), generation);
    assert_eq!(
        std::fs::read(store.store_root().join("alice-alone")).unwrap(),
        b"retained"
    );
}

/// An installing run must not inherit ambient identity material, and Vault
/// credentials are that: neither variable reaches sops, and sops is denied
/// every Vault server besides. The allowlist is passed empty, which safix
/// treats as unset, so an allowlist in the suite's own environment cannot
/// decide the outcome.
#[test]
fn an_installing_run_hands_sops_no_vault_credentials() {
    let store = Store::new("vault-isolation");
    let path = store.write("vault-isolation", &store.manifest());
    let spool = store.fixture.scratch("spy");
    let sops = harness::real_sops();

    store
        .fixture
        .run_env(
            &["install", path.to_str().unwrap()],
            None,
            &[
                store.runtime_environment().as_slice(),
                &[
                    ("SAFIX_SOPS", harness::shim()),
                    ("SAFIX_SHIM_ROLE", "spy"),
                    ("SAFIX_SHIM_SOPS", &sops),
                    ("SAFIX_SHIM_SPY", spool.to_str().unwrap()),
                    ("VAULT_TOKEN", "CANARY-vault-token"),
                    ("VAULT_ADDR", "https://vault.example.invalid"),
                    ("SOPS_HC_VAULT_ALLOWLIST", ""),
                    ("SOPS_AZKV_ALLOWLIST", ""),
                ],
            ]
            .concat(),
        )
        .expect_success("the install through the observed sops");

    assert_eq!(
        std::fs::read(store.store_root().join("alice-alone")).unwrap(),
        b"a value"
    );
    let environ = std::fs::read_to_string(spool.join("environ")).unwrap_or_default();
    assert!(
        environ.contains("SOPS_HC_VAULT_ALLOWLIST=none\n")
            && environ.contains("SOPS_AZKV_ALLOWLIST=none\n"),
        "the observed sops was not denied every key server, or never ran:\n{environ}"
    );
    assert!(
        !environ.contains("VAULT_TOKEN="),
        "the Vault token reached sops"
    );
    assert!(
        !environ.contains("VAULT_ADDR="),
        "the Vault address reached sops"
    );
}

/// Where a test may put a copy outside the store: a directory on a memory
/// filesystem, made fresh for the one test.
///
/// On linux that is `/dev/shm`, a tmpfs on every system and in the build
/// sandbox, because the fixture's own directory may be on a disk and a
/// user-scope copy must be on tmpfs or ramfs. On darwin a user-scope copy
/// must be on the store's filesystem, which the runtime directory is.
fn copy_directory(store: &Store, name: &str) -> PathBuf {
    let directory = if cfg!(target_os = "linux") {
        PathBuf::from("/dev/shm").join(format!("safix-test-{}-{name}", std::process::id()))
    } else {
        store.runtime.join(format!("copies-{name}"))
    };
    let _ = std::fs::remove_dir_all(&directory);
    std::fs::create_dir_all(&directory).unwrap();
    directory
}

fn copied(mut entry: Value) -> Value {
    entry["delivery"] = json!("copy");
    entry
}

fn is_regular_file(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_ok_and(|found| found.file_type().is_file())
}

/// A copy at the store's own copy directory is a regular file holding the
/// value at its declared mode; a second installation replaces it by a rename,
/// so a reader holding the old file keeps the old one whole; a changed mode
/// lands; and an entry removed from the manifest takes its copy with it.
#[test]
fn a_copy_in_the_store_is_a_file_replaced_whole_and_removed_with_its_entry() {
    let store = Store::new("copy-default");
    let target = store
        .runtime
        .join("safix.d")
        .join("copy")
        .join("alice-alone");
    let mut manifest = store.manifest();
    manifest["secrets"][0] = copied(store.entry(
        "alice-alone",
        "alice-alone",
        "%r/safix.d/copy/alice-alone",
        "0400",
    ));
    let path = store.write("copy-default", &manifest);
    store
        .install(&["install", path.to_str().unwrap()])
        .expect_success("the first install");
    assert!(
        is_regular_file(&target),
        "a copy is a regular file, not a link"
    );
    assert_eq!(std::fs::read_to_string(&target).unwrap(), "a value");
    assert_eq!(mode_of(&target), 0o400);

    let held = std::fs::File::open(&target).unwrap();
    let before = std::fs::metadata(&target).unwrap().ino();
    manifest["secrets"][0]["mode"] = json!("0440");
    let path = store.write("copy-default", &manifest);
    store
        .install(&["install", path.to_str().unwrap()])
        .expect_success("the second install");
    assert_ne!(
        std::fs::metadata(&target).unwrap().ino(),
        before,
        "the copy was replaced by a new file, not rewritten in place"
    );
    assert_eq!(
        held.metadata().unwrap().nlink(),
        0,
        "the old copy is unlinked"
    );
    assert_eq!(mode_of(&target), 0o440, "a changed mode is the new copy's");
    assert_eq!(std::fs::read_to_string(&target).unwrap(), "a value");

    manifest["secrets"] = json!([manifest["secrets"][1].clone()]);
    let path = store.write("copy-default", &manifest);
    store
        .install(&["install", path.to_str().unwrap()])
        .expect_success("the install without the copied entry");
    assert!(
        std::fs::symlink_metadata(&target).is_err(),
        "the copy of an entry no longer installed is removed"
    );
}

/// A copy may be placed outside the store on a memory filesystem; a stale
/// one is removed after the new generation is published; and a file the
/// installation did not place there is never overwritten.
#[test]
fn a_copy_outside_the_store_is_removed_when_stale_and_never_replaces_a_foreign_file() {
    let store = Store::new("copy-outside");
    let directory = copy_directory(&store, "outside");
    let target = directory.join("token");
    let mut manifest = store.manifest();
    manifest["secrets"][1] = copied(store.entry(
        "team-token",
        "services/nginx/token",
        target.to_str().unwrap(),
        "0440",
    ));
    let path = store.write("copy-outside", &manifest);

    std::fs::write(&target, b"somebody else's").unwrap();
    store
        .install(&["install", path.to_str().unwrap()])
        .expect_refusal("a copy over a file the installer did not place")
        .says(target.to_str().unwrap());
    assert_eq!(std::fs::read(&target).unwrap(), b"somebody else's");
    std::fs::remove_file(&target).unwrap();

    store
        .install(&["install", path.to_str().unwrap()])
        .expect_success("the copy outside the store");
    assert!(is_regular_file(&target));
    assert_eq!(std::fs::read_to_string(&target).unwrap(), "deep");
    assert_eq!(mode_of(&target), 0o440);

    store
        .install(&["install", path.to_str().unwrap()])
        .expect_success("a copy the installer placed is replaced");
    assert_eq!(std::fs::read_to_string(&target).unwrap(), "deep");

    manifest["secrets"] = json!([manifest["secrets"][0].clone()]);
    let path = store.write("copy-outside", &manifest);
    store
        .install(&["install", path.to_str().unwrap()])
        .expect_success("the install without the copied entry");
    assert!(
        std::fs::symlink_metadata(&target).is_err(),
        "the stale copy outside the store is removed"
    );
    std::fs::remove_dir_all(&directory).unwrap();
}

/// One path may change from a link to a copy and back: each installation
/// replaces what the last one placed there, and a path that is now a link is
/// not removed as a retired copy.
#[test]
fn a_path_changes_between_link_and_copy_in_either_direction() {
    let store = Store::new("copy-transition");
    let directory = copy_directory(&store, "transition");
    let target = directory.join("token");
    let link = store.entry(
        "team-token",
        "services/nginx/token",
        target.to_str().unwrap(),
        "0440",
    );
    let mut manifest = store.manifest();
    manifest["secrets"][1] = link.clone();
    let path = store.write("copy-transition", &manifest);
    store
        .install(&["install", path.to_str().unwrap()])
        .expect_success("the link");
    assert!(std::fs::symlink_metadata(&target).unwrap().is_symlink());

    manifest["secrets"][1] = copied(link.clone());
    let path = store.write("copy-transition", &manifest);
    store
        .install(&["install", path.to_str().unwrap()])
        .expect_success("the link replaced by a copy");
    assert!(is_regular_file(&target));
    assert_eq!(std::fs::read_to_string(&target).unwrap(), "deep");

    manifest["secrets"][1] = link;
    let path = store.write("copy-transition", &manifest);
    store
        .install(&["install", path.to_str().unwrap()])
        .expect_success("the copy replaced by a link");
    assert!(std::fs::symlink_metadata(&target).unwrap().is_symlink());
    assert_eq!(std::fs::read_to_string(&target).unwrap(), "deep");

    store
        .install(&["install", path.to_str().unwrap()])
        .expect_success("a further install");
    assert!(
        std::fs::symlink_metadata(&target).unwrap().is_symlink(),
        "a path that is a link again is not retired as a copy"
    );
    std::fs::remove_dir_all(&directory).unwrap();
}

/// An identity read from a command decrypts, and its key text reaches
/// neither the output nor any file but the assembled identity's.
#[test]
fn an_ssh_key_printed_by_a_command_decrypts_without_reaching_a_file_or_the_output() {
    let store = Store::new("key-command");
    let private = store.fixture.tmpdir().join("key-command-host");
    let generated = harness::confined("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-f"])
        .arg(&private)
        .output()
        .unwrap();
    assert!(generated.status.success());
    let converted = harness::confined("ssh-to-age")
        .arg("-i")
        .arg(private.with_extension("pub"))
        .output()
        .unwrap();
    assert!(converted.status.success());
    let recipient = String::from_utf8(converted.stdout).unwrap();
    let document = "secrets/safix/machines/host/install.yaml";
    store.fixture.encrypt_to(
        document,
        &[recipient.trim()],
        "host-token: from the command\n",
    );

    let command = store.fixture.tmpdir().join("print-host-key");
    std::fs::write(
        &command,
        format!("#!/bin/sh\nexec cat '{}'\n", private.display()),
    )
    .unwrap();
    std::fs::set_permissions(&command, std::fs::Permissions::from_mode(0o755)).unwrap();

    let mut manifest = store.manifest();
    manifest["ageKeyFile"] = Value::Null;
    manifest["ageSshKeyCommand"] = json!([command]);
    let mut entry = store.entry("host-token", "host-token", "%r/safix/host-token", "0400");
    entry["sopsFile"] = json!(store.fixture.repo.join(document));
    manifest["secrets"] = json!([entry]);
    let path = store.write("key-command", &manifest);
    let installed = store.install(&["install", path.to_str().unwrap()]);
    let key_text = std::fs::read_to_string(&private).unwrap();
    let key_body = key_text.lines().nth(1).unwrap();
    assert!(!installed.combined().contains(key_body));
    installed.expect_success("the command's key decrypts");
    assert_eq!(
        std::fs::read_to_string(store.store_root().join("host-token")).unwrap(),
        "from the command"
    );

    std::fs::write(&command, "#!/bin/sh\nexit 4\n").unwrap();
    store
        .install(&["install", path.to_str().unwrap()])
        .expect_refusal("a command that fails")
        .says("did not yield an identity: it exited 4");
}

/// A copy whose directory is on a disk filesystem is refused before anything
/// is decrypted or written, naming the filesystem.
///
/// `/nix/store` is the one disk filesystem every machine that runs this suite
/// has, in the build sandbox too; the path under it does not exist, so the
/// filesystem judged is the store's own, and the refusal comes before any
/// attempt to write there.
#[test]
fn a_copy_on_a_disk_filesystem_is_refused_before_decrypting() {
    let store = Store::new("copy-disk");
    let target = "/nix/store/safix-test-no-such-directory/token";
    let mut manifest = store.manifest();
    manifest["secrets"][1] =
        copied(store.entry("team-token", "services/nginx/token", target, "0440"));
    let path = store.write("copy-disk", &manifest);
    store
        .install(&["install", path.to_str().unwrap()])
        .expect_refusal("a copy on a disk filesystem")
        .says(target);
    assert!(
        std::fs::symlink_metadata(store.store_root()).is_err(),
        "no generation was published"
    );
    assert!(
        !store.runtime.join("safix.d").join("1").exists(),
        "nothing was decrypted into a generation"
    );
}

/// The manifest a module builds for a pending machine: the entries it will
/// install once enrolled, none of whose documents need exist.
fn pending_manifest(store: &Store) -> Value {
    let mut manifest = store.manifest();
    manifest["pendingMachine"] = json!("web");
    let absent = store.fixture.repo.join("secrets/not-written-yet.yaml");
    for entry in manifest["secrets"].as_array_mut().unwrap() {
        entry["sopsFile"] = json!(absent);
    }
    manifest
}

/// A pending machine's installation refuses with its own code in a real run
/// and a dry one, prints the recipient its own key decrypts with on a line of
/// its own, and leaves the generation an earlier installation published.
#[test]
fn a_pending_machine_is_refused_before_the_store_is_touched() {
    let store = Store::new("pending");
    let enrolled = store.write("enrolled", &store.manifest());
    store
        .install(&["install", enrolled.to_str().unwrap()])
        .expect_success("the generation that must survive");
    let generation = std::fs::read_link(store.store_root()).unwrap();
    let record = std::fs::read_dir(store.runtime.join("safix.d"))
        .unwrap()
        .count();

    let pending = store.write("pending", &pending_manifest(&store));
    let pending = pending.to_str().unwrap();
    store
        .install(&["install", "--check-mode=manifest", pending])
        .expect_success("a pending machine's manifest builds");

    let recipient = recipient_of(&store.identity);
    for action in ["switch", "dry-activate"] {
        let refused = store.fixture.run_graphical_env(
            &["install", pending],
            &[
                store.runtime_environment().as_slice(),
                &[("NIXOS_ACTION", action)],
            ]
            .concat(),
        );
        assert_eq!(refused.refusal_code(), "machine_pending");
        let refused = refused.expect_refusal("an installation on a pending machine");
        assert!(
            refused.stderr.lines().any(|line| line == recipient),
            "the recipient is not whole on a line of its own:\n{}",
            refused.stderr
        );
        refused.says("flake.safix.machines.web.recipient");
        refused.says("safix fix");
    }

    assert_eq!(std::fs::read_link(store.store_root()).unwrap(), generation);
    assert_eq!(
        std::fs::read_to_string(store.store_root().join("alice-alone")).unwrap(),
        "a value"
    );
    assert_eq!(
        std::fs::read_dir(store.runtime.join("safix.d"))
            .unwrap()
            .count(),
        record
    );
}

/// On a host that never installed, the refusal creates neither store nor link,
/// and one with no identity yet says how to get one.
#[test]
fn a_pending_machine_without_an_identity_is_told_how_to_get_one() {
    let store = Store::new("pending-bare");
    let mut manifest = pending_manifest(&store);
    manifest["ageKeyFile"] = json!(store.runtime.join("absent.txt"));
    let path = store.write("pending-bare", &manifest);
    let refused = store
        .install(&["install", path.to_str().unwrap()])
        .expect_refusal("a pending machine with no identity");
    refused.says("absent.txt");
    refused.says("safix.identity.generateKey");
    refused.silent_about("printed above");
    assert!(std::fs::symlink_metadata(store.store_root()).is_err());
    assert!(!store.runtime.join("safix.d").exists());
}

/// A host whose identity is its ssh host keys is told the age form of an
/// ed25519 key and the `ssh-rsa` line of an RSA one, and no private text.
#[test]
fn a_pending_machine_prints_the_recipients_of_its_ssh_host_keys() {
    let store = Store::new("pending-ssh");
    let mut paths = Vec::new();
    for (kind, bits) in [("ed25519", "256"), ("rsa", "2048")] {
        let private = store.fixture.tmpdir().join(format!("pending-{kind}"));
        let generated = harness::confined("ssh-keygen")
            .args(["-q", "-t", kind, "-b", bits, "-N", "", "-f"])
            .arg(&private)
            .output()
            .unwrap();
        assert!(generated.status.success());
        paths.push(private);
    }
    let converted = harness::confined("ssh-to-age")
        .arg("-i")
        .arg(paths[0].with_extension("pub"))
        .output()
        .unwrap();
    let ed25519 = String::from_utf8(converted.stdout).unwrap();
    let rsa = std::fs::read_to_string(paths[1].with_extension("pub")).unwrap();
    let rsa: Vec<&str> = rsa.split(' ').take(2).collect();

    let mut manifest = pending_manifest(&store);
    manifest["ageKeyFile"] = Value::Null;
    manifest["ageSshKeyPaths"] = json!(paths);
    let path = store.write("pending-ssh", &manifest);
    let refused = store
        .install(&["install", path.to_str().unwrap()])
        .expect_refusal("a pending machine with ssh host keys");
    refused.says(&format!("\n{}\n", ed25519.trim()));
    refused.says(&format!("\n{}\n", rsa.join(" ")));
    refused.silent_about("PRIVATE KEY");
    refused.silent_about("AGE-SECRET-KEY");

    let public = std::fs::read_to_string(paths[0].with_extension("pub")).unwrap();
    let public = public
        .split_whitespace()
        .take(2)
        .collect::<Vec<_>>()
        .join(" ");
    let native = harness::confined(harness::safix())
        .arg("install")
        .arg(path)
        .env("PATH", store.fixture.tmpdir())
        .env_remove("SAFIX_SSH_TO_AGE")
        .output()
        .unwrap();
    assert!(!native.status.success());
    let message = String::from_utf8(native.stderr).unwrap();
    assert!(message.lines().any(|line| line == public));
    assert!(message.lines().any(|line| line == rsa.join(" ")));
    assert!(!message.contains("PRIVATE KEY"));
    assert!(!message.contains("AGE-SECRET-KEY"));
}

/// What `openssl <arguments>` writes, given `input`, or nothing where it is
/// not installed, which a check that requires tools refuses.
fn openssl(arguments: &[&str], input: &[u8]) -> Option<Vec<u8>> {
    use std::io::Write as _;

    let spawned = harness::confined("openssl")
        .args(arguments)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn();
    let Ok(mut child) = spawned else {
        assert!(
            std::env::var_os("SAFIX_TEST_REQUIRE_TOOLS").is_none(),
            "openssl is not on PATH, and this run requires it"
        );
        eprintln!("openssl is not on PATH; this test asserts nothing here");
        return None;
    };
    child.stdin.take().unwrap().write_all(input).unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success(), "openssl {arguments:?}");
    Some(output.stdout)
}

/// An entry installed as part of the document's `tls` key.
fn converted(store: &Store, name: &str, kind: &str, format: &str) -> Value {
    let mut entry = store.entry(name, "tls", &format!("%r/safix/{name}"), "0400");
    entry["conversion"] = json!({ "type": kind, "format": format });
    entry
}

/// A store whose document's `tls` key holds `value`.
fn holding(store: &Store, value: &str) {
    let recipient = recipient_of(&store.identity);
    store.fixture.encrypt_to(
        DOCUMENT,
        &[&recipient],
        &format!("tls: {}\n", serde_json::to_string(value).unwrap()),
    );
}

// Drill: installing `stored` in place of the converted value turns the first
// comparison red.
#[test]
fn converted_entries_install_what_openssl_writes_and_a_refusal_keeps_the_generation() {
    let store = Store::new("converted");
    let Some(key) = openssl(
        &[
            "genpkey",
            "-quiet",
            "-algorithm",
            "EC",
            "-pkeyopt",
            "ec_paramgen_curve:P-256",
        ],
        b"",
    ) else {
        return;
    };
    let key_file = store.fixture.tmpdir().join("tls.key");
    std::fs::write(&key_file, &key).unwrap();
    let certificate = openssl(
        &[
            "req",
            "-new",
            "-x509",
            "-sha256",
            "-key",
            key_file.to_str().unwrap(),
            "-subj",
            "/CN=leaf.example.test",
        ],
        b"",
    )
    .unwrap();
    let (key_text, leaf) = (
        String::from_utf8(key.clone()).unwrap(),
        String::from_utf8(certificate.clone()).unwrap(),
    );
    let bundle = format!("{key_text}{leaf}");
    holding(&store, &bundle);

    let mut manifest = store.manifest();
    manifest["secrets"] = json!([
        store.entry("tls", "tls", "%r/safix/tls", "0400"),
        converted(&store, "tls.der", "x509_certificate", "der"),
        converted(&store, "chain.pem", "x509_certificate_chain", "pem"),
        converted(&store, "key.der", "pkcs8_private_key", "der"),
    ]);
    let path = store.write("converted", &manifest);
    store
        .install(&["install", "--check-mode=document", path.to_str().unwrap()])
        .expect_success("a conversion passes the document check");
    store
        .install(&["install", path.to_str().unwrap()])
        .expect_success("install converted entries");
    let read = |name: &str| std::fs::read(store.store_root().join(name)).unwrap();
    assert_eq!(
        read("tls.der"),
        openssl(&["x509", "-outform", "DER"], &certificate).unwrap()
    );
    assert_eq!(
        read("key.der"),
        openssl(&["pkcs8", "-topk8", "-nocrypt", "-outform", "DER"], &key).unwrap()
    );
    assert_eq!(read("chain.pem"), certificate);
    assert_eq!(read("tls"), bundle.as_bytes());
    assert_eq!(mode_of(&store.store_root().join("key.der")), 0o400);

    let generation = std::fs::read_link(store.store_root()).unwrap();
    let traditional = String::from_utf8(openssl(&["ec"], &key).unwrap()).unwrap();
    holding(&store, &format!("{traditional}{leaf}"));
    let refused = store
        .install(&["install", path.to_str().unwrap()])
        .expect_refusal("a key that is not PKCS#8");
    refused
        .says("key.der")
        .says("an EC private key in SEC 1 form");
    for line in traditional.lines().filter(|line| !line.starts_with('-')) {
        refused.silent_about(line);
    }
    assert_eq!(std::fs::read_link(store.store_root()).unwrap(), generation);
    assert_eq!(read("tls"), bundle.as_bytes());
}

#[test]
fn a_manifest_refuses_a_conversion_it_cannot_carry_out() {
    let store = Store::new("conversion-refusals");
    let refused = |name: &str, secrets: Value, template: &str| {
        let mut manifest = store.manifest();
        manifest["secrets"] = secrets;
        if !template.is_empty() {
            manifest["templates"] = json!([{
                "name": "app.conf",
                "content": template,
                "path": "%r/safix/app.conf",
                "owner": null,
                "group": null,
                "uid": 0,
                "gid": 0,
                "mode": "0400",
                "restartUnits": [],
                "reloadUnits": []
            }]);
        }
        let path = store.write(name, &manifest);
        store.install(&["install", "--check-mode=manifest", path.to_str().unwrap()])
    };
    refused(
        "chain-der",
        json!([converted(
            &store,
            "tls.der",
            "x509_certificate_chain",
            "der"
        )]),
        "",
    )
    .expect_refusal("a chain as DER")
    .says("only pem carries");
    refused(
        "template-der",
        json!([converted(&store, "tls.der", "x509_certificate", "der")]),
        "cert=<safix:tls.der>",
    )
    .expect_refusal("DER in a template")
    .says("converted to der");
    refused(
        "archive",
        json!([converted(&store, "tls.p12", "pkcs12", "der")]),
        "",
    )
    .expect_refusal("a type no conversion has");
    refused(
        "template-pem",
        json!([converted(&store, "tls.pem", "x509_certificate", "pem")]),
        "cert=<safix:tls.pem>",
    )
    .expect_success("PEM in a template");
}
