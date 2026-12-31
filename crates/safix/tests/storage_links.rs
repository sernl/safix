//! A repository whose storage passes through a symbolic link or into `.git`.
//!
//! A repository is input an operator may have cloned from someone else, so a
//! link planted in it must not carry a read or a write outside it, and `.git`
//! is never a storage location. Every verb that reads or writes a stored value
//! refuses with `safix::storage_path_unwalkable` before anything is minted,
//! encrypted, written, staged or read, and the directory beyond the link is
//! left exactly as it was.

// A test's failure is the point; see the note at the head of `harness/mod.rs`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod harness;

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use serde_json::json;

use harness::{ALICE_FILE, Fixture, Run};

const CODE: &str = "storage_path_unwalkable";

/// The entry whose file sits beyond the barrier, and the value a write would
/// carry there.
const CANARY: &str = "CANARY-beyond-the-link";

/// Where the storage is diverted.
#[derive(Clone, Copy, Debug)]
enum Layout {
    /// `secrets` is a link to a directory outside the repository.
    LinkedAncestor,
    /// `secrets/safix`, the encrypted root itself, is such a link.
    LinkedRoot,
    /// The entry is placed inside `.git`.
    InsideGit,
}

const LAYOUTS: [Layout; 3] = [
    Layout::LinkedAncestor,
    Layout::LinkedRoot,
    Layout::InsideGit,
];

/// The layouts a vault can have: its documents sit straight under `secrets`,
/// so that is its encrypted root.
const VAULT_LAYOUTS: [Layout; 2] = [Layout::LinkedAncestor, Layout::InsideGit];

/// One diverted repository: the fixture, the root the diversion is under, the
/// entry whose file is beyond it, the file, and the directory a link or `.git`
/// would carry a write into.
struct Diverted {
    fixture: Fixture,
    root: PathBuf,
    entry: &'static str,
    file: &'static str,
    beyond: PathBuf,
    vault: Option<PathBuf>,
}

const GIT_FILE: &str = ".git/safix/secrets.yaml";

impl Diverted {
    /// `layout` in the repository, or in a declared vault, with alice's
    /// `mail-password` (or, inside `.git`, an entry placed there) as the entry
    /// beyond it. `readable` puts something there first, a real ciphertext
    /// beyond a link, so a read that followed the link or entered `.git`
    /// would find it.
    ///
    /// Inside `.git` the barrier's far side is `.git/safix`, where the entry
    /// is placed, and not `.git` as a whole: the fixture's own commits leave
    /// git's detached maintenance running, which creates and removes its lock
    /// under `.git/objects` on its own schedule.
    fn new(layout: Layout, in_vault: bool, readable: bool) -> Self {
        let mut fixture = Fixture::new();
        let vault = in_vault.then(|| fixture.declare_vault());
        let root = vault.clone().unwrap_or_else(|| fixture.repo.clone());
        let (entry, file) = match layout {
            Layout::InsideGit => {
                fixture.seed_output("stored", GIT_FILE);
                ("stored", GIT_FILE)
            }
            Layout::LinkedAncestor | Layout::LinkedRoot => ("mail-password", ALICE_FILE),
        };
        if readable {
            match (layout, in_vault) {
                (Layout::InsideGit, _) => {
                    let planted = root.join(GIT_FILE);
                    std::fs::create_dir_all(planted.parent().unwrap()).unwrap();
                    std::fs::write(planted, "stored: CANARY-read-inside-git\n").unwrap();
                }
                (_, true) => fixture.encrypt_to_vault(
                    ALICE_FILE,
                    &[&fixture.alice.clone()],
                    "mail-password: CANARY-read-through-the-link\n",
                ),
                (_, false) => fixture.make_sops_file(ALICE_FILE, &["mail-password"]),
            }
        }
        let beyond = match layout {
            Layout::LinkedAncestor => linked_out(&fixture, &root, "secrets"),
            Layout::LinkedRoot => linked_out(&fixture, &root, "secrets/safix"),
            Layout::InsideGit => root.join(".git/safix"),
        };
        Self {
            fixture,
            root,
            entry,
            file,
            beyond,
            vault,
        }
    }

    fn environment(&self) -> Vec<(&str, &str)> {
        let mut environment = vec![("SAFIX_ERROR_FORMAT", "graphical")];
        if let Some(vault) = &self.vault {
            environment.push(("SAFIX_VAULT_ROOT", vault.to_str().unwrap()));
        }
        environment
    }

    fn run(&self, arguments: &[&str], stdin: Option<&str>) -> Run {
        self.fixture.run_env(arguments, stdin, &self.environment())
    }

    /// Run `arguments` and require the refusal, an unchanged `beyond`, no
    /// staging root, no candidate beside anything, and no value in the output.
    fn refuses(&self, what: &str, arguments: &[&str], stdin: Option<&str>) -> Run {
        let before = listing(&self.beyond);
        let run = self.run(arguments, stdin);
        assert_eq!(
            listing(&self.beyond),
            before,
            "{what} changed what lies beyond the barrier:\n{}",
            run.combined()
        );
        assert!(!run.succeeded(), "{what} succeeded:\n{}", run.combined());
        assert_eq!(run.refusal_code(), CODE, "{what}:\n{}", run.combined());
        assert!(
            self.fixture.staging_roots().is_empty(),
            "{what} left a staging root"
        );
        assert_eq!(candidates(&self.root), Vec::<PathBuf>::new(), "{what}");
        assert!(
            !run.combined().contains("CANARY"),
            "{what} carried a value:\n{}",
            run.combined()
        );
        run
    }
}

/// Move `link` under `root` out of it, put a symbolic link to it in its place,
/// and return where it now lives.
fn linked_out(fixture: &Fixture, root: &Path, link: &str) -> PathBuf {
    let outside = fixture.work.join("outside");
    let linked = root.join(link);
    if linked.exists() {
        std::fs::rename(&linked, &outside).unwrap();
    } else {
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::create_dir_all(linked.parent().unwrap()).unwrap();
    }
    std::os::unix::fs::symlink(&outside, &linked).unwrap();
    outside
}

/// Every file under `directory` with its bytes, and every directory, without
/// following a link; nothing when it does not exist.
fn listing(directory: &Path) -> BTreeMap<PathBuf, Option<Vec<u8>>> {
    let mut found = BTreeMap::new();
    let mut open = vec![directory.to_path_buf()];
    while let Some(current) = open.pop() {
        let Ok(entries) = std::fs::read_dir(&current) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let kind = entry.file_type().unwrap();
            if kind.is_dir() {
                found.insert(path.clone(), None);
                open.push(path);
            } else {
                found.insert(path.clone(), Some(std::fs::read(&path).unwrap_or_default()));
            }
        }
    }
    found
}

/// Every write candidate safix names `<file>.safix-tmp.<pid>` under `root`,
/// `.git` left out since the fixture's own git writes there.
fn candidates(root: &Path) -> Vec<PathBuf> {
    listing(root)
        .into_keys()
        .filter(|path| {
            !path.starts_with(root.join(".git"))
                && path
                    .file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| name.contains(".safix-tmp."))
        })
        .collect()
}

#[test]
fn set_refuses_storage_behind_a_link_or_inside_git() {
    for layout in LAYOUTS {
        let diverted = Diverted::new(layout, false, false);
        diverted.refuses(
            &format!("set over {layout:?}"),
            &["set", "alice", diverted.entry],
            Some(CANARY),
        );
    }
}

#[test]
fn generate_refuses_before_minting() {
    for layout in LAYOUTS {
        let mut diverted = Diverted::new(layout, false, false);
        let file = diverted.file;
        diverted.fixture.seed_generator(
            "minted",
            file,
            &[],
            &json!({
                "type": "password",
                "options": { "length": 40, "charset": "alphanumeric" },
                "script": "", "network": false, "runtimeInputs": ["coreutils"],
                "prompts": {}, "dependencies": [], "files": {},
                "share": false, "validation": null, "description": null,
            }),
        );
        diverted.refuses(
            &format!("generate over {layout:?}"),
            &["generate", "alice", "minted"],
            None,
        );
    }
}

#[test]
fn fix_refuses_before_rewrapping_or_writing_the_policy() {
    for layout in LAYOUTS {
        let diverted = Diverted::new(layout, false, true);
        let policy = std::fs::read(diverted.fixture.repo.join(".sops.yaml")).unwrap();
        diverted.refuses(&format!("fix over {layout:?}"), &["fix", "--yes"], None);
        assert_eq!(
            std::fs::read(diverted.fixture.repo.join(".sops.yaml")).unwrap(),
            policy,
            "fix over {layout:?} rewrote the policy"
        );
    }
}

#[test]
fn import_refuses_before_reading_a_value_in() {
    for layout in LAYOUTS {
        let diverted = Diverted::new(layout, false, false);
        let source = diverted.fixture.work.join("source.env");
        std::fs::write(&source, format!("MAIL_PASSWORD={CANARY}\n")).unwrap();
        diverted.refuses(
            &format!("import over {layout:?}"),
            &["import", source.to_str().unwrap()],
            None,
        );
        assert_eq!(
            std::fs::read_to_string(&source).unwrap(),
            format!("MAIL_PASSWORD={CANARY}\n")
        );
    }
}

#[test]
fn get_refuses_to_read_through_a_link_or_inside_git() {
    for layout in LAYOUTS {
        let diverted = Diverted::new(layout, false, true);
        let run = diverted.refuses(
            &format!("get over {layout:?}"),
            &["get", "alice", diverted.entry],
            None,
        );
        assert!(run.stdout.is_empty(), "get over {layout:?} printed a value");
    }
}

#[test]
fn run_refuses_to_deliver_through_a_link_or_inside_git() {
    for layout in LAYOUTS {
        let diverted = Diverted::new(layout, false, true);
        let marker = diverted.fixture.work.join("ran");
        let script = format!("touch {}", marker.display());
        diverted.refuses(
            &format!("run over {layout:?}"),
            &["run", "--only", diverted.entry, "--", "sh", "-c", &script],
            None,
        );
        assert!(!marker.exists(), "run over {layout:?} started the command");
    }
}

#[test]
fn a_vault_write_refuses_storage_behind_a_link_or_inside_git() {
    for layout in VAULT_LAYOUTS {
        let diverted = Diverted::new(layout, true, false);
        diverted.refuses(
            &format!("set into a vault over {layout:?}"),
            &["set", "alice", diverted.entry],
            Some(CANARY),
        );
    }
}

#[test]
fn a_vault_read_refuses_storage_behind_a_link_or_inside_git() {
    for layout in VAULT_LAYOUTS {
        let diverted = Diverted::new(layout, true, true);
        let run = diverted.refuses(
            &format!("get from a vault over {layout:?}"),
            &["get", "alice", diverted.entry],
            None,
        );
        assert!(
            run.stdout.is_empty(),
            "get from a vault over {layout:?} printed a value"
        );
    }
}

#[test]
fn a_declaration_file_that_is_a_link_is_refused_before_it_is_read() {
    let fixture = Fixture::new();
    let outside = fixture.work.join("elsewhere.toml");
    std::fs::write(&outside, "CANARY-not-a-declaration = [\n").unwrap();
    std::os::unix::fs::symlink(&outside, fixture.repo.join("safix.toml")).unwrap();
    let run = fixture.run_env(
        &["get", "alice", "mail-password"],
        None,
        &[("SAFIX_ERROR_FORMAT", "graphical")],
    );
    assert!(!run.succeeded(), "{}", run.combined());
    assert_eq!(
        run.refusal_code(),
        "declaration_extends_unresolvable",
        "{}",
        run.combined()
    );
    assert!(
        run.combined().contains("symbolic link"),
        "{}",
        run.combined()
    );
    assert!(!run.combined().contains("CANARY"), "{}", run.combined());
}
