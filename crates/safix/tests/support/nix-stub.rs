//! The `nix` the integration suite drives the runtime against.
//!
//! A flake evaluation is the one thing a hermetic test cannot do, so it is the
//! one thing stubbed. Everything else the suite drives — sops, age, git — is the
//! real program, because a stub standing in for a backend is what lets a check
//! stay green over a command calling something the tree no longer contains.
//!
//! This stub is not a convenience: it asserts. It refuses an attribute it was
//! not asked for, a flake reference naming something other than the fixture
//! repository, and a read mode other than the one the runtime uses for that
//! attribute. Renaming `flake.safix.lib.placements`, or reading it `--raw` where
//! it was `--json`, fails here rather than at an operator's terminal.
//!
//! What this stub cannot establish is that a real evaluation of a consumer's
//! declarations yields the documents it answers with: it answers out of files
//! the harness wrote, so it holds what the runtime asked for and what it did
//! with the answer, never that the answer is the one the nix half would give.
//! That is held elsewhere, by the flake checks that evaluate the real nix half,
//! among them `safix-declaration-file-agreement`, which compares every
//! attribute the runtime reads as the nix resolver and the Rust resolver
//! compute it.
//!
//! It answers out of files the harness writes, named by environment:
//! `SAFIX_FIXTURE_PLACEMENTS`, `_AUDIENCES`, `_GOVERNED`, `_RECIPIENTS`,
//! `_DELEGATION`, `_GENPLAN`, `_BRIDGE`, `_KEEPASSXC`, `_HOOK`, `_ENROLL_HOOK`,
//! `_SUBJECTS`, `_VAULT_DECLARED`, `_VAULT_RULES`, `_AGE_PLUGINS` and, when a
//! test sets one, `_CONTRACT`; without it `safix.lib.contract` is the contract of a flake
//! with no declaration file. `safix.lib.policyText` is
//! the exception and is computed here from what git tracks, because that is
//! the property `adduser`'s staging order turns on: an evaluation reads the
//! files git tracks, so a command that regenerates the policy before staging
//! its scaffold writes a policy missing the person it has just declared. A
//! stub emitting a fixed document passes either order and notices nothing.
//!
//! `nix flake metadata`'s own answer, `SAFIX_FIXTURE_FLAKE_METADATA`, is a
//! separate command rather than an attribute of the table above — the
//! lock-bump disclosure reads `.locks.nodes`, never `flake.safix.lib`.

use std::path::Path;
use std::process::Command;

/// Every attribute of the nix half this runtime reads, and how.
///
/// The read mode is part of the assertion: `--raw` is a string taken verbatim
/// and `--json` is a document, and a runtime that swapped them would be reading
/// a quoted string as a pattern.
const ATTRIBUTES: [(&str, Mode, Source); 24] = [
    ("safix.lib.signing", Mode::Json, Source::Signing),
    (
        "safix.lib.placements",
        Mode::Json,
        Source::Fixture("SAFIX_FIXTURE_PLACEMENTS"),
    ),
    (
        "safix.lib.audiences",
        Mode::Json,
        Source::Fixture("SAFIX_FIXTURE_AUDIENCES"),
    ),
    (
        "safix.lib.governedFiles",
        Mode::Json,
        Source::Fixture("SAFIX_FIXTURE_GOVERNED"),
    ),
    (
        "safix.lib.recipients",
        Mode::Json,
        Source::Fixture("SAFIX_FIXTURE_RECIPIENTS"),
    ),
    (
        "safix.lib.delegation",
        Mode::Json,
        Source::Fixture("SAFIX_FIXTURE_DELEGATION"),
    ),
    (
        "safix.lib.generatorPlan",
        Mode::Json,
        Source::Fixture("SAFIX_FIXTURE_GENPLAN"),
    ),
    (
        "safix.lib.bridge",
        Mode::Json,
        Source::Fixture("SAFIX_FIXTURE_BRIDGE"),
    ),
    (
        "safix.lib.keepassxc",
        Mode::Json,
        Source::Fixture("SAFIX_FIXTURE_KEEPASSXC"),
    ),
    (
        "safix.lib.pass",
        Mode::Json,
        Source::Fixture("SAFIX_FIXTURE_PASS"),
    ),
    (
        "safix.lib.bitwarden",
        Mode::Json,
        Source::Fixture("SAFIX_FIXTURE_BITWARDEN"),
    ),
    (
        "safix.lib.onepassword",
        Mode::Json,
        Source::Fixture("SAFIX_FIXTURE_ONEPASSWORD"),
    ),
    (
        "safix.lib.stores",
        Mode::Json,
        Source::Fixture("SAFIX_FIXTURE_STORES"),
    ),
    (
        "safix.onboardingHook",
        Mode::Json,
        Source::Fixture("SAFIX_FIXTURE_HOOK"),
    ),
    (
        "safix.enrollHook",
        Mode::Json,
        Source::Fixture("SAFIX_FIXTURE_ENROLL_HOOK"),
    ),
    (
        "safix.lib.subjects",
        Mode::Json,
        Source::Fixture("SAFIX_FIXTURE_SUBJECTS"),
    ),
    (
        "safix.lib.rotation",
        Mode::Json,
        Source::Fixture("SAFIX_FIXTURE_ROTATION"),
    ),
    (
        "safix.lib.vaultDeclared",
        Mode::Json,
        Source::Fixture("SAFIX_FIXTURE_VAULT_DECLARED"),
    ),
    (
        "safix.lib.vaultCreationRulesText",
        Mode::Json,
        Source::Fixture("SAFIX_FIXTURE_VAULT_RULES"),
    ),
    (
        "safix.lib.agePlugins",
        Mode::Json,
        Source::Fixture("SAFIX_FIXTURE_AGE_PLUGINS"),
    ),
    ("safix.lib.contract", Mode::Json, Source::Contract),
    ("safix.lib.requireReason", Mode::Json, Source::RequireReason),
    ("safix.lib.nameRegex", Mode::Raw, Source::NameRegex),
    ("safix.lib.policyText", Mode::Raw, Source::PolicyText),
];

/// The alphabet a declared name is drawn from, as `modules/flake/safix`
/// publishes it.
const NAME_REGEX: &str = "[a-z0-9][a-z0-9_-]*";

/// How an attribute is read.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    /// `nix eval --json`.
    Json,
    /// `nix eval --raw`.
    Raw,
}

impl Mode {
    /// The flag this mode arrives as.
    const fn flag(self) -> &'static str {
        match self {
            Self::Json => "--json",
            Self::Raw => "--raw",
        }
    }
}

/// Where an attribute's answer comes from.
#[derive(Clone, Copy)]
enum Source {
    /// A file the harness wrote, named by this environment variable.
    Fixture(&'static str),
    /// The contract: `SAFIX_FIXTURE_CONTRACT` when the harness wrote one, and
    /// otherwise the contract of a flake with no declaration file.
    Contract,
    /// The name alphabet, which is a constant of the nix half.
    NameRegex,
    /// The policy the declarations git tracks imply, computed here.
    PolicyText,
    /// The repository's reason level: `SAFIX_FIXTURE_REQUIRE_REASON` when the
    /// harness set it, and otherwise the default of a flake that declares none.
    RequireReason,
    Signing,
}

fn main() {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    match arguments.split_first() {
        Some((verb, rest)) if verb == "eval" => eval(rest),
        Some((verb, rest)) if verb == "shell" => shell(rest),
        Some((verb, rest)) if verb == "flake" => flake(rest),
        _ => refuse(&format!("unexpected invocation: {}", arguments.join(" "))),
    }
}

/// Answer `nix flake metadata <root> --json` — the lock-bump
/// disclosure, distinct from [`eval`]'s attribute machinery because it reads
/// `.locks.nodes` rather than a `flake.safix.lib` attribute.
fn flake(arguments: &[String]) -> ! {
    let [sub, root, flag] = arguments else {
        refuse(&format!(
            "expected `flake metadata <root> --json`, got: {}",
            arguments.join(" ")
        ));
    };
    if sub != "metadata" {
        refuse(&format!("unexpected `flake` subcommand: {sub}"));
    }
    let expected_root = environment("SAFIX_REPO_ROOT");
    if *root != expected_root {
        refuse(&format!(
            "the metadata call names '{root}' rather than the fixture repository '{expected_root}'"
        ));
    }
    if flag != "--json" {
        refuse(&format!(
            "flake metadata was read '{flag}', and the runtime reads it --json"
        ));
    }
    print!(
        "{}",
        read(Path::new(&environment("SAFIX_FIXTURE_FLAKE_METADATA")))
    );
    std::process::exit(0)
}

/// Answer one attribute, having asserted which one was asked for and how.
fn eval(arguments: &[String]) -> ! {
    if let [mode, reference, apply, expression] = arguments
        && mode == "--json"
        && reference == &format!("{}#safix", environment("SAFIX_REPO_ROOT"))
        && apply == "--apply"
        && expression
            == "s: if s ? lib.declarationSources then s.lib.declarationSources else if (s.declarationFile or null) == null then null else {}"
    {
        print!("null");
        std::process::exit(0);
    }
    // A hook is read through its parent with `or null`, so an absent hook is
    // null; that form names `safix` and carries the hook's name in the apply.
    let (mode, reference, optional) = match arguments {
        [mode, reference] => (mode, reference.clone(), false),
        [mode, reference, apply, expression] if apply == "--apply" => {
            let Some(leaf) = expression
                .strip_prefix("safix: safix.")
                .and_then(|rest| rest.strip_suffix(" or null"))
            else {
                refuse(&format!("unexpected --apply expression: {expression}"));
            };
            let Some(root) = reference.strip_suffix("#safix") else {
                refuse(&format!(
                    "--apply is read off {reference} rather than #safix"
                ));
            };
            (mode, format!("{root}#safix.{leaf}"), true)
        }
        _ => refuse(&format!(
            "expected `eval <--json|--raw> <flake>#<attribute>`, got: {}",
            arguments.join(" ")
        )),
    };
    let Some((root, attribute)) = reference.split_once('#') else {
        refuse(&format!(
            "'{reference}' is not a <flake>#<attribute> reference"
        ));
    };
    let expected_root = environment("SAFIX_REPO_ROOT");
    if root != expected_root {
        refuse(&format!(
            "the evaluation names '{root}' rather than the fixture repository '{expected_root}'"
        ));
    }

    let Some((_, expected_mode, source)) = ATTRIBUTES
        .into_iter()
        .find(|(name, _, _)| *name == attribute)
    else {
        refuse(&format!(
            "unexpected attribute: {attribute}. The suite answers only what the runtime declares in safix_core::nix::Attribute, so a rename arrives here."
        ));
    };
    if mode != expected_mode.flag() {
        refuse(&format!(
            "{attribute} was read {mode}, and the runtime reads it {}",
            expected_mode.flag()
        ));
    }

    match source {
        Source::Signing => match std::env::var("SAFIX_FIXTURE_SIGNING") {
            Ok(file) => print!("{}", read(Path::new(&file))),
            Err(_) => print!("null"),
        },
        // An optional attribute whose fixture is absent is one the flake does
        // not declare, which `or null` answers; a fixture opening with `!` is
        // one that is declared and fails to evaluate.
        Source::Fixture(variable) if optional => {
            let text = std::fs::read_to_string(environment(variable)).unwrap_or_default();
            if let Some(message) = text.strip_prefix('!') {
                refuse(&format!("error: {message}"));
            }
            print!(
                "{}",
                if text.is_empty() {
                    "null"
                } else {
                    text.as_str()
                }
            );
        }
        Source::Fixture("SAFIX_FIXTURE_DELEGATION") => print!("{}", delegation(Path::new(root))),
        Source::Fixture(variable) => print!("{}", read(Path::new(&environment(variable)))),
        Source::Contract => match std::env::var("SAFIX_FIXTURE_CONTRACT") {
            Ok(file) => print!("{}", read(Path::new(&file))),
            Err(_) => print!(r#"{{"project":null,"profiles":{{}},"scopes":{{}}}}"#),
        },
        Source::NameRegex => print!("{NAME_REGEX}"),
        Source::PolicyText => print!("{}", policy_text(Path::new(root))),
        Source::RequireReason => print!(
            "\"{}\"",
            std::env::var("SAFIX_FIXTURE_REQUIRE_REASON").unwrap_or_else(|_| "never".to_owned())
        ),
    }
    std::process::exit(0)
}

/// The fixture supplies coverage and subjects, but editing a literal list
/// changes the membership the next evaluation sees.
fn delegation(root: &Path) -> serde_json::Value {
    let text = read(Path::new(&environment("SAFIX_FIXTURE_DELEGATION")));
    let mut value: serde_json::Value =
        serde_json::from_str(&text).unwrap_or_else(|e| refuse(&e.to_string()));
    if let Some(groups) = value
        .get_mut("groups")
        .and_then(serde_json::Value::as_object_mut)
    {
        for (group, record) in groups {
            let file = root.join(format!("safix/groups/{group}.nix"));
            if !file.exists() {
                continue;
            }
            let source = read(&file);
            let Some((_, list)) = source.split_once("members = [") else {
                continue;
            };
            let (list, _) = list
                .split_once(']')
                .unwrap_or_else(|| refuse("unclosed list"));
            let members: Vec<_> = list
                .lines()
                .flat_map(|line| {
                    line.split('#')
                        .next()
                        .unwrap_or_default()
                        .split_whitespace()
                })
                .map(|item| item.trim_matches('"'))
                .collect();
            *record
                .get_mut("members")
                .unwrap_or_else(|| refuse("group has no members")) = serde_json::json!(members);
        }
    }
    value
}

/// The policy the tracked declarations imply.
///
/// The anchors follow `git ls-files`, which is what an evaluation sees; the
/// rules half comes from the fixture, because rendering it is `policy.nix`'s
/// claim and this stands in for an evaluation rather than for the renderer.
///
/// Both halves of a person's keys are projected: their `recipient`, and every
/// entry of their `recoveryRecipients`. That second one is what makes an
/// enrollment's edit observably move `.sops.yaml` — the anchor for the card
/// appears in the regenerated policy and is committed with it — rather than
/// something a fixture asserted about itself.
///
/// Where this stops short of `policy.nix` is the rules, and deliberately: the real
/// renderer grants a recovery recipient in the creation rule too, and a rule
/// naming an `age1yubikey1…` key would send the real `sops updatekeys` to the age
/// plugin, which needs the card. So the projection is the anchors, the sandbox has
/// no card, and the wrap itself is the one thing these checks leave to the
/// operator's first real run.
fn policy_text(root: &Path) -> String {
    let mut policy = String::from("keys:\n");
    for tracked in capture(root, &["ls-files", "--", "safix/users"]).lines() {
        let Some(user) = tracked
            .strip_prefix("safix/users/")
            .and_then(|rest| rest.strip_suffix(".nix"))
        else {
            continue;
        };
        let declaration = read(&root.join(tracked));
        let recipient = declaration.lines().find_map(|line| {
            line.trim()
                .strip_prefix("recipient = \"")
                .and_then(|rest| rest.strip_suffix("\";"))
        });
        if let Some(recipient) = recipient {
            policy.push_str(&anchor(user, recipient));
        }
        for (nth, recovery) in recovery_recipients(&declaration).iter().enumerate() {
            policy.push_str(&anchor(&format!("{user}_recovery_{nth}"), recovery));
        }
    }
    policy.push_str(&read(Path::new(&environment("SAFIX_FIXTURE_RULES"))));
    policy
}

/// One anchor line, in the shape `policy.nix` renders one.
///
/// `crates/safix/tests/harness/mod.rs` writes the fixture's own committed policy
/// and renders anchors the same way; a change to the shape here without one there
/// is a `check` that reports drift against a policy nothing moved.
fn anchor(name: &str, key: &str) -> String {
    format!("  - &{name} {key}\n")
}

/// Every key a declaration's `recoveryRecipients` names.
///
/// The anchor-attrset form the option types and `safix enroll` writes:
/// `"<anchor>".key = "<key>";`, one per line. Anything else is not read here
/// rather than half-read, so a shape the writer stopped producing stops being
/// parsed instead of being guessed at.
fn recovery_recipients(declaration: &str) -> Vec<String> {
    declaration
        .lines()
        .map(str::trim)
        .filter(|line| line.starts_with('"') && line.contains(".key ="))
        .filter_map(|line| line.split('"').nth(3))
        .map(str::to_owned)
        .collect()
}

/// Run a generator's script with its declared tools nominally on `PATH`.
///
/// The shape is asserted rather than realised: the flake the inputs are
/// resolved from, every spec being an attribute of that flake's nixpkgs, and the
/// `-c`. What this cannot assert is that the packages exist; `safix-generator-tools`
/// is the check that does that. The remainder is run with this process's
/// descriptors inherited, because the descriptors a generator's input travels
/// down are the subject of `generate-isolation`.
///
/// `SAFIX_TEST_UNRESOLVABLE` names one attribute this stub refuses to resolve,
/// which is how a drill takes the sandbox backend out of the toolset. A real
/// `nix shell` exits non-zero for an attribute it cannot resolve and runs
/// nothing, and that is what this reproduces — the runtime meets a resolution
/// that failed rather than a tool that is missing from a path.
fn shell(arguments: &[String]) -> ! {
    let mut rest = arguments;
    match rest.split_first() {
        Some((flag, tail)) if flag == "--inputs-from" => rest = tail,
        _ => refuse("expected `--inputs-from` first in a `nix shell` invocation"),
    }
    match rest.split_first() {
        Some((root, tail)) if *root == environment("SAFIX_REPO_ROOT") => rest = tail,
        _ => refuse("`--inputs-from` does not name the fixture repository"),
    }
    let withheld = std::env::var("SAFIX_TEST_UNRESOLVABLE").ok();
    while let Some((first, tail)) = rest.split_first() {
        if first == "-c" {
            rest = tail;
            break;
        }
        let Some(attribute) = first.strip_prefix("nixpkgs#") else {
            refuse(&format!("'{first}' is not a nixpkgs#<attribute> spec"));
        };
        if withheld.as_deref() == Some(attribute) {
            refuse(&format!(
                "error: flake 'nixpkgs' does not provide attribute '{attribute}'"
            ));
        }
        rest = tail;
    }
    let Some((program, tail)) = rest.split_first() else {
        refuse("no command after `-c`");
    };

    let status = Command::new(program).args(tail).status();
    match status {
        Ok(status) => std::process::exit(status.code().unwrap_or(128)),
        Err(cause) => refuse(&format!("could not run '{program}': {cause}")),
    }
}

/// One environment variable the harness is required to have set.
fn environment(variable: &str) -> String {
    match std::env::var(variable) {
        Ok(value) => value,
        Err(_) => refuse(&format!("{variable} is unset; the harness sets it")),
    }
}

/// One file the harness wrote.
fn read(path: &Path) -> String {
    match std::fs::read_to_string(path) {
        Ok(text) => text,
        Err(cause) => refuse(&format!("{} is unreadable: {cause}", path.display())),
    }
}

/// One git question, answered in the fixture repository.
fn capture(root: &Path, arguments: &[&str]) -> String {
    let output = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(arguments)
        .output();
    match output {
        Ok(output) => String::from_utf8_lossy(&output.stdout).into_owned(),
        Err(cause) => refuse(&format!("git {} failed: {cause}", arguments.join(" "))),
    }
}

/// Refuse, on standard error, with the status a `nix` that cannot answer exits
/// with.
fn refuse(reason: &str) -> ! {
    eprintln!("stub nix: {reason}");
    std::process::exit(1)
}
