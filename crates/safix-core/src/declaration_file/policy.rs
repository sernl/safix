//! The recipient policy, rendered by the rules of `modules/flake/safix/policy.nix`
//! from the audiences the resolver computed: the plan, then its text.
//!
//! The header is the reference's own text, kept beside this file and compared
//! against the reference's rendering by the agreement check; a declaration
//! file always renders the header's declaration-file variant.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use super::resolve::{Resolved, dir_of, is_pgp};

const HEADER: &str = include_str!("policy-header.txt");

const REGENERATE: &str = "safix fix";

/// The passages the declaration-file variant rewrites, and their rewrites.
///
/// Identical to `declarationFileFrom` and `declarationFileTo` in `policy.nix`.
pub(crate) const DECLARATION_FILE_VARIANT: [(&str, &str); 2] = [
    (
        "Its whole input is\nflake.safix.users — each person's `recipient`, their `recoveryRecipients`,\nthe organizations their `escrowedTo` consents to, and the secrets they own\nand share under `carries`, `private` and `sharedWith` — together with\nflake.safix.catalogue, and with flake.safix.machines, flake.safix.services,\nflake.safix.groups and flake.safix.organizations where a declaration reaches\none.",
        "Its whole input is\nsafix.toml — each user's `recipient` and `recovery_recipients` under\n[users], and the secrets declared under [profiles] with who holds them\n(`held_by`, `shared_with`, `carried_by`) — together with any flake.safix\ndeclarations a flake sets beside it.",
    ),
    (
        "A new person means a\nnew flake.safix.users entry with a recipient, which is what produces their\nrule.",
        "A new person means a\nnew [users] table in safix.toml with a recipient, which is what produces\ntheir rule.",
    ),
];

/// The passages a policy with anything but directory-wildcard keyed YAML
/// rules, or with a PGP recipient, rewrites (`headerFor`).
const EXTENDED_VARIANT: [(&str, &str); 3] = [
    (
        "each distinct audience gets one file, and\neach file gets one rule naming exactly that audience's recipients.",
        "each document belongs to exactly one\naudience, and each file gets one rule naming exactly that audience's\nrecipients.",
    ),
    (
        "Every `path_regex` ends in a literal `\\.yaml$`. A rule that did not",
        "Every `path_regex` ends on its supported format's literal\n     extension. A rule that did not",
    ),
    (
        "It is `[^/]*`\n     rather than one literal filename so that a file placed beside a person's\n     secrets rides the same custody instead of being stranded with no rule at\n     all.",
        "Only ordinary\n     keyed YAML uses the directory wildcard; other documents use exact file\n     rules. Raw .age rules declare recipients for the safix driver, not SOPS\n     operations. Raw age has no verifiable recipient roster.",
    ),
];

/// The passages that name recovery keys, written only where a rule holds one.
///
/// Identical to the declaration-file rows of `recoveryFrom` and `recoveryTo` in
/// `policy.nix`, and applied after [`DECLARATION_FILE_VARIANT`].
const RECOVERY_VARIANT: [(&str, &str); 2] = [
    (
        "(`held_by`, `shared_with`, `carried_by`) — together with any flake.safix\ndeclarations a flake sets beside it.",
        "(`held_by`, `shared_with`, `carried_by`, `recoverable_by`) and the keys\nunder [recovery_keys] — together with any flake.safix declarations a flake\nsets beside it.",
    ),
    (
        "machines, a group, or an organization holding recovery custody. A group\nappears as",
        "machines, a group, an organization holding recovery custody, or a recovery\nkey, which opens only the files whose entries name it. A group\nappears as",
    ),
];

struct Anchor {
    name: String,
    key: String,
    note: Option<String>,
}

struct Rule {
    file: String,
    format: String,
    path_regex: String,
    audience: Vec<String>,
    /// The recovery keys among the audience.
    recovery_keys: Vec<String>,
    anchors: Vec<String>,
}

/// The pattern of a rule that covers every keyed YAML file in `dir`.
fn directory_wildcard(dir: &str) -> String {
    format!("^{}/[^/]*\\.yaml$", escape_regex(dir))
}

/// `lib.escapeRegex`.
fn escape_regex(text: &str) -> String {
    let mut escaped = String::with_capacity(text.len());
    for c in text.chars() {
        if "\\[{()^$?*+|.".contains(c) {
            escaped.push('\\');
        }
        escaped.push(c);
    }
    escaped
}

/// `builtins.toJSON` of a string.
fn json_string(text: &str) -> String {
    let mut out = String::from("\"");
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            c if u32::from(c) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// `recipientScalar`.
fn recipient_scalar(key: &str) -> String {
    match key.strip_prefix("pgp:") {
        Some(fingerprint) => json_string(fingerprint),
        None if !key.is_empty()
            && key
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-') =>
        {
            key.to_owned()
        }
        None => json_string(key),
    }
}

/// Whether `text` holds a character that ends a YAML comment without ending the
/// line [`comment_lines`] marks, or one no YAML document may hold.
///
/// The YAML reader sops uses breaks a line at CR, NEL, LS and PS as well as at
/// LF, so what followed one would be read as policy rather than as a comment.
pub(super) fn leaves_a_comment(text: &str) -> bool {
    text.chars().any(|c| {
        (c.is_control() && !matches!(c, '\n' | '\t')) || matches!(c, '\u{2028}' | '\u{2029}')
    })
}

/// `commentLines`.
fn comment_lines(indent: &str, text: &str) -> String {
    let text = text.strip_suffix('\n').unwrap_or(text);
    text.split('\n').fold(String::new(), |mut out, line| {
        if line.is_empty() {
            let _ = writeln!(out, "{indent}#");
        } else {
            let _ = writeln!(out, "{indent}# {line}");
        }
        out
    })
}

/// `audienceNote`.
fn audience_note(audience: &[String]) -> String {
    match audience {
        [one] => format!(
            "Audience: {one} alone — their own custody. The recipients\nbelow are the identities that one person holds."
        ),
        _ => format!(
            "Audience: {}.\nOne data key, wrapped once per recipient, so every member of this audience\nopens every value in this directory. That is why sharing lands here rather\nthan adding a recipient to one of their personal files.",
            audience.join(", ")
        ),
    }
}

/// `recoveryNote`.
fn recovery_note(names: &[String]) -> String {
    match names {
        [] => String::new(),
        [one] => {
            format!("\n{one} is a recovery key, which opens only the files whose entries name it.")
        }
        _ => format!(
            "\n{} are recovery keys, each of which opens only the files whose\nentries name it.",
            names.join(", ")
        ),
    }
}

/// `anchorsOf`, for people and recovery keys.
fn anchors(resolved: &Resolved<'_>) -> Vec<Anchor> {
    let users = &resolved.registry.users;
    let mut recovery: BTreeMap<&str, Anchor> = BTreeMap::new();
    for person in users.values() {
        for (anchor, identity) in &person.recovery {
            recovery.entry(anchor).or_insert_with(|| Anchor {
                name: anchor.clone(),
                key: identity.key.clone(),
                note: identity.note.clone(),
            });
        }
    }
    let primary = users.iter().filter_map(|(user, person)| {
        person.recipient.as_ref().map(|key| Anchor {
            name: format!("{user}-safix"),
            key: key.clone(),
            note: person.recipient_note.clone(),
        })
    });
    let keys = resolved
        .registry
        .recovery_keys
        .iter()
        .filter(|(_, key)| {
            resolved
                .audiences
                .values()
                .any(|row| row.recipients.contains(&key.recipient))
        })
        .map(|(name, key)| Anchor {
            name: super::resolve::recovery_anchor(name),
            key: key.recipient.clone(),
            note: Some(key.note.clone()),
        });
    let f = &resolved.registry.fleet;
    let used = |k: &str| {
        resolved
            .audiences
            .values()
            .any(|r| r.recipients.iter().any(|v| v == k))
    };
    let hosts = f.machines.iter().filter_map(|(n, m)| {
        m.recipient.as_ref().filter(|k| used(k)).map(|k| Anchor {
            name: format!("{n}-safix"),
            key: k.clone(),
            note: m.recipient_note.clone(),
        })
    });
    let mut custody: Vec<_> = f
        .organizations
        .values()
        .flat_map(|o| o.custody.iter())
        .filter(|(_, c)| used(&c.key))
        .map(|(n, c)| Anchor {
            name: n.clone(),
            key: c.key.clone(),
            note: c.note.clone(),
        })
        .collect();
    custody.sort_by(|a, b| a.name.cmp(&b.name));
    recovery
        .into_values()
        .chain(primary)
        .chain(hosts)
        .chain(custody)
        .chain(keys)
        .collect()
}

/// `plan`.
fn plan(resolved: &Resolved<'_>, anchors: &[Anchor]) -> Vec<Rule> {
    let mut anchor_of_key: BTreeMap<&str, &str> = BTreeMap::new();
    for anchor in anchors {
        anchor_of_key.entry(&anchor.key).or_insert(&anchor.name);
    }
    let rank = |name: &str| anchors.iter().position(|anchor| anchor.name == name);
    let mut rules: Vec<Rule> = resolved
        .audiences
        .iter()
        .map(|(file, row)| {
            let mut named: Vec<String> = row
                .recipients
                .iter()
                .filter_map(|key| {
                    anchor_of_key
                        .get(key.as_str())
                        .map(|anchor| (*anchor).to_owned())
                })
                .collect();
            named.sort_by_key(|anchor| rank(anchor));
            Rule {
                file: file.clone(),
                format: row.format.clone(),
                path_regex: if row.legacy {
                    directory_wildcard(&row.dir)
                } else {
                    format!("^{}$", escape_regex(file))
                },
                audience: row.audience.clone(),
                recovery_keys: row
                    .audience
                    .iter()
                    .filter(|member| resolved.registry.recovery_keys.contains_key(*member))
                    .cloned()
                    .collect(),
                anchors: named,
            }
        })
        .collect();
    rules.sort_by(|a, b| a.path_regex.cmp(&b.path_regex));
    rules
}

/// `renderGroups`, with aliases.
fn render_groups(anchors: &[Anchor], rule: &Rule, aliases: bool) -> String {
    let pgp_anchor = |name: &&String| {
        anchors
            .iter()
            .any(|anchor| anchor.name == **name && is_pgp(&anchor.key))
    };
    let pgp: Vec<&String> = rule.anchors.iter().filter(pgp_anchor).collect();
    let age: Vec<&String> = rule
        .anchors
        .iter()
        .filter(|name| !pgp_anchor(name))
        .collect();
    let rows = |names: &[&String]| -> String {
        names.iter().fold(String::new(), |mut out, name| {
            if aliases {
                let _ = writeln!(out, "          - *{name}");
            } else {
                let anchor = anchors
                    .iter()
                    .find(|a| a.name == **name)
                    .expect("planned anchor");
                let _ = writeln!(out, "          - {}", recipient_scalar(&anchor.key));
            }
            out
        })
    };
    let mut out = String::from("    key_groups:\n");
    if !age.is_empty() {
        out.push_str("      - age:\n");
        out.push_str(&rows(&age));
    }
    if !pgp.is_empty() {
        out.push_str(if age.is_empty() {
            "      - pgp:\n"
        } else {
            "        pgp:\n"
        });
        out.push_str(&rows(&pgp));
    }
    out
}

/// `headerFor`, with the declaration-file variant applied first.
///
/// A policy keeps the base header when every rule is keyed YAML whose pattern
/// is the directory wildcard of its own file's directory, and no recipient is a
/// PGP key: the condition `headerFor` states, compared the same way. No
/// `safix.toml` gives this a different answer from a looser test of the
/// pattern's suffix, because the resolver gives a wildcard pattern only to a
/// keyed YAML row and builds it from `dir_of` of that row's own file, while an
/// exact pattern escapes the `[` a wildcard suffix would need; the condition is
/// held here by a unit test over rules no resolution produces.
fn header(encrypted: &str, anchors: &[Anchor], rules: &[Rule]) -> String {
    let mut text = HEADER
        .replace("${regenerateCommand}", REGENERATE)
        .replace("${storage.encrypted}", encrypted);
    for (from, to) in DECLARATION_FILE_VARIANT {
        text = text.replace(from, to);
    }
    if rules.iter().any(|rule| !rule.recovery_keys.is_empty()) {
        for (from, to) in RECOVERY_VARIANT {
            text = text.replace(from, to);
        }
    }
    let historical = rules.iter().all(|rule| {
        rule.format == "yaml" && rule.path_regex == directory_wildcard(&dir_of(&rule.file))
    }) && !anchors.iter().any(|anchor| is_pgp(&anchor.key));
    if !historical {
        for (from, to) in EXTENDED_VARIANT {
            text = text.replace(from, to);
        }
    }
    text
}

/// `render`.
pub(crate) fn render(resolved: &Resolved<'_>) -> String {
    let anchors = anchors(resolved);
    let rules = plan(resolved, &anchors);
    let mut text = comment_lines(
        "",
        &header(&resolved.registry.storage.encrypted, &anchors, &rules),
    );
    text.push_str("\nkeys:\n");
    for anchor in &anchors {
        if let Some(note) = &anchor.note {
            text.push_str(&comment_lines("  ", note));
        }
        let _ = writeln!(
            text,
            "  - &{} {}",
            anchor.name,
            recipient_scalar(&anchor.key)
        );
    }
    text.push_str("\ncreation_rules:\n");
    let rendered: Vec<String> = rules
        .iter()
        .map(|rule| {
            format!(
                "{}  - path_regex: {}\n{}",
                comment_lines(
                    "  ",
                    &format!(
                        "{}{}",
                        audience_note(&rule.audience),
                        recovery_note(&rule.recovery_keys)
                    )
                ),
                rule.path_regex,
                render_groups(&anchors, rule, true)
            )
        })
        .collect();
    text.push_str(&rendered.join("\n"));
    text
}
pub(super) fn vault_rules(resolved: &Resolved<'_>) -> serde_json::Value {
    if resolved.registry.fleet.vault.is_none() {
        return serde_json::Value::Null;
    }
    let anchors = anchors(resolved);
    let rules = plan(resolved, &anchors);
    let text=rules.iter().map(|rule|{
        let prefix=if rule.format=="age" {"  # Raw age recipient declaration for safix; not a SOPS operation or verified roster.\n"} else {""};
        let filename=resolved.registry.document(&rule.file,&rule.format);
        format!("{prefix}  - path_regex: ^{}$\n{}",escape_regex(&filename),render_groups(&anchors,rule,false))
    }).collect::<Vec<_>>().join("\n");
    serde_json::Value::String(format!("creation_rules:\n{text}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_ends_a_yaml_comment_leaves_it() {
        for ender in [
            '\r', '\u{85}', '\u{2028}', '\u{2029}', '\u{1b}', '\0', '\u{7f}',
        ] {
            assert!(leaves_a_comment(&format!("a{ender}b")), "{ender:?}");
        }
        assert!(!leaves_a_comment(
            "kept offline,\n\tin the safe — 2nd drawer\n"
        ));
    }

    #[test]
    fn regex_metacharacters_are_escaped_as_nixpkgs_escapes_them() {
        assert_eq!(escape_regex("a.b/c+d(e)"), "a\\.b/c\\+d\\(e\\)");
        assert_eq!(escape_regex("x-y_z,w"), "x-y_z,w");
    }

    #[test]
    fn a_bare_key_stays_bare_and_anything_else_is_quoted() {
        assert_eq!(recipient_scalar("age1abc"), "age1abc");
        assert_eq!(recipient_scalar("ssh-ed25519 AAAA"), "\"ssh-ed25519 AAAA\"");
        assert_eq!(recipient_scalar("pgp:ABCD"), "\"ABCD\"");
    }

    #[test]
    fn every_declaration_file_passage_is_present_in_the_header() {
        for (from, _) in DECLARATION_FILE_VARIANT {
            assert!(HEADER.contains(from), "{from}");
        }
    }

    #[test]
    fn every_extended_passage_is_present_in_the_header() {
        for (from, _) in EXTENDED_VARIANT {
            assert!(HEADER.contains(from), "{from}");
        }
    }

    #[test]
    fn every_recovery_passage_is_present_in_the_declaration_file_header() {
        let mut header = HEADER.to_owned();
        for (from, to) in DECLARATION_FILE_VARIANT {
            header = header.replace(from, to);
        }
        for (from, _) in RECOVERY_VARIANT {
            assert!(header.contains(from), "{from}");
        }
    }

    /// A rule is held to the wildcard of its own file's directory, as
    /// `headerFor` holds it, and not to any pattern that ends like one.
    #[test]
    fn only_the_wildcard_of_a_rules_own_directory_keeps_the_base_header() {
        let rule = |path_regex: String| Rule {
            file: "secrets/alice/secrets.yaml".to_owned(),
            format: "yaml".to_owned(),
            path_regex,
            audience: vec!["alice".to_owned()],
            recovery_keys: Vec::new(),
            anchors: Vec::new(),
        };
        let own = header("secrets", &[], &[rule(directory_wildcard("secrets/alice"))]);
        assert!(own.contains("rides the same custody"), "{own}");
        let other = header("secrets", &[], &[rule(directory_wildcard("secrets/bob"))]);
        assert!(
            other.contains("Raw age has no verifiable recipient roster"),
            "{other}"
        );
    }

    #[test]
    fn comments_end_each_line_and_mark_blank_ones_bare() {
        assert_eq!(comment_lines("  ", "a\n\nb\n"), "  # a\n  #\n  # b\n");
    }
}
