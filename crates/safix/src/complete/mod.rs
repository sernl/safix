//! Shell completion: the scripts `safix completions <shell>` prints, and the
//! candidates `safix completions --candidates -- <word>...` answers them with.
//!
//! The scripts are shims. Each hands the words of the line up to the cursor
//! back to this binary and inserts what it prints, so which slot the cursor is
//! in is worked out here, once, from the same grammar the parsers read.
//!
//! # The protocol
//!
//! One candidate per line, `value` or `value<TAB>description`. A line reading
//! `:files` asks the shell to add its own file completion, and `:commands` its
//! own command-name completion. Nothing else is printed, standard error
//! included, and the exit status is always zero: a completion that refused
//! would draw its refusal over the line being typed.
//!
//! # What reaches the line
//!
//! A name taken from the declarations is printed only when [`inert`] holds of
//! it. A mapping identifier or a rotation policy name is a nix attribute name
//! and may be anything, including shell syntax; one that is not inert is left
//! for the operator to type.

mod cache;
mod names;

use std::io::Write as _;
use std::path::PathBuf;

use crate::grammar::{self, Flag, Form, Grammar, Kind};

/// The shells a script is printed for, and the script.
const SCRIPTS: [(&str, &str); 4] = [
    ("bash", include_str!("safix.bash")),
    ("zsh", include_str!("_safix")),
    ("fish", include_str!("safix.fish")),
    ("nushell", include_str!("safix.nu")),
];

/// The script for one shell.
pub(crate) fn script(shell: &str) -> Option<&'static str> {
    SCRIPTS
        .iter()
        .find(|(name, _)| *name == shell)
        .map(|(_, script)| *script)
}

/// Whether a name may be offered: it cannot read as an option and no shell
/// gives any of its characters a meaning.
pub(crate) fn inert(name: &str) -> bool {
    let mut characters = name.chars();
    characters
        .next()
        .is_some_and(|first| first.is_ascii_alphanumeric() || first == '_')
        && characters.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '@' | '+' | '-'))
}

/// A set of names the declarations hold.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Need {
    /// Every declared user.
    Users,
    /// The entries one user holds, or the default user when none is named.
    Entries(Option<String>),
    /// The mappings declared for one target.
    Mappings(&'static str),
    /// Every declared rotation policy.
    Policies,
    /// Every declared machine.
    Machines,
    /// Every declared group.
    Groups,
    /// Every declared user, machine, service and group.
    Subjects,
    /// Every profile the declaration file declares.
    Profiles,
    /// Every scope the declaration file declares.
    Scopes,
}

/// What the last word of a line may be.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Answer {
    /// Words the grammar fixes, with the meaning shown beside each.
    pub(crate) fixed: Vec<(String, &'static str)>,
    /// Names to read from the declarations.
    pub(crate) needs: Vec<Need>,
    /// Whether the shell's own file completion applies.
    pub(crate) files: bool,
    /// Whether the shell's own command-name completion applies.
    pub(crate) commands: bool,
}

/// A line's answer, and the options that decide where names are read from.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Line {
    /// What the last word may be.
    pub(crate) answer: Answer,
    /// The last word as typed so far.
    pub(crate) current: String,
    /// `--entry`'s value, when the line gives one.
    pub(crate) entry: Option<PathBuf>,
    /// `--nixpkgs`'s value, when the line gives one.
    pub(crate) nixpkgs: Option<String>,
}

/// One flag the line has given, and the value it was given.
struct Given<'a> {
    spelling: &'static str,
    value: Option<&'a str>,
}

/// The answer for a value of this kind, in the context of the positionals
/// before it.
fn answer_for(kind: Kind, form: Option<&Form>, positionals: &[&str]) -> Answer {
    let mut answer = Answer::default();
    match kind {
        Kind::User => answer.needs.push(Need::Users),
        Kind::UserOrEntry => {
            answer.needs.push(Need::Users);
            answer.needs.push(Need::Entries(None));
        }
        Kind::Entry => {
            let user = form.and_then(|form| {
                form.slots
                    .iter()
                    .zip(positionals)
                    .filter(|(slot, _)| matches!(slot, Kind::User | Kind::UserOrEntry))
                    .map(|(_, word)| (*word).to_owned())
                    .next_back()
            });
            answer.needs.push(Need::Entries(user));
        }
        Kind::Target => answer.fixed.extend(
            grammar::TARGETS
                .iter()
                .map(|target| ((*target).to_owned(), "")),
        ),
        Kind::Mapping => {
            let target = form.and_then(|form| {
                form.slots
                    .iter()
                    .zip(positionals)
                    .find(|(slot, _)| **slot == Kind::Target)
                    .and_then(|(_, word)| grammar::TARGETS.iter().find(|target| **target == *word))
            });
            if let Some(target) = target {
                answer.needs.push(Need::Mappings(target));
            }
        }
        Kind::Policy => answer.needs.push(Need::Policies),
        Kind::Machine => answer.needs.push(Need::Machines),
        Kind::Group => answer.needs.push(Need::Groups),
        Kind::Subject => answer.needs.push(Need::Subjects),
        Kind::Words(words) => answer
            .fixed
            .extend(words.iter().map(|word| ((*word).to_owned(), ""))),
        Kind::Path => answer.files = true,
        Kind::Profile => answer.needs.push(Need::Profiles),
        Kind::Scope => answer.needs.push(Need::Scopes),
        Kind::Command => answer.commands = true,
        Kind::Free => {}
    }
    answer
}

/// The kind of value a global option takes, when it takes one.
fn global_value(word: &str) -> Option<Kind> {
    grammar::GLOBALS
        .iter()
        .find(|flag| flag.spelling == word)
        .and_then(|flag| flag.value)
}

/// Fold one answer into another, keeping each candidate once.
fn merge(into: &mut Answer, from: Answer) {
    for candidate in from.fixed {
        if !into.fixed.iter().any(|(held, _)| *held == candidate.0) {
            into.fixed.push(candidate);
        }
    }
    for need in from.needs {
        if !into.needs.contains(&need) {
            into.needs.push(need);
        }
    }
    into.files |= from.files;
    into.commands |= from.commands;
}

/// The flag of this verb a word names, in whichever form it appears.
fn flag_named<'g>(verb: &'g Grammar, word: &str) -> Option<&'g Flag> {
    verb.forms.iter().flat_map(|form| form.flags).find(|flag| {
        if flag.joined {
            word.starts_with(flag.spelling)
        } else {
            word == flag.spelling
        }
    })
}

/// Whether a form can still be the one the line is spelling.
fn compatible(form: &Form, given: &[Given<'_>], positionals: &[&str]) -> bool {
    let flags_fit = given.iter().all(|given| {
        form.flags.iter().any(|flag| {
            flag.spelling == given.spelling
                && match (flag.value, given.value) {
                    (Some(Kind::Words(words)), Some(value)) => words.contains(&value),
                    _ => true,
                }
        })
    });
    let slots_fit = positionals.iter().enumerate().all(|(at, word)| {
        let slot = form
            .slots
            .get(at)
            .or_else(|| form.repeats_last.then(|| form.slots.last()).flatten());
        match slot {
            Some(Kind::Words(words)) => words.contains(word),
            Some(_) => true,
            None => false,
        }
    });
    flags_fit && slots_fit
}

/// What the last word of `words` may be. `words` is the line as the shell
/// split it, the program's own name first.
pub(crate) fn read(words: &[String]) -> Line {
    let mut line = Line::default();
    let Some((current, before)) = words.split_last() else {
        return line;
    };
    line.current.clone_from(current);
    let mut rest = before.get(1..).unwrap_or_default();

    loop {
        match rest {
            [option, value, tail @ ..] if *option == grammar::ENTRY.spelling => {
                line.entry = Some(PathBuf::from(value));
                rest = tail;
            }
            [option, value, tail @ ..] if *option == grammar::NIXPKGS.spelling => {
                line.nixpkgs = Some(value.clone());
                rest = tail;
            }
            [option, _, tail @ ..] if global_value(option).is_some() => rest = tail,
            [option] => {
                if let Some(kind) = global_value(option) {
                    line.answer = answer_for(kind, None, &[]);
                    return line;
                }
                break;
            }
            _ => break,
        }
    }

    let Some((word, arguments)) = rest.split_first() else {
        if current.starts_with('-') {
            line.answer.fixed = grammar::GLOBALS
                .iter()
                .map(|flag| (flag.spelling.to_owned(), ""))
                .collect();
        } else {
            line.answer.fixed = grammar::ALL
                .iter()
                .map(|verb| (verb.name.to_owned(), verb.summary))
                .collect();
        }
        return line;
    };
    let Some(verb) = grammar::ALL.iter().find(|verb| verb.name == *word) else {
        return line;
    };
    line.answer = answer_verb(verb, arguments, current);
    line
}

/// What the word after `arguments` may be, for one verb.
fn answer_verb(verb: &Grammar, arguments: &[String], current: &str) -> Answer {
    let mut given: Vec<Given<'_>> = Vec::new();
    let mut positionals: Vec<&str> = Vec::new();
    let mut separated = false;
    let mut after_separator = 0_usize;
    let mut awaiting: Option<&Flag> = None;
    for argument in arguments {
        if let Some(flag) = awaiting.take() {
            given.push(Given {
                spelling: flag.spelling,
                value: Some(argument),
            });
            continue;
        }
        if !separated && argument == "--" {
            separated = true;
            continue;
        }
        if !separated && argument.starts_with('-') {
            if let Some(flag) = flag_named(verb, argument) {
                if flag.value.is_some() && !flag.joined {
                    awaiting = Some(flag);
                } else {
                    given.push(Given {
                        spelling: flag.spelling,
                        value: argument.strip_prefix(flag.spelling),
                    });
                }
            }
            continue;
        }
        if separated {
            after_separator = after_separator.saturating_add(1);
        }
        positionals.push(argument);
    }

    let forms: Vec<&Form> = verb
        .forms
        .iter()
        .filter(|form| compatible(form, &given, &positionals))
        .collect();
    let mut answer = Answer::default();

    if let Some(flag) = awaiting {
        for form in &forms {
            for same in form
                .flags
                .iter()
                .filter(|held| held.spelling == flag.spelling)
            {
                if let Some(kind) = same.value {
                    merge(&mut answer, answer_for(kind, Some(form), &positionals));
                }
            }
        }
        return answer;
    }

    if !separated && current.starts_with('-') {
        for form in &forms {
            if form.flags_first && !positionals.is_empty() {
                continue;
            }
            for flag in form.flags.iter().filter(|flag| flag.offered) {
                if flag.joined && current.starts_with(flag.spelling) {
                    let values = flag
                        .value
                        .map(|kind| answer_for(kind, Some(form), &positionals));
                    for (word, _) in values.map(|values| values.fixed).unwrap_or_default() {
                        merge(
                            &mut answer,
                            Answer {
                                fixed: vec![(format!("{}{word}", flag.spelling), "")],
                                ..Answer::default()
                            },
                        );
                    }
                    continue;
                }
                let repeated = given.iter().any(|given| given.spelling == flag.spelling);
                if !repeated || flag.repeatable {
                    merge(
                        &mut answer,
                        Answer {
                            fixed: vec![(flag.spelling.to_owned(), "")],
                            ..Answer::default()
                        },
                    );
                }
            }
        }
        return answer;
    }

    merge(
        &mut answer,
        slots(&forms, &positionals, separated, after_separator),
    );
    answer
}

/// What the next positional may be, across the forms still in play.
///
/// A program and its arguments follow `--`, whichever slots before it were
/// left out: the program's name is the first word after it, and every later
/// word is the program's to complete.
fn slots(forms: &[&Form], positionals: &[&str], separated: bool, after_separator: usize) -> Answer {
    let mut answer = Answer::default();
    let at = positionals.len();
    for form in forms {
        if let Some(command) = form.slots.iter().position(|slot| *slot == Kind::Command) {
            if separated {
                if after_separator == 0 {
                    merge(
                        &mut answer,
                        answer_for(Kind::Command, Some(form), positionals),
                    );
                } else {
                    answer.files = true;
                }
                continue;
            }
            if at >= command {
                continue;
            }
        }
        let slot = form
            .slots
            .get(at)
            .or_else(|| form.repeats_last.then(|| form.slots.last()).flatten());
        if let Some(kind) = slot {
            merge(&mut answer, answer_for(*kind, Some(form), positionals));
        }
    }
    answer
}

/// Print the candidates for a line, and nothing else, whatever happens.
pub(crate) fn candidates(words: &[String]) {
    // Standard error points at /dev/null from here on, for this process and
    // every child it starts: git outside a repository, nix on a broken
    // declaration and anything else would otherwise draw over the line being
    // typed. When /dev/null cannot be opened nothing is offered at all.
    let silenced = std::fs::OpenOptions::new()
        .write(true)
        .open("/dev/null")
        .and_then(|null| rustix::stdio::dup2_stderr(&null).map_err(std::io::Error::from));
    if silenced.is_err() {
        return;
    }
    let line = read(words);
    let mut out = String::new();
    if line.answer.files {
        out.push_str(":files\n");
    }
    if line.answer.commands {
        out.push_str(":commands\n");
    }
    for (value, description) in &line.answer.fixed {
        if value.starts_with(&line.current) {
            out.push_str(value);
            if !description.is_empty() {
                out.push('\t');
                out.push_str(description);
            }
            out.push('\n');
        }
    }
    if !line.answer.needs.is_empty() {
        for name in names::resolve(
            &line.answer.needs,
            line.entry.as_deref(),
            line.nixpkgs.as_deref(),
        ) {
            if inert(&name) && name.starts_with(&line.current) {
                out.push_str(&name);
                out.push('\n');
            }
        }
    }
    let mut stdout = crate::output::Stdout;
    let _ = stdout.write_all(out.as_bytes());
    let _ = stdout.flush();
}

#[cfg(test)]
mod tests {
    use super::{Need, inert, read};

    fn line(words: &[&str]) -> super::Line {
        let words: Vec<String> = words.iter().map(|word| (*word).to_owned()).collect();
        read(&words)
    }

    fn fixed(words: &[&str]) -> Vec<String> {
        let line = line(words);
        line.answer
            .fixed
            .into_iter()
            .map(|(value, _)| value)
            .filter(|value| value.starts_with(&line.current))
            .collect()
    }

    #[test]
    fn every_tabled_shell_has_a_script() {
        let scripted: Vec<&str> = super::SCRIPTS.iter().map(|(shell, _)| *shell).collect();
        assert_eq!(scripted, crate::grammar::SHELLS);
    }

    #[test]
    fn an_empty_line_offers_every_verb() {
        let offered = fixed(&["safix", ""]);
        assert!(offered.contains(&"rotate".to_owned()));
        assert!(offered.contains(&"install".to_owned()));
    }

    #[test]
    fn a_partial_verb_narrows() {
        assert_eq!(fixed(&["safix", "ro"]), vec!["rotate", "rotation"]);
    }

    #[test]
    fn generate_offers_exactly_its_four_flags() {
        assert_eq!(
            fixed(&["safix", "generate", "--"]),
            vec!["--regenerate", "--yes", "--allow-disk-staging", "--tag"]
        );
    }

    #[test]
    fn a_flag_given_once_is_not_offered_again() {
        assert_eq!(
            fixed(&["safix", "generate", "--yes", "--"]),
            vec!["--regenerate", "--allow-disk-staging", "--tag"]
        );
    }

    #[test]
    fn a_verb_reading_flags_first_offers_none_after_a_positional() {
        assert_eq!(
            fixed(&["safix", "generate", "alice", "--"]),
            Vec::<String>::new()
        );
    }

    #[test]
    fn a_refused_spelling_is_never_offered() {
        let offered = fixed(&["safix", "enroll", "--"]);
        assert!(offered.contains(&"--serial".to_owned()));
        assert!(!offered.iter().any(|flag| flag.contains("otp")));
    }

    #[test]
    fn a_flag_value_offers_its_words() {
        assert_eq!(
            fixed(&["safix", "sync", "clan", "--direction", ""]),
            vec!["clan-to-safix", "safix-to-clan", "two-way"]
        );
    }

    #[test]
    fn a_joined_flag_offers_its_values_joined() {
        assert_eq!(
            fixed(&["safix", "install", "manifest.json", "--check-mode="]),
            vec![
                "--check-mode=off",
                "--check-mode=manifest",
                "--check-mode=document",
                "--check-mode=signed"
            ]
        );
    }

    #[test]
    fn a_named_user_is_whose_entries_are_offered() {
        assert_eq!(
            line(&["safix", "get", "alice", ""]).answer.needs,
            vec![Need::Entries(Some("alice".to_owned()))]
        );
    }

    #[test]
    fn a_lone_slot_offers_users_and_the_default_users_entries() {
        assert_eq!(
            line(&["safix", "get", ""]).answer.needs,
            vec![Need::Users, Need::Entries(None)]
        );
    }

    #[test]
    fn a_mapping_follows_its_target() {
        assert_eq!(
            line(&["safix", "sync", "clan", ""]).answer.needs,
            vec![Need::Mappings("clan")]
        );
        assert_eq!(
            fixed(&["safix", "sync", ""]),
            vec![
                "clan",
                "keepassxc",
                "pass",
                "bitwarden",
                "1password",
                "secret-service",
                "lastpass",
                "protonpass",
                "dashlane",
                "bws",
                "passbolt",
                "keeper",
                "sops-file",
                "age-dotenv",
                "gopass",
                "passage",
                "ejson",
                "kubernetes",
                "macos-keychain",
                "setec",
                "openbao",
                "hashicorp-vault",
                "aws-secrets-manager",
                "aws-parameter-store",
                "google-secret-manager",
                "azure-key-vault",
                "scaleway-secret-manager",
                "doppler",
                "infisical",
                "fly",
                "cloudflare",
                "cloudflare-worker",
                "vercel",
                "gitlab",
                "heroku",
            ]
        );
    }

    #[test]
    fn a_path_is_left_to_the_shell() {
        let answer = line(&["safix", "install", ""]).answer;
        assert!(answer.files);
        assert!(answer.fixed.is_empty() && answer.needs.is_empty());
    }

    #[test]
    fn a_fixed_word_chooses_the_form() {
        assert_eq!(
            line(&["safix", "rotation", "set", "alice", "api-token", ""])
                .answer
                .needs,
            vec![Need::Policies]
        );
        assert_eq!(
            line(&["safix", "rotation", "unset", "alice", "api-token", ""])
                .answer
                .needs,
            Vec::<Need>::new()
        );
        assert_eq!(
            fixed(&["safix", "identity", "backup", ""]),
            vec!["age", "pgp"]
        );
    }

    #[test]
    fn the_entry_file_is_read_off_the_line() {
        let read = line(&["safix", "--entry", "./entry.nix", "get", "alice", ""]);
        assert_eq!(read.entry, Some(std::path::PathBuf::from("./entry.nix")));
        assert_eq!(
            read.answer.needs,
            vec![Need::Entries(Some("alice".to_owned()))]
        );
        assert!(line(&["safix", "--entry", ""]).answer.files);
    }

    #[test]
    fn a_profile_value_offers_the_profiles() {
        assert_eq!(
            line(&["safix", "--profile", ""]).answer.needs,
            vec![Need::Profiles]
        );
        assert_eq!(
            fixed(&["safix", "--profile", "dev", "ro"]),
            vec!["rotate", "rotation"]
        );
    }

    #[test]
    fn an_unknown_verb_offers_nothing() {
        assert_eq!(
            line(&["safix", "frobnicate", ""]).answer,
            super::Answer::default()
        );
    }

    #[test]
    fn the_alphabet_admits_names_and_refuses_syntax() {
        let names = [
            "$(touch pwned)",
            "`id`",
            "a;b",
            "*",
            "a b",
            "x\ny",
            "-rf",
            "\u{e9}",
            "",
            "ok-name",
            "9d",
        ];
        let admitted: Vec<&str> = names.into_iter().filter(|name| inert(name)).collect();
        assert_eq!(admitted, vec!["ok-name", "9d"]);
    }
}
