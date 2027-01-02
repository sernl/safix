//! Every verb's words, flags and positional slots, stated once.
//!
//! The parsers in `main.rs` recognise a flag only through a spelling defined
//! here, the completion engine offers what is here, and the checks hold the
//! usage forms and the help text to it. This file is data and nothing else:
//! the integration suite compiles it a second time to build one accepted
//! invocation per form and run it through the shipped binary, so anything
//! that needs the rest of the command lives beside the code that uses it.

use safix_core::staging::ACKNOWLEDGEMENT;

/// What a positional slot or a flag's value names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    /// A declared user.
    User,
    /// An entry held by the user named before it, or by the default user.
    Entry,
    /// A user when one by that name is declared, an entry of the default user
    /// otherwise: the lone-argument rule.
    UserOrEntry,
    /// A sync or audit target keyword, one of [`TARGETS`].
    Target,
    /// A mapping of the target named before it.
    Mapping,
    /// A declared rotation policy.
    Policy,
    /// A declared machine.
    Machine,
    /// A declared group.
    Group,
    /// Any declared subject: a user, a machine, a service or a group.
    Subject,
    /// One of a fixed set of words.
    Words(&'static [&'static str]),
    /// A profile a declaration file declares.
    Profile,
    /// A scope the contract declares.
    Scope,
    /// A program to run, completed from the shell's command names. A slot of
    /// this kind follows `--`, and every word after it is the program's.
    Command,
    /// A path, completed by the shell.
    Path,
    /// Free text, not completed.
    Free,
}

/// One flag of one form.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Flag {
    /// The spelling, including its dashes, and its `=` when the value is
    /// joined to it.
    pub(crate) spelling: &'static str,
    /// What its value names, when it takes one.
    pub(crate) value: Option<Kind>,
    /// Whether it may be given more than once.
    pub(crate) repeatable: bool,
    /// Whether the value is joined to the spelling rather than the next word.
    pub(crate) joined: bool,
    /// Whether completion offers it. A spelling recognised only so that it can
    /// be refused by name is not offered.
    pub(crate) offered: bool,
}

impl Flag {
    const fn switch(spelling: &'static str) -> Self {
        Self {
            spelling,
            value: None,
            repeatable: false,
            joined: false,
            offered: true,
        }
    }

    const fn valued(spelling: &'static str, value: Kind) -> Self {
        Self {
            spelling,
            value: Some(value),
            repeatable: false,
            joined: false,
            offered: true,
        }
    }

    const fn repeated(spelling: &'static str, value: Kind) -> Self {
        Self {
            spelling,
            value: Some(value),
            repeatable: true,
            joined: false,
            offered: true,
        }
    }

    const fn refused(spelling: &'static str) -> Self {
        Self {
            spelling,
            value: None,
            repeatable: false,
            joined: false,
            offered: false,
        }
    }
}

/// One alternative of a verb's arguments.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Form {
    /// The flags this alternative takes.
    pub(crate) flags: &'static [Flag],
    /// The positional slots, in order. Every slot may be left out unless the
    /// verb refuses its absence.
    pub(crate) slots: &'static [Kind],
    /// Whether the last slot repeats.
    pub(crate) repeats_last: bool,
    /// Whether the verb stops reading flags at its first positional, so a flag
    /// is only meaningful before every slot.
    pub(crate) flags_first: bool,
}

/// One verb's whole grammar.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Grammar {
    /// The word that selects it.
    pub(crate) name: &'static str,
    /// The usage form a `safix::usage` refusal names.
    pub(crate) form: &'static str,
    /// The one-line meaning the help's verb list gives it.
    pub(crate) summary: &'static str,
    /// Its alternatives.
    pub(crate) forms: &'static [Form],
}

/// The target keywords `sync` and `audit` read as their first argument.
pub(crate) const TARGETS: &[&str] = &[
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
];

/// `--entry <file>`.
pub(crate) const ENTRY: Flag = Flag::valued("--entry", Kind::Path);
/// `--nixpkgs <reference>`.
pub(crate) const NIXPKGS: Flag = Flag::valued("--nixpkgs", Kind::Free);
/// `--profile <name>`.
pub(crate) const PROFILE: Flag = Flag::valued("--profile", Kind::Profile);
/// `-h`.
pub(crate) const HELP_SHORT: Flag = Flag::switch("-h");
/// `--help`.
pub(crate) const HELP: Flag = Flag::switch("--help");
/// `--version`.
pub(crate) const VERSION: Flag = Flag::switch("--version");

/// The options read before the verb.
pub(crate) const ALLOW_OLDER: Flag = Flag::switch("--allow-older");
pub(crate) const GLOBALS: &[Flag] = &[
    ENTRY,
    NIXPKGS,
    PROFILE,
    ALLOW_OLDER,
    ACCEPT_RECIPIENTS,
    HELP_SHORT,
    HELP,
    VERSION,
];

/// The internal word that runs this executable as a card tool's session leader:
/// `__card-session -- <absolute program> <arguments>`.
///
/// Internal: no [`Grammar`] names it and [`ALL`] does not list it, so neither
/// help, completion nor the refusal naming the verbs offers it. Only `enroll`
/// passes it, to its own executable.
pub(crate) const CARD_SESSION: &str = safix_core::enroll::pty::SESSION_WORD;

/// `--allow-disk-staging`.
pub(crate) const ALLOW_DISK_STAGING: Flag = Flag::switch(ACKNOWLEDGEMENT);
/// `--yes`.
pub(crate) const YES: Flag = Flag::switch("--yes");
/// `--no-preview`.
pub(crate) const NO_PREVIEW: Flag = Flag::switch("--no-preview");
/// `--regenerate`.
pub(crate) const REGENERATE: Flag = Flag::switch("--regenerate");
/// `--tag <tag>`, once per tag.
pub(crate) const TAG: Flag = Flag::repeated("--tag", Kind::Free);
/// `--vault-rollback`.
pub(crate) const VAULT_ROLLBACK: Flag = Flag::switch("--vault-rollback");
pub(crate) const RECORD_KEY_LOSS: Flag = Flag::switch("--record-key-loss");
/// `--direction <value>`.
pub(crate) const DIRECTION: Flag = Flag::valued(
    "--direction",
    Kind::Words(&["clan-to-safix", "safix-to-clan", "two-way"]),
);
/// `--for-someone-else`.
pub(crate) const FOR_SOMEONE_ELSE: Flag = Flag::switch("--for-someone-else");
/// `--show`.
pub(crate) const SHOW: Flag = Flag::switch("--show");
/// `--kind age`.
pub(crate) const KIND_AGE: Flag = Flag::valued("--kind", Kind::Words(&["age"]));
/// `--kind pgp`.
pub(crate) const KIND_PGP: Flag = Flag::valued("--kind", Kind::Words(&["pgp"]));
/// `--hybrid`.
pub(crate) const HYBRID: Flag = Flag::switch("--hybrid");
/// `--classic`.
pub(crate) const CLASSIC: Flag = Flag::switch("--classic");
/// `--uid <identity>`.
pub(crate) const UID: Flag = Flag::valued("--uid", Kind::Free);
/// `--expires <duration>`.
pub(crate) const EXPIRES: Flag = Flag::valued("--expires", Kind::Free);
/// `--abandon`.
pub(crate) const ABANDON: Flag = Flag::switch("--abandon");
/// `--recipient <public-key>`, once per recipient.
pub(crate) const RECIPIENT: Flag = Flag::repeated("--recipient", Kind::Free);
/// `--age-key-file <recovery-key>`.
pub(crate) const AGE_KEY_FILE: Flag = Flag::valued("--age-key-file", Kind::Path);
/// `--gnupg-home <recovery-keyring>`.
pub(crate) const GNUPG_HOME: Flag = Flag::valued("--gnupg-home", Kind::Path);
/// `--host <hostname>`, once per host.
pub(crate) const HOST: Flag = Flag::repeated("--host", Kind::Machine);
/// `--serial <n>`.
pub(crate) const SERIAL: Flag = Flag::valued("--serial", Kind::Free);
/// `--slot <n>`.
pub(crate) const SLOT: Flag = Flag::valued("--slot", Kind::Free);
/// `--no-store-pin`.
pub(crate) const NO_STORE_PIN: Flag = Flag::switch("--no-store-pin");
/// `--mirror-to-store`.
pub(crate) const MIRROR_TO_STORE: Flag = Flag::switch("--mirror-to-store");
/// `--store-database <path>`.
pub(crate) const STORE_DATABASE: Flag = Flag::valued("--store-database", Kind::Path);
/// `--pin-policy <p>`.
pub(crate) const PIN_POLICY: Flag = Flag::valued("--pin-policy", Kind::Free);
/// `--touch-policy <p>`.
pub(crate) const TOUCH_POLICY: Flag = Flag::valued("--touch-policy", Kind::Free);
/// `--trust-declared-recipients`.
pub(crate) const TRUST_DECLARED_RECIPIENTS: Flag = Flag::switch("--trust-declared-recipients");
/// `--otp`, refused by name.
pub(crate) const OTP: Flag = Flag::refused("--otp");
/// `--otp-slot`, refused by name.
pub(crate) const OTP_SLOT: Flag = Flag::refused("--otp-slot");
/// `--challenge-response`, refused by name.
pub(crate) const CHALLENGE_RESPONSE: Flag = Flag::refused("--challenge-response");
/// `--program-otp`, refused by name.
pub(crate) const PROGRAM_OTP: Flag = Flag::refused("--program-otp");
/// `--hmac-sha1`, refused by name.
pub(crate) const HMAC_SHA1: Flag = Flag::refused("--hmac-sha1");
/// `--plugin <name>`.
pub(crate) const PLUGIN: Flag = Flag::valued("--plugin", Kind::Free);
/// `--recipient <age1...>`, once, for `enroll --plugin`.
pub(crate) const PLUGIN_RECIPIENT: Flag = Flag::valued("--recipient", Kind::Free);
/// `--anchor <name>`.
pub(crate) const ANCHOR: Flag = Flag::valued("--anchor", Kind::Free);
/// `--due`.
pub(crate) const DUE: Flag = Flag::switch("--due");
pub(crate) const EXPOSED: Flag = Flag::switch("--exposed");
pub(crate) const ACCEPT_EXPOSURE: Flag = Flag::switch("--accept-exposure");
pub(crate) const ROTATE_DEPLOY: Flag = Flag::switch("--deploy");
pub(crate) const PUSH: Flag = Flag::switch("--push");
pub(crate) const RETIRE: Flag = Flag::switch("--retire");
pub(crate) const OFFLINE: Flag = Flag::switch("--offline");
pub(crate) const PENDING: Flag = Flag::switch("--pending");
pub(crate) const PREVIOUS: Flag = Flag::switch("--previous");
/// `--directory <dir>`.
pub(crate) const DIRECTORY: Flag = Flag::valued("--directory", Kind::Path);
/// `--identity <path>`.
pub(crate) const IDENTITY: Flag = Flag::valued("--identity", Kind::Path);
/// `--to <address>`.
pub(crate) const TO: Flag = Flag::valued("--to", Kind::Free);
/// `--force`.
pub(crate) const FORCE: Flag = Flag::switch("--force");
/// `--check-mode=<mode>`.
pub(crate) const CHECK_MODE: Flag = Flag {
    spelling: "--check-mode=",
    value: Some(Kind::Words(&["off", "manifest", "document", "signed"])),
    repeatable: false,
    joined: true,
    offered: true,
};
/// `--ignore-passwd`.
pub(crate) const IGNORE_PASSWD: Flag = Flag::switch("--ignore-passwd");
/// `--dry-run`.
pub(crate) const DRY_RUN: Flag = Flag::switch("--dry-run");
/// `--json`: print the report as one JSON document on standard output.
pub(crate) const JSON: Flag = Flag::switch("--json");
/// `--explain`: after `check`'s findings, what each entry resolved to.
pub(crate) const EXPLAIN: Flag = Flag::switch("--explain");
/// `--scope <name>`.
pub(crate) const SCOPE: Flag = Flag::valued("--scope", Kind::Scope);
/// `--only <name>`, once per entry.
pub(crate) const ONLY: Flag = Flag::repeated("--only", Kind::Entry);
/// `--all`.
pub(crate) const ALL_ENTRIES: Flag = Flag::switch("--all");
/// `--inherit-identity`.
pub(crate) const INHERIT_IDENTITY: Flag = Flag::switch("--inherit-identity");
/// `--redact`: mask every delivered value in the command's output.
pub(crate) const REDACT: Flag = Flag::switch("--redact");
/// `--no-redact`: mask nothing in the command's output.
pub(crate) const NO_REDACT: Flag = Flag::switch("--no-redact");
/// `--repository <dir>`: the directory a credential command finds its
/// repository from.
pub(crate) const REPOSITORY: Flag = Flag::valued("--repository", Kind::Path);
/// `--no-fallback`: read no mapped store for an entry safix holds no value
/// for.
pub(crate) const NO_FALLBACK: Flag = Flag::switch("--no-fallback");
/// `--set-missing`: `run` asks for the selected entries that hold no value.
pub(crate) const SET_MISSING: Flag = Flag::switch("--set-missing");
/// `--ask-missing`: the same, with the answers kept nowhere.
pub(crate) const ASK_MISSING: Flag = Flag::switch("--ask-missing");
/// `--format <shell|dotenv|json|gha>`.
pub(crate) const FORMAT: Flag = Flag::valued(
    "--format",
    Kind::Words(safix_core::deliver::format::Format::NAMES),
);
/// `--allow-terminal`.
pub(crate) const ALLOW_TERMINAL: Flag = Flag::switch("--allow-terminal");
/// `--reason <text>`: why a value is being revealed, for the access log.
pub(crate) const REASON: Flag = Flag::valued("--reason", Kind::Free);
/// `--missing`: `set` for every required entry that holds no value.
pub(crate) const MISSING: Flag = Flag::switch("--missing");
/// `--from <dotenv>`: the file whose keys `init` declares.
pub(crate) const FROM: Flag = Flag::valued("--from", Kind::Path);
/// `--user <name>`: the person `init` declares.
pub(crate) const USER: Flag = Flag::valued("--user", Kind::Free);
/// `--recipient <public-key>`, once: the recipient `init` declares.
pub(crate) const ONE_RECIPIENT: Flag = Flag::valued("--recipient", Kind::Free);
/// `--project <name>`.
pub(crate) const PROJECT: Flag = Flag::valued("--project", Kind::Free);
/// `--format <dotenv|json>`: how `import` reads its source.
pub(crate) const SOURCE_FORMAT: Flag =
    Flag::valued("--format", Kind::Words(safix_core::import::Format::NAMES));
/// `--only <key>`, once per key: the source keys `import` reads.
pub(crate) const SOURCE_ONLY: Flag = Flag::repeated("--only", Kind::Free);
/// `--declare`: declare a source's undeclared keys in `safix.toml`.
pub(crate) const DECLARE: Flag = Flag::switch("--declare");
/// `--delete-source`: remove the source once every key is verified.
pub(crate) const DELETE_SOURCE: Flag = Flag::switch("--delete-source");

/// A form with these flags and slots, reading flags anywhere.
const fn form(flags: &'static [Flag], slots: &'static [Kind]) -> Form {
    Form {
        flags,
        slots,
        repeats_last: false,
        flags_first: false,
    }
}

/// A form whose verb stops reading flags at its first positional.
const fn leading(flags: &'static [Flag], slots: &'static [Kind]) -> Form {
    Form {
        flags,
        slots,
        repeats_last: false,
        flags_first: true,
    }
}

/// `[<user>] <name>`.
const USER_ENTRY: &[Kind] = &[Kind::UserOrEntry, Kind::Entry];

/// `safix init`.
pub(crate) const INIT: Grammar = Grammar {
    name: "init",
    form: "init [--from <dotenv>] [--user <name>] [--recipient <public-key>] \
           [--project <name>] [--hybrid|--classic] [--yes]",
    summary: "start a project in safix.toml",
    forms: &[
        form(&[FROM, USER, ONE_RECIPIENT, PROJECT, HYBRID, YES], &[]),
        form(&[FROM, USER, ONE_RECIPIENT, PROJECT, CLASSIC, YES], &[]),
    ],
};

pub(crate) const ADD_FLAGS: &[Flag] = &[
    Flag::valued("--type", Kind::Free),
    Flag::repeated("--option", Kind::Free),
    Flag::valued("--public", Kind::Free),
    Flag::valued("--description", Kind::Free),
    Flag::valued("--rotation", Kind::Policy),
    EXPIRES,
    Flag::repeated("--share-with", Kind::Subject),
    Flag::repeated("--machine", Kind::Machine),
    PROFILE,
    Flag::switch("--no-value"),
    ALLOW_DISK_STAGING,
];

pub(crate) const ADD: Grammar = Grammar {
    name: "add",
    form: "add [--type <type>] [--option <key=value>]... [--public <name>] \
           [--description <text>] [--rotation <policy>] [--expires <date>] \
           [--share-with <name>]... [--machine <name>]... [--profile <name>] \
           [--no-value] [--allow-disk-staging] \
           [[<user>] <name>]",
    summary: "declare a secret and store or generate its first value",
    forms: &[form(ADD_FLAGS, &[Kind::User, Kind::Free])],
};

/// `safix set`.
pub(crate) const SET: Grammar = Grammar {
    name: "set",
    form: "set [<user>] <name> | set --missing [<user>]",
    summary: "store or replace a value without echoing it",
    forms: &[form(&[], USER_ENTRY), leading(&[MISSING], &[Kind::User])],
};

/// `safix import`.
pub(crate) const IMPORT: Grammar = Grammar {
    name: "import",
    form: "import [--only <key>]... [--format dotenv|json] [--declare] [--delete-source] \
           [--yes] [<user>] <file>|-",
    summary: "bring a dotenv or JSON file into custody",
    forms: &[form(
        &[SOURCE_ONLY, SOURCE_FORMAT, DECLARE, DELETE_SOURCE, YES],
        &[Kind::User, Kind::Path],
    )],
};

/// `safix edit`.
pub(crate) const EDIT: Grammar = Grammar {
    name: "edit",
    form: "edit [--allow-disk-staging] [--no-preview] [--reason <text>] [<user>] [<name>]",
    summary: "author a value in your editor",
    forms: &[form(&[ALLOW_DISK_STAGING, NO_PREVIEW, REASON], USER_ENTRY)],
};

/// `safix get`.
pub(crate) const GET: Grammar = Grammar {
    name: "get",
    form: "get [--pending | --previous] [--no-fallback] [--reason <text>] [<user>] <name>",
    summary: "decrypt one key to stdout",
    forms: &[leading(
        &[PENDING, PREVIOUS, NO_FALLBACK, REASON],
        USER_ENTRY,
    )],
};

/// `safix view`.
pub(crate) const VIEW: Grammar = Grammar {
    name: "view",
    form: "view [--no-preview] [--reason <text>] [<user>] [<name>]",
    summary: "browse and read, with a preview",
    forms: &[leading(&[NO_PREVIEW, REASON], USER_ENTRY)],
};

/// One `run` form per selection, masking and answer to a missing value.
macro_rules! run_forms {
    ($(($select:ident, $masking:ident, $missing:ident)),* $(,)?) => {
        &[$(run_form(&[
            $select,
            INHERIT_IDENTITY,
            ALLOW_DISK_STAGING,
            $masking,
            $missing,
            NO_FALLBACK,
            REASON,
        ])),*]
    };
}

/// `safix run`, one form per way of selecting.
pub(crate) const RUN: Grammar = Grammar {
    name: "run",
    form: "run --scope <scope> | --only <name>... | --all [--inherit-identity] \
           [--allow-disk-staging] [--redact | --no-redact] \
           [--set-missing | --ask-missing] [--no-fallback] [--reason <text>] [<user>] \
           -- <command> [<argument>...]",
    summary: "give a command only the secrets it needs",
    // `--redact` and `--no-redact` exclude each other, and so do
    // `--set-missing` and `--ask-missing`, so each selection has one form with
    // either of each.
    forms: run_forms![
        (SCOPE, REDACT, SET_MISSING),
        (SCOPE, NO_REDACT, SET_MISSING),
        (SCOPE, REDACT, ASK_MISSING),
        (SCOPE, NO_REDACT, ASK_MISSING),
        (ONLY, REDACT, SET_MISSING),
        (ONLY, NO_REDACT, SET_MISSING),
        (ONLY, REDACT, ASK_MISSING),
        (ONLY, NO_REDACT, ASK_MISSING),
        (ALL_ENTRIES, REDACT, SET_MISSING),
        (ALL_ENTRIES, NO_REDACT, SET_MISSING),
        (ALL_ENTRIES, REDACT, ASK_MISSING),
        (ALL_ENTRIES, NO_REDACT, ASK_MISSING),
    ],
};

/// A `run` form: the flags, an optional user, then the command after `--`.
const fn run_form(flags: &'static [Flag]) -> Form {
    Form {
        flags,
        slots: &[Kind::User, Kind::Command],
        repeats_last: true,
        flags_first: true,
    }
}

/// `safix credential`, one form per protocol shape and way of selecting.
pub(crate) const CREDENTIAL: Grammar = Grammar {
    name: "credential",
    form: "credential aws|cargo --scope <scope> | --only <name>... | --all \
           [--repository <dir>] [--reason <text>] [<user>] | credential terraform \
           --scope <scope> | --only <name>... | --all [--repository <dir>] \
           [--reason <text>] get|store|forget <host>",
    summary: "answer a tool's credential helper protocol",
    forms: &[
        form(&[SCOPE, REPOSITORY, REASON], CREDENTIAL_TOOL),
        form(&[ONLY, REPOSITORY, REASON], CREDENTIAL_TOOL),
        form(&[ALL_ENTRIES, REPOSITORY, REASON], CREDENTIAL_TOOL),
        form(&[SCOPE, REPOSITORY, REASON], CREDENTIAL_HOST),
        form(&[ONLY, REPOSITORY, REASON], CREDENTIAL_HOST),
        form(&[ALL_ENTRIES, REPOSITORY, REASON], CREDENTIAL_HOST),
    ],
};

/// `aws|cargo [<user>]`.
const CREDENTIAL_TOOL: &[Kind] = &[Kind::Words(&["aws", "cargo"]), Kind::User];

/// `terraform get|store|forget <host>`.
const CREDENTIAL_HOST: &[Kind] = &[
    Kind::Words(&["terraform"]),
    Kind::Words(&["get", "store", "forget"]),
    Kind::Free,
];

/// `safix env`, one form per way of selecting.
pub(crate) const ENV: Grammar = Grammar {
    name: "env",
    form: "env --scope <scope> | --only <name>... | --all \
           --format shell|dotenv|json|gha [--allow-terminal] [--no-fallback] \
           [--reason <text>] [<user>]",
    summary: "print entries for another program to read",
    forms: &[
        leading(
            &[SCOPE, FORMAT, ALLOW_TERMINAL, NO_FALLBACK, REASON],
            &[Kind::User],
        ),
        leading(
            &[ONLY, FORMAT, ALLOW_TERMINAL, NO_FALLBACK, REASON],
            &[Kind::User],
        ),
        leading(
            &[ALL_ENTRIES, FORMAT, ALLOW_TERMINAL, NO_FALLBACK, REASON],
            &[Kind::User],
        ),
    ],
};

/// `safix list`.
pub(crate) const LIST: Grammar = Grammar {
    name: "list",
    form: "list [--json] [<user>]",
    summary: "show the names you can use",
    forms: &[form(&[JSON], &[Kind::User])],
};

/// `--name <entry>`: `log`'s filter by entry.
pub(crate) const LOG_NAME: Flag = Flag::valued("--name", Kind::Entry);
/// `--verb <verb>`: `log`'s filter by the verb that revealed a value.
pub(crate) const LOG_VERB: Flag = Flag::valued(
    "--verb",
    Kind::Words(&[
        "get",
        "view",
        "edit",
        "run",
        "env",
        "provider",
        "identity-backup",
        "credential",
    ]),
);
/// `-n <count>`: `log`'s newest records only.
pub(crate) const TAIL: Flag = Flag::valued("-n", Kind::Free);

/// `safix log`.
pub(crate) const LOG: Grammar = Grammar {
    name: "log",
    form: "log [--name <name>] [--verb <verb>] [-n <count>] [--json]",
    summary: "what was revealed, when and why",
    forms: &[form(&[LOG_NAME, LOG_VERB, TAIL, JSON], &[])],
};

/// `safix generate`.
pub(crate) const GENERATE: Grammar = Grammar {
    name: "generate",
    form: "generate [--regenerate] [--yes] [--allow-disk-staging] [<user>] [<name>] | \
           generate --tag <tag>... [--regenerate] [--yes] [--allow-disk-staging] [<user>]",
    summary: "mint values from generators",
    forms: &[
        leading(&[REGENERATE, YES, ALLOW_DISK_STAGING], USER_ENTRY),
        leading(&[TAG, REGENERATE, YES, ALLOW_DISK_STAGING], &[Kind::User]),
    ],
};

/// `safix check`.
pub(crate) const CHECK: Grammar = Grammar {
    name: "check",
    form: "check [--json | --explain] [<user>]",
    summary: "report drift, change nothing",
    forms: &[
        form(&[JSON], &[Kind::User]),
        form(&[EXPLAIN], &[Kind::User]),
    ],
};

pub(crate) const ADOPT: Flag = Flag::switch("--adopt");
pub(crate) const ROSTER: Flag = Flag::switch("--roster");
pub(crate) const DECLARATIONS: Flag = Flag::switch("--declarations");
pub(crate) const NEW_ROSTER: Flag = Flag::switch("--new-roster");
pub(crate) const FULL: Flag = Flag::switch("--full");
pub(crate) const TRUST_SHOW: Flag = Flag::switch("--show");
pub(crate) const FORGET: Flag = Flag::switch("--forget");
pub(crate) const SIGN: Grammar = Grammar {
    name: "sign",
    form: "sign <file> | sign --adopt | sign --roster | sign --declarations | sign --new-roster | sign --machine NAME [--full] | sign --user PERSON [--machine NAME] [--full]",
    summary: "review and sign files, declarations or the roster",
    forms: &[
        form(&[], &[Kind::Path]),
        form(&[ADOPT], &[]),
        form(&[ROSTER], &[]),
        form(&[DECLARATIONS], &[]),
        form(&[MACHINE, FULL], &[]),
        form(&[USER, MACHINE, FULL], &[]),
        form(&[NEW_ROSTER], &[]),
    ],
};
pub(crate) const TRUST: Grammar = Grammar {
    name: "trust",
    form: "trust [--show | --forget]",
    summary: "compare and remember signer fingerprints",
    forms: &[form(&[TRUST_SHOW], &[]), form(&[FORGET], &[])],
};

/// `safix fix`.
pub(crate) const FIX: Grammar = Grammar {
    name: "fix",
    form: "fix [--yes] [--vault-rollback | --record-key-loss]",
    summary: "update encryption rules after changing who can read a secret",
    forms: &[form(&[YES, VAULT_ROLLBACK], &[]), form(&[YES, RECORD_KEY_LOSS], &[])],
};

pub(crate) const OURS: Flag = Flag::repeated("--ours", Kind::Entry);
pub(crate) const THEIRS: Flag = Flag::repeated("--theirs", Kind::Entry);
pub(crate) const OURS_ALL: Flag = Flag::switch("--ours-all");
pub(crate) const THEIRS_ALL: Flag = Flag::switch("--theirs-all");
pub(crate) const ACCEPT_RECIPIENTS: Flag = Flag::switch("--accept-recipients");
pub(crate) const SETUP: Flag = Flag::switch("--setup");
pub(crate) const DRIVER: Flag = Flag::switch("--driver");

/// `safix merge`.
pub(crate) const MERGE: Grammar = Grammar {
    name: "merge",
    form: "merge [--ours <entry>...] [--theirs <entry>...] [--accept-recipients] | merge --ours-all [--accept-recipients] | merge --theirs-all [--accept-recipients] | merge --setup | merge --driver <base> <ours> <theirs> <path>",
    summary: "resolve encrypted Git conflicts",
    forms: &[
        form(&[OURS, THEIRS, ACCEPT_RECIPIENTS], &[]),
        form(&[OURS_ALL, ACCEPT_RECIPIENTS], &[]),
        form(&[THEIRS_ALL, ACCEPT_RECIPIENTS], &[]),
        form(&[SETUP], &[]),
        leading(&[DRIVER], &[Kind::Path; 4]),
    ],
};

/// `safix prune`.
pub(crate) const PRUNE: Grammar = Grammar {
    name: "prune",
    form: "prune [--yes]",
    summary: "remove generated files no declaration names",
    forms: &[form(&[YES], &[])],
};

/// The dispatch grammar `audit` and `sync` share.
const DISPATCH: Form = Form {
    flags: &[DIRECTION, JSON],
    slots: &[Kind::Target, Kind::Mapping],
    repeats_last: true,
    flags_first: false,
};

/// `safix audit`.
pub(crate) const AUDIT: Grammar = Grammar {
    name: "audit",
    form: "audit [<target>] [<mapping>...] [--direction <value>] [--json]",
    summary: "report bridge or mirror drift",
    forms: &[DISPATCH],
};

/// `safix sync`.
pub(crate) const SYNC: Grammar = Grammar {
    name: "sync",
    form: "sync [<target>] [<mapping>...] [--direction <value>] [--dry-run] [--json]",
    summary: "converge declared relationships",
    forms: &[Form {
        flags: &[DIRECTION, DRY_RUN, JSON],
        ..DISPATCH
    }],
};

/// `safix keygen`.
pub(crate) const KEYGEN: Grammar = Grammar {
    name: "keygen",
    form: "keygen [--for-someone-else] [--hybrid|--classic] [<user>] | keygen --show | keygen --kind age [--hybrid|--classic] | keygen --kind pgp --uid <identity> [--expires <2y>]",
    summary: "create a protected local identity",
    forms: &[
        leading(&[FOR_SOMEONE_ELSE, HYBRID], &[Kind::User]),
        leading(&[FOR_SOMEONE_ELSE, CLASSIC], &[Kind::User]),
        leading(&[SHOW], &[]),
        leading(&[KIND_AGE, HYBRID], &[]),
        leading(&[KIND_AGE, CLASSIC], &[]),
        leading(&[KIND_PGP, UID, EXPIRES], &[]),
    ],
};

/// `safix migrate`.
pub(crate) const MIGRATE: Grammar = Grammar {
    name: "migrate",
    form: "migrate <plan.json> | migrate --abandon <plan.json> | migrate plan --from <agenix|agenix-rekey|sops-nix> --out <directory> [--rules <file>] [--hosts <file>|--flake <directory>] [--sops-config <file>] [--subjects <file>] [--holder <user>] [--rename <source>=<name>]... [--source-identity <file>]... [--target-identity <file>]...",
    summary: "convert and verify before publishing",
    forms: &[
        form(&[], &[Kind::Path]),
        leading(&[ABANDON], &[Kind::Path]),
        form(
            &[
                MIGRATE_FROM,
                MIGRATE_OUT,
                MIGRATE_RULES,
                MIGRATE_HOSTS,
                MIGRATE_FLAKE,
                MIGRATE_SOPS_CONFIG,
                MIGRATE_SUBJECTS,
                MIGRATE_HOLDER,
                MIGRATE_RENAME,
                MIGRATE_SOURCE_IDENTITY,
                MIGRATE_TARGET_IDENTITY,
            ],
            &[Kind::Words(&["plan"])],
        ),
    ],
};

/// `--from <tool>`, the tool `migrate plan` reads.
pub(crate) const MIGRATE_FROM: Flag = Flag::valued(
    "--from",
    Kind::Words(&["agenix", "agenix-rekey", "sops-nix"]),
);
/// `--out <directory>`, where `migrate plan` writes.
pub(crate) const MIGRATE_OUT: Flag = Flag::valued("--out", Kind::Path);
/// `--rules <file>`, agenix's rules file.
pub(crate) const MIGRATE_RULES: Flag = Flag::valued("--rules", Kind::Path);
/// `--hosts <file>`, a Nix file of host configurations.
pub(crate) const MIGRATE_HOSTS: Flag = Flag::valued("--hosts", Kind::Path);
/// `--flake <directory>`, a local flake of host configurations.
pub(crate) const MIGRATE_FLAKE: Flag = Flag::valued("--flake", Kind::Path);
/// `--sops-config <file>`, sops's `.sops.yaml`.
pub(crate) const MIGRATE_SOPS_CONFIG: Flag = Flag::valued("--sops-config", Kind::Path);
/// `--subjects <file>`, the file naming each public key.
pub(crate) const MIGRATE_SUBJECTS: Flag = Flag::valued("--subjects", Kind::Path);
/// `--holder <user>`, who holds what several people or nobody can open.
pub(crate) const MIGRATE_HOLDER: Flag = Flag::valued("--holder", Kind::Free);
/// `--rename <source>=<name>`, once per renamed source.
pub(crate) const MIGRATE_RENAME: Flag = Flag::repeated("--rename", Kind::Free);
/// `--source-identity <file>`, once per identity the sources open with.
pub(crate) const MIGRATE_SOURCE_IDENTITY: Flag = Flag::repeated("--source-identity", Kind::Path);
/// `--target-identity <file>`, once per identity the outputs verify with.
pub(crate) const MIGRATE_TARGET_IDENTITY: Flag = Flag::repeated("--target-identity", Kind::Path);

/// `safix identity`.
pub(crate) const IDENTITY_VERB: Grammar = Grammar {
    name: "identity",
    form: "identity backup <age|pgp> <destination> --recipient <public-key>... [--age-key-file <recovery-key>] [--gnupg-home <recovery-keyring>] [--reason <text>] | identity restore <backup> [--age-key-file <recovery-key>] [--gnupg-home <recovery-keyring>]",
    summary: "verified independent recovery",
    forms: &[
        form(
            &[RECIPIENT, AGE_KEY_FILE, GNUPG_HOME, REASON],
            &[
                Kind::Words(&["backup"]),
                Kind::Words(&["age", "pgp"]),
                Kind::Path,
            ],
        ),
        form(
            &[AGE_KEY_FILE, GNUPG_HOME],
            &[Kind::Words(&["restore"]), Kind::Path],
        ),
    ],
};

/// `safix adduser`.
pub(crate) const ADDUSER: Grammar = Grammar {
    name: "adduser",
    form: "adduser <name> <recipient> [--host <hostname>]... [--yes]",
    summary: "declare a person who holds none",
    forms: &[form(&[HOST, YES], &[Kind::Free, Kind::Free])],
};

pub(crate) const SUCCESSOR: Flag = Flag::valued("--successor", Kind::User);
pub(crate) const DISCARD_ENTRIES: Flag = Flag::switch("--discard-entries");
pub(crate) const REMOVEUSER: Grammar = Grammar {
    name: "removeuser",
    form: "removeuser <name> [--successor <user> | --discard-entries] [--dry-run] [--yes]",
    summary: "remove a person and list exposed values",
    forms: &[
        form(&[SUCCESSOR, DRY_RUN, YES], &[Kind::User]),
        form(&[DISCARD_ENTRIES, DRY_RUN, YES], &[Kind::User]),
    ],
};

/// `safix enroll`.
pub(crate) const ENROLL: Grammar = Grammar {
    name: "enroll",
    form: "enroll [<user>] [--serial <n>] [--slot <n>] [--no-store-pin] \
           [--mirror-to-store] [--store-database <path>] [--pin-policy <p>] \
           [--touch-policy <p>] [--allow-disk-staging] [--trust-declared-recipients] \
           | enroll [<user>] --plugin <name> [--identity <file>] [--recipient <age1...>] \
           [--anchor <name>] [--allow-disk-staging] [--trust-declared-recipients]",
    summary: "a hardware key, proven",
    forms: &[
        form(
            &[
                SERIAL,
                SLOT,
                NO_STORE_PIN,
                MIRROR_TO_STORE,
                STORE_DATABASE,
                PIN_POLICY,
                TOUCH_POLICY,
                ALLOW_DISK_STAGING,
                TRUST_DECLARED_RECIPIENTS,
                OTP,
                OTP_SLOT,
                CHALLENGE_RESPONSE,
                PROGRAM_OTP,
                HMAC_SHA1,
            ],
            &[Kind::User],
        ),
        form(
            &[
                PLUGIN,
                IDENTITY,
                PLUGIN_RECIPIENT,
                ANCHOR,
                ALLOW_DISK_STAGING,
                TRUST_DECLARED_RECIPIENTS,
            ],
            &[Kind::User],
        ),
    ],
};

/// `safix group`.
pub(crate) const GROUP: Grammar = Grammar {
    name: "group",
    form: "group add|remove <group> <subject>",
    summary: "edit a group's membership",
    forms: &[form(
        &[],
        &[Kind::Words(&["add", "remove"]), Kind::Group, Kind::Subject],
    )],
};

/// `safix rotate`.
pub(crate) const ROTATE: Grammar = Grammar {
    name: "rotate",
    form: "rotate [--yes] [--allow-disk-staging] [--deploy [--push] [--json]] [<user>] <name> | \
           rotate --retire [--offline] [--yes] [--json] [<user>] <name> | \
           rotate --abandon [<user>] <name> | \
           rotate --due [--yes] [--allow-disk-staging] [--deploy [--push]] [--notify JSON] [<user>] | \
           rotate --due --dry-run [--json] [<user>] | \
           rotate --exposed [--yes] [--allow-disk-staging] | \
           rotate --accept-exposure [<user>] <name> --reason <text>",
    summary: "mint a new value for an aged one",
    forms: &[
        leading(&[RETIRE, OFFLINE, YES, JSON], USER_ENTRY),
        leading(&[ABANDON], USER_ENTRY),
        leading(
            &[YES, ALLOW_DISK_STAGING, ROTATE_DEPLOY, PUSH, JSON],
            USER_ENTRY,
        ),
        leading(
            &[
                DUE,
                YES,
                ALLOW_DISK_STAGING,
                ROTATE_DEPLOY,
                PUSH,
                HOST_NOTIFY,
            ],
            &[Kind::User],
        ),
        leading(&[DUE, DRY_RUN, JSON], &[Kind::User]),
        leading(&[EXPOSED, YES, ALLOW_DISK_STAGING], &[]),
        form(&[ACCEPT_EXPOSURE, REASON], USER_ENTRY),
    ],
};

/// `safix rotation`.
pub(crate) const ROTATION: Grammar = Grammar {
    name: "rotation",
    form: "rotation set <user> <name> <policy> | rotation unset <user> <name>",
    summary: "declare how long a value lives",
    forms: &[
        form(
            &[],
            &[Kind::Words(&["set"]), Kind::User, Kind::Entry, Kind::Policy],
        ),
        form(&[], &[Kind::Words(&["unset"]), Kind::User, Kind::Entry]),
    ],
};

/// `safix upload`.
pub(crate) const UPLOAD: Grammar = Grammar {
    name: "upload",
    form: "upload <machine> --directory DIR --identity PATH | \
           upload <machine> --to ADDRESS [--identity PATH] [--force] [--allow-disk-staging]",
    summary: "seed a machine's host identity",
    forms: &[
        form(&[DIRECTORY, IDENTITY], &[Kind::Machine]),
        form(&[TO, IDENTITY, FORCE, ALLOW_DISK_STAGING], &[Kind::Machine]),
    ],
};

pub(crate) const USER_SCOPE: Flag = Flag::switch("--user");
pub(crate) const MACHINE: Flag = Flag::valued("--machine", Kind::Machine);
const OUTPUT: Flag = Flag::valued("--output", Kind::Path);
const GENERATE_KEY: Flag = Flag::switch("--generate-key");
const INITRD_KEY: Flag = Flag::valued("--initrd-identity", Kind::Path);
const SEALED_INITRD_KEY: Flag = Flag::valued("--sealed-initrd-identity", Kind::Path);
const ACCEPT_KEY: Flag = Flag::switch("--accept-unencrypted-identity");
const DISK_STORE: Flag = Flag::switch("--allow-disk-store");
const USER_STORE: Flag = Flag::valued("--user-store", Kind::User);
const ROTATE_REPO: Flag = Flag::valued("--rotate", Kind::Path);
pub(crate) const HOST_NOTIFY: Flag = Flag::valued("--notify", Kind::Free);
const TRUSTED_ROSTER: Flag = Flag::valued("--trusted-roster", Kind::Free);

pub(crate) const BUNDLE: Grammar = Grammar {
    name: "bundle",
    form: "bundle <name> --output DIR [--user [--machine NAME]] | bundle --all --output DIR",
    summary: "write a ciphertext-only installation bundle",
    forms: &[
        form(&[OUTPUT, USER_SCOPE, MACHINE], &[Kind::Machine]),
        form(&[OUTPUT, ALL_ENTRIES], &[]),
    ],
};
const JOBS: Flag = Flag::valued("--jobs", Kind::Free);
const KEEP_GOING: Flag = Flag::switch("--keep-going");
const DEPLOY_STATUS: Flag = Flag::switch("--status");
const CHANGED: Flag = Flag::switch("--changed");
const ROLLBACK: Flag = Flag::switch("--rollback-on-failure");
const DEPLOY_TAG: Flag = Flag::valued("--tag", Kind::Free);

const fn deploy_many(flags: &'static [Flag]) -> Form {
    Form {
        repeats_last: true,
        ..form(flags, &[Kind::Machine])
    }
}

pub(crate) const DEPLOY: Grammar = Grammar {
    name: "deploy",
    form: "deploy (<name>... | --all | --tag TAG) [--to ADDRESS] [--jobs N] [--keep-going] [--dry-run] [--json] [--changed] [--rollback-on-failure] | deploy --status (<name>... | --all | --tag TAG) [--to ADDRESS] [--jobs N] [--json] | deploy <person> --user [--machine NAME] [--to ADDRESS] [--dry-run] [--json]",
    summary: "install bundles over SSH",
    forms: &[
        form(&[TO, USER_SCOPE, MACHINE, DRY_RUN, JSON], &[Kind::Machine]),
        form(&[TO, JSON, CHANGED, ROLLBACK], &[Kind::Machine]),
        form(&[TO, JSON, JOBS, DEPLOY_STATUS], &[Kind::Machine]),
        deploy_many(&[JOBS, KEEP_GOING, DRY_RUN, JSON]),
        deploy_many(&[JOBS, KEEP_GOING, CHANGED, ROLLBACK, JSON]),
        deploy_many(&[DEPLOY_STATUS, JOBS, JSON]),
        form(
            &[ALL_ENTRIES, DEPLOY_TAG, JOBS, KEEP_GOING, DRY_RUN, JSON],
            &[],
        ),
        form(
            &[
                ALL_ENTRIES,
                DEPLOY_TAG,
                JOBS,
                KEEP_GOING,
                CHANGED,
                ROLLBACK,
                JSON,
            ],
            &[],
        ),
        form(&[ALL_ENTRIES, DEPLOY_TAG, DEPLOY_STATUS, JOBS, JSON], &[]),
    ],
};
macro_rules! setup {
    ($($flag:expr),*) => {
        form(
            &[
                $($flag,)*
                YES,
                FROM,
                TRUSTED_ROSTER,
                GENERATE_KEY,
                DISK_STORE,
                ROTATE_REPO,
                HOST_NOTIFY,
                ALLOW_DISK_STAGING,
            ],
            &[Kind::Words(&["setup"]), Kind::Machine],
        )
    };
}

pub(crate) const HOST_VERB: Grammar = Grammar {
    name: "host",
    form: "host setup <name> [--from DIR [--trusted-roster DIGEST]] [--user [--machine NAME]] [--generate-key] [--yes] \
           [--sealed-initrd-identity PATH | --initrd-identity PATH --accept-unencrypted-identity] \
           [--rotate DIR [--allow-disk-staging]] [--allow-disk-store] \
           [--fetch URL [--every INTERVAL] [--max-age INTERVAL] [--credential-file PATH]] [--notify JSON] | host fetch [--due] \
           | host seal-initrd PATH [--generate] [--replace] | host verify-initrd PATH [--from MANIFEST] \
           | host setup|remove --user-store NAME [--yes] \
           | host trust --from DIR [--trusted-roster DIGEST] [--user] | host trust --forget [--user] \
           | host update [name] --from DIR [--user [--machine NAME]] \
           | host rollback [--user] | host status [--user] [--json] | host remove [--user] [--yes]",
    summary: "manage local installation at boot or login",
    forms: &[
        form(
            &[Flag::switch("--generate"), Flag::switch("--replace")],
            &[Kind::Words(&["seal-initrd"]), Kind::Path],
        ),
        form(&[FROM], &[Kind::Words(&["verify-initrd"]), Kind::Path]),
        form(&[USER_STORE, YES], &[Kind::Words(&["setup", "remove"])]),
        setup!(USER_SCOPE, MACHINE, INITRD_KEY, ACCEPT_KEY),
        setup!(SEALED_INITRD_KEY),
        form(
            &[
                YES,
                FROM,
                TRUSTED_ROSTER,
                GENERATE_KEY,
                HOST_NOTIFY,
                Flag::valued("--fetch", Kind::Free),
                Flag::valued("--every", Kind::Free),
                Flag::valued("--max-age", Kind::Free),
                Flag::valued("--credential-file", Kind::Path),
            ],
            &[Kind::Words(&["setup"]), Kind::Machine],
        ),
        form(
            &[USER_SCOPE, FROM, MACHINE],
            &[Kind::Words(&["update"]), Kind::Machine],
        ),
        form(
            &[USER_SCOPE, FROM, TRUSTED_ROSTER],
            &[Kind::Words(&["trust"])],
        ),
        form(&[USER_SCOPE, FORGET], &[Kind::Words(&["trust"])]),
        form(&[DUE], &[Kind::Words(&["fetch"])]),
        form(&[USER_SCOPE, YES], &[Kind::Words(&["remove"])]),
        form(&[USER_SCOPE], &[Kind::Words(&["rollback", "status"])]),
        form(&[USER_SCOPE, JSON], &[Kind::Words(&["status"])]),
    ],
};

/// `safix provider`.
pub(crate) const PROVIDER: Grammar = Grammar {
    name: "provider",
    form: "provider | provider register | provider allow|revoke <directory>",
    summary: "serve secretspec's safix:// provider",
    forms: &[
        form(&[], &[]),
        form(&[], &[Kind::Words(&["register"])]),
        form(&[], &[Kind::Words(&["allow", "revoke"]), Kind::Path]),
    ],
};

pub(crate) const MANAGED: Flag = Flag::switch("--managed");

/// `safix install`.
pub(crate) const INSTALL: Grammar = Grammar {
    name: "install",
    form: "install <manifest> [--check-mode=off|manifest|document|signed] \
           [--ignore-passwd] [--dry-run] [--managed] | install --retire [--user]",
    summary: "what an activation runs",
    forms: &[
        form(
            &[CHECK_MODE, IGNORE_PASSWD, DRY_RUN, MANAGED],
            &[Kind::Path],
        ),
        form(&[RETIRE, USER_SCOPE], &[]),
    ],
};

/// `safix schema`.
pub(crate) const SCHEMA: Grammar = Grammar {
    name: "schema",
    form: "schema [<name>]",
    summary: "print a published JSON Schema",
    forms: &[form(&[], &[Kind::Free])],
};

/// The shells `safix completions` prints a script for.
pub(crate) const SHELLS: &[&str] = &["bash", "zsh", "fish", "nushell"];
/// `--candidates`: the callback a completion script makes.
pub(crate) const CANDIDATES: Flag = Flag::switch("--candidates");

/// `safix completions`.
pub(crate) const COMPLETIONS: Grammar = Grammar {
    name: "completions",
    form: "completions bash|zsh|fish|nushell | completions --candidates -- <word>...",
    summary: "print a shell's completion script",
    forms: &[
        form(&[], &[Kind::Words(SHELLS)]),
        Form {
            flags: &[CANDIDATES],
            slots: &[Kind::Free],
            repeats_last: true,
            flags_first: true,
        },
    ],
};

/// Every verb, in the order the help lists them.
pub(crate) const ALL: &[&Grammar] = &[
    &INIT,
    &ADD,
    &SET,
    &IMPORT,
    &EDIT,
    &GET,
    &VIEW,
    &RUN,
    &ENV,
    &CREDENTIAL,
    &LIST,
    &LOG,
    &GENERATE,
    &CHECK,
    &SIGN,
    &TRUST,
    &FIX,
    &MERGE,
    &PRUNE,
    &AUDIT,
    &SYNC,
    &KEYGEN,
    &MIGRATE,
    &IDENTITY_VERB,
    &ADDUSER,
    &REMOVEUSER,
    &ENROLL,
    &GROUP,
    &ROTATE,
    &ROTATION,
    &UPLOAD,
    &BUNDLE,
    &DEPLOY,
    &HOST_VERB,
    &COMPLETIONS,
    &SCHEMA,
    &PROVIDER,
    &INSTALL,
];
