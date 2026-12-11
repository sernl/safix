# Design

## Context

Arguments are parsed by hand.
The workspace declares no argument-parsing crate (`Cargo.toml` `[workspace.dependencies]` lists `miette`, `secrecy`, `serde`, `serde_json`, `serde_norway`, `thiserror`, `tokio`, `zeroize`, `rustix`, `signal-hook`, `proptest`, `regex-lite`).
`crates/safix/src/main.rs` already holds one table, `VERBS` (`main.rs:120-226`), whose entries carry a verb's word, its `-h` text and its function; dispatch, `-h` and the unknown-subcommand refusal all read it, and its documentation records why: `edit` once dispatched while missing from the refusal.
Everything below the verb word is not tabled.
Each verb function walks its own arguments, spells its flags as string literals in its own `match` (55 `"--` literals in `main.rs`), and names its usage form in a local `const FORM` used by `Refusal::Usage`.
The global options `--entry` and `--nixpkgs` are read as a prefix by `parse_globals` (`main.rs:290-311`).
Some grammar depends on the declarations: a lone argument to `generate`, `view` or nameless `edit` is a user when a user by that name is declared and an entry otherwise (`Grammar`, `main.rs:434-456`); `sync` and `audit` take a target keyword and then mapping names (`parse_dispatch`, `main.rs:727-810`).

Every name the operator types comes from an attribute of `flake.safix.lib` read by `Nix::eval_json` (`crates/safix-core/src/nix.rs:293`): `placements` (users and the entries each holds), `subjects` (machines, services, groups), `rotation` (policy names), and one attribute per bridge target whose mappings are keyed by identifier.
`Workspace::discover_with` (`workspace.rs:79-90`) evaluates `vaultDeclared` before anything else, so constructing a `Workspace` costs one evaluation even when the caller wants none.
A cold flake evaluation of these attributes takes seconds; the flake evaluation cache makes a repeated one cheaper but not free, and an `--entry` file has no evaluation cache at all.

The name alphabet `flake.safix.lib.nameRegex` is `[a-z0-9][a-z0-9_-]*` (`modules/flake/safix/resolve.nix:186`) and is enforced on user, subject, recovery-anchor and entry names.
It is not enforced on bridge mapping identifiers (attribute names under `flake.safix.<target>.mappings`, checked only against the reserved target words, `bridge.nix:430`) or on rotation policy names (attribute names under `flake.safix.rotation`).
A Nix attribute name may contain any character, including `$(`, a backtick, `;`, a space and a newline, so a repository can declare today a mapping whose name is a shell command.

The picker's settings file (`crates/safix/src/picker/settings.rs`) is the precedent for a user-owned file that holds names: `XDG_STATE_HOME` or `$HOME/.local/state`, directory `0700`, file `0600`, outside the repository "where it would be a candidate for a commit".
SHA-256 is computed in-house (`crates/safix-core/src/digest.rs`).

The pinned nixpkgs (`0bb2eedc`) carries bash 5.3p20, zsh 5.9.2, fish 4.9.3 and nushell 0.116.1, and its `installShellFiles` accepts `--bash`, `--zsh`, `--fish` and `--nushell`, installing to `share/bash-completion/completions/`, `share/zsh/site-functions/`, `share/fish/vendor_completions.d/` and `share/nushell/vendor/autoload/`.
The integration suite already drives the binary through a pseudo-terminal inside the build sandbox (`crates/safix/tests/harness/mod.rs`), and `crates/safix/tests/support/nix-stub.rs` stands in for `nix` by attribute.

secretspec's behaviour, read for the user-visible contract only: its scripts call the binary back with `SECRETSPEC_COMPLETE=<shell>` on every Tab, the binary parses the line with the same command definition it runs with and prints candidates, secret names carry their description, and profiles and scopes are read from the manifest found from the working directory upwards (`secretspec/src/cli/completion.rs:27-80,321-337`).
It reads a TOML file, so it needs no cache.

## Goals / Non-Goals

**Goals:**

- One spelling of every verb, flag and positional slot, read by the parser, the help checks and the completion engine, with checks that fail when they disagree.
- Name completion that costs no evaluation when a fresh cache exists, and never evaluates on a line that would not evaluate the same declarations when run.
- Nothing a repository declares can become shell syntax on the operator's command line.
- bash, zsh, fish and nushell, each exercised by a flake check.

**Non-Goals:**

- Completing values, file contents, recipients, card serials or anything that is not a declaration name or a fixed word.
- PowerShell and elvish: neither is a shell this project's users are known to run, and neither can be driven in the pinned sandbox without a second check harness.
- Descriptions for dynamic candidates: a description is text from the repository drawn by the shell, and the shells differ in how they render control bytes in it.
- Changing any refusal text, exit code or parse result of an existing verb.

## Decisions

### The engine lives in the binary and each script is a static shim

`safix completions <shell>` prints a script that collects the words of the current line up to the cursor and runs `safix completions --candidates -- <word>...`; the binary works out which slot the last word is in and prints its candidates.
The scripts are four static files compiled in with `include_str!`, containing no verb, flag or name.

Alternative: generate per-shell scripts from the table, with the grammar (which slot is the cursor in, is the lone argument a user) written in each shell's language and only name lists fetched from the binary.
Rejected because the slot logic depends on the declarations (`Grammar`) and on the global prefix, and four implementations of it in four languages are four places to drift and four to test, where the shim approach has one implementation in Rust, unit-testable without any shell.
It is also secretspec's model, so the user-visible behaviour matches.

### The callback is a flag of the `completions` verb, not a hidden verb

The callback is `safix completions --candidates -- <word>...`.
The usual alternative is a hidden verb such as `safix __complete <kind>`.
A hidden verb would be a word dispatch accepts and the unknown-subcommand refusal does not name, which is exactly the disagreement the `VERBS` table exists to prevent, and the existing requirement makes `install` the only machine-facing verb so that the mark means something.
A flag of a listed verb is documented by that verb's help and needs no exception in either requirement.

The callback receives the whole line rather than a kind, because only the engine knows the kind: `safix get alice <Tab>` wants alice's entries and `safix get <Tab>` wants users and the default user's entries.
For drills and debugging, the same flag on a line such as `safix sync clan ''` already isolates a kind.

### The grammar table extends `VERBS`, and the parser reads flags only through it

`crates/safix/src/grammar.rs` defines the table types; `Verb` gains three fields:

- `form`: the usage form string each verb now holds as a local `FORM`, moved unchanged, so every pinned `safix::usage` refusal text stays byte-identical.
- `summary`: the verb's one-line meaning, which the scaffold line carries and completion shows beside the verb in zsh, fish and nushell.
- `forms`: the alternatives of the verb (for example `keygen`'s four, `upload`'s two), each a list of flags and a list of positional slots.

A flag is its spelling, whether it takes a value and of what kind, whether it repeats, whether its value is joined with `=` (`install --check-mode=`), and whether it is offered (the `enroll` OTP spellings are tabled so the parser can refuse them by name, and are never offered).
A slot or a flag value has a kind: user, entry of a user, user-or-entry (the `Grammar` rule), bridge target, mapping of a target, rotation policy, machine, group, subject, profile, scope, fixed words (`--direction`'s three values, `identity`'s `backup|restore`, `age|pgp`), a path left to the shell, a command left to the shell (after `run --`), or free text with no completion (`adduser <name> <recipient>`).
The global options (`--entry`, `--nixpkgs`, `-h`, `--help`, `--version`, and `toml-declarations`' `--profile`) are a second table read by `parse_globals`.

Each verb's flag loop changes from matching the token to matching the result of looking the token up in its own table entry: a token the table does not hold is never recognised, whatever the loop spells.
The loops otherwise keep their shape, their order of checks and their refusals.

Alternative: derive the usage form from the table.
Not taken in this change: the forms carry alternation and prose (`keygen`'s four alternatives in one line) that a renderer would have to reproduce byte for byte to keep the pinned refusals, and the token check below catches the drift that derivation would prevent.

Alternative: refactor each verb into a pure `parse` returning a typed value and a `run` taking it, then test parse directly.
Not taken: it is the cleaner end state, but it rewrites twenty functions to obtain what the probe below proves against the built binary, and it would land in the same files the sibling verb changes are editing.

### Three checks hold the parser, the table and the help to one another

1. Nothing outside the table spells a flag.
   A unit test in `crates/safix/src/main.rs` reads `include_str!("main.rs")` and fails on any string literal that begins with `"-` followed by a letter, or `"--` followed by a letter; the bare `"--"` and `"-"` used as separators and prefix tests are not spellings and stay legal.
   This is a source scan, and the repository has the precedent of one guarding a structural rule (`there_is_no_fallback_to_a_named_program`, `crates/safix-core/src/edit.rs`); it is what makes "the parser recognises only tabled flags" hold for the next verb someone adds.
2. Every tabled flag is accepted by its parser.
   An integration test, `every_tabled_flag_is_accepted_by_its_verb`, builds for each form one witness invocation: every flag of the form once, a value of its kind (the first fixed word, or a placeholder), and a placeholder for each required slot.
   It runs the built binary in an empty directory outside any repository, with `HOME`, `XDG_*` and every tool override (`SAFIX_NIX`, `SAFIX_GIT`, `SAFIX_SOPS`, `SAFIX_AGE`, `SAFIX_AGE_KEYGEN`, `SAFIX_GPG`, `SAFIX_GPGCONF`, `SAFIX_SSH_TO_AGE`) pointed at a stub that exits 97, and fails when the refusal code is `safix::usage`, `safix::unknown_option` or `safix::option_needs_value`.
   A form whose witness reaches the repository lookup or a stub has been parsed.
3. The table, the form and the help agree.
   A unit test asserts that every flag spelling and fixed word in a verb's table entry occurs in its `form` and in its `-h` text, that every `--word` token in the `form` is tabled for that verb, that every verb's `summary` occurs on its scaffold line, and that every tabled spelling and fixed word matches the shell-inert alphabet extended by `=`.

The completion engine reads the same table, so it cannot disagree with it.

### Not clap

clap with `clap_complete` would give completion for every shell from a derive.
Against it:

- Dependency weight.
  `clap` 4 brings `clap_builder`, `clap_lex`, `anstream`, `anstyle`, `anstyle-parse`, `anstyle-query`, `colorchoice`, `utf8parse`, `strsim` and `is_terminal_polyfill`, and dynamic name completion needs `clap_complete`'s `unstable-dynamic` feature, whose API is declared unstable.
  `openspec/specs/rust-supply-chain/spec.md` makes each a recorded decision, and the command today has seven direct dependencies.
- A rewrite of every parser whose behaviour is pinned.
  The lone-argument rule is decided by the declarations, the global options are a prefix, `-h` is honoured anywhere on the line, the OTP spellings are refused by name, and every refusal is a typed `Refusal` with a stable code and exit status 1; clap's error path, its exit status 2 and its own messages would each have to be overridden, and the integration suite asserts the current texts.
- The result would still need the name cache and the alphabet filter below, which are most of this change.

### Names come from attributes already evaluated, one kind per evaluation

The engine maps a slot kind to the attribute that answers it: users and entries to `safix.lib.placements`, machines, services and groups to `safix.lib.subjects`, policies to `safix.lib.rotation`, a target's mappings to that target's attribute, profiles and scopes to `safix.lib.contract` (from `toml-declarations`).
It evaluates through `Nix::eval_json` with the same target `--entry`, `SAFIX_ENTRY` or the flake gives a verb, and it does not construct a `Workspace`, so the `vaultDeclared` evaluation and its refusals are not paid on a Tab.
The default user for the user-or-entry slot is computed by the same rule `Workspace::default_user` applies, over the cached names and the login name; the rule is moved to a function over `Placements` both call.

Alternative: a new projection attribute `safix.lib.completionNames` holding every name in one small evaluation.
Rejected: it adds an attribute both resolvers must emit and the hermetic stub must dispatch, for a saving that only matters on a cold cache, and one kind per Tab is what a line needs.

### Tab evaluates only where Enter would

A miss on a name slot evaluates synchronously.
A name slot exists only on a verb that evaluates those declarations when run, and the target is the one the run would use, so the Tab runs nothing the operator is not about to run by pressing Enter.
Verbs, flags and fixed words need no evaluation and complete in any directory.

The evaluation runs with standard input from `/dev/null`, so a flake's `nixConfig` question cannot read the operator's keystrokes, and with standard error discarded, so nothing is drawn over the command line.
There is no deadline: the operator interrupts a slow completion with Ctrl-C (task 4.6 confirms this per shell), and a deadline would kill an evaluation that the next Tab would have to start again.

Alternative: never evaluate on Tab and fill the cache only as a by-product of verb runs.
Rejected: it adds no safety under the rule above, and it would leave the names stale after every edit until some verb happened to load the same attribute.

Alternative: refill in a detached background process and answer from the stale cache meanwhile.
Rejected: a process outliving the shell's completion function is surprising, races with the next Tab, and would serve names the declarations no longer hold.

### The cache key is the evaluation target and the tracked tree's git state

One cache file per repository and evaluation target, named by the hex SHA-256 of the canonical repository root and the canonical `--entry` path (if any), so the name reveals neither.
Each file records the key it was filled under and the names per kind.

For a flake target, a git flake evaluates the tracked files of the working tree and the inputs `flake.lock` pins, and `flake.lock` is tracked; so the key is SHA-256 over the safix version, the resolved `nix` program, the target, `HEAD`'s object id, the output of `git status --porcelain=v2 -z --untracked-files=no` (which names every tracked path whose index or working copy differs and the index object ids), and the size, modification time in nanoseconds and inode of each such path.
That is two git subprocesses and a few `stat` calls, tens of milliseconds, and no `nix` subprocess.
A change of content without a change of size, time or inode is the one case it misses; a change of time without content only costs a refill.

For an `--entry` target, the file may import paths outside the repository and read `NIX_PATH`, so the key adds the entry file's size, time and inode, `NIX_PATH` and the `--nixpkgs` reference, and a cache filled under an `--entry` target is also stale ten minutes after it was written.

For a `safix.toml` read by the Rust resolver, `safix_core::declaration_file::load` reads names without a subprocess in milliseconds, so there is no cache.
A `safix.toml` that asks for the Nix resolver is a flake target.

A key mismatch is a miss: stale names are not offered.
The flake check that compares the two resolvers on one `safix.toml` (owned by `toml-declarations`) is what makes names read by either resolver the same names.

Alternative: `nix flake metadata --json`'s `narHash` of the source.
Rejected: it is a `nix` subprocess that copies a dirty tree into the store on every Tab, which is the cost the cache exists to avoid.

### The cache is the caller's alone and never in the repository

Location: `$XDG_CACHE_HOME/safix/completion/` when `XDG_CACHE_HOME` is absolute, `$HOME/.cache/safix/completion/` otherwise, on every platform, following the basedir rule the picker's settings already follow.
The directories are created `0700` and each file is written `0600` to a temporary name in the same directory and renamed, so no reader sees a partial file and the mode is never wider than `0600`.
Before reading or writing, the engine checks that the directory and the file are owned by the effective uid and grant nothing to group or other; otherwise the cache is ignored and not written.
A cache directory that resolves inside the repository root or the `SAFIX_VAULT_ROOT` is never used, so a `HOME` or `XDG_CACHE_HOME` inside the repository disables caching rather than putting names where `git add -A` would commit them.
`SAFIX_COMPLETION_CACHE=off` disables reading and writing for an operator who wants no names on disk at all; each name Tab then evaluates.

Names are metadata, not values, and the picker already writes the last chosen entry name to the state directory with the same modes.
Entry names can still say what a person holds, which is why the cache is owner-only, why the file name is a hash, and why there is an off switch.

Alternative: `$XDG_RUNTIME_DIR`, memory-backed and cleared at logout.
Rejected: macOS has no such directory, two locations would double the rules and their tests, and the owner-only check above is what protects a name, not the medium.

### Every dynamic candidate is shell-inert or not offered

The engine prints a dynamic candidate only when it matches `[A-Za-z0-9_][A-Za-z0-9_.@+-]*`.
None of these characters is special to bash, zsh, fish or nushell in an unquoted word, none is in bash's default `COMP_WORDBREAKS` (`"'><=;|&(:` and whitespace), and the first character cannot be `-`, so no candidate reads as an option either.
Names outside it are dropped silently; the operator types them, quoted, as today.
The filter is applied when names are written to the cache and again when they are printed, so a cache file planted with the right key and permissions still cannot inject.
Today it can only drop a mapping identifier or a rotation policy name, because every other kind is held to `nameRegex`, and a `safix.toml` normalizes every name it carries to `nameRegex` (`toml-declarations`).

The shims add a second layer that does not depend on the filter:

- bash reads candidates with `mapfile -t` into `COMPREPLY`, never through an unquoted `$(...)` that would glob a `*` against the working directory, and never through `eval`.
- zsh passes them to `compadd` without `-Q`, so zsh quotes anything special.
- fish reads them from a command substitution in `complete -a`, which splits on newlines and expands nothing, and fish escapes what it inserts.
- nushell parses the lines into records in a custom completer, and inserts each as a quoted value when it needs quoting.

Alternative: quote per shell instead of filtering.
Rejected: four quoting implementations, each with its own corner cases (bash's `COMP_WORDBREAKS`, a newline inside a name), where one alphabet check in Rust is a single rule with a single test, and the names it costs are ones `nameRegex` would already refuse anywhere else.

### Candidate mode never refuses and never writes to standard error

`--candidates` exits zero and prints nothing on any failure: no repository, an evaluation error, a parse it cannot place, an unreadable cache.
A refusal printed in the middle of an interactive line would be drawn over what the operator is typing, and an exit status is not something any of the four shells reports from a completion function.
The cost is that a broken declaration completes no names; `safix list` or `safix check` is where the operator sees why.

Candidate mode points its own file descriptor 2 at `/dev/null` before it does anything else, so every child inherits the same: git outside a repository, nix on a broken flake, and anything a library prints all go nowhere.
If `/dev/null` cannot be opened, nothing is offered.
Alternative: give each subprocess `Stdio::null()` for standard error.
Rejected: that silences only the calls completion knows about; `Git::repository_root` already inherits standard error for the verbs' sake, and the next helper reused here would draw over the line again.

`safix completions` with no shell, an unknown shell, or both a shell and `--candidates` is a `safix::usage` refusal like any other verb's, with the form `completions bash|zsh|fish|nushell | completions --candidates -- <word>...`.

### Each shell is tested the way it can be driven without a terminal, plus one terminal smoke

- bash: `bash --norc --noprofile -c` sources the script, sets `COMP_WORDS`, `COMP_CWORD`, `COMP_LINE` and `COMP_POINT`, calls the registered function, and prints `COMPREPLY`.
  No `bash-completion` package is required; the script uses `_get_comp_words_by_ref -n =:` for `=` handling when it is loaded and otherwise splits `COMP_LINE` up to `COMP_POINT`, because `COMP_WORDS` splits `--check-mode=d` into three words.
- zsh: `zsh -f -c` defines `compadd` and `_files` as functions that print their arguments, sets `words` and `CURRENT`, autoloads `_safix` from the printed script and calls it.
  This exercises the script's logic, not compsys; a second test drives `zsh -f -i` with `compinit` on a pseudo-terminal of its own (`setsid -w -c`), types `safix sync clan o` and Tab, moves to the start of the line, prefixes `print -r --` and reads the line zsh printed.
- fish: `fish --no-config -c 'source <script>; complete -C "safix get "'` prints candidates; `complete -C` is fish's own non-interactive entry point.
- nushell: `nu --no-config-file -c` sources the module and calls its completer function with a span list; nushell's line editor cannot be driven without a terminal, so the nushell check covers the completer and the protocol, not the insertion.

Each test puts the binary on `PATH`, uses the nix stub, and runs inside the integration derivation with the shells added through `integration.runOneWith`.

### The package installs the scripts by running the built binary

`modules/flake/rust.nix` adds `pkgs.installShellFiles` to `nativeBuildInputs` and, in `postInstall` (before `wrapProgram` in `postFixup`), runs `installShellCompletion --cmd safix --bash <($out/bin/safix completions bash) --zsh <(...) --fish <(...) --nushell <(...)`.
The block is guarded by `stdenv.buildPlatform.canExecute stdenv.hostPlatform`, the nixpkgs convention for build-time execution, so a cross build ships without completions rather than failing.
`completions <shell>` reads no environment, runs no tool and evaluates nothing, so running the unwrapped binary at build time is sound.

Alternative: commit the scripts and install them as files.
Rejected: the verb must print them anyway for operators who do not install the package, and two copies would be a drift a check would have to catch; `include_str!` is the one copy.

### Dependencies

One feature added to an existing crate, no crate added.
`rustix` gains its `stdio` feature for `rustix::stdio::dup2_stderr`, the safe wrapper candidate mode uses to point standard error at `/dev/null`; it adds no dependency and no `unsafe` to this workspace.
SHA-256 is `safix_core::digest`, the cache file is JSON through the `serde_json` the command already depends on, the ownership and mode checks use `std::os::unix::fs::MetadataExt` and `rustix::process::geteuid` from features already enabled (`process`, `fs`), and the shells are test-only inputs of a check derivation, not of the package closure.

## Depends on

- `toml-declarations` (confirmed by its author): one projection attribute `safix.lib.contract` with `profiles` and `scopes` keyed by name, emitted by both resolvers; profile and scope names follow `nameRegex`; every entry name a projection carries is normalized to `nameRegex`; discovery is `--entry`/`SAFIX_ENTRY` first (a `.toml` file selects the Rust resolver), then a `safix.toml` from the working directory up to the repository root (Rust resolver unless it says `resolver = "nix"`), then the flake; `safix_core::declaration_file::load` reads names without a subprocess; the global `--profile` option is that change's and joins the global table here.
  Assumed, not yet confirmed: when `--profile <p>` is on the line, an entry slot offers the entries of `contract.profiles.<p>`, which is how the verbs resolve an entry under a profile; if `toml-declarations` resolves it otherwise, the engine follows whatever function the verbs call.
- `process-delivery` (confirmed by its author): `run [<user>] (--scope <scope> | --only <entry>... | --all) [--allow-disk-staging] [--inherit-identity] -- <command> [args...]` and `env [<user>] (--scope <scope> | --only <entry>... | --all) --format <shell|dotenv|json|gha> [--allow-terminal]`; `<scope>` from `contract.scopes`, `<entry>` from the user's placements, a command after `--`.
  The three selections are three forms in the table.
- `machine-readable-output`, `import-and-init`, `reason-and-audit-log`, `secretspec-provider`, `builtin-generators`: each new verb or flag (`--json`, `schema`, `import`, `init`, `--reason`, `provider`) is a table entry.
  Whichever of these lands after this change adds its entries to the table, and the source scan fails if it spells a flag in its loop instead; whichever lands before is migrated into the table by task 1.2 here.
- `add-darwin-module` edits `flake.nix`'s module exports; this change edits only `modules/flake/rust.nix` among the Nix files, so the two do not overlap.

## Risks / Trade-offs

- [A cold first Tab on a large flake takes as long as `nix eval`] → It happens once per tree state; the cache makes the following Tabs cost two git calls, and Ctrl-C abandons it.
- [A name outside the shell-inert alphabet is never offered] → Only mapping identifiers and policy names can be outside it; the help says so and the operator types them quoted.
- [Tab in a freshly cloned repository evaluates that repository's flake] → Only on a name slot of a verb that evaluates the same flake when run, with stdin closed; verbs and flags complete without evaluating anything.
- [The cache leaks which entries exist to anything running as the same uid] → Same exposure as the picker's settings file and the repository itself; owner-only modes, hashed file names, and `SAFIX_COMPLETION_CACHE=off`.
- [The source scan is a text check and can be fooled by building a spelling at run time] → It guards against the ordinary mistake, adding a match arm; the probe catches the opposite direction, and review catches deliberate evasion.
- [The nushell check does not exercise insertion] → Stated in the help and the check's comment; nushell is in scope because its completer API is testable, and the alphabet filter, not nushell's quoting, is what keeps a name inert.
- [Sibling changes add verbs while this table is introduced] → The table is the merge point; the source scan turns a sibling's untabled flag into a failing check rather than a silent gap.

## Migration Plan

No migration: a new verb, a refactor of how existing parsers look flags up with their behaviour unchanged, and new files in the package output.
An operator gets completions by installing the package through a profile, NixOS, home-manager or nix-darwin, whose shell integration already reads the vendor directories, or by sourcing `safix completions <shell>` from a shell startup file.
Rollback is reverting the change; the cache directory can be deleted at any time.

## Open Questions

- Whether the ten-minute expiry for `--entry` targets is the right figure can be tuned after use without changing the spec, which states only that such a cache expires.
