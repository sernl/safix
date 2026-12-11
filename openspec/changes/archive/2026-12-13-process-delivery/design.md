# Design

## Context

See `proposal.md` for motivation and `specs/process-delivery/spec.md` for the requirements.

The runtime today hands a value to exactly two kinds of child.
A cryptographic backend receives it on a pipe (`crates/safix-core/src/sops/mod.rs`, `Sops::decrypt_document_json`), and a generator script or an editor receives a path inside a staging root (`crates/safix-core/src/staging.rs`, `Staging::establish` and `Staging::write`).
`rust-runtime` forbids plaintext in any child's environment, and `Secret` (`crates/safix-core/src/secret.rs:76`) has no accessor returning its bytes: every egress is a writer, and compile-time probes forbid `Debug`, `Display`, `Serialize` and string conversion.

Staging is registered before it is created (`staging.rs:213-224`), swept from `scratch::cleanup` on return, panic and the two caught signals, and refused on a mount `statfs` does not report as tmpfs or ramfs (`staging.rs:122-126`).
On darwin every path answers "not memory-backed", so staging refuses without `--allow-disk-staging` (`staging.rs:112-120`); with the acknowledgement and no `SAFIX_STAGING_DIR`, `establish` takes the first candidate, `/dev/shm`, which does not exist there (`staging.rs:135-147,196-198`), so the acknowledged path fails with `safix::staging_unusable` today.
Files are created `0600`; `scratch::shred` opens each file for writing before unlinking it (`scratch.rs:241-263`), so a `0400` file would be unlinked without being overwritten.

`crates/safix/src/abort.rs` catches `SIGINT` and `SIGTERM` on a `signal-hook` iterator thread, sweeps the registry and exits 130 or 143; `SIGHUP` and `SIGQUIT` keep their default dispositions.
`generate.rs:751-769` (`stopped`) reads a child's own termination signal as the run's interruption, because a keyboard interrupt reaches the whole foreground process group.

The installer already renders a template over several `Secret`s in two passes, measuring then writing into one `Zeroizing` buffer (`crates/safix-core/src/install.rs:695-724`), and extracts a key from a decrypted JSON document over a zeroizing buffer (`install.rs` `extract_key`, `ciphertext.rs:568` `extract_json`).
`base64.rs` is an in-house strict standard-alphabet codec held to the RFC vectors.

The workspace forbids `unsafe` in every crate (`rust-runtime`), and `rustix` is built with `std`, `termios`, `pipe`, `fs`, `process`, `pty` and `mount` (`Cargo.toml:49`).

secretspec 0.22.0 at `23ace6d` is the behavioural reference: `run` forwards `SIGTERM`, `SIGINT` and `SIGHUP` unconditionally (`secretspec/src/secrets.rs:85-120`), maps a signal death to `128 + n` (`secrets.rs:140-155`), strips scope-excluded names from the inherited environment (`secrets.rs:8300-8307`), stages `as_path` values as `0400` files in the system temporary directory by default with memory-backed storage opt-in (`secretspec/src/file_lease.rs:115-200`), resolves the whole profile when no scope is named, and filters child output against at most 64 KiB of patterns (`secretspec/src/redaction.rs:16`), described in its own reference as not covering transformed values or other channels.

## Goals / Non-Goals

**Goals:**

- One process, or one output, receives exactly the entries the operator selected, and nothing that would open more.
- No existing guarantee weakens: the backend still sees only pipes, staging keeps its rules, and the one new environment egress is reachable from one module through one type.
- Every channel's exposure is written down where an operator meets it.

**Non-Goals:**

- Output redaction of the child's standard output and error (see the decision below).
- Generation, prompting or storing at delivery time; `run` and `env` are reading verbs.
- A long-lived agent or daemon, a socket protocol, or a value cache.
- Delivering to more than one child, or to a process `run` did not start.
- Killing the child when safix itself is killed with `SIGKILL`; this needs `PR_SET_PDEATHSIG` in a `pre_exec` hook, which is `unsafe`.
- A Nix-native option for scopes; a Nix consumer names scopes through the declaration file `flake.safix.declarationFile` points at, which `toml-declarations` reads with `builtins.fromTOML`.

## Decisions

### Two verbs over one library pipeline

A new module `crates/safix-core/src/deliver/` owns selection, variable naming, the delivery pipeline, the child and the four formats; `crates/safix/src/main.rs` gains two `Verb` rows after `view` and parses flags only.
`run` and `env` call the same two steps, `deliver::plan(workspace, user, selection) -> Plan`, which decrypts nothing, and `Plan::decrypt(files) -> Delivery`, so a variable, a refusal or an applied field cannot differ between them.
The gap between the two steps is where the command settles the reason and records the access, so that the record precedes the decryption it describes.
Alternative considered: implement `env --format shell` as `run -- env` piped through a formatter.
Rejected because the formatter would parse an environment dump, losing the distinction between a delivered and an inherited variable, and because it starts a child for a verb that needs none.

### Selection is explicit, with no default

`run` and `env` take exactly one of `--scope <scope>`, repeated `--only <entry>`, or `--all`, and refuse `safix::selection_required` otherwise.
secretspec resolves the whole profile when no scope is given, and its documentation calls scopes "secret minimization, not an authorization boundary".
For a tool whose purpose is custody, an omitted flag that delivers every entry a person holds is the least-privilege failure in its most common form: a habit typed once in a shell history.
`--all` keeps the whole set one flag away, so the cost of the rule is three characters, and the flag states what is being accepted.
Alternative considered: default to a scope named `default` when the declaration file declares one.
Rejected because the selection would then depend on a file a cloned repository supplies, and a scope rename would silently widen or narrow what a CI job receives.
Alternative considered: default to `--all` with a warning on standard error.
Rejected because warnings in a CI log are read after the fact.

### The variable is the contract's, checked before any decryption

The name is `safix.lib.contract.profiles.<profile>.<entry>.variable`, which `toml-declarations` always fills: the declaration's `variable = "..."` override, the env-shaped key verbatim for a key such as `DATABASE_URL`, and otherwise the entry name uppercased with `-` replaced by `_`.
With no declaration file the contract is empty and `deliver` derives the same default from the placement's name, so a Nix-only consumer gets `GRAFANA_ADMIN_PASSWORD` for `grafana-admin-password`.
`deliver::refused_variable(name) -> bool` is the one predicate: false only for `[A-Za-z_][A-Za-z0-9_]*` names off the reserved list.
The reserved list is one constant, `deliver::RESERVED_VARIABLES`, plus the prefixes `LD_`, `DYLD_`, `BASH_FUNC_` and `SAFIX_`; it holds the names the dynamic loader, a POSIX shell or a common interpreter executes or searches by (`PATH`, `IFS`, `ENV`, `BASH_ENV`, `PS4`, `PROMPT_COMMAND`, `SHELLOPTS`, `BASHOPTS`, `CDPATH`, `NODE_OPTIONS`, `PYTHONSTARTUP`, `PYTHONPATH`, `PERL5OPT`, `PERL5LIB`, `RUBYOPT`, `RUBYLIB`, `JAVA_TOOL_OPTIONS`, `GIT_SSH_COMMAND`, `GIT_EXEC_PATH`).
`import-and-init` calls the same predicate so that `init` never declares a variable `run` would refuse.
Collisions are checked over the selected set after names are resolved and before the first decrypt, so a refusal costs no identity use.
Alternative considered: rewrite an invalid name, for example by prefixing `_` to a leading digit.
Rejected because a rewritten name is one the application was not written to read, and the failure would appear as a missing variable inside the child rather than as a refusal naming the entry.
Alternative considered: no reserved list.
Rejected because a stored value delivered as `LD_PRELOAD` or `BASH_ENV` changes what the child executes, so the selection of an entry would become the selection of code.

### The delivery pipeline: decrypt, decode, extract, compose, place

For each selected entry, and for each entry a selected one needs as an input, `deliver` decrypts through the existing `Workspace` read path into a `Secret`, then applies the contract's fields in secretspec's order (`configuration.mdx`, "Structured Extraction"): `encoding` decoding, then `extract`, then `composed`; an entry whose contract placement is null (`toml-declarations` marks a derived entry this way) is not decrypted itself.
Each step consumes `Secret`s and produces a `Secret`, working inside a `Zeroizing` buffer as `install.rs:695-724` does.
Decoding extends `base64.rs` with the URL-safe alphabet and adds a strict lowercase-or-uppercase hex decoder beside it, each accepting exactly one trailing LF or CRLF as secretspec does; no codec crate is added (`rust-supply-chain`, decision 6).
JSON extraction reuses `ciphertext::extract_json` generalised from `/`-separated keys to RFC 6901 pointers (`~0`, `~1` escapes); INI extraction is a new reader of `[section]` and `key = value` lines over bytes, which `fuzz-parsers` is asked to cover.
Composition parses the template with `declaration_file::composed::parse` from `toml-declarations` into literal and reference segments, so the grammar has one implementation, and renders them with the installer's two-pass approach, resolving each reference against the delivered variables of the same profile and refusing an unknown one with `safix::composition_unresolved`; a reference to an `as_path` entry inserts its staged path, so the input is staged even when it is not selected, as secretspec does.
Required values, defaults and presence groups are judged over the resolved set in one pass, so every missing entry is named at once.
`type` and `generate` change nothing at delivery: a missing value is `safix::value_missing`, naming `safix generate` where the entry has a generator or `generate`, otherwise `safix set`.
Alternative considered: compute composition and extraction in the Nix resolver.
Rejected because both need plaintext, and the resolvers see only declarations.

### Binary and age documents are files by default

With no declaration file, a placement whose format is `binary` or `age` is delivered with `as_path` true; with a declaration file the declared `as_path` holds, and a NUL byte in a value bound for the environment is `safix::value_not_environment_safe`.
`toml-declarations` confirmed that contract-less defaults beyond `variable` and `required` are this change's to define.
Alternative considered: refuse every binary entry without an explicit `as_path`.
Rejected because a Nix-only consumer has no declaration file to state it in, and a whole binary document is a file in every consumer that reads one.

### One environment egress, through a command type that cannot be printed

`Secret` gains one method, `set_in(&self, child: &mut deliver::Child, variable: &str)`, which passes its bytes borrowed, as an `OsStr` (`std::os::unix::ffi::OsStrExt`), to the wrapped `std::process::Command::env`; a NUL is refused with `safix::value_not_environment_safe` before the child is built.
No intermediate copy is made: the standard library copies the value into its own map and again into the array it hands `execve`, and frees both without zeroing, which is the row "`run`, a variable, inside safix" in the exposure table below.
`deliver::Child` wraps the `Command`, is constructed only inside `deliver`, and implements none of `Debug`, `Display` or `Serialize`, with the same `probe.rs` const assertions `Secret` carries, because `Command`'s `Debug` prints its environment.
The standard library copies the value into its own `CommandEnv` map and into the `envp` array at spawn, and frees both without zeroing.
This residue is accepted and stated: the child's `/proc/<pid>/environ` holds the same bytes for the child's whole lifetime and is readable by the same principals, so zeroing safix's copy would not change who can read the value.
`Child` is dropped immediately after `spawn` returns, so those copies are freed before the wait begins.
Alternative considered: build `envp` from zeroizing buffers and call `execve` directly.
Rejected because it needs `unsafe` or `rustix`'s `runtime` feature, whose `execve` is itself `unsafe`, and the workspace forbids both.
Alternative considered: pass values on a pipe to a small exec shim that sets its own environment.
Rejected because the shim's environment is the same exposure, and the shim is a second binary to pin.

### The child shares safix's process group and descriptors

The child is spawned with all three standard descriptors set to `Stdio::inherit()` explicitly, in safix's own process group, with no new session.
An interactive program run under `run` therefore keeps its terminal, and the terminal's job control and keyboard signals reach it directly.
`run` exits with the child's code, `128 + n` for death by signal `n` (the shell's convention, and secretspec's), 127 where `spawn` reports `NotFound` and 126 where it reports `PermissionDenied`; the refusal for the latter two names the command and nothing else.
A refusal raised by safix before the spawn carries its `safix::` code on standard error, which is how a script tells it from a child that exited with the same number.
Alternative considered: `setsid` or a new process group, with safix relaying terminal signals.
Rejected because the child would lose its controlling terminal or need `tcsetpgrp` handoffs, and an editor or a REPL under `run` would break.

### Signals: forward what the terminal did not already deliver

`scratch` gains a registered delivery child, `scratch::deliver_to(pid)` and `scratch::delivered()`, set after `spawn` and cleared after the wait.
`abort::catch_signals` catches `SIGINT`, `SIGTERM`, `SIGHUP` and `SIGQUIT` for every verb.
While a delivery child is registered, the handler thread forwards instead of exiting: `SIGTERM` always, and `SIGINT`, `SIGQUIT` and `SIGHUP` only when `rustix::termios::tcgetpgrp` on the controlling terminal (opened as `/dev/tty`, falling back to standard input) does not equal `rustix::process::getpgrp()`.
The foreground case is the terminal's own delivery, which already reached the child in the same process group; forwarding again would hand a program its interrupt twice, and a Python program receiving a second `KeyboardInterrupt` inside its cleanup handler abandons the cleanup.
Forwarding uses `rustix::process::kill_process`, which is safe.
The main thread waits on the child, then drops the staging root, clears the registration and exits with the child's status; the handler never sweeps while a child is registered, because the child is still reading the files.
With no delivery child, `SIGHUP` exits 129 and `SIGQUIT` exits 131 after the same sweep `SIGINT` and `SIGTERM` get, which closes two existing paths on which a staging root outlived an `edit` and a `SIGQUIT` wrote a core image of a process holding plaintext.
Alternative considered: forward all three unconditionally, as secretspec does.
Rejected for the double delivery above.
Alternative considered: decide by the signal's origin (`si_code`), forwarding only signals a process sent.
Rejected because `signal-hook` exposes origin only under `extended-siginfo`, whose `extended-siginfo-raw` feature compiles a C shim through `cc` (`signal-hook-0.3.18/Cargo.toml:53-58`), a build-time dependency `deny.toml` would have to admit for a heuristic the foreground test already approximates.
The cost of the foreground test is stated in the help: a `kill -INT` addressed to safix while it is in a terminal's foreground is not forwarded, and `kill -TERM`, or signalling the child's own pid, is the remedy.

### The child's environment

The child inherits the operator's environment, with the delivered variables set over it.
Removed: the variable of every entry the user holds under the profile that the selection excludes, as secretspec removes scope-excluded names, so a value exported by an earlier `eval "$(safix env ...)"` cannot reach a child whose selection left it out.
Removed unless `--inherit-identity`: `SOPS_AGE_KEY`, `SOPS_AGE_KEY_CMD`, `SOPS_AGE_KEY_FILE`, `SOPS_AGE_SSH_PRIVATE_KEY_FILE`, `SAFIX_AGE_KEY_FILE`, `SAFIX_AGE_SSH_KEY_PATHS` and `SAFIX_GNUPGHOME`.
The first two carry identity material by value or by command, so leaving them would hand the child every entry the person holds beside the ones selected; the locators are removed with them so that the selection, not an inherited pointer, decides what a `sops -d` inside the child opens by default.
This is not a boundary against the child, which runs as the same user and can read the default identity file, and the help says so; it removes the accidental path.
`GNUPGHOME`, `VAULT_*`, `SSH_AUTH_SOCK` and `BW_SESSION` are kept: they serve tools other than safix, and removing them would break `git commit -S` or an agent-forwarded `ssh` under `run`.
`--inherit-identity` exists for a child that itself runs safix, such as `safix run --only deploy-key --inherit-identity -- make deploy` with a Makefile calling `safix get`.
Delivered variables override inherited ones of the same name.
Alternative considered: start the child with an empty environment plus the delivered variables.
Rejected because almost no program runs without `PATH`, `HOME` and the locale, and an allow-list would be a second configuration surface.

### File-shaped values live in the run's staging root at `0400`

`run` establishes one `Staging` root only when a selected value, or an input a composed value references, is file-shaped, writes each value to `<root>/<entry>` through a new `Staging::write_read_only` at `0400`, and delivers the absolute path.
The root lives until the child has been waited on, then the `Staging` guard sweeps it; panic and the four caught signals reach it through the existing registry.
`scratch::shred` restores owner write with `std::fs::set_permissions` on a regular file it found by `symlink_metadata`, before opening it for writing, so a `0400` file is overwritten as a `0600` one is; a symlink is still unlinked and never followed.
`Staging::establish` first sweeps, on the chosen mount, every `safix-stage-<pid>-<n>` directory owned by the current uid whose `<pid>` `rustix::process::test_kill_process` reports as nonexistent; a live or undeterminable pid is left alone.
This bounds the one residue no handler can catch, `SIGKILL` of safix, to the next run on the same mount; `XDG_RUNTIME_DIR` is also cleared at logout and `/dev/shm` at reboot.
On darwin a file-shaped value needs `--allow-disk-staging`, as `edit` does, and the acknowledged location becomes the first existing candidate, then `$TMPDIR`, which macOS sets to a per-user `0700` directory under `/var/folders`.
Alternative considered: `memfd_create` with a `/dev/fd/<n>` path, which leaves nothing on any filesystem after a `SIGKILL`.
Rejected because the path is valid only in processes that inherited the descriptor: Python's `subprocess` closes inherited descriptors by default, so a grandchild handed the path would fail to open it, and the mechanism exists on Linux only.
Alternative considered: secretspec's default, the system temporary directory.
Rejected because this fleet's `/tmp` is ext4, which is the failure `plaintext-staging` exists to refuse.

### `env` formats, and why a terminal is refused

`env` writes to standard output and refuses `safix::env_to_terminal` before decrypting when standard output is a terminal, unless `--allow-terminal`; a value on a terminal is in its scroll-back, its screen recording and the shoulder behind it, and `view` is the verb for looking at a value.
`env` refuses a file-shaped value with `safix::path_not_deliverable`, because no process lifetime bounds a staged file once `env` has returned.

- `shell`: one `export NAME='…'` line per variable with `'` written `'\''`; POSIX single quotes are byte-transparent in `sh`, `dash`, `bash` and `zsh`, so arbitrary bytes round-trip, and NUL, which no variable can hold, is refused.
- `dotenv`: `NAME='value'`, single-quoted because docker compose, python-dotenv and the Node `dotenv` package all read single-quoted values literally, whereas double-quoted values are expanded for `$` by some readers; a value containing `'`, CR, LF or a non-UTF-8 byte is refused with `safix::value_not_representable`, naming `json` and `shell`, rather than written in an escaping one reader would misread.
- `json`: one flat object, variable to string, through `Secret::write_json_to`, which already refuses non-UTF-8 before writing; it is a delivery format rather than a report, so it carries values by decision 5, and `machine-readable-output` is asked to publish its schema.
- `gha`: refuses `safix::github_env_unset` when `GITHUB_ENV` is unset or empty; prints `::add-mask::<line>` for every non-empty line of every value, with `%`, CR and LF escaped as the workflow-command syntax requires, before anything else; then appends every variable to the `$GITHUB_ENV` file in one `O_APPEND` write from a zeroizing buffer, in the `NAME<<DELIM` multi-line form with a delimiter of `SAFIX_EOF_` and 32 random hex digits from `/dev/urandom` checked absent from every value.
  Masking per line is deliberate: the runner matches masks against log lines, so a multi-line value registered whole is not masked line by line.

Alternative considered: bring back the word `export` for this verb, as secretspec names it.
Rejected by owner decision 4; `env` differs from the retired bulk dump in that it writes no file of its own choosing, takes an explicit selection, and refuses a terminal.

### No output redaction

`run` does not filter the child's standard output or error.
Filtering means interposing pipes between the child and the terminal, which changes the child's `isatty` answers, its buffering and its prompts, and secretspec needed a terminal-aware filter for ANSI sequences to limit that damage.
It would also keep every value in safix's memory for the child's lifetime, where today the values are dropped at spawn.
And it protects against nothing deliberate: a value printed base64-encoded, split across writes slower than the filter's window, or written to a file passes untouched, which secretspec states and which is why it calls redaction a convenience.
A feature that is not a boundary, that costs interactive programs, and that lengthens plaintext's life in safix is not worth carrying in a tool whose first priority is security; the help states plainly that output is not filtered.
Alternative considered: an opt-in `--redact`.
Rejected for now because an opt-in filter invites being read as a control; it can be proposed separately if a concrete accidental-disclosure case needs it.

### Errors

New `Error` variants with stable codes, listed in `docs/reference/refusals.md` under a new "Delivery" table: `safix::selection_required`, `safix::unknown_scope`, `safix::variable_refused`, `safix::variable_collision`, `safix::value_missing`, `safix::presence_violated`, `safix::encoding_invalid`, `safix::extraction_failed`, `safix::composition_unresolved`, `safix::value_not_environment_safe`, `safix::value_not_representable`, `safix::path_not_deliverable`, `safix::env_to_terminal`, `safix::github_env_unset` and `safix::command_unavailable`.
Each carries entry names, variable names, scope names or the command word, and never a value.
An unknown entry reuses `safix::unknown_name`.

## What plaintext is exposed by design, and to whom

| Channel | What is exposed | Who can read it | For how long |
| --- | --- | --- | --- |
| `run`, a variable | The delivered value in the child's environment | The child and every process it starts that inherits its environment; any process of the same uid and root, through `/proc/<pid>/environ` or `ps e`, subject to the kernel's ptrace access check | The child's lifetime, and each descendant's that inherits it |
| `run`, a variable, inside safix | Copies the standard library made at spawn, freed without zeroing | Root, and the same uid through a debugger where ptrace is permitted | Until the allocator reuses the memory or safix exits after the child |
| `run`, a file | The value in `<root>/<entry>`, mode `0400`, root `0700` | The same uid and root | The child's lifetime; after a `SIGKILL` of safix, until the next run on the mount, logout or reboot; a copy swapped out before removal stays in swap |
| `env --format shell`, `dotenv`, `json` | Every selected value, on standard output | Whatever reads standard output: the next process in a pipe, a file a redirection names, a shell's own variables after `eval` | As long as that reader keeps it; a redirected file is the operator's deliverable, on whatever filesystem it names |
| `env --format gha` | Every selected value, in mask commands on standard output and in the `$GITHUB_ENV` file | The runner, which suppresses masked lines in the log; every later step of the job, including third-party actions, through their environment; the runner host's disk | The job's lifetime on the runner; a value a later step transforms is not masked |
| Nowhere | Argument vectors, safix's own environment, refusals, safix's standard error, the access log `reason-and-audit-log` adds, the repository | Nobody | — |

A child given a value can put it anywhere, including its own children's argument vectors, as `sh -c 'curl -H "Authorization: $TOKEN"'` does; the help says so and that this is the child's to get right, in the voice `staging.rs` uses for editors and scripts.
`safix run -- echo $TOKEN` expands `$TOKEN` in the operator's shell before safix runs; the help shows the `sh -c '…'` form.

## Depends on

- `toml-declarations`: `safix.lib.contract`, read as the typed `Workspace::contract() -> &model::Contract` whose `ContractEntry` carries `placement`, `holders`, `variable`, `description`, `required`, `presence` (`at_least_one`, `exactly_one`), `default`, `kind`, `generate`, `as_path`, `composed`, `encoding` and `extract` (`format`, `pointer`, `from`), with scopes as entry names; the empty contract when no file is declared; `Workspace::profile()` and `Workspace::resolve_in_profile(user, name)`; `declaration_file::composed::parse`; the global `--profile`/`SAFIX_PROFILE`; the `variable = "…"` override in `safix.toml`, `placement` being null for derived entries, and the flake check comparing the two resolvers, which covers this change's inputs.
  Confirmed by that change's author; the shapes are recorded in `openspec/changes/toml-declarations/seam.md`.
- `reason-and-audit-log`: provides `access::Access::begin` and `Access::record`, which `run` and `env` call between `plan` and `decrypt`, naming entries and the command's first word and never values; `run` and `env` accept the shared `--reason <text>` flag and pass it as `Supplied::flag`.
- `import-and-init`: maps a dotenv key to the entry whose contract `variable` equals it, and calls `deliver::refused_variable` so `init` never declares a variable `run` refuses.
- `shell-completions`: reads the flag table this change adds to `main.rs`: `--scope <scope>` (keys of `contract.scopes`), repeated `--only <entry>` (entries the user holds), `--all`, `--format shell|dotenv|json|gha`, `--allow-disk-staging`, `--inherit-identity`, `--allow-terminal`, and an ordinary command after `--`.
- `machine-readable-output`: asked to publish a schema for `env --format json` under `schema/`; this change commits none, so that one change owns `schema/` and `safix schema`.
- `fuzz-parsers`: asked to add the INI extraction reader and the RFC 6901 pointer parser to its targets.
- `builtin-generators`: agreed that delivery never mints.
- The safix-cli requirement "Retired and reserved verbs are recorded rather than left mysterious" is modified here and by `import-and-init`; this delta keeps the `import` scenario's text unchanged, and the two deltas need merging at archive.

## Risks / Trade-offs

- [A same-uid process reads the child's environment] → Stated in the help and the exposure table; file-shaped delivery has the same audience, so neither is offered as stronger; a workload needing isolation from its own uid belongs under a service user with `install`.
- [`--all` becomes the habitual spelling] → It is still a stated choice visible in the command line and the access log, which an omitted flag would not be.
- [A `kill -INT` to safix in a terminal's foreground is not forwarded] → The help names `SIGTERM` and the child's pid as the remedies; supervisors and CI runners, which are not in a terminal's foreground, are forwarded to.
- [The stale-root sweep removes files an orphaned child still reads after safix was killed with `SIGKILL`] → Stated; the orphan is the abnormal case, and leaving plaintext indefinitely is the worse outcome.
- [Pid reuse leaves an orphaned root unswept] → Only ever errs toward leaving the root, which logout or reboot then clears.
- [Catching `SIGQUIT` for every verb removes the core image an operator debugging safix might want] → A core image of a run holding plaintext is the exposure; a developer can run under a debugger.
- [The reserved list misses an interpreter's code-loading variable] → The list is one constant with a unit test per entry; adding a name is a one-line change and a refusal, never a silent behaviour change for existing users.
- [A dotenv reader that does expand inside single quotes] → None of the three readers named does; the reference names the readers the format was checked against.

## Migration Plan

Nothing migrates; both verbs are new.
The behaviour change for existing verbs is that `SIGHUP` and `SIGQUIT` now sweep and exit 129 and 131 rather than taking their default dispositions, and that the acknowledged disk-backed staging location exists on darwin.
A rollback is a revert of the change; no stored artifact depends on it.

## Open Questions

- Whether `env --format gha` should also refuse variable names GitHub Actions itself rejects in `$GITHUB_ENV` (`NODE_OPTIONS` is on the reserved list already); the runner reports these itself, so it does not change the approach.
