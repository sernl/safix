# Design

## Context

Three verbs reveal a value to a caller today.
`get` (`crates/safix/src/main.rs:394-426`) decrypts one key to standard output, `view` (`:467-526`) writes one to the terminal or offers a selection whose preview decrypts the highlighted entry once the cursor has rested (`crates/safix/src/picker/mod.rs:405-438`, `QUIET`), and `edit` (`:571-611`) decrypts into staging and may offer the same selection.
`process-delivery` adds `run` and `env`, and `secretspec-provider` adds a `provider` endpoint; all three deliver values by purpose.

safix reads its settings from environment variables and the repository's declarations (`docs/reference/environment.md`); there is no user config file.
The one per-user state file is the picker's `$XDG_STATE_HOME/safix/picker.json`, created `0600` in a `0700` directory, falling back to `$HOME/.local/state`, and written best effort (`crates/safix/src/picker/settings.rs:78-120`).
It already records the last entry name each user chose, so entry names in the state directory have a precedent.

Refusals are typed `Error` variants with codes in one macro table (`crates/safix-core/src/error/code.rs:66-`), listed in `docs/reference/refusals.md`.
`safix audit` exists and compares bridge mappings (`docs/reference/cli.md`, `## audit`).

The dependency set has `rustix` with `fs` and `process` (so `flock`, `getuid`, `getppid`, `openat` with `O_NOFOLLOW`), `serde` and `serde_json`, and no TOML parser; `toml-declarations` adds `toml_edit` 0.25 (parse and serde features only) to `safix-core`.

secretspec at `23ace6d` has the same feature: `require_reason = "agents"|true|false` in the project file (`docs/src/content/docs/reference/configuration.mdx:76-123`), detection through the `detect-coding-agent` crate plus `SECRETSPEC_AGENT` (`secretspec/src/secrets.rs:2775-2886`), audit settings only in user config (`configuration.mdx:746-770`), a JSON-lines log at `~/.local/state/secretspec/audit.log` that is truncated at a 1 MiB cap with no backup kept, written fail-open (`docs/src/content/docs/concepts/audit.md`), and `SECURITY.md:116-117` saying it "is not an authoritative, tamper-proof enterprise audit trail".
Its project file can set `require_reason = false` and so lower the requirement a user would otherwise get.

## Goals / Non-Goals

**Goals:**

- A caller can state why it reads a value, and a person or a repository can require it, with a refusal that names the flag.
- A per-user record of every value safix revealed to a caller, with no value in it.
- No repository content and no environment variable can turn the record off, move it, shrink it, make it fail open, or lower the reason requirement.
- Plain statements of what the record is not.

**Non-Goals:**

- Tamper evidence, signing, remote shipping or a system-wide log; a user-owned file cannot provide them, and a root-owned one would need a privileged writer safix does not have.
- Recording access that bypasses safix: `sops -d`, reading an installed file under `/run`, or an agent reading the identity file.
- Logging `install`, activation, `sync`, `audit`, `generate` or `rotate`; they reveal no value to a caller, and `install` runs as root with no user state.
- Logging `identity backup`, which writes private identity material to a package; it is a custody operation with its own explicit artifact, and adding it is an open question below.
- Forwarding the reason to a bridge; safix's bridges are not consulted when a value is revealed.

## Decisions

### The log is a record, not a control, and the documents say so

The log lives in a file the user owns, so the user or anything running as the user can edit it, and anything running as the user can decrypt without safix.
Its value is for the cooperative case: a person reviewing what their coding agent read, and an agent asked to state why before it reads.
The spec carries this as its first requirement so no later text can describe the log as tamper-evident or authoritative.

Alternative: a hash chain over the records so an edit is detectable.
Rejected because the same user can recompute the chain; it would add the appearance of integrity without the substance, which is the claim this change refuses to make.

### Fail closed by default, the user may choose fail-open

With the log enabled, the record is appended and flushed before decryption, and a failure to append refuses with `safix::access_log_unwritable` unless the user config says `on_failure = "warn"`.

The reasons: safix's posture is refusal by default; a record written first means the refusal happens before plaintext exists, so it costs a retry and nothing else; and with fail-open, an agent that makes the log unwritable (a `chmod`, a full disk, a state directory pointed at a read-only path) turns every later access into a silent gap, whereas with fail-closed the same act becomes a visible refusal.
A person who would rather keep reading when the log is broken says so once in a file they own.

Alternative: fail open, as secretspec does.
Rejected as the default because a gap the user never sees is exactly the outcome the log exists to prevent; kept as the user's option because the log is not a control and some hosts have no writable state.

Alternative: fail closed with no override.
Rejected because a host with a read-only home would lose `get` entirely, and the override lives where only the user can write it.

The cost is stated as **BREAKING** in the proposal: a run with no writable state directory and no config is now refused.
The test harness already gives each fixture its own `XDG_STATE_HOME` (`crates/safix/tests/harness/mod.rs:2605-2611`), and no Nix module or check runs `get` or `view` outside it (`grep -rn "safix get" modules lib examples` finds none).

### A write-ahead record and no completion record

One record per decryption, written before the decryption subprocess starts.
A second record after the value is written would say whether it reached the caller, but a process killed between the two would leave a dangling first record anyway, and a decryption failure is already visible to the caller.
The record's meaning is therefore "safix began to reveal this entry to this caller", and the spec says so.

Alternative: one record after delivery.
Rejected because a killed or crashing run would then leave no record of a value it may already have written.

### The picker: one record per decryption

The picker decrypts only after the cursor rests (`QUIET`) and holds one value at a time, so a record per decryption is a record per value actually shown.
Preview decryptions carry mode `preview`, the final decryption mode `chosen`, and `--no-preview` leaves one record.
Returning to an entry already previewed decrypts it again and writes again; that is the truth of what happened, and deduplication would need state that outlives the value.

When the log fails during a selection under `refuse`, the preview is not decrypted and the preview region says the access could not be recorded, the way a failed decryption is shown today (`picker/mod.rs:438`); the selection stays usable, consistent with "a failed preview is not a failed selection", and the final choice is still refused if its record cannot be written.

Alternative: one record per `view` run, listing what was previewed at exit.
Rejected because a killed picker would record nothing it showed.

### Where settings live: a new user config file that can only be weakened by the user

`$XDG_CONFIG_HOME/safix/config.toml`, falling back to `$HOME/.config`, read with the `toml_edit` crate `toml-declarations` adds (deserialized through `toml_edit::de`), keys in snake_case as `safix.toml` uses them:

```toml
[access_log]
enabled = true          # default true
path = "/home/alice/.local/state/safix/access.jsonl"   # absolute; default under XDG_STATE_HOME
max_size = 1048576      # bytes; default 1 MiB; at least 4096
on_failure = "refuse"   # or "warn"

[reason]
require = "agents"      # "never" | "agents" | "always"; default "agents"
```

The rule kept from secretspec is that a repository cannot weaken the user's logging; this change extends it in three ways.

First, no environment variable weakens.
A repository controls environment through `.envrc`, a devShell `shellHook` or a CI file, so a `SAFIX_ACCESS_LOG=off` would be a repository setting by another name.
The only environment variables this change reads are `SAFIX_REASON` (supplies a reason) and `SAFIX_AGENT` (classifies the run as an agent), both of which can only add.

Second, the config file is refused when it is not a regular file owned by the running user or by root, is group- or world-writable, or lies inside the repository's working tree.
Root is accepted because home-manager and NixOS write the file as a link into the Nix store, owned by root; root can already act as the user, so trusting it adds no writer.
The last closes the case of a repository pointing `XDG_CONFIG_HOME` at a directory it ships; a config placed outside the tree by a repository's own scripts is the "anything running as the user" case the first decision states.

Third, the configured log path is refused when it lies inside the repository's working tree, because records there are one `git add` from being published.

A malformed config refuses rather than falling back to defaults, because a fall-back would silently ignore a user who tried to turn the log off, or tried to make it stricter.

Alternative: environment variables only, as safix does today.
Rejected for the reason above.

Alternative: put the settings in the Nix declarations or `safix.toml`.
Rejected because both are repository content.

### Reason precedence: the strictest of user and repository

Levels are ordered `never < agents < always`.
The effective level is the maximum of the user's (default `agents`) and the repository's (default `never`), where the repository's comes from `flake.safix.requireReason` or `[project] require_reason` in `safix.toml`, projected as `safix.lib.requireReason`.
secretspec's `false` is accepted and means `never`, the absence of strengthening; it is listed as a named difference because in secretspec it lowers the requirement.

The default user level is `agents`, matching secretspec's default; it is the case this feature exists for, and the refusal names the flag so the cost to an agent is one retry.
This is the second **BREAKING** line in the proposal.

`SAFIX_REASON` satisfying the requirement means a repository can set a canned reason in its environment.
That cannot lower the level, but it can make the requirement trivially met; the record carries `reason_source = "environment"` so a reviewer sees it, and a stricter rule (an agent must use the flag) is an open question.

The requirement does not depend on the log: with `enabled = false` a required reason is still required.

### `--reason` is a per-verb option, not a global one

It is accepted by the verbs that reveal a value and refused with the usage form elsewhere.
A global option would let `safix --reason x list` succeed and record nothing, which would mislead a caller into thinking a reason was recorded.

A reason is refused when empty after trimming, over 512 bytes, or carrying a control character; the last keeps a reason from forging a line in the prose rendering of `safix log` or injecting terminal sequences.
The refusal does not echo the text, because a reason is free text and may carry something the caller should not have typed.

### Agent detection: a table in one module, no crate

`crates/safix-core/src/access/agent.rs` holds a table of `(variable, condition, agent name, source)` rows and reads nothing else, plus `SAFIX_AGENT` non-empty as an explicit opt-in.
The rows are taken from GitHub CLI's `internal/agents/detect.go` on `trunk` (read 2026-12-11), which cites first-party sources where they exist, and checked against this workstation, where omp sets `CLAUDECODE`, `AGENT` and `OMPCODE`:

| Variable | Condition | Agent |
| --- | --- | --- |
| `SAFIX_AGENT` | non-empty | `unknown` |
| `AI_AGENT` | non-empty | the value, if it matches `[A-Za-z0-9_-]+` |
| `AGENT` | equals `amp` | `amp` |
| `CODEX_SANDBOX`, `CODEX_CI`, `CODEX_THREAD_ID` | non-empty | `codex` |
| `GEMINI_CLI` | non-empty | `gemini-cli` |
| `COPILOT_CLI` | non-empty | `copilot-cli` |
| `OPENCODE` | non-empty | `opencode` |
| `CLAUDECODE`, `CLAUDE_CODE` | non-empty | `claude-code` |
| `OMPCODE` | non-empty | `omp` |
| `CURSOR_AGENT` | non-empty | `cursor-cli` |
| `CURSOR_EXTENSION_HOST_ROLE` | equals `agent-exec` | `cursor-cli` |

Deliberately left out: `CURSOR_TRACE_ID` (set in Cursor's integrated terminal, where a person types), `REPL_ID` and `GOOSE_PROVIDER` (environment, not an agent driving the command), and `PATH` substring rules.
A false positive costs a person a `--reason`; a false negative costs the requirement for that agent, which is why `always` and `SAFIX_AGENT` exist.

Alternative: the `detect-coding-agent` crate secretspec uses.
Rejected under `rust-supply-chain`: a new crate for a table of a dozen environment variables, whose rows still need reviewing on every update, is a dependency with no cryptographic or parsing work to justify it.

### The record

One JSON object per line, schema committed as `schema/access-log-record.schema.json` (JSON Schema draft 2020-12, `$id` `https://safix.invalid/schema/access-log-record.schema.json`), each record naming it as `"schema": "access-log-record/1"`, the convention `machine-readable-output` uses for every document safix emits:

```json
{"schema":"access-log-record/1","time":"2026-12-11T09:14:03Z","run":"1765444443123456789-41022","seq":0,"verb":"get","mode":"named","holder":"alice","entry":"api-token","outcome":"allowed","reason":"rotate the deploy key","reason_source":"flag","actor":{"uid":1000,"user":"alice","agent":"claude-code","agent_variable":"CLAUDECODE"},"ppid":40990,"repository":"/home/alice/src/infra"}
```

- `time` is RFC 3339 UTC to the second, computed from the system clock without a zone database, as `stamps` already avoids one.
- `run` is the start time in nanoseconds and the process id, which is unique enough to group one invocation's records without a random-number dependency.
- `mode` is `named`, `preview` or `chosen` for `view` and `edit`, and `named` elsewhere.
- `entries` replaces `entry` for verbs that deliver several (`run`, `env`), and `command` carries the first argument word of `run`'s child and nothing after it.
- `outcome` is `allowed` or `refused`; `refused` carries `code`.
- `actor.user` is `USER` as the environment states it and `uid` is the real uid; neither is authenticated, and the documentation says so.
- `ppid` lets a person match a record to the agent process that launched safix.
- `repository` is the root the run resolved against, absolute.

Entry names, holder names, repository paths and reasons are themselves sensitive metadata for some users: a name such as `acquisition-target-db` discloses a fact.
The spec makes the concept page say so, and the file mode is owner-only for that reason.

No digest of a value appears, for the reason secretspec's NixOS proposal gives (`nixos.md:288-309`): a low-entropy value could be guessed from it.

### Rotation keeps one previous generation

At the cap the file is renamed to `access.jsonl.1`, replacing any earlier one, and a new file is started, under the lock.
This keeps the newest records, bounds the total under twice the cap, and needs no rotation tool.

Alternative: truncate and restart, as secretspec does.
Rejected because the records dropped are the ones written just before the cap, which are the most likely to be wanted.

Alternative: drop the oldest lines in place.
Rejected because it rewrites the whole file under the lock on every append at the cap.

### Concurrency: an exclusive lock on a sibling file

Every append takes `flock(LOCK_EX)` on `access.lock` beside the log, checks the size, rotates if needed, opens the log with `O_APPEND | O_NOFOLLOW | O_CLOEXEC`, writes one complete line in one `write`, `fsync`s it, and releases.
The lock is on a separate file because a lock held on the log itself would be held on the renamed generation after a rotation.
`flock` is advisory and the same user can ignore it; that is within the stated limit.

### The reader is `safix log`

`audit` already means the bridge comparison and keeps it; its help names `log` so a person reaching for secretspec's word finds the reader.
`log` is one word, as every other verb is, and reads naturally beside `list` and `check`.

Alternative: `access-log`.
Rejected because no verb is hyphenated.

Alternative: `history`.
Rejected because the git history of ciphertext is the real record of writes, and the word would blur the two.

`log --json` prints stored lines byte for byte, so the schema is the stored format and there is no second JSON shape to keep in step.
The prose rendering replaces control characters with visible placeholders, reusing the picker's sanitizing rule.

### Refusals

| Code | When |
| --- | --- |
| `safix::reason_required` | the effective level requires a reason and none was supplied |
| `safix::reason_unusable` | the reason is empty, too long, not UTF-8 or carries a control character |
| `safix::access_log_unwritable` | the record cannot be appended and the failure mode is `refuse` |
| `safix::user_config_unusable` | the config file is unsafe, inside the repository, or malformed, or names a log path inside the repository |

Each is a typed `Error` variant in `crates/safix-core/src/error/mod.rs` with a line in the code table, as every refusal is.

### Dependencies

No crate is added by this change.
`toml_edit` arrives with `toml-declarations`; `rustix` already enables `fs` and `process`; `serde_json` is already a dependency of both crates.
`deny.toml` therefore needs no change.

## Depends on

- `toml-declarations`: the `toml_edit` crate in `safix-core`, both declaration-file translators (`modules/flake/safix/declaration-file.nix`, `crates/safix-core/src/declaration_file/expand.rs`), the resolver agreement check and its fixture corpus (`modules/flake/checks/declaration-file/fixtures/`).
  That change lands first and refuses `[project] require_reason` by name with `safix::declaration_field_refused`; this change lifts that refusal, adds the Nix option `flake.safix.requireReason` (`never`|`agents`|`always`, default `never`), adds the projection attribute `safix.lib.requireReason` as `Attribute::RequireReason`, adds the mapping `true` to `always`, `false` to `never`, `"agents"` to `agents`, absent to `never` in both translators, and adds an agreement fixture.
  Agreed with that change's author; its seam note lists the attribute as owned by this one.
- `process-delivery`: `run` and `env` accept `--reason`, write one record each before decrypting with `entries` listing every delivered name, and `run` records `command` as its child's first argument word only.
  Assumed; that change's author owns the flags.
- `secretspec-provider`: the `provider` endpoint takes the reason from `rpc.initialize`'s `application.context.reason` when non-null (`reason_source = "protocol"`) and from `SAFIX_REASON` otherwise, applies the effective level through `access::reason::require`, refuses a missing required reason on the wire as `permission_denied` and an unwritable log as `unavailable`, each after the `refused` record where one can be written, and appends one record per decrypted entry with verb `provider`, including one per entry of `get_many`.
  The claim file's environment allowlist carries `USER`, `SAFIX_REASON` and every name in `access::agent::VARIABLES`, read from that constant, so detection inside the endpoint sees what `safix get` would.
  Agreed with that change's author.
- `machine-readable-output`: `safix schema access-log-record` prints `schema/access-log-record.schema.json`, which prints any committed file under `schema/` by its stem from a registry embedded at build time; the file is JSON Schema draft 2020-12 with `$id` `https://safix.invalid/schema/access-log-record.schema.json`, registered in that registry, and the end-to-end test that writes records copies them into `$SAFIX_JSON_CORPUS` when it is set, so the metaschema and corpus checks cover them.
  Confirmed with that change's author, including the `schema` field convention in place of a bare version number.
- `shell-completions`: `log` is a verb to complete, and `log --entry` completes entry names.
  Assumed.

Order: this change is implemented after `toml-declarations`; `--reason` on `run`, `env` and `provider` lands with whichever of this change and those lands second.

## Risks / Trade-offs

- [An agent unsets the detection variables or sets `SAFIX_REASON` to a canned text] → Stated as the limit; `always` closes the first, `reason_source` makes the second visible.
- [A host with a read-only home loses `get` until the user writes a config] → The refusal names `on_failure` and the config path; the trade is the second decision.
- [Agent variables leak into a person's shell, such as an exported `CLAUDECODE` in a terminal an agent once opened] → The person is asked for a reason they can give; the refusal names the variable so they can see why.
- [The test suite runs under an agent on a developer's machine and every `get` test is refused] → The harness clears every variable in the table and `SAFIX_AGENT`, as it already pins `XDG_STATE_HOME`; a test asserts the harness and the table name the same variables.
- [The log grows entry names a person did not want on disk] → Owner-only mode, the concept page's statement, and `enabled = false`.
- [Clock skew makes `time` unreliable] → Records are ordered by file position, not by time; the reader prints them in file order.

## Migration Plan

None for declarations or files.
After upgrading, the first value-revealing run creates the log; agent sessions are asked for a reason; a host whose state directory is not writable is refused until its user writes `on_failure = "warn"` or makes the directory writable.
The release notes state the two breaking lines.

## Resolved questions

- `identity backup` writes a record, under verb `identity-backup` and entry `<kind>-identity`, because it writes private identity material out; outside a repository only the user's level applies.
- An agent session must give the reason by flag: `SAFIX_REASON` alone does not satisfy a required reason when an agent is detected, and the record still carries `reason_source`.
- The first record ever written prints a one-time note on standard error naming the log and the config that turns it off.
