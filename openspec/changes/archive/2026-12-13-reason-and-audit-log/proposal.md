# Proposal

## Why

safix decrypts values for anyone holding an identity, and nothing records afterwards which entry was revealed, through which verb, or why.
Coding agents now run `safix get` in the operator's own session, so the operator cannot tell later what an agent read or ask it to say why before it reads.
secretspec answers this with a `--reason` and a local audit log configured only in user config, "so a cloned repository cannot redirect or silence your audit log" (`docs/src/content/docs/reference/configuration.mdx:746-755` at `23ace6d`); the comparison in `docs/notes/research/secretspec-comparison-2026-12.md` lists it as candidate 7.

## What Changes

- The verbs that reveal or deliver a value (`get`, `view`, `edit`, and, once they exist, `run`, `env` and the `provider` endpoint) accept `--reason <text>`, and `SAFIX_REASON` supplies one where the flag is absent.
- A new local access log at `$XDG_STATE_HOME/safix/access.jsonl`, one JSON line per access, records who asked for which entry, when, through which verb, with what reason, and whether a coding agent was detected; it never records a value.
  The log is on by default, owner-only (`0700` directory, `0600` file), size-capped with one previous generation kept, and safe for concurrent writers.
  A record is written before the value is decrypted.
- **BREAKING** for agent sessions: a reason is required by default when a coding agent is detected, so an agent that runs `safix get <name>` without `--reason` is refused with `safix::reason_required`, which names the flag.
  A person's own shell is unaffected unless they or the repository ask for more.
- **BREAKING** where no state directory is writable: a value-revealing verb refuses with `safix::access_log_unwritable` before decrypting when the log is enabled and cannot be appended to, unless the user's config says `on_failure = "warn"`.
- A new user config file, `$XDG_CONFIG_HOME/safix/config.toml`, the only place that can turn the log off, move it, fail open, or lower the reason requirement.
  A repository may only strengthen: `[project] require_reason` in `safix.toml` and `flake.safix.requireReason` in Nix raise the requirement and never lower it, and no environment variable lowers either setting.
- Agent detection is a small table of documented environment variables read in one module, plus `SAFIX_AGENT=1` as an explicit opt-in; no new crate.
- A new verb `safix log` prints the log, filtered by entry, verb or count, with `--json` for the raw lines.
  `audit` keeps its existing meaning, the comparison of bridge mappings.
- Documentation states plainly that the log is a record for the cooperative case and for coding agents, not a control: the same user can edit or delete it, and anything running as that user can bypass safix entirely.

## Capabilities

### New Capabilities

- `access-log`: the reason requirement, agent detection, the access log's records, location, permissions, rotation, concurrency and failure mode, the user config that governs them, and the precedence that keeps a repository from weakening them.

### Modified Capabilities

- `safix-cli`: the value-revealing verbs accept `--reason`, and `log` joins the closed subcommand set beside `audit` without changing what `audit` means.

## Impact

- `crates/safix-core/src/access/` (new): the record type, the writer with locking and rotation, the reason policy, the agent table, and the user config reader.
- `crates/safix-core/src/error/`: four refusals with codes `safix::reason_required`, `safix::reason_unusable`, `safix::access_log_unwritable` and `safix::user_config_unusable`.
- `crates/safix/src/main.rs`, `crates/safix/src/picker/mod.rs`, `crates/safix-core/src/edit.rs`: `--reason` parsing, a record before each decryption, and the `log` verb.
- `crates/safix/src/usage.rs`, `docs/reference/cli.md`, `docs/reference/environment.md`, `docs/reference/refusals.md`, and a new `docs/concepts/access-log.md` stating what the log is and is not.
- `modules/flake/safix/options.nix`, `crates/safix-core/src/nix.rs` and both declaration-file translators: the option `flake.safix.requireReason`, the projection attribute `safix.lib.requireReason`, and the mapping of `[project] require_reason`, which `toml-declarations` refuses by name until this change lands; one fixture per value joins that change's resolver agreement check.
- No new crate: TOML parsing reuses the `toml_edit` crate `toml-declarations` adds, locking uses `rustix::fs::flock`, and serialization uses `serde_json`, all already in or entering the closure.
- No change to `install`, activation, `sync`, `generate`, or any consumption module: machine-facing and bridge paths are not logged.
