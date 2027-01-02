---
title: "Inspect an import and its access log"
---

For a new project, [store and share your first secret](start.md).
Here you will inspect a project after [importing a dotenv file](../guides/onboarding-an-existing-project.md), then restrict what a program can see.
Use only made-up values: this exercise displays them.

## Import the sample

Start in a Git project with the following ignored file:

```console title="examples/without-nix/walk.sh#start"
$ cat .gitignore
.env
$ cat .env
DATABASE_URL=postgres://app:s3cret@localhost/app
API_TOKEN=tok_3f9a1c
```

Follow [the three import commands](../guides/onboarding-an-existing-project.md#the-three-commands) as Alice.
The sample uses `printenv` to display both variables.
In a real project use your application instead: printed values remain in terminal history.

## Read what was written

```console title="examples/without-nix/walk.sh#written"
$ cat safix.toml
[project]
name = "myapp"
revision = "1.0"

[users.alice]
recipient = "age1pq1…"

[profiles.default]
DATABASE_URL = {}
API_TOKEN = {}
$ git log --stat --oneline -3
4c78cea chore(safix): import api_token for alice from .env
 secrets/safix/users/alice/secrets.yaml         | 5 +++--
 state/safix/definitions/alice/api_token.stamps | 1 +
 2 files changed, 4 insertions(+), 2 deletions(-)
3f54f15 chore(safix): import database_url for alice from .env
 secrets/safix/users/alice/secrets.yaml            | 16 ++++++++++++++++
 state/safix/definitions/alice/database_url.stamps |  1 +
 2 files changed, 17 insertions(+)
b57e76d feat(safix): initialise declarations
 .sops.yaml | 86 ++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++
 safix.toml | 10 ++++++++
 2 files changed, 96 insertions(+)
$ safix list
NAME          ORIGIN   SHARED  GENERATOR  KEY           CREATED             UPDATED             FILE                                    ROTATES
api_token     private  -       -          api_token     15/12/2026 02:43am  15/12/2026 02:43am  secrets/safix/users/alice/secrets.yaml  -
database_url  private  -       -          database_url  15/12/2026 02:43am  15/12/2026 02:43am  secrets/safix/users/alice/secrets.yaml  -
```

Each entry is declared under the variable it came from.
Its entry name is the lower-case spelling, `database_url` and `api_token`, which is what `safix list`, `safix set` and `--only` take; the [Declaration file](../reference/declaration-file.md) reference gives the rule.

`init` committed `safix.toml` with `.sops.yaml`, the recipient policy sops reads.
`import` committed each entry on its own, together with a timestamp record of the write.
Both values are in `secrets/safix/users/alice/secrets.yaml`, encrypted to alice's recipient alone.

`--all` hands over every entry you hold.
`--only` names entries instead, and every other entry you hold is removed from the environment the command inherits:

```console title="examples/without-nix/walk.sh#only"
$ safix run --only api_token -- sh -c 'echo "${DATABASE_URL:-unset} ${API_TOKEN:+set}"'
unset set
```

## Add a value that was never in a file

Use `safix add SESSION_SECRET` to declare and store a value in one step.
Here we use `--no-value` to see what happens when a required value is missing:

```console title="examples/without-nix/walk.sh#declare"
$ safix add SESSION_SECRET --description 'signs session cookies' --no-value
```

`safix check` now reports the entry as declared and empty, prints the command that fills it, and exits non-zero:

```console title="examples/without-nix/walk.sh#check"
$ safix check

[users.alice] in safix.toml declares 'session_secret' and secrets/safix/users/alice/secrets.yaml holds no value for it. It has no generator.
    safix set alice session_secret
    or every required entry without one: safix set --missing alice

sops is the one found on PATH, because no flake pins it here. Set SAFIX_SOPS to pin one.

age is the one found on PATH, because no flake pins it here. Set SAFIX_AGE to pin one.

safix: 1 finding(s).
```

The two notes about `sops` and `age` say which binaries the run used; `SAFIX_SOPS` and `SAFIX_AGE` name others.

```console title="examples/without-nix/walk.sh#set"
$ safix set session_secret
safix: session_secret (private, owner alice) -> secrets/safix/users/alice/secrets.yaml [session_secret]
safix: setting session_secret for alice. The value is not echoed.
  value: 
  again: 
  committed 56e9144 — the value is not in the message.
$ git log --stat --oneline -1
56e9144 chore(safix): set session_secret for alice
 secrets/safix/users/alice/secrets.yaml              | 5 +++--
 state/safix/definitions/alice/session_secret.stamps | 1 +
 2 files changed, 4 insertions(+), 2 deletions(-)
```

`set` asked twice without echoing, so a typing mistake shows up as a mismatch.
It committed the encrypted file and the timestamp record, and nothing else.

A value safix can mint itself, such as a random password or an SSH key, needs no typing; [Generators](../guides/generators.md#typed-generators) shows the `safix.toml` form.

## Read the access log

Every command that reveals a value, `run`, `env`, `get` and `view` among them, writes a record before it decrypts anything.

```console title="examples/without-nix/walk.sh#log"
$ safix log
TIME                  VERB  MODE   HOLDER  ENTRY                   OUTCOME  AGENT  REASON
2026-12-14T13:43:13Z  run   named  alice   api_token,database_url  allowed  -      -
2026-12-14T13:43:20Z  run   named  alice   api_token               allowed  -      -
```

When a coding agent runs safix, safix recognises the session from the variables the agent sets, such as `CLAUDECODE`, and requires a reason before it reveals anything:

```console title="examples/without-nix/walk.sh#agent-refused"
$ CLAUDECODE=1 safix run --all -- printenv SESSION_SECRET
safix::reason_required

  × safix run needs a reason before it reveals a value: safix requires one
  │ from coding agents by default; [reason] require in ~/.config/safix/
  │ config.toml changes that, and CLAUDECODE is set, so this run
  │ is an agent session.
  │ 
  │ Give one with --reason "<why you need it>"; in an agent session the flag
  │ is the only way.
```

```console title="examples/without-nix/walk.sh#agent-reason"
$ CLAUDECODE=1 safix run --all --reason 'reproduce the login bug' -- printenv SESSION_SECRET
c0ffee-and-cream
$ safix log -n 2
TIME                  VERB  MODE   HOLDER  ENTRY                                  OUTCOME                           AGENT        REASON
2026-12-14T13:43:36Z  run   named  alice   api_token,database_url,session_secret  refused (safix::reason_required)  claude-code  -
2026-12-14T13:43:39Z  run   named  alice   api_token,database_url,session_secret  allowed                           claude-code  reproduce the login bug
```

The second run printed the value you typed.
The log is a record, not a lock.
It lives in a file you own, and anyone who holds your identity can decrypt the files with sops directly and leave no record; [The access log](../concepts/access-log.md) says what it does and does not show.

## Where to go next

To use Alice's `API_TOKEN` on [a Linux server](../guides/servers-without-nix.md#give-the-server-one-value) or [a Mac](../guides/macs-without-nix.md#install-for-the-machine), keep the same `safix.toml`.
Follow the guide's `TOKEN` example with `API_TOKEN` instead: edit its existing line under `[profiles.default]` and use `api_token` for the entry name, including in template placeholders.
Check the public recipient before sharing the value.

For scopes that hand a program only the entries it needs, and `safix env` for tools that read a dotenv or JSON file, read [Handing secrets to a process](../guides/process-delivery.md).

For a CI runner with its own identity, read [Using safix in CI](../guides/ci.md).

For every key `safix.toml` accepts, profiles and `--profile`, read [Declaration file](../reference/declaration-file.md).

For a teammate who should read the same values, add them under `[users]` with their recipient and share the entries with them, as [Declaration file](../reference/declaration-file.md) describes; then run `safix fix`.

[What works where](../reference/platforms.md) compares delivery at boot, at login and to one process.
