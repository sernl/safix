---
title: "Your first secret without Nix"
---

## What you will have at the end

This lesson takes a project whose secrets sit in a plaintext `.env` file to one whose values are encrypted in git and handed to a process by `safix run`.
It uses no Nix: the declarations are a `safix.toml` file at the root of the repository.

You will declare one person, `alice`, and three entries: two brought in from `.env` and one typed by hand.
Every command below was run in a scratch repository, and its output is shown as it appeared.
Where a path pointed into that scratch directory it is shown as the default it stood in for, `~/.config` or `~/.local/state`, and commit hashes and times are the ones that run produced.

## Before you start

You need `safix`, `sops`, `age` and `git` on your `PATH`; [Installing without Nix](../../README.md#installing-without-nix) says how to get them and which versions.
You need a git repository with a commit identity, and a `.env` file that git ignores.

The project in this lesson starts like this:

```console
$ cat .gitignore
.env
$ cat .env
DATABASE_URL=postgres://app:s3cret@localhost/app
API_TOKEN=tok_3f9a1c
```

If `.env` is neither ignored nor tracked, `safix init` warns that a later `git add` would commit every value in it.

## Step 1: declare the names

```console
$ safix init --from .env
safix: init writes safix.toml and .sops.yaml and commits them, declaring
  alice, with a new age identity minted on this machine
and 2 entries in the default profile, by name only:
  DATABASE_URL (line 1)
  API_TOKEN (line 2)
  write these? [y/N] y
safix: minted an identity for alice and appended it to ~/.config/sops/age/keys.txt; the private half stays there and is not printed
  committed c99103c — the value is not in the message.

Next, bring the values into custody and remove the plaintext, then run with them:

    safix import .env --delete-source
    safix run --all -- <command>
```

`init` read `.env` only to find the names, and wrote no value anywhere.
The person is your login name unless `--user` names another, and the project is the repository directory's name unless `--project` names another.
This machine held no identity yet, so `init` minted one and appended it to the identity file, which it never truncates.

```console
$ cat safix.toml
[project]
name = "myapp"
revision = "1.0"

[users.alice]
recipient = "age1xwufmqcch4hs4p8rxwsazhrh262neatysahnrt40…"

[profiles.default]
DATABASE_URL = {}
API_TOKEN = {}
```

The recipient is shortened here.
`init` mints a classic X25519 identity whichever age is installed, because it asks `age-keygen` for that kind by name, and age 1.4.0 would otherwise mint a hybrid one.
`safix init --hybrid` mints a post-quantum hybrid identity instead, whose recipient begins `age1pq1` and runs to about 2,000 characters; anyone who reads a file encrypted to it needs age 1.3.0 or sops 3.12.0 or later.

Each entry is declared under the variable it came from.
Its entry name is the lower-case spelling, `database_url` and `api_token`, which is what `safix list`, `safix set` and `--only` take; the [Declaration file](../reference/declaration-file.md) reference gives the rule.

`init` also wrote `.sops.yaml`, the recipient policy sops reads, and committed both files:

```console
$ git log --stat --oneline -1
c99103c feat(safix): initialise declarations
 .sops.yaml | 85 ++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++++
 safix.toml | 10 ++++++++
 2 files changed, 95 insertions(+)
```

## Step 2: bring the values in

```console
$ safix import .env --delete-source
  DATABASE_URL -> database_url in secrets/safix/users/alice/secrets.yaml [database_url]: import
  API_TOKEN -> api_token in secrets/safix/users/alice/secrets.yaml [api_token]: import
safix: database_url (private, owner alice) -> secrets/safix/users/alice/secrets.yaml [database_url]
  secrets/safix/users/alice/secrets.yaml does not exist yet; creating it through sops so the creation rules apply.
  committed 5dfd933 — the value is not in the message.
safix: api_token (private, owner alice) -> secrets/safix/users/alice/secrets.yaml [api_token]
  committed 41d8d3e — the value is not in the message.
safix: 2 imported, 0 already held, 0 held with a different value, 0 empty
  every one of its 2 key(s) is in custody; delete .env? [y/N] y
safix: deleted .env. It was unlinked, not overwritten: copies in backups, in an editor's history, and in the disk blocks it used are outside what this removed.
```

The first two lines are the plan: each key, the entry and file it goes to, and what will happen to it.
No value is printed.
Each entry is committed on its own, together with a timestamp record of the write:

```console
$ git log --stat --oneline -2
41d8d3e chore(safix): import api_token for alice from .env
 secrets/safix/users/alice/secrets.yaml         | 5 +++--
 state/safix/definitions/alice/api_token.stamps | 1 +
 2 files changed, 4 insertions(+), 2 deletions(-)
5dfd933 chore(safix): import database_url for alice from .env
 secrets/safix/users/alice/secrets.yaml            | 47 +++++++++++++++++++++++
 state/safix/definitions/alice/database_url.stamps |  1 +
 2 files changed, 48 insertions(+)
```

`--delete-source` removed `.env` only after decrypting each committed value and comparing it with the file, and only after asking.
As the last line says, removing a file does not erase it from backups or from the disk.
A `.env` that was ever committed is still in the repository's history and in every clone; its values have to be replaced where they were issued and set again, as [Onboarding an existing project](../guides/onboarding-an-existing-project.md#when-the-file-was-committed) describes.

```console
$ safix list
NAME          ORIGIN   SHARED  GENERATOR  KEY           CREATED             UPDATED             FILE                                    ROTATES
api_token     private  -       -          api_token     12/12/2026 12:10pm  12/12/2026 12:10pm  secrets/safix/users/alice/secrets.yaml  -
database_url  private  -       -          database_url  12/12/2026 12:10pm  12/12/2026 12:10pm  secrets/safix/users/alice/secrets.yaml  -
```

Both values are in `secrets/safix/users/alice/secrets.yaml`, encrypted to alice's recipient alone.

## Step 3: run a program with the values

```console
$ safix run --all -- printenv DATABASE_URL API_TOKEN
safix: recording each value revealed in ~/.local/state/safix/access.jsonl; read it with safix log. [access_log] in ~/.config/safix/config.toml turns it off.
postgres://app:s3cret@localhost/app
tok_3f9a1c
```

`run` decrypted both values and started `printenv` with them in its environment, under the variables `.env` used.
The first line appears once, the first time anything reveals a value; Step 5 reads that log.

`printenv` printed the values, so they are now on your terminal and in its scrollback.
In normal use the command is your program, and the values stay in its environment for as long as it runs.
There they are readable by the program, by every process it starts, by other processes running as you through `/proc/<pid>/environ`, and by root.
safix itself writes no value to its own output.

`--all` hands over every entry you hold.
`--only` names entries instead, and every other entry you hold is removed from the environment the command inherits:

```console
$ safix run --only api_token -- sh -c 'echo "${DATABASE_URL:-unset} ${API_TOKEN:+set}"'
unset set
```

## Step 4: a value that was never in a file

Declare a new entry by adding a line to `safix.toml` and committing it:

```console
$ tail -1 safix.toml
SESSION_SECRET = { description = "signs session cookies" }
$ git commit -qam 'declare SESSION_SECRET'
```

`safix check` now reports the entry as declared and empty, and prints the command that fills it:

```console
$ safix check

flake.safix.users.alice declares 'session_secret' and secrets/safix/users/alice/secrets.yaml holds no value for it. It has no generator.
    safix set alice session_secret
    or every required entry without one: safix set --missing alice

sops is the one found on PATH, because no flake pins it here. Set SAFIX_SOPS to pin one.

age is the one found on PATH, because no flake pins it here. Set SAFIX_AGE to pin one.

safix: 1 finding(s).
```

The two notes about `sops` and `age` say which binaries the run used; `SAFIX_SOPS` and `SAFIX_AGE` name others.

```console
$ safix set session_secret
safix: session_secret (private, owner alice) -> secrets/safix/users/alice/secrets.yaml [session_secret]
safix: setting session_secret for alice. The value is not echoed.
  value: 
  again: 
  committed cfc4108 — the value is not in the message.
```

`set` asked twice without echoing, so a typing mistake shows up as a mismatch.
It committed the encrypted file and the timestamp record, and nothing else:

```console
$ git log --stat --oneline -1
cfc4108 chore(safix): set session_secret for alice
 secrets/safix/users/alice/secrets.yaml              | 5 +++--
 state/safix/definitions/alice/session_secret.stamps | 1 +
 2 files changed, 4 insertions(+), 2 deletions(-)
```

A value safix can mint itself, such as a random password or an SSH key, needs no typing; [Generators](../guides/generators.md#typed-generators) shows the `safix.toml` form.

## Step 5: read the access log

Every command that reveals a value, `run`, `env`, `get` and `view` among them, writes a record before it decrypts anything.

```console
$ safix log
TIME                  VERB  MODE   HOLDER  ENTRY                   OUTCOME  AGENT  REASON
2026-12-11T23:10:28Z  run   named  alice   api_token,database_url  allowed  -      -
2026-12-11T23:10:32Z  run   named  alice   api_token,database_url  allowed  -      -
2026-12-11T23:10:36Z  run   named  alice   api_token               allowed  -      -
```

When a coding agent runs safix, safix recognises the session from the variables the agent sets, such as `CLAUDECODE`, and requires a reason before it reveals anything:

```console
$ CLAUDECODE=1 safix run --all -- printenv SESSION_SECRET
safix::reason_required

  × safix run needs a reason before it reveals a value: safix requires one
  │ from coding agents by default; [reason] require in ~/.config/safix/
  │ config.toml changes that, and CLAUDECODE is set, so this run
  │ is an agent session.
  │ 
  │ Give one with --reason "<why you need it>"; in an agent session the flag
  │ is the only way.
$ CLAUDECODE=1 safix run --all --reason 'reproduce the login bug' -- printenv SESSION_SECRET
c0ffee-and-cream
$ safix log -n 2
TIME                  VERB  MODE   HOLDER  ENTRY                                  OUTCOME                           AGENT        REASON
2026-12-11T23:11:22Z  run   named  alice   api_token,database_url,session_secret  refused (safix::reason_required)  claude-code  -
2026-12-11T23:11:23Z  run   named  alice   api_token,database_url,session_secret  allowed                           claude-code  reproduce the login bug
```

The second run printed the value typed in Step 4.
The log is a record, not a lock.
It lives in a file you own, and anyone who holds your identity can decrypt the files with sops directly and leave no record; [The access log](../concepts/access-log.md) says what it does and does not show.

## Where to go next

For scopes that hand a program only the entries it needs, and `safix env` for tools that read a dotenv or JSON file, read [Handing secrets to a process](../guides/process-delivery.md).

For a CI runner with its own identity, read [Using safix in CI](../guides/ci.md).

For every key `safix.toml` accepts, profiles and `--profile`, read [Declaration file](../reference/declaration-file.md).

For a teammate who should read the same values, add them under `[users]` with their recipient and share the entries with them, as [Declaration file](../reference/declaration-file.md) describes; then run `safix fix`.

For the same project managed from a NixOS flake, read [Your first secret](first-secret.md).
