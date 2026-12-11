---
title: "Handing secrets to a process"
---

## What you will have

This page shows you how to give a program the secrets it needs without writing them to a file it reads.
At the end, a development server starts with its database password in its environment, a GitHub Actions job reads the same entries, and you know what each way of delivering exposes and to whom.

## Declare the entries and a scope

Delivery reads the same declarations every other verb reads.
A scope names the entries one program needs, so that the program is not handed everything you hold.

```toml
[project]
name = "shop"
revision = "1.0"

[users.alice]
recipient = "age1..."

[profiles.default]
DB_PASSWORD = { description = "the application's database password", held_by = "alice" }
STRIPE_KEY = { description = "the payment provider's secret key", held_by = "alice" }
DATABASE_URL = { composed = "postgres://shop:${DB_PASSWORD}@localhost/shop" }

[scopes.server]
secrets = ["DATABASE_URL", "STRIPE_KEY"]
```

Write the recipient policy, commit it with the declarations, then store the two values:

```console
$ safix fix
$ git add safix.toml .sops.yaml && git commit -m "safix: declare the shop entries"
$ safix set db_password
$ safix set stripe_key
```

`fix` writes `.sops.yaml` and commits nothing; `set` prompts twice without echoing and commits the one file it wrote.
An entry declared as `DB_PASSWORD` in `safix.toml` is named `db_password` on the command line, and delivered as `DB_PASSWORD`.
`DATABASE_URL` holds no value of its own; it is built from `DB_PASSWORD` each time it is delivered.

## Start a program with its scope

```console
$ safix run --scope server -- npm run dev
```

The server starts with `DATABASE_URL` and `STRIPE_KEY` set.
`DB_PASSWORD` is decrypted to build the URL and is not set, and neither is any variable naming your age identity, so the server cannot open entries it was not given.
When the server exits, `safix run` exits with its status.
Where a reason is required, in a coding agent's session by default, add `--reason "<why>"`; the access is recorded with it before anything is decrypted.
In a coding agent's session the flag is the only way to give one, and `SAFIX_REASON` is not taken; see [The access log](../concepts/access-log.md#reasons).

An entry declared with `as_path = true`, and an `age` or `binary` entry, reaches the command as a path to a file of mode `0400` in a staging root of mode `0700`, removed when the command exits.
On Linux the root goes on `/dev/shm` or `$XDG_RUNTIME_DIR`, after safix has asked the kernel that the mount is tmpfs or ramfs.
macOS has no mount safix can establish is memory-backed, so there such a run refuses unless you pass `--allow-disk-staging`, and the file is then written to disk, under `$TMPDIR` unless `SAFIX_STAGING_DIR` or `XDG_RUNTIME_DIR` names a directory.
A tmpfs page can still be written to swap; ramfs cannot.

To use a variable in the command line itself, let a shell inside the run expand it:

```console
$ safix run --only stripe_key -- sh -c 'curl -u "$STRIPE_KEY:" https://api.stripe.com/v1/balance'
```

Written as `safix run --only stripe_key -- curl -u "$STRIPE_KEY:" ...`, your own shell would expand `$STRIPE_KEY` before safix starts, to whatever it held then.

## Print entries for a tool that reads its own format

`safix env` prints the same selection in one format and starts nothing.

```console
$ eval "$(safix env --scope server --format shell)"
$ safix env --scope server --format dotenv > .env.local
$ safix env --scope server --format json | jq 'keys'
[
  "DATABASE_URL",
  "STRIPE_KEY"
]
```

`shell` prints `export NAME='value'` lines, `dotenv` prints `NAME='value'` lines, and `json` prints one object of variable to value on one line.
An entry delivered as a file is refused by `env`, because nothing would remove the file afterwards.

`env` refuses to print to a terminal unless you pass `--allow-terminal`, because the values would be on your screen and in your scrollback.
A file you redirect into is yours to remove.

## Hand entries to a GitHub Actions job

In a step, `--format gha` prints an `::add-mask::` command for every line of every value, including each value a delivered one is composed or extracted from, which the runner turns into masking in the job's log, and appends each variable to the file `GITHUB_ENV` names, which sets it for every later step:

```yaml
- name: Load secrets
  run: safix env --scope server --format gha
- name: Deploy
  run: ./deploy.sh
```

`./deploy.sh` sees `DATABASE_URL` and `STRIPE_KEY` in its environment.
With `GITHUB_ENV` unset, the run refuses with `safix::github_env_unset` before anything is decrypted.
The step needs an identity that opens the files, as every decrypting verb does; [Using safix in CI](ci.md) covers giving a runner one.

## What each way of delivering exposes

| Channel | What is exposed | Who can read it | For how long |
| --- | --- | --- | --- |
| `run`, a variable | The value in the command's environment | The command and every process it starts; any process of the same user and root, through `/proc/<pid>/environ` | The command's lifetime, and each descendant's |
| `run`, a file | The value in a file of mode `0400` in a staging root of mode `0700`, on tmpfs or ramfs on Linux and on disk on macOS under `--allow-disk-staging` | The same user and root | The command's lifetime; after safix is killed with `SIGKILL`, until the next run on the same mount, logout or reboot; on a disk, also in free blocks afterwards |
| `env --format shell`, `dotenv`, `json` | Every selected value, on standard output | Whatever reads standard output: the next program in a pipe, a file you redirect into, your shell after `eval` | As long as that reader keeps it |
| `env --format gha` | Every selected value, in mask commands and in the `GITHUB_ENV` file | The runner, and every later step of the job, including third-party actions | The job's lifetime on the runner |
| Nowhere | Argument vectors, safix's own standard error, refusals, the access log, the repository | Nobody | — |

A command handed a value can put it anywhere, including in its own children's argument vectors; that is the command's to get right.
safix does not filter what the command prints.

## Where to go next

- [Command reference](../reference/cli/reading-values.md#run) for every flag of `run` and `env`.
- [Environment](../reference/environment.md#what-safix-run-hands-its-command) for what the command inherits.
- [Refusal codes](../reference/refusals.md) for the delivery refusals.
- [Threat model](../concepts/threat-model.md) for what every surface protects and exposes.
