---
title: "Onboarding an existing project"
---

## What you will have

This guide takes a project whose secrets live in a plaintext `.env` file to one whose values are encrypted in git and handed to its processes by `safix run`.
It needs a git repository, the `safix` command with `sops`, `age` and `git` on `PATH`, and nothing else: no nix and no existing identity.
Installing the command without nix is described in the [README](../../README.md#installing-without-nix).
Minting a hybrid identity needs age 1.3.0 or later, and reading the resulting sops files needs sops 3.12.0 or later.
With older tools, add `--classic` to `safix init` below.

## The three commands

```console title="examples/without-nix/walk.sh#quickstart"
$ safix init --from .env --user alice
$ safix import .env --delete-source
$ safix run --all -- printenv DATABASE_URL API_TOKEN
```

The example prints made-up values only.
For a real file, put your own name after `--user` and replace `printenv DATABASE_URL API_TOKEN` with your program before running anything.
In a coding agent's session the last command also needs `--reason "<why>"`; see [The access log](../concepts/access-log.md#reasons).
[Inspect the import](../tutorials/first-secret-without-nix.md) to check what was written and read the access log.

## Declaring the names

`safix init --from .env` reads the names of the file's keys and writes `safix.toml` at the repository root.
It declares the project, you as its one person with your recipient, and one entry per key in the order the file holds them.
It never writes a value: the reader reads each value only to find where it ends.

`init` prints that plan and asks before writing anything; `--yes` answers, and without a terminal and without `--yes` it declines and writes nothing.
Your recipient is `--recipient` when you give one, else that of the identity this machine already holds.
When there is none, `init` mints one with `age-keygen` and appends it to your identity file, naming the file; the identity is hybrid post-quantum, and `--classic` asks for a classic X25519 one.
It writes `.sops.yaml` from the new declarations and commits both files, so the next command needs no `safix fix`.

For a `.env` holding `DB_PASSWORD`, `STRIPE_KEY` and `NodeEnv`, the file it writes looks like this, with your own recipient:

```toml title="examples/without-nix/shop/safix.toml"
[project]
name = "shop"
revision = "1.0"

[users.alice]
recipient = "age1exampleaaa00000000000000000000000000000000000000000000000"

[profiles.default]
DB_PASSWORD = {}
STRIPE_KEY = {}
nodeenv = { variable = "NodeEnv" }
```

The project is named for the repository's directory unless `--project` names it, and the person for your login name unless `--user` does.

A key spelled in upper case is declared as written, and `run` delivers it under that name.
Any other key is declared under its lower-case form with `variable` set to the original spelling, so `NodeEnv` still reaches the process as `NodeEnv`.
A key `run` refuses to deliver, such as `PATH` or `LD_PRELOAD`, is refused here, before anything is written.

`init` refuses when the repository already has a `safix.toml` or a `.sops.yaml`.

## Bringing the values in

`safix import .env` prints its plan before it writes anything: each key, the entry and file it goes to, and whether it is imported, already held, held with a different value, or empty.
No value is printed:

```console title="examples/without-nix/walk.sh#shop-import"
$ safix import .env --delete-source --yes
  DB_PASSWORD -> db_password in secrets/safix/users/alice/secrets.yaml [db_password]: import
  STRIPE_KEY -> stripe_key in secrets/safix/users/alice/secrets.yaml [stripe_key]: import
  NodeEnv -> nodeenv in secrets/safix/users/alice/secrets.yaml [nodeenv]: import
safix: db_password (private, owner alice) -> secrets/safix/users/alice/secrets.yaml [db_password]
  secrets/safix/users/alice/secrets.yaml does not exist yet; creating it through sops so the creation rules apply.
  committed 94f81ec — the value is not in the message.
safix: stripe_key (private, owner alice) -> secrets/safix/users/alice/secrets.yaml [stripe_key]
  committed b22dd8c — the value is not in the message.
safix: nodeenv (private, owner alice) -> secrets/safix/users/alice/secrets.yaml [nodeenv]
  committed 682e52d — the value is not in the message.
safix: 3 imported, 0 already held, 0 held with a different value, 0 empty
safix: deleted .env. It was unlinked, not overwritten: copies in backups, in an editor's history, and in the disk blocks it used are outside what this removed.
```

The commit hashes differ in every run.

Each entry is committed on its own, and an entry that already holds a value is never replaced; `safix set` replaces it.
A key no entry delivers stops the run before anything is written; `--declare` adds such keys to `safix.toml` first, and `--only <key>` narrows the run.

A run stopped part-way is finished by running it again: what was committed is reported as already held.

## Refused lines

The dotenv reader expands nothing.
It refuses, naming the line and the key:

- `$` or a backtick outside single quotes;
- a backslash escape in double quotes other than `\"` and `\\`;
- a quote, backslash, `~` or shell control character in an unquoted value;
- a key assigned twice.

Rewrite such a value in single quotes, which hold every byte literally, across lines too:

```sh title="examples/without-nix/shop/quoted.env"
DATABASE_URL='postgres://user:pa$$word@db/app'
```

## Removing the plaintext

`--delete-source` removes `.env` only after three things hold: every key in it is in custody, each entry's committed ciphertext decrypts to the file's value, and the file is the same one, byte for byte, that was read.
That verification decrypts under your own identity and writes no record to the access log, because nothing is revealed to anyone.
On a terminal it asks first; `--yes` answers.
It unlinks the file and does not overwrite it, so backups, editor history and the disk's free blocks may still hold the bytes.

## When the file was committed

If `.env` was ever committed, deleting it removes nothing from history or from any clone.
`import` says so, with the number of commits holding it, and names the remedy for each entry: replace the value where it was issued, then `safix set <user> <entry>`.
The deletion of a tracked file is left in the working tree for you to commit; safix rewrites no history.
It also warns when the file is staged, or neither tracked nor ignored.

## Adding a teammate

Ask Bob to run `safix keygen --kind age` on his own machine and send you only the public recipient.
Check it with him over a second channel, then run `safix adduser bob <recipient>` with that recipient.
Review the path in the plan before confirming.

| Project | Where the command adds Bob | Optional hook after the commit |
| --- | --- | --- |
| `safix.toml` | `[users.bob]` with `recipient` | `onboarding_hook` at the top of the file |
| nix | `flake.safix.users.bob.recipient` in `safix/users/bob.nix` | `flake.safix.onboardingHook` |

Bob holds no values yet.
To share `DB_PASSWORD`, add `"bob"` to its `shared_with` list in `safix.toml` or grant it through `sharedWith.bob` in nix, commit the grant and run `safix fix`.
For a flake that also declares people in nix, see [how safix chooses the file](../reference/declarations.md#flakesafixdeclarationfile).

## Pointing a flake at the file

`init` edits no nix file.
Beside a `flake.nix` it prints what to add so that the flake reads `safix.toml`.
In a flake-parts flake that is one module line, `flake.safix.declarationFile = ./safix.toml;`.
In a plain flake it is a `safix.lib` output that `mkVault` builds from the same module, as in this flake for the project above:

```nix title="examples/without-nix/shop/flake.nix"
{
  description = "a project declared in safix.toml, read by a plain flake";

  inputs.safix.url = "path:../../..";

  outputs =
    { safix, ... }:
    {
      # Every `safix` command reads this output once it exists.
      safix.lib = safix.lib.mkVault {
        modules = [ { flake.safix.declarationFile = ./safix.toml; } ];
        root = ./.;
      };
    };
}
```

Outside this repository the input is `inputs.safix.url = "github:sernl/safix";`.
Until the flake reads the file, safix resolves `safix.toml` without nix.
