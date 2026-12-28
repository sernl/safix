---
title: "Reading safix entries from secretspec"
---

## What this guide is for

secretspec declares which secrets a project needs in `secretspec.toml` and resolves them through providers.
This guide connects a secretspec project to values kept in safix custody, so `secretspec get`, `secretspec check` and `secretspec run` read them.
There are two routes: secretspec's own `sops://` provider pointed at safix's files, and safix as an external provider for `safix://` URIs.
The second is the one to use; the first is described because it works without installing anything, and because its write path damages safix's files.

Either way, a value secretspec reads leaves safix's custody: secretspec holds it in memory, may cache it, and hands it to the command it runs.
safix records the read in your access log and has no say over what happens next.

## Route one: secretspec's sops provider, read only

A write through this route changes a value behind safix's back, and nothing in safix can tell afterwards.
safix records when it wrote a value, not what it wrote, so `safix check`, `safix list` and the stamps show the old record over the new ciphertext, committed or not, and `safix get` serves the new value.
For any entry safix manages, use [route two](#route-two-safix-as-secretspecs-provider), which refuses every write.

secretspec 0.21 and later ship a `sops://<path>` provider that decrypts a SOPS document with the sops binary on your `PATH`.
Pointed at a safix file, it reads a key at the document's root only when the declaration names it with `ref`; the key is the safix entry's name, not the variable:

```toml
[providers]
mine = "sops://secrets/safix/users/alice/secrets.yaml"

[profiles.default.defaults]
providers = ["mine"]

[profiles.default]
API_TOKEN = { description = "the root key api_token of alice's file", ref = { item = "api_token" } }
DB_PASSWORD = { description = "a safix entry with a hyphen", ref = { item = "db-password" } }
```

Without `ref`, secretspec 0.21.1 looks for the key under `<project>:` `<profile>:` `<KEY>:` inside the document, where safix keeps nothing, and reports it not found.

Use it only to read, and know its limits.

- `secretspec set API_TOKEN` with the declaration above re-encrypts the file with the root key `api_token` replaced: no commit, no new stamp, and the document's `lastmodified` left as it was.
  Without `ref` it adds a nested `<project>:` `<profile>:` `API_TOKEN:` mapping to the safix file instead.
- From secretspec 0.22, `secretspec delete API_TOKEN`, and `secretspec import --delete-source` with this provider as the source, remove the root key `api_token` from the safix file, again with no commit and no new stamp.
- It refuses a safix binary document or age file with `Unsupported SOPS format: binary` or `age`.
- A vault document is a SOPS document like any other: named by its opaque path, with `ref` naming its opaque key, it is read.
  What keeps the vault's names from a reader is that only the declaring flake computes them, not this provider.
- It runs whichever `sops` is first on your `PATH`, not the pinned one safix runs, and nothing is recorded in safix's access log.

After a write through it, decide whether the new value stands.
If it does not, restore the file: `git checkout -- <file>` before a commit, `git revert` after one.
If it does, set it again through safix, `safix set <user> <entry>`, so that the record, the commit and the review are safix's; remove a nested mapping it added with `sops <file>`.

## Route two: safix as secretspec's provider

### Register the endpoint

On NixOS, enable the system claim:

```nix
{
  safix.secretspecProvider.enable = true;
}
```

With home-manager, the same option writes the claim for one user.
Without either, register by hand, once, with the `safix` you will keep using:

```sh
safix provider register
```

This writes `safix.secretspec.json` into secretspec's `providers.d` directory, `$XDG_CONFIG_HOME/secretspec/providers.d` or `~/.config/secretspec/providers.d`: the absolute path of `safix` and the variables the endpoint reads, such as `SOPS_AGE_KEY_FILE`, `SAFIX_REASON` and the variables coding-agent detection reads.
secretspec hands the endpoint only those and its own base set, never your whole environment.
The identity therefore has to be named by a file: a key held in `SOPS_AGE_KEY` itself is not passed, and the endpoint answers every read with a permission error.
Run it again after the `safix` executable moves; an identical claim is left as it is.
Run it again also where you registered by hand with a release before 0.7.0 and set `SAFIX_IDENTITY_ORDER` or `SOPS_AGE_SSH_PRIVATE_KEY_FILE`, because the claim it wrote does not list them and secretspec does not pass them on.

### Allow the repository

The endpoint serves only repositories whose root you listed:

```console
$ safix provider allow ~/src/my-project
allowed /home/alice/src/my-project
```

The list is `$XDG_CONFIG_HOME/safix/provider-roots`, one resolved path per line, and the endpoint refuses it unless it is a regular file you own that nobody else can write.
A directory that does not exist is refused.
A `secretspec.toml` anybody committed cannot point secretspec at a repository you did not choose.
`safix provider revoke ~/src/my-project` takes it off the list.

### Name the provider in the manifest

```toml
[project]
name = "my-project"
revision = "1.0"

[providers]
safix = "safix://alice"

[profiles.default.defaults]
providers = ["safix"]

[profiles.default]
API_TOKEN = { description = "the API token" }
DATABASE_URL = { description = "the database", ref = { item = "database_url" } }
```

`safix://alice` reads entries alice holds; `safix://` reads the default holder, the one `safix get` would pick.
Keep `secretspec.toml` in the repository safix declares in: the endpoint reads the declarations of the repository holding the manifest's directory.

A key is found by convention: the safix entry in the same profile whose variable is the key, as `safix run` would deliver it.
A `ref = { item = "<entry>" }` names a safix entry directly.
`project` must match `[project] name` where safix declares one, and a profile other than `default` must be one safix declares.
secretspec reads such a profile through safix only when the manifest gives it its own `[profiles.<name>.defaults] providers`, and it also asks for every key the `default` profile declares.

### What you get back

- A key nothing declares, or an entry with no value yet, is not found, and secretspec falls back or reports it missing.
- An entry with no value yet that declares [`fallback`](../reference/declaration-file.md#fallback) is an error, `safix::fallback_not_served`, because a mapped store may hold it and the endpoint asks none; it fails the batch it is read in, so store the value with `safix sync` first or start the command with `safix run`.
- An entry declared for someone else is a permission error, not a missing value, and secretspec reads a profile's keys as one batch, so that one key fails the whole `secretspec check` or `secretspec run`.
- Values must be UTF-8 text, because the protocol carries text; store a binary value base64-encoded and declare `encoding = "base64"` in secretspec.
- Multi-line values and values full of shell syntax come back byte for byte, a trailing newline included.
- `secretspec set`, `generate = true` and `secretspec import` into safix are refused, and the repository is left as it was: write with `safix set`, `safix import` or `safix generate`, which keep the policy, the history and the review.

### Reasons and the access log

Every value the endpoint decrypts is recorded in your access log with verb `provider`, with the reason secretspec passes in the session (`--reason` or `SECRETSPEC_REASON`), or else `SAFIX_REASON`.
`secretspec check` reads every value to judge it present, so it decrypts and records each key it checks, as `secretspec get` and `secretspec run` do.

In a coding-agent session secretspec refuses a read that has no reason of its own before it starts the endpoint, under its `require_reason` setting, whose default is `"agents"`; nothing then reaches your access log, and secretspec's own audit log records the refusal.
With `require_reason = false` in the manifest's `[project]`, safix's requirement still holds: `SAFIX_REASON` alone does not satisfy it there, as it does not for `safix run`, and the read is refused and recorded as refused.
With `--reason` the read is allowed and recorded with that reason and the agent detected.

### Things that make a read slow or fail

- A flake-declared repository evaluates nix on the first read of a session; a `safix.toml` repository does not.
- A hardware identity needs a graphical pinentry, because the endpoint has no terminal.
- The endpoint writes nothing to standard error, and secretspec 0.21.1 and 0.22 print only the error kind, such as `Provider protocol error: permission denied`, `invalid params` for a profile or project safix does not declare, or `operation failed` for a value that is not text; the same read with `safix get` shows the full explanation.

### Deadlines

secretspec 0.21.1 and 0.22 give the endpoint 10 seconds to start and answer its initialization, and 30 seconds for each request after that; neither can be configured.
`secretspec check` and `secretspec run` ask for every key of the profile in one request, so all of their reading has to fit in one 30 seconds, and `secretspec get` asks for one key.
The first request of a session also reads the declarations, so a flake-declared repository's nix evaluation counts against it, and so does the time a hardware identity waits for its PIN or touch.

secretspec 0.21.1 sends each request once.
secretspec 0.22 sends a read again, up to three attempts in all, a quarter of a second and then half a second apart, when the endpoint answers `unavailable`, as it does when it cannot write your access log; a request that ran out of time is not sent again.

Before it decrypts a document, the endpoint writes the record of each entry it reads from that document to your access log and waits for the disk to confirm them, once per document rather than once per entry.
On an idle machine a profile of thirty entries in three documents takes a fraction of a second.
On a disk saturated by other work one such wait can take seconds: in a virtual machine on a busy build server, a single one was seen to take 45.

When a request runs out of time, secretspec prints

```text
warning: primary provider safix://alice failed: Provider protocol error: deadline exceeded; will try fallback chain for affected secrets
```

and asks the other providers the declaration lists for those keys; with none, or none holding them, the command fails with `Provider protocol error: deadline exceeded`.
The endpoint starts no write of a value at or after a request's deadline, and never waits for secretspec past it.
A value decrypted in time but too late to start sending is discarded, and the request is answered `deadline_exceeded`.
If secretspec stops reading while a value is being sent, the endpoint stops at the deadline, wipes the rest of the value and ends the session.
The bytes written before the deadline stay in the pipe without the line ending that closes a response, and secretspec refuses them as a truncated frame rather than reading a value from them.
A response that holds no value, such as a refusal, waits at most five seconds for secretspec to take it, after which the session ends the same way.
When secretspec exits it closes the endpoint's pipes, and the endpoint exits with them; secretspec kills it if it has not exited within a few seconds.
A decryption that was still running finishes or fails on the closed pipe, and what it produced is dropped with the endpoint's memory, never written anywhere.

A deadline missed once on a busy machine usually passes when run again.
If it keeps failing, time the same read with `safix get` for one of the keys: a slow first read points at nix evaluation or the identity, and a slow read on every run points at the disk holding `$XDG_STATE_HOME/safix`.
