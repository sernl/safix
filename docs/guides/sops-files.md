---
title: "Syncing with a SOPS file safix does not govern"
---

## What you will have

This page shows you how to keep a safix entry and one value in somebody else's SOPS file from drifting apart: another project's `secrets.yaml`, or a file an older setup still reads.
At the end one mapping names both sides, `safix audit sops-file` says whether they agree, and `safix sync sops-file` converges the side that has not moved.

safix's own entries are SOPS files too, but this is a different thing: here the recipients, the data key and every other value belong to the file's owner, and safix leaves them alone.
What every target shares, the modes, the conflict rule and the cross-store hub, is in [Syncing to password managers](syncing-password-managers.md).

## What you need

- `sops`, which safix already uses.
- An identity of yours among the file's recipients.
  safix opens the file with the identities it opens its own files with; see [Environment](../reference/environment.md).

## Declare a mapping

A mapping names the file and the path to one value in it.

```nix
{
  flake.safix.sopsFile.mappings.billing-token = {
    mode = "safix-to-sops-file";
    safix = {
      user = "alice";
      name = "billing-token";
    };
    sopsFile = {
      file = "/srv/billing/secrets.yaml";
      key = "billing/token";
    };
  };
}
```

In a `safix.toml` the same mapping is:

```toml title="modules/flake/checks/declaration-file/fixtures/guide-stores/safix.toml#sops-file"
[sops-file.mappings.billing-token]
mode = "safix-to-sops-file"
safix = { user = "alice", name = "billing-token" }
sops-file = { file = "/srv/billing/secrets.yaml", key = "billing/token" }
```

`file` is an absolute path, a path under `~/`, or one relative to your repository root.
`key` is the path to the value with `/` between its parts, and a list item is named by its number: `hosts/0`.
YAML, JSON, dotenv and INI files are read by their extension; set `format` where the name does not say.

## Run it

```console
$ safix audit sops-file
safix: billing-token  alice.billing-token <-> /srv/billing/secrets.yaml#billing/token safix-to-sops-file  diverged
  safix sync sops-file billing-token
$ safix sync sops-file
safix: billing-token  alice.billing-token -> /srv/billing/secrets.yaml#billing/token  safix-to-sops-file  updated
$ sops decrypt --extract '["billing"]["token"]' /srv/billing/secrets.yaml
```

The last command prints the value safix wrote.
safix commits nothing for this file: where it sits in a repository, review the change and commit it there.

## The four modes here

| mode | what it does |
|---|---|
| `safix-to-sops-file` | the value in the file follows safix |
| `sops-file-to-safix` | safix follows the value in the file, through the write path a hand-set value takes |
| `two-way` | whichever side changed since the last agreement wins; both changed is a conflict that writes nothing |
| `backup` | safix's value is written where the file has no such key, and a value that differs is reported, never overwritten |

A two-way mapping remembers its last agreement in the same file, encrypted: under a top-level key `safix-sync-state` in YAML and JSON, as `SAFIX_SYNC_STATE_<KEY>` in dotenv, and as `<key>.safix-sync-state` in INI.
It is a salted, slow hash of the agreed value.
Use another mode where a program reading the file would object to a key it does not know.

## Who can read what you write there

Everybody the file is encrypted to, now and in every copy of it already taken, can read a value safix writes into it.
safix never changes the file's recipients and never replaces its data key, so a person its owner removed can still open the value if they kept the old data key: `sops updatekeys` keeps that key, and only `sops rotate` replaces it.
Who those people are is the owner's decision, so ask before you write a value there.
`sops filestatus` says whether a file is encrypted, and the `sops` section at its end lists the recipients.

## What a write keeps

safix runs `sops set` on a copy beside the file and replaces the file only when the copy is right.
The key order, the comments and the file's permissions stay, every other value keeps its ciphertext byte for byte, and the recipients and the wrapped data key are unchanged.
In the diff you see three lines: the value, the time and the MAC.
The value reaches `sops` on standard input; the key path and the file name are in its argument vector.

No key is ever removed, and removing a mapping leaves its value in the file.

## What it refuses

- A file safix governs, however its path is spelled.
  Declare an entry for the value instead.
- A file that is not there.
  safix does not create one, because that would be choosing its recipients.
- A file none of your identities opens.
- A key the file's own rules leave readable.
  A SOPS file can say which keys it encrypts (`encrypted_regex`, `unencrypted_suffix`), and safix finds out by first setting such a key to a word that is no secret, in the copy; if that word stays readable, nothing is written.
  A two-way mapping also needs its record encrypted, so it is refused where the rules encrypt only the keys the project uses.
- A key path that ends at a map or a list, or goes through a single value.
- A value that is not UTF-8 text, and in dotenv and INI files a value holding a line break.
- A declared field: a key names one value and nothing beside it.

The refusal codes are under [Registered store targets](../reference/refusals.md#registered-store-targets).

## What was observed and what was not

Every claim above is checked on every build by `checks.safix-sops-file` against the `sops` this repository pins, 3.13.3, with age recipients.
A file whose recipients are PGP keys or a cloud key service was not run; safix passes such a file to `sops` the same way.
