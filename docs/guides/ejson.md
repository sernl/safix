---
title: "Reading an EJSON file"
---

## What you will have

This page shows you how to bring one value of an EJSON file into safix, and to be told when the two differ afterwards.
At the end one mapping names both sides, `safix audit ejson` says whether they agree, and `safix sync ejson` makes safix follow the file.

It is a way in, for a project that keeps its secrets in EJSON and is moving them, or one whose file another team still owns.
What every target shares, the modes, the conflict rule and the cross-store hub, is in [Syncing to password managers](syncing-password-managers.md).

## What you need

- `ejson`.
- The private key for the file's `_public_key`, in a directory of keys: the one `flake.safix.ejson.keydir` names, else `EJSON_KEYDIR`, else `/opt/ejson/keys`.

## Declare a mapping

A mapping names the file and the path to one value in it.

```nix
{
  flake.safix.ejson = {
    keydir = "~/.ejson/keys";
    mappings.database-password = {
      mode = "ejson-to-safix";
      safix = {
        user = "alice";
        name = "database-password";
      };
      ejson = {
        file = "/srv/app/secrets.production.ejson";
        key = "database/password";
      };
    };
  };
}
```

In a `safix.toml` the same mapping is:

```toml title="modules/flake/checks/declaration-file/fixtures/guide-stores/safix.toml#ejson"
[ejson]
keydir = "~/.ejson/keys"

[ejson.mappings.database-password]
mode = "ejson-to-safix"
safix = { user = "alice", name = "database-password" }
ejson = { file = "/srv/app/secrets.production.ejson", key = "database/password" }
```

`file` is an absolute path, a path under `~/`, or one relative to your repository root.
`key` is the path to the value with `/` between its parts, and a list item is named by its number: `hosts/0`.

## Run it

```console
$ safix sync ejson
safix: database-password  /srv/app/secrets.production.ejson#database/password -> alice.database-password  ejson-to-safix  pulled
$ safix audit ejson
safix: database-password  alice.database-password <-> /srv/app/secrets.production.ejson#database/password ejson-to-safix  agreeing
```

## Why only this direction

`ejson` has no command that takes a value.
The way it documents is to write the value into the file in the clear and then run `ejson encrypt`, so for a moment the value lies on the disk, where a backup, an editor or a crash can keep it.
safix does not do that, so `safix-to-ejson`, `two-way` and `backup` are refused when the declaration is evaluated and again before `ejson` runs.
To change a value in the file, use `ejson` yourself.

## Every value is decrypted to reach one

`ejson decrypt` prints the whole document, with every value in the clear, whichever one was asked for.
safix reads that into memory, takes the values your mappings name and wipes the rest.
Nothing is written to a file, and no other value is kept, compared or shown.
Where that is too much for a file, decrypt it yourself and hand safix the one value with `safix set`.

## What it refuses

- A file that is not there, and a file `ejson` does not decrypt, with what `ejson` said.
  `invalid message format` means a value in the file has not been encrypted yet; `ejson encrypt` finishes it.
- A key that is absent, and a key path that ends at a map or a list or goes through a single value.
- A key whose name begins with `_`: `ejson` leaves those readable, so there is no secret in one.
- A declared field: a key names one value and nothing beside it.

The refusal codes are under [Registered store targets](../reference/refusals.md#registered-store-targets).

## What was observed and what was not

`checks.safix-ejson-cli` pulls a value from a file made and encrypted with `ejson` 1.6.0, and is refused without the private key.
