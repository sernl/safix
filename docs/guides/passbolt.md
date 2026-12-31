---
title: "Reading from Passbolt"
---

> **Experimental:** `passbolt`.
> This target may change in a minor release.
> Please report problems after checking [what was tested](../reference/cli/password-managers.md#the-targets-at-a-glance).

## What you will have

This page shows you how to pull a password from Passbolt into a safix entry and keep checking that the two agree.
safix reads through `passbolt`, the client the `go-passbolt-cli` package installs.
The conflict rule and what every target shares are in [Syncing to password managers](syncing-password-managers.md).

## The one mode

`passbolt-to-safix` is the only mode.
The client writes a password only as `--password <value>`, an argument vector every process on the host can read.
`safix-to-passbolt`, `two-way` and `backup` all need such a write, so evaluation refuses them, and so does `safix sync` if a declaration reaches it some other way.

## Before you start

You need `passbolt` on `PATH`, or named by `SAFIX_PASSBOLT`.
The client keeps no session: every command logs in with your server address, private key and passphrase, and safix closes its standard input, so it must find all three without asking.
Write them to `~/.config/go-passbolt-cli/go-passbolt-cli.toml` yourself, readable by you alone:

```toml
serverAddress = "https://passbolt.example.com"
userPassword = "<the passphrase of your key>"
userPrivateKey = """
-----BEGIN PGP PRIVATE KEY BLOCK-----
...
-----END PGP PRIVATE KEY BLOCK-----
"""
```

That file holds everything needed to read your Passbolt account, so keep it off shared and backed-up storage.
`passbolt configure --userPassword <passphrase>` writes the same file and puts the passphrase in an argument vector while it runs, so prefer an editor.
If your server asks for a second factor, set `mfaMode = "noninteractive-totp"` and `mfaTotpToken`, or the login is refused; storing the TOTP secret beside the passphrase makes the two one factor.

safix never reads that file, never logs in itself and never stores any of its contents.

## A mapping

```nix
{
  flake.safix.passbolt.mappings.grafana = {
    mode = "passbolt-to-safix";
    safix = {
      user = "alice";
      name = "grafana-password";
    };
    passbolt = {
      id = "11111111-1111-4111-8111-111111111111";
      fields.username = "alice@example.com";
    };
  };
}
```

In a `safix.toml` the same mapping is:

```toml title="modules/flake/checks/declaration-file/fixtures/guide-stores/safix.toml#passbolt"
[passbolt.mappings.grafana]
mode = "passbolt-to-safix"
safix = { user = "alice", name = "grafana-password" }

[passbolt.mappings.grafana.passbolt]
id = "11111111-1111-4111-8111-111111111111"
fields = { username = "alice@example.com" }
```

A resource is named by its UUID, because names are not unique in Passbolt and the client reads by nothing else.
`passbolt list resource --column ID --column Name` prints both.
`fields` may name `username`, `url` and `notes`, compared with the resource's username, URI and description; a difference is reported by name, and safix cannot write it.

## Running it

```sh
safix audit passbolt
safix sync passbolt grafana
```

## What it refuses

| Refusal | When |
| --- | --- |
| `safix::manager_mode_refused` | a mapping declares `safix-to-passbolt`, `two-way` or `backup`, which evaluation refuses first; at run time `passbolt` is not run |
| `safix::manager_signed_out` | the client could not log in without asking: no server address, no key, a passphrase that is missing or wrong, a second factor it would have to ask for, or a login the server refused |
| `safix::manager_unavailable` | `passbolt` could not be run; install it or set `SAFIX_PASSBOLT` |
| `safix::manager_item_absent` | the server holds no resource with the id that this account can see, or it holds no password |
| `safix::manager_command_failed` | the client failed for another reason, such as a server that did not answer; its words are printed |

Evaluation also refuses an id that is not a UUID, and the `tags` field.

safix runs `passbolt get resource --id <id> --json` once per mapping and nothing else.
The first of them doubles as the login check, before anything of safix's own is decrypted.
On servers with encrypted metadata the client may save session keys it worked out, encrypted to you, back to the server; no resource changes.
Resources no mapping declares are not reported: a mapping names no folder, and listing the server would decrypt every resource you can see.

## Environment variables

| Variable | Effect |
| --- | --- |
| `SAFIX_PASSBOLT` | The `passbolt` to run instead of the one on `PATH` |
| `SERVERADDRESS`, `USERPRIVATEKEY`, `USERPASSWORD` and the client's other settings | Inherited unchanged; the client reads each setting from a variable of its name in capitals before its file |

## What was not observed

The check `safix-passbolt-client` runs safix through the real `passbolt` 0.5.2 nixpkgs packages: it logs in with a key made for the test, decrypts a resource, and is refused for an absent resource and a wrong or missing passphrase.
The server it talks to is the test itself, answering the routes one read needs.
Nothing was run against a Passbolt server, so a second factor, encrypted metadata, shared resources and the server's own refusals were read in the client's source and not observed.
