---
title: "Syncing with the desktop keyring (Secret Service)"
---

## What you will have

This page shows you how to keep a safix entry and an item in your Linux desktop keyring from drifting apart.
The keyring is whatever serves the freedesktop.org Secret Service on your session bus: GNOME Keyring, KeePassXC with its Secret Service integration turned on, or oo7.
At the end one mapping names both sides, `safix audit secret-service` says whether they agree, and `safix sync secret-service` converges the side that has not moved.

What every target shares, the modes, the conflict rule and the cross-store hub, is in [Syncing to password managers](syncing-password-managers.md).

## What you need

- `secret-tool`, from libsecret, on your `PATH`, or named by `SAFIX_SECRET_TOOL`.
  On NixOS it is in the `libsecret` package.
- A desktop session whose keyring is running and unlocked.
  safix never unlocks a keyring and never asks for its password.

## Declare a mapping

An item in the keyring is named by its attributes, so a mapping declares the attributes that name one item.

```nix
{
  flake.safix.secretService.mappings.grafana = {
    mode = "safix-to-secret-service";
    safix = {
      user = "alice";
      name = "grafana-password";
    };
    secretService = {
      attributes = {
        service = "grafana";
        account = "alice";
      };
      label = "Grafana (alice)";
    };
  };
}
```

In a `safix.toml` the same mapping is:

```toml title="modules/flake/checks/declaration-file/fixtures/guide-stores/safix.toml#secret-service"
[secret-service.mappings.grafana]
mode = "safix-to-secret-service"
safix = { user = "alice", name = "grafana-password" }

[secret-service.mappings.grafana.secret-service]
attributes = { service = "grafana", account = "alice" }
label = "Grafana (alice)"
```

`label` is what the keyring's own window shows for an item safix writes; leave it out and the label is the address, `account=alice service=grafana`.

## Run it

```console
$ safix audit secret-service
safix: grafana  alice.grafana-password <-> account=alice service=grafana safix-to-secret-service  diverged
  safix sync secret-service grafana
$ safix sync secret-service
safix: grafana  alice.grafana-password -> account=alice service=grafana  safix-to-secret-service  updated
$ secret-tool lookup service grafana account alice
```

The last command prints the value safix wrote, which shows that any program using the keyring, a browser or a mail client, now reads safix's value.

## The four modes here

| mode | what it does |
|---|---|
| `safix-to-secret-service` | the keyring item follows safix |
| `secret-service-to-safix` | safix follows the keyring item, through the write path a hand-set value takes |
| `two-way` | whichever side changed since the last agreement wins; both changed is a conflict that writes nothing |
| `backup` | safix's value is written where the keyring holds no item, and an item that differs is reported, never overwritten |

A two-way mapping remembers its last agreement in a second keyring item whose only attribute is `safix-sync-state`, valued the address it is about.
It holds a salted, slow hash of the agreed value, not the value, and only an unlocked keyring reveals it.
A declaration naming the attribute `safix-sync-state` is refused at evaluation.

## What crosses where

The value crosses to `secret-tool store` on standard input and back from `secret-tool lookup` on standard output.
It never travels an argument vector.
The attributes and the label do travel the argument vector: they come from your declaration, which nix already places in the world-readable store, and the keyring itself shows them to every program on your session bus without unlocking.
So never put a secret in an attribute or a label.

No field is carried: a keyring item has a label, attributes and one secret, and every attribute is readable without unlocking.
A mapping declaring `username`, `url`, `notes` or `tags` is refused at evaluation.

Nothing is ever deleted: `secret-tool clear` is never run, and removing a mapping leaves its item in the keyring.

## What it refuses

- A locked keyring.
  The refusal names the command that asks your keyring to unlock, such as `secret-tool search --unlock service grafana account alice`; unlocking from your desktop's keyring window works as well.
- Attributes that match more than one item.
  The Secret Service matches every item carrying at least the declared attributes, so declare the attribute that tells your item apart.
- A write over an item that carries more attributes than the mapping declares.
  GNOME Keyring would add a second item instead of replacing the first.
  Declare the item's full attribute set, which `secret-tool search --all <attribute> <value>` lists.
  With KeePassXC, omit the database fields `Uuid`, `Path`, `Title`, `UserName`, `URL` and `Notes` unless they are part of the address.
- A pulling mapping whose item is absent or empty.
- A session with no Secret Service.
  Safix waits up to five seconds per keyring call in the background or two minutes at a terminal.
  A timeout stops all further calls to the keyring in this run.
  If KeePassXC asks for approval on every access, sync from a terminal so you can answer its prompts.
  KeePassXC can leave its unlock window open even after safix stops waiting.
  Answering it can still unlock the database but cannot release a value to the run that ended.
  Dismiss the window before trying again.
  After an unanswered write, run `safix audit secret-service` before retrying.

The refusal codes are under [Secret Service](../reference/refusals.md#secret-service).

## What was observed and what was not

safix's behaviour against `secret-tool` 0.21.7 and GNOME Keyring 50.0 is checked on every build by `checks.safix-secret-service-cli`, which starts its own session bus and keyring.
KeePassXC's and oo7's Secret Service were not run: that `store` updates their items in place rather than adding one is unobserved, and the refusal of a write over an item carrying more attributes is what keeps a difference there from leaving two items.

On a bus with no Secret Service, the real `secret-tool` was observed reporting it and exiting, and once, in an earlier probe, reporting it and not exiting within 5 seconds; the 10-second bound is driven through the stub only, and that a slow desktop starting its keyring on demand always answers within it is unobserved.

libsecret before 0.21.8, where it is built with GnuTLS as in nixpkgs, now and then derives a session key the keyring does not share; [its release notes](https://gitlab.gnome.org/GNOME/libsecret/-/blob/0.21.8/NEWS) list the correction.
With `secret-tool` 0.21.7, 9 of 1039 `store` runs were refused with `The secret was transferred or encrypted in an invalid way`, and of as many lookups of an item that exists, 4 exited 1 and printed nothing.
So safix stores again when it sees that refusal, up to four times, and takes an item's value only once two lookups print the same one.

## Environment

| variable | what it does |
|---|---|
| `SAFIX_SECRET_TOOL` | the `secret-tool` to run, where it is not on `PATH` |
| `DBUS_SESSION_BUS_ADDRESS` | read by `secret-tool`, not by safix: the session bus whose keyring is used |
