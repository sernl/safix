---
title: "Syncing with the macOS keychain"
---

> **Experimental:** `macos-keychain`.
> This target may change in a minor release.
> Please report problems after checking [what was tested](../reference/cli/password-managers.md#the-targets-at-a-glance).

## What you will have

This page shows you how to keep a safix entry and a password item in your macOS keychain from drifting apart.
At the end one mapping names both sides, `safix audit macos-keychain` says whether they agree, and `safix sync macos-keychain` converges the side that has not moved.

What every target shares, the modes, the conflict rule and the cross-store hub, is in [Syncing to password managers](syncing-password-managers.md).

## What you need

- A Mac, and `/usr/bin/security`, which every one has.
- The keychain unlocked in the session safix runs in.
  The login keychain is, in a desktop session; over SSH it usually is not.

## Declare a mapping

A mapping names an item by its service and its account, which Keychain Access shows as Where and Account.

```nix
{
  flake.safix.macosKeychain.mappings.grafana = {
    mode = "safix-to-macos-keychain";
    safix = {
      user = "alice";
      name = "grafana-token";
    };
    macosKeychain = {
      service = "grafana";
      account = "alice";
    };
  };
}
```

In a `safix.toml` the same mapping is:

```toml title="modules/flake/checks/declaration-file/fixtures/guide-stores/safix.toml#macos-keychain"
[macos-keychain.mappings.grafana]
mode = "safix-to-macos-keychain"
safix = { user = "alice", name = "grafana-token" }
macos-keychain = { service = "grafana", account = "alice" }
```

The keychain is your login keychain unless `flake.safix.macosKeychain.keychain` names another file.
It is always one file, because `security` would otherwise answer with the first item it finds in any keychain of your session.

## Run it

```console
$ safix sync macos-keychain
safix: grafana  alice.grafana-token -> service=grafana account=alice  safix-to-macos-keychain  updated
$ security find-generic-password -s grafana -a alice
```

The last command shows the item without its password.

## The four modes here

| mode | what it does |
|---|---|
| `safix-to-macos-keychain` | the item follows safix |
| `macos-keychain-to-safix` | safix follows the store, through the write path a hand-set value takes |
| `two-way` | whichever side changed since the last agreement wins; both changed is a conflict that writes nothing |
| `backup` | safix's value is written where the keychain has no such item, and one that differs is reported, never overwritten |

A two-way mapping remembers its last agreement in an item of its own, whose service is `<service>.safix-sync-state`.
It holds a salted, slow hash of the agreed value, not the value.

## How the value gets in

`security add-generic-password` normally takes the password as an argument, where every process on the machine can read it.
safix runs `security -i` instead, which reads whole commands from standard input, and sends one command with the value in hexadecimal.
The process's argument vector is `-i` and nothing else.
`security` reads a command of at most 4094 bytes there, so a value longer than about 1900 bytes is refused.

## Who can read what you write there

Any program running as you, once the keychain is unlocked.
macOS lets the program that made an item read it without asking, and the program that made this one is `security`, which any of your programs can run.
An item another application made asks you first; macOS shows that question, not safix.
An item's service, account and label are readable without unlocking the keychain.

## What it refuses

- A keychain file that is not there, and a locked one, naming `security unlock-keychain`.
  safix never unlocks a keychain and never holds its password.
- An item that is there under another label.
  `security` finds the item to update by its label as well, so declare it as the mapping's `macosKeychain.label`; Keychain Access shows it as Name.
- An empty value, and one too long for a command.
- A declared field.

An internet password, which browsers save, is another kind of item and is not read.
Nothing is ever deleted.

The refusal codes are under [Registered store targets](../reference/refusals.md#registered-store-targets).

## What was observed and what was not

Nothing here was observed on a Mac.
The behaviour comes from `security(1)`, dated January 17, 2024, and from the command's source in Apple's Security-61901.120.67, the version Apple's published sources name for macos-265.
