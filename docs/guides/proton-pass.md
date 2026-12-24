---
title: "Syncing with Proton Pass"
---

## What you will have

This page shows you how to keep a safix entry and a Proton Pass login item from drifting apart, within what `pass-cli` lets safix do safely.
At the end a mapping names both sides, `safix audit protonpass` tells you whether they agree, and `safix sync protonpass` creates or pulls what it can.
The modes, the conflict rule and what every target shares are in [Syncing to password managers](syncing-password-managers.md).

## What safix can and cannot do here

`pass-cli` creates an item from a JSON template on standard input, which keeps the value private.
It changes an existing item only with `item update --field password=<value>`, which puts the value in an argument vector that every process on the host can read.
So safix creates items and never changes one:

| mode | what it does here |
|---|---|
| `protonpass-to-safix` | pulls the item's password into safix |
| `safix-to-protonpass` | creates the item when the vault holds none; refuses to change one that differs |
| `backup` | creates the item when the vault holds none; never touches one that exists |
| `two-way` | refused at evaluation, because its agreement would be rewritten on the item every run |

When an item already exists and differs, safix stops with `safix::manager_change_refused` and tells you what to do: change it in a Proton Pass app, or remove it there so the next run creates it.

## Before you start

You need `pass-cli` on `PATH`, or named by `SAFIX_PROTON_PASS`.
Sign in once yourself:

```sh
pass-cli login
```

safix never signs in.
It checks the session with `pass-cli info` before it decrypts anything of its own.
If your session is an agent session, safix sets `PROTON_PASS_AGENT_REASON` to `safix sync protonpass` unless you have set it yourself.

## A mapping

```nix
{
  flake.safix.protonpass.mappings.grafana = {
    mode = "safix-to-protonpass";
    safix = {
      user = "alice";
      name = "grafana-password";
    };
    protonpass = {
      vault = "Infrastructure";
      title = "grafana";
      fields = {
        username = "alice@example.com";
        url = "https://grafana.example";
      };
    };
  };
}
```

## Running it

```sh
safix audit protonpass
safix sync protonpass grafana
```

## What it refuses

- Two active items with one title in one vault.
- The `notes` and `tags` fields, because a login template carries neither.
- A vault name containing `/`.
- A signed-out session, naming `pass-cli login`, before any safix value is decrypted.

safix runs `info`, `item list`, `item view` and `item create login` and nothing else, so nothing is ever changed or deleted.

## What was not observed

The command surface comes from the `--help` of `pass-cli` 2.5.1, and the signed-out wording was recorded from that binary.
The JSON shapes and the wording for a missing item or field come from the published reference and were not observed against an account.
Whether `item view --item-title` considers trashed items was not observed; safix counts active items only.
