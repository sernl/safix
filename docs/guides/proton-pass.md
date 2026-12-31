---
title: "Syncing with Proton Pass"
---

> **Experimental:** `protonpass`.
> This target may change in a minor release.
> Please report problems after checking [what was tested](../reference/cli/password-managers.md#the-targets-at-a-glance).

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

In a `safix.toml` the same mapping is:

```toml title="modules/flake/checks/declaration-file/fixtures/guide-stores/safix.toml#protonpass"
[protonpass.mappings.grafana]
mode = "safix-to-protonpass"
safix = { user = "alice", name = "grafana-password" }

[protonpass.mappings.grafana.protonpass]
vault = "Infrastructure"
title = "grafana"
fields = { username = "alice@example.com", url = "https://grafana.example" }
```

## Running it

```sh
safix audit protonpass
safix sync protonpass grafana
```

## What it refuses

| Refusal | When |
| --- | --- |
| `safix::manager_signed_out` | `pass-cli info` answers that no client is authenticated; run `pass-cli login` |
| `safix::manager_unavailable` | `pass-cli` could not be run; install it or set `SAFIX_PROTON_PASS` |
| `safix::manager_mode_refused` | a `two-way` mapping reached a run, which evaluation refuses first; nothing is read |
| `safix::manager_item_ambiguous` | the vault holds several active items with the mapping's title |
| `safix::manager_item_absent` | a `protonpass-to-safix` mapping found no item, or one with no password |
| `safix::manager_change_refused` | the item exists and differs from safix's value; change it in a Proton Pass app, or remove it there so the next run creates it |
| `safix::manager_command_failed` | `pass-cli` refused over one item; its words and its argument vector, which carries no value, are printed |

Evaluation also refuses a `two-way` mapping, the `notes` and `tags` fields, because a login template carries neither, an empty vault or title, and a vault name containing `/`.

safix runs `info`, `item list`, `item view` and `item create login` and nothing else, so nothing is ever changed or deleted.

## Environment variables

| Variable | Effect |
| --- | --- |
| `SAFIX_PROTON_PASS` | The `pass-cli` to run instead of the one on `PATH` |
| `PROTON_PASS_AGENT_REASON` | Passed on when you set it; otherwise set to `safix sync protonpass` for every `pass-cli` child, as the reason an agent session records |

## What was not observed

The command surface comes from the `--help` of `pass-cli` 2.5.1, and the signed-out wording was recorded from that binary.
The JSON shapes and the wording for a missing item or field come from the published reference and were not observed against an account.
Whether `item view --item-title` considers trashed items was not observed; safix counts active items only.
`PROTON_PASS_AGENT_REASON` was read in the 2.8.2 source (`agent_monitor.rs`); whether 2.5.1 reads it was not established.
No check runs the real `pass-cli`, because every command past `--help` needs a Proton account and the network.
