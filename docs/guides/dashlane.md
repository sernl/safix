---
title: "Reading from Dashlane"
---

> **Experimental:** `dashlane`.
> This target may change in a minor release.
> Please report problems after checking [what was tested](../reference/cli/password-managers.md#the-targets-at-a-glance).

## What you will have

This page shows you how to pull a credential from Dashlane into a safix entry and keep checking that the two agree.
`dcli`, the Dashlane command-line client, has no command that creates or changes a credential, so safix only ever reads Dashlane.
The conflict rule and what every target shares are in [Syncing to password managers](syncing-password-managers.md).

## The one mode

`dashlane-to-safix` is the only mode.
`safix-to-dashlane`, `two-way` and `backup` all write Dashlane, so evaluation refuses them, and so does `safix sync` if a declaration reaches it some other way.

## Before you start

You need `dcli` on `PATH`, or named by `SAFIX_DCLI`.
Log in once yourself, and let `dcli` keep the master password so reads do not prompt:

```sh
dcli sync
dcli configure save-master-password true
```

safix never logs in.
It reads `dcli status` and refuses unless it says `Logged in: Yes` and `Locked: No`, then runs `dcli sync` before it compares anything.

## A mapping

```nix
{
  flake.safix.dashlane.mappings.grafana = {
    mode = "dashlane-to-safix";
    safix = {
      user = "alice";
      name = "grafana-password";
    };
    dashlane = {
      title = "grafana";
      fields.username = "alice@example.com";
    };
  };
}
```

In a `safix.toml` the same mapping is:

```toml title="modules/flake/checks/declaration-file/fixtures/guide-stores/safix.toml#dashlane"
[dashlane.mappings.grafana]
mode = "dashlane-to-safix"
safix = { user = "alice", name = "grafana-password" }
dashlane = { title = "grafana", fields = { username = "alice@example.com" } }
```

A declared field is compared with what Dashlane holds, and a difference is reported by name; safix cannot write it.

## Running it

```sh
safix audit dashlane
safix sync dashlane grafana
```

## What it refuses

| Refusal | When |
| --- | --- |
| `safix::manager_mode_refused` | a mapping declares `safix-to-dashlane`, `two-way` or `backup`, which evaluation refuses first; at run time nothing is read |
| `safix::manager_signed_out` | `dcli status` does not say `Logged in: Yes`, naming `dcli sync`, or does not say `Locked: No`, naming `dcli configure save-master-password true` |
| `safix::manager_refresh_failed` | `dcli sync` failed |
| `safix::manager_unavailable` | `dcli` could not be run; install it or set `SAFIX_DCLI` |
| `safix::manager_item_ambiguous` | two credentials have the mapping's title; `dcli` matches titles by substring, and safix keeps only exact matches |
| `safix::manager_item_absent` | no credential has the title, or it holds no password |

Evaluation also refuses an empty title and the `tags` field.

Every `dcli` call runs with standard input at its end, so a locked vault that asks for the master password reads nothing and fails rather than waiting.
safix runs `status`, `sync` and `password --output json` and nothing else.
It does not list credentials no mapping declares: a Dashlane credential is in no folder a mapping names, and listing the whole vault would print every title in it.

## Environment variables

| Variable | Effect |
| --- | --- |
| `SAFIX_DCLI` | The `dcli` to run instead of the one on `PATH` |

## What was not observed

Everything here was read in the source of `dcli` 6.2652.0.
Nothing was run against a Dashlane account, and nixpkgs does not package `dcli`, so no check runs it; the stand-in the tests use is held to that source alone.
