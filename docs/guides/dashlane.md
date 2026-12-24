---
title: "Reading from Dashlane"
---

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

A declared field is compared with what Dashlane holds, and a difference is reported by name; safix cannot write it.

## Running it

```sh
safix audit dashlane
safix sync dashlane grafana
```

## What it refuses

- Two credentials with the same title; `dcli` matches titles by substring, and safix keeps only exact matches.
- The `tags` field.
- A signed-out or locked vault, naming the command to run, and a failed `dcli sync`.

safix runs `status`, `sync` and `password --output json` and nothing else.

## What was not observed

Everything here was read in the source of `dcli` 6.2652.0.
Nothing was run against a Dashlane account.
