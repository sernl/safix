---
title: "Reading from Bitwarden Secrets Manager"
---

> **Experimental:** `bws`.
> This target may change in a minor release.
> Please report problems after checking [what was tested](../reference/cli/password-managers.md#the-targets-at-a-glance).

## What you will have

This page shows you how to pull a secret from Bitwarden Secrets Manager into a safix entry and keep checking that the two agree.
Secrets Manager is a separate product from the Bitwarden password manager, with its own client, `bws`; the password manager is the `bitwarden` target.
The conflict rule and what every target shares are in [Syncing to password managers](syncing-password-managers.md).

## The one mode

`bws-to-safix` is the only mode.
`bws` writes a secret only as `bws secret create <key> <value> <project>` or `bws secret edit <id> --value <value>`, which puts the value in an argument vector every process on the host can read.
`safix-to-bws`, `two-way` and `backup` all need such a write, so evaluation refuses them, and so does `safix sync` if a declaration reaches it some other way.

## Before you start

You need `bws` on `PATH`, or named by `SAFIX_BWS`.
nixpkgs marks the package unfree, so allow it or install the vendor's own build.
Export the access token of a machine account that can read the project:

```sh
read -rs BWS_ACCESS_TOKEN && export BWS_ACCESS_TOKEN
```

safix checks that the variable is set and never reads, prints or stores it; `bws` inherits it.
Every other process you start from that shell inherits it too, so unset it when you are done.

## A mapping

```nix
{
  flake.safix.bws.mappings.grafana = {
    mode = "bws-to-safix";
    safix = {
      user = "alice";
      name = "grafana-password";
    };
    bws = {
      project = "e325ea69-a3ab-4dff-836f-b02e013fe530";
      key = "GRAFANA_PASSWORD";
    };
  };
}
```

In a `safix.toml` the same mapping is:

```toml title="modules/flake/checks/declaration-file/fixtures/guide-stores/safix.toml#bws"
[bws.mappings.grafana]
mode = "bws-to-safix"
safix = { user = "alice", name = "grafana-password" }
bws = { project = "e325ea69-a3ab-4dff-836f-b02e013fe530", key = "GRAFANA_PASSWORD" }
```

`bws project list` prints each project's UUID.
`fields` may name `notes`, which is compared with the secret's note; a difference is reported by name, and safix cannot write it.

## Running it

```sh
safix audit bws
safix sync bws grafana
```

Reports name a secret as `<project>/<key>`.
A secret in a mapped project that no mapping declares is reported and left alone.

## What it refuses

| Refusal | When |
| --- | --- |
| `safix::manager_mode_refused` | a mapping declares `safix-to-bws`, `two-way` or `backup`, which evaluation refuses first; at run time `bws` is not run |
| `safix::manager_signed_out` | `BWS_ACCESS_TOKEN` is unset or empty, or `bws` said the token is malformed or was rejected |
| `safix::manager_unavailable` | `bws` could not be run; install it or set `SAFIX_BWS` |
| `safix::manager_item_ambiguous` | two secrets in the project have the mapping's key, which Secrets Manager allows |
| `safix::manager_item_absent` | the project holds no secret with the key, or it holds no value |
| `safix::manager_command_failed` | `bws` failed for another reason, such as a project the token cannot see; its words are printed |

Evaluation also refuses a project that is not a UUID, an empty key, and the `username`, `url` and `tags` fields.

safix runs `bws secret list <project> --output json` once per project and nothing else.
That command fetches every secret of the project, so give the machine account a project holding only what this repository should read.

## Environment variables

| Variable | Effect |
| --- | --- |
| `SAFIX_BWS` | The `bws` to run instead of the one on `PATH` |
| `BWS_ACCESS_TOKEN` | Read by `bws`; safix checks only that it is set |
| `BWS_SERVER_URL`, `BWS_PROFILE` and `BWS_CONFIG_FILE` | Inherited unchanged, so `bws` reaches the server you configured |

## What was not observed

The listing, the empty project, the missing and malformed tokens and the refusal wording were seen on the vendor's own `bws` 2.1.0 against a local server that answers with the token and ciphertexts of the fake server in the tool's own repository.
That was done once by hand: no check of this repository runs `bws`, because the package is unfree.
Nothing was run against Bitwarden's service, so the status and wording it rejects a token with are not known; a rejection worded differently is reported as `safix::manager_command_failed` with `bws`'s own words.
