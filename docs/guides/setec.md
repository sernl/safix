---
title: "Syncing with setec"
---

> This target was written from the `setec` command's source, and tested against a stand-in written from the same.
> It has not been run against a real server, so try it on a secret you can afford to lose.

## What you will have

This page shows you how to keep a safix entry and a secret on a setec server from drifting apart.
At the end one mapping names both sides, `safix audit setec` says whether they agree, and `safix sync setec` converges the side that has not moved.

[setec](https://github.com/tailscale/setec) is Tailscale's secrets server: it knows who asks by their tailnet, and keeps every version of a secret.
What every target shares, the modes, the conflict rule and the cross-store hub, is in [Syncing to password managers](syncing-password-managers.md).

## What you need

- The `setec` command, built from its repository; nixpkgs does not carry it.
- A machine on the tailnet, granted `get` on the secret, and `put` and `activate` for the modes that write.
  safix never signs in to a tailnet.

## Declare a mapping

A mapping names a secret; the server is named once for all of them.

```nix
{
  flake.safix.setec = {
    server = "https://secrets.example.ts.net";
    mappings.grafana = {
      mode = "safix-to-setec";
      safix = {
        user = "alice";
        name = "grafana-token";
      };
      setec.name = "prod/grafana/token";
    };
  };
}
```

In a `safix.toml` the same mapping is:

```toml title="modules/flake/checks/declaration-file/fixtures/guide-stores/safix.toml#setec"
[setec]
server = "https://secrets.example.ts.net"

[setec.mappings.grafana]
mode = "safix-to-setec"
safix = { user = "alice", name = "grafana-token" }
setec = { name = "prod/grafana/token" }
```

`server` has to be an `https://` URL, and `SETEC_SERVER` is not read.

## Run it

```console
$ safix sync setec
safix: grafana  alice.grafana-token -> prod/grafana/token  safix-to-setec  updated
$ setec -s https://secrets.example.ts.net info prod/grafana/token
```

The last command shows the secret's versions without its value.

## The four modes here

| mode | what it does |
|---|---|
| `safix-to-setec` | the active version follows safix |
| `setec-to-safix` | safix follows the store, through the write path a hand-set value takes |
| `two-way` | whichever side changed since the last agreement wins; both changed is a conflict that writes nothing |
| `backup` | safix's value is written where the server has no such secret, and one that differs is reported, never overwritten |

A two-way mapping remembers its last agreement in a secret of its own, `<name>.safix-sync-state`, so it needs the same permissions on that name.
It holds a salted, slow hash of the agreed value, not the value.

## A write moves the active version

setec saves a new value beside the old ones and goes on serving the old one until somebody activates the new.
safix activates what it wrote, so programs reading the secret see the change at their next request.
If you want to choose that moment yourself, do not map the secret in a mode that writes.
No version is ever deleted, so `setec activate <name> <version>` puts an earlier value back.

If the activation is refused after the value was saved, the run says so and the server keeps serving the old value; the next run saves the value again as another version.

## What it refuses

- A server that does not answer or does not grant the secret, which is never taken for one that has none.
- An empty value, which setec refuses too.
- A name ending in `.safix-sync-state`, and one that begins with `-`.
- A declared field: a setec secret is a name and bytes.

The refusal codes are under [Registered store targets](../reference/refusals.md#registered-store-targets).

## What was observed and what was not

Nothing here was observed against a server, which needs a tailnet to authenticate its callers.
The behaviour comes from the command's help, its source and `docs/api.md` at commit bc168fdb2362, of 2 October 2026.
