---
title: "Syncing with a Kubernetes Secret"
---

> **Experimental:** `kubernetes`.
> This target may change in a minor release.
> Please report problems after checking [what was tested](../reference/cli/password-managers.md#the-targets-at-a-glance).

## What you will have

This page shows you how to keep a safix entry and one key of a Kubernetes Secret from drifting apart.
At the end one mapping names both sides, `safix audit kubernetes` says whether they agree, and `safix sync kubernetes` converges the side that has not moved.

What every target shares, the modes, the conflict rule and the cross-store hub, is in [Syncing to password managers](syncing-password-managers.md).

## What you need

- `kubectl`, and a kubeconfig whose context reaches the cluster.
  safix uses the session that context has and never signs in, though a credential plugin your kubeconfig names runs as it does for any `kubectl` command.
- The permission to `get` the Secret, and to `create` and `patch` Secrets in the namespace for the modes that write.
- The namespace, already made.

## Declare a mapping

A mapping names a namespace, a Secret and one key in it; the context is named once for all of them.

```nix
{
  flake.safix.kubernetes = {
    context = "production";
    mappings.grafana-admin = {
      mode = "safix-to-kubernetes";
      safix = {
        user = "alice";
        name = "grafana-admin-password";
      };
      kubernetes = {
        namespace = "grafana";
        secret = "grafana-admin";
        key = "admin-password";
      };
    };
  };
}
```

In a `safix.toml` the same mapping is:

```toml title="modules/flake/checks/declaration-file/fixtures/guide-stores/safix.toml#kubernetes"
[kubernetes]
context = "production"

[kubernetes.mappings.grafana-admin]
mode = "safix-to-kubernetes"
safix = { user = "alice", name = "grafana-admin-password" }
kubernetes = { namespace = "grafana", secret = "grafana-admin", key = "admin-password" }
```

`context` has no default, and evaluation refuses a mapping without one.
`kubectl`'s own current context is whatever your last command made it, and a secret written to the wrong cluster cannot be taken back.

## Run it

```console
$ safix audit kubernetes
safix: grafana-admin  alice.grafana-admin-password <-> grafana/grafana-admin#admin-password safix-to-kubernetes  diverged
  safix sync kubernetes grafana-admin
$ safix sync kubernetes
safix: grafana-admin  alice.grafana-admin-password -> grafana/grafana-admin#admin-password  safix-to-kubernetes  updated
```

## The four modes here

| mode | what it does |
|---|---|
| `safix-to-kubernetes` | the key follows safix |
| `kubernetes-to-safix` | safix follows the store, through the write path a hand-set value takes |
| `two-way` | whichever side changed since the last agreement wins; both changed is a conflict that writes nothing |
| `backup` | safix's value is written where the Secret or the key is not there, and one that differs is reported, never overwritten |

A two-way mapping remembers its last agreement in a Secret of its own, `<secret>.safix-sync-state`, under the same key.
It holds a salted, slow hash of the agreed value, and it is a separate Secret so that a pod mounting yours whole does not see it.

## What a write does

A Secret that is not there is created, of type `Opaque`, holding the one key.
A Secret that is there receives a merge patch naming the one key, so its other keys, its labels and its type stay.
Both reach `kubectl` on standard input, and safix reads the key back afterwards.
No key and no Secret is ever deleted.

## Another writer

Every Secret carries a `resourceVersion` that changes with each write to it.
safix sends the one it read with its patch, and the API server refuses a patch whose version is no longer the Secret's.
So a change somebody else makes after safix read the Secret stays, whichever key it was to, and the mapping is refused with `safix::store_moved`.
The same refusal covers a Secret somebody creates after safix found none, one removed after safix read it, and a second mapping onto the same Secret whose key changed while safix wrote the first.
safix never sends the write again by itself.
Run `safix sync kubernetes` once more: it compares against what is there now.

## What the pods see

Pods do not all notice.
A Secret mounted as a volume is refreshed in time; one read into an environment variable stays as it was until the pod restarts, and safix restarts nothing.

If something else also owns the Secret, a Helm chart, an operator or `kubectl apply`, its next run puts its own value back.
Map a key that only safix writes.

## Who can read what you write there

Anybody allowed to `get` the Secret, and anybody allowed to start a pod in its namespace, because a pod can mount any Secret there.
The API server keeps Secrets in etcd, unencrypted unless the cluster was set up to encrypt them.
safix cannot see any of that, so ask whoever runs the cluster before you map a value into it.

## What it refuses

- A context that is not in your kubeconfig, and a server that does not answer, before any Secret is read.
- A Secret you may not read, which is never taken for an absent one.
- A write to a Secret marked `immutable`.
- A write to a Secret that changed, appeared or went away after this run read it.
- A name or a key Kubernetes would not accept, at evaluation.
- A declared field: a key holds bytes, and labels belong to the whole Secret.

The refusal codes are under [Registered store targets](../reference/refusals.md#registered-store-targets).

## ConfigMaps

A ConfigMap is not a target.
The difference is who reads it and how the tools treat it, not encryption: the API server keeps both unencrypted unless the cluster was set up otherwise.
Kubernetes' built-in `view` role reads ConfigMaps and not Secrets, `kubectl describe` prints a ConfigMap's values and only the size of a Secret's, and a node keeps a mounted Secret in memory and a mounted ConfigMap on its disk.
If you find a secret in one, take it out with `kubectl get configmap <name> -o jsonpath='{.data.<key>}'` piped into `safix set`, map it into a Secret, and change it, because it has been readable.

## What was observed and what was not

`checks.safix-kubernetes-cli` runs the real `kubectl` 1.37 against a small HTTP server that answers as the API does for Secrets, and holds what `kubectl` sends: the manifest and the merge patch with its `resourceVersion` from standard input, and other keys left alone.
That server compares the versions as Kubernetes documents, and the check holds what `kubectl` prints for its refusals.
No real cluster was run.
That a real server refuses a patch against an older version is Kubernetes' documented behaviour and was not observed.
A server that did not would leave the time between safix's read and its write open to being overwritten.
What a server decides by itself, permissions, admission, encryption at rest and refusing a change to an immutable Secret, was not observed.
