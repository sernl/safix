# Proposal

## Why

A value rotated in safix stayed stale in the cluster that uses it until somebody ran `kubectl` by hand, usually with the value in its arguments.

## What Changes

- A `kubernetes` store target, declared under `flake.safix.kubernetes`, with the four modes: one key of a Secret, through `kubectl`.
- The kubeconfig context is declared, and a mapping without one is refused; the current context is never used.
- A new Secret is created from a manifest on standard input; an existing one receives a merge patch on standard input naming the one key.
- Refused: a server that does not answer, a Secret that may not be read, an immutable Secret.
- ConfigMaps are not a target, because they are not a secret store.
- `kubernetes` becomes a reserved mapping word.

## Impact

- `crates/safix-core/src/kubernetes.rs` and `modules/flake/safix/kubernetes.nix`, new.
- `crates/safix/tests/kubernetes.rs`, `kubernetes_cli.rs` and `tests/support/kubectl-stub.rs`, new; `checks.safix-kubernetes` and `checks.safix-kubernetes-cli`, which runs the real `kubectl` against an HTTP double.
- `docs/guides/kubernetes.md`, new.
