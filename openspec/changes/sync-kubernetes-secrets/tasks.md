# Tasks

## 1. The target

- [x] 1.1 Measure kubectl 1.37.4 against an HTTP double: `create -f -` and `patch --type=merge --patch-file=/dev/stdin` read standard input; an absent Secret with `--ignore-not-found` prints nothing and exits 0.
- [x] 1.2 Register it through `target_report.rs`, its module under `modules/flake/safix/`, `store-targets.nix`, `fields.nix`, `reserved.nix`, `bridge.rs` and both report schemas.

## 2. Tests and checks

- [x] 2.1 Drive every mode and refusal against `crates/safix/tests/support/kubectl-stub.rs`.
  Verify `cargo test -j 3 -p safix --locked --test kubernetes`.
- [x] 2.2 Drive the real `kubectl` against an HTTP double of the API server, as `checks.safix-kubernetes-cli`.
  Verify `cargo test -j 3 -p safix --locked --test kubernetes_cli` with kubectl on the path.

## 3. Documentation

- [x] 3.1 Write `docs/guides/kubernetes.md`, the command reference section, the environment row and the index link.
- [x] 3.2 Verify `openspec validate sync-kubernetes-secrets --strict`.
