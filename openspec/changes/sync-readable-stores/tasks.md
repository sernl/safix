# Tasks

## 1. The targets

- [x] 1.1 Register `gitlab` and `heroku` with their Nix options, declaration file tables, reserved words, schemas, help and completions.
- [x] 1.2 Create and read GitLab variables, refusing the modes that replace one, and hold GitLab's answer to the declaration.
- [x] 1.3 Set the vars of a Heroku app in one conditional change, and look for a replaced value in its releases.
- [x] 1.4 Send the `resourceVersion` with a Kubernetes patch, and refuse a Secret that moved.
- [x] 1.5 Hand a store the pushes that belong together.

## 2. Tests

- [x] 2.1 Verify `cargo test -p safix --locked` with `--test gitlab`, `--test heroku`, `--test kubernetes` and `--test declaration_file`.
- [x] 2.2 Verify `cargo test -p safix-core --locked --lib`, with the configuration held to a real curl.
- [x] 2.3 Build `checks.safix-gitlab`, `checks.safix-heroku`, `checks.safix-kubernetes-cli` and the declaration file's agreement check.

## 3. Documentation

- [x] 3.1 Write the two guides, and update the Kubernetes guide, the threat model and the reference pages.
- [x] 3.2 Verify `openspec validate sync-readable-stores --strict`.
