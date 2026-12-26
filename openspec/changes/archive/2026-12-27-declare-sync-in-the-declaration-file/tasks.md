## 1. Reading

- [x] 1.1 Accept the four store tables and `[mirrors]` in the nix translator and the Rust parser, refusing unknown fields with `safix::declaration_invalid`.
- [x] 1.2 Merge them across `extends`: a target's fields and mappings replace per name, a mirror whole.
- [x] 1.3 Give `[bridge]` its own refusal reason in both halves.

## 2. Projection

- [x] 2.1 Project the tables into the records the runtime reads, with mirrors expanded, in the Rust resolver.
- [x] 2.2 Refuse what a target's rules report, in both resolvers, at resolution.
- [x] 2.3 Read and project every registered target from its registration, under `stores`, in both resolvers.

## 3. Verification

- [x] 3.1 An accepted `stores` agreement fixture with every target, fields, an entry-sourced field and a mirror.
- [x] 3.2 Refusal fixtures for each target rule and each mirror refusal, and the bridge fixture replacing the keepassxc one.
- [x] 3.3 A run under the built-in resolver converges a file's mapping and mirror into pass.
- [x] 3.4 The editor schema and its parser-level test name the new tables.
- [x] 3.5 Hold the editor schema to every target's registration, and converge one entry with a registered target and pass in one run without nix.

## 4. Documentation

- [x] 4.1 The declaration-file reference describes the tables, the refusals and the merge rule.
