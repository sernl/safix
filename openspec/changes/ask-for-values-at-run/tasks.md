# Tasks

## 1. Declarations

- [x] 1.1 Read `prompt` and `stored` in both resolvers, project them into the contract only where declared, and refuse each contradiction.
- [x] 1.2 Take both on `flake.safix.delivery.entries`, and refuse there what the file refuses.
- [x] 1.3 Refuse a mapping and a mirror naming an unstored entry, and pass over one a glob or a scope selects.
- [x] 1.4 Add accepted, twin-form and refused fixtures, and the declaration-file schema.

## 2. Delivery

- [x] 2.1 Ask for and store a prompted entry holding no value.
- [x] 2.2 Ask for an unstored entry once a run, in the order selected, and deliver it as a stored value is delivered.
- [x] 2.3 Add `run --ask-missing`.
- [x] 2.4 Refuse without a terminal before anything is decrypted, discard what was typed ahead, and restore the terminal on Ctrl-C and Ctrl-D.
- [x] 2.5 Name what was asked for in the access record.
- [x] 2.6 Settle the reason before any question, and ask the operator only for what no mapped store holds.
  Verify `cargo test -p safix --test supplied_values`.

## 3. Every other verb

- [x] 3.1 Refuse an unstored entry in `get`, `view`, `set`, `edit`, `generate`, `import`, `env --only`, a credential helper and the provider endpoint, and pass over it in `env --all`.
- [x] 3.2 Name it in `list` and `check`, in prose and JSON, and count it in a presence group.

- [x] 3.3 Show declared text inert, and refuse a note or a storage root that could add a line to the policy.

## 4. Documentation and verification

- [x] 4.1 Describe both in the guide, with a sample a check holds, and in the reference pages.
- [x] 4.2 Verify `cargo test -p safix --test asked_entries`.
- [x] 4.3 Verify the declaration-file agreement, refusal and snippet checks.
- [x] 4.4 Verify `openspec validate ask-for-values-at-run --strict`.
