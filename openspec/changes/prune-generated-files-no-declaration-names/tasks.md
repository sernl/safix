# Tasks

## 1. The report

- [x] 1.1 Carry the public-output and generator-records roots in the governed-files document from both resolvers.
- [x] 1.2 Report each file under those roots that no placement's definition record, stamp record, public output or audience record names.

## 2. The verb

- [x] 2.1 List, confirm once, remove, and commit the tracked files in one commit; decline on anything but yes, end of input included, unless `--yes`.
  Verify `cargo test -j 2 -p safix --locked --test derived_values -- prune_removes_only_the_generated_files_no_declaration_names`.
  Done: after a generated entry is removed from `safix.toml`, `check` reports its records, `prune --yes` removes those and nothing a remaining declaration names, in one commit, and a second `check` reports none.
- [x] 2.2 Leave ciphertext documents alone.

## 3. Documentation

- [x] 3.1 State the finding, the verb and the refusal in the CLI reference, the JSON reference, the refusal table and the generators guide.
