# Tasks

## 1. Declaration

- [x] 1.1 Declare `tags` in nix and `generate.tags` in `safix.toml`, refusing a tag that is not a name in both resolvers.
  Verify the `generators` flake check's `unsafeTag*` expectations, the `generator-tags` and `declaration_invalid-generate-tag` declaration-file agreement fixtures, and `cargo test -j 2 -p safix --locked --test declaration_file`.
- [x] 1.2 Keep tags out of the definition digest.
  Verify `cargo test -j 2 -p safix-core --lib -- tags_leave_the_digest_alone`.

## 2. Selection

- [x] 2.1 Run the generators carrying any named tag, in dependency order, and their dependents under `--regenerate`.
  Verify `cargo test -j 2 -p safix --locked --test derived_values -- a_tag_selects_its_generators_alone`.
- [x] 2.2 Refuse an unknown tag, listing the carried ones, before anything is written.
  Verify `cargo test -j 2 -p safix --locked --test derived_values -- an_unknown_tag_is_refused_and_writes_nothing`.
- [x] 2.3 Offer `--tag` in completion and help.
  Verify `cargo test -j 2 -p safix --locked --bins -- generate_offers_exactly_its_four_flags`.

## 3. Documentation

- [x] 3.1 State the option, the flag and the refusal in the references, the refusal table and the generators guide.
