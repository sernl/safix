# Tasks

## 1. Resolution

- [x] 1.1 Accept a granted entry by its bare name and another person's public output as `<owner>/<name>`, and refuse another person's secret with the grant that would admit it, in the nix resolver.
  Verify the `generators` flake check's `crossUserSecret*`, `crossUserPublic*` and `crossUser*` expectations.
- [x] 1.2 Leave a granted placement's generator out of the grantee's plan, in the nix resolver and in the `safix.toml` translator.
  Verify the `safix-generators` flake check's `grantedOrders` expectation, `cargo test -j 2 -p safix-core --lib -- a_grantee_produces_nothing_it_was_granted a_granted_generated_entry_is_planned_for_its_owner_alone`, and the `safix-declaration-file-agreement` flake check on the `typed-options` fixture, where SSH_KEY is granted to bob.
  Drill: counting a granted placement's generator put the owner's `db` into bob's order.

## 2. Runtime

- [x] 2.1 Stage a granted dependency at `$in/<generator>/<name>` and a public output at `$in/<owner>/<generator>/<name>`.
  Verify `cargo test -j 2 -p safix --locked --test derived_values -- a_generator_reads_another_persons_public_output`.
- [x] 2.2 Refuse a grantee's run of the owner's generator.
  Verify `cargo test -j 2 -p safix --locked --test derived_values -- a_grantee_cannot_run_the_owners_generator`.
- [x] 2.3 Name another person's dependents after a regenerating run and run none of them; date their staleness off the owner's stamp.
  Verify `cargo test -j 2 -p safix --locked --test derived_values -- a_rotation_names a_dependency_on_another`.

- [x] 2.4 Name the owner's command wherever a granted value has to be minted or rotated.
  Verify `cargo test -j 2 -p safix --locked --test derived_values -- a_grantee an_overdue_granted`.

## 3. Documentation

- [x] 3.1 State both forms, the refusal and the cross-person cascade in the declarations reference, the generate reference and the generators guide.
