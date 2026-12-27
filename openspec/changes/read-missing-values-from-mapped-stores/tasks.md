# Tasks

## 1. Declaration

- [ ] 1.1 Accept `fallback` in nix and `safix.toml`, project the target and mapping on the placement, and refuse each misuse in both resolvers.
  Verify `checks.safix-declaration-file-agreement`, `checks.safix-declaration-file-refusals` and `checks.safix-fallback-agreement`.
- [ ] 1.2 Offer the stores that may be named in the editor schema, and name `fallback` in the refusal of `providers`.
  Verify `cargo test -p safix-core --lib -- fallback parse` and `checks.safix-fallback-agreement`.

## 2. Delivery

- [ ] 2.1 Read a missing value from the stores in `run`, `env` and `get`, stop at the first answer that is not "no such item", and add `--no-fallback`.
  Verify `cargo test -p safix --test store_fallback`.
- [ ] 2.2 Refuse a read that passed over what it could not look at, in the pass, passage, KeePassXC, macOS keychain and AWS adapters.
  Verify `store_fallback`'s `a_pass_entry_in_an_unreadable_directory_is_not_an_absent_one` and `an_aws_secret_without_a_version_is_not_an_absent_one`, and `store::tests::two_entries_at_one_path_are_not_vouched_for`.
  Recorded, not observed: the macOS keychain refusal, which needs an unreadable keychain on a Mac.
- [ ] 2.3 Record the store of each value in the access log, and show it in `safix log`.
  Verify `the_next_store_answers_when_the_first_holds_no_such_item` and the access-log schema over the suite's corpus.
- [ ] 2.4 Refuse an entry resting on a fallback in the secretspec provider.
  Verify `cargo test -p safix --test secretspec_provider -- an_entry_resting_on_a_fallback_is_refused`.

## 3. Reports

- [ ] 3.1 List entries resting on a fallback in `check`, `check --json` and `check --explain`, and leave their presence groups to the delivery.
  Verify `check_lists_an_entry_resting_on_a_fallback` and `cargo test -p safix --bins -- json`.

## 4. Documentation

- [ ] 4.1 State the field, the stores that may be named, the refusals, the flag, the finding and the log member in the references, and add a guide section whose sample a snippet check holds to a resolved fixture.
  Verify `checks.safix-guide-process-delivery-fallback-snippets` and `checks.safix-declaration-file-agreement`.
