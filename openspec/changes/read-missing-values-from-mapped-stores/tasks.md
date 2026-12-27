# Tasks

## 1. Declaration

- [x] 1.1 Accept `fallback` in nix and `safix.toml`, project the target and mapping on the placement, and refuse each misuse in both resolvers.
  Verify `checks.safix-declaration-file-agreement`, `checks.safix-declaration-file-refusals` and `checks.safix-fallback-agreement`.
- [x] 1.2 Offer the stores that may be named in the editor schema, and name `fallback` in the refusal of `providers`.
  Verify `cargo test -p safix-core --lib -- fallback` and `checks.safix-fallback-agreement`.

## 2. Delivery

- [x] 2.1 Read a missing value from the stores in `run`, `env` and `get`, stop at the first answer that is not "no such item", and add `--no-fallback`.
  Verify `cargo test -p safix --test store_fallback`.
- [x] 2.2 Refuse a read that passed over what it could not look at, in the pass, passage, KeePassXC, macOS keychain and AWS adapters.
  Verify `store_fallback`'s `a_pass_entry_in_an_unreadable_directory_is_not_an_absent_one` and `an_aws_secret_without_a_version_is_not_an_absent_one`, and `store::tests::two_entries_at_one_path_are_not_vouched_for`.
  Recorded, not observed: the macOS keychain refusal, which needs an unreadable keychain on a Mac.
- [x] 2.3 Record the store of each value in the access log, and show it in `safix log`.
  Verify `the_next_store_answers_when_the_first_holds_no_such_item` and the access-log schema over the suite's corpus.
- [x] 2.4 Refuse an entry resting on a fallback in the secretspec provider.
  Verify `cargo test -p safix --test secretspec_provider -- an_entry_resting_on_a_fallback_is_refused`.

- [x] 2.5 Refuse, before any client is started, a server only the repository names, a client configured from the repository, and a setting that carries a host or an option.
  Verify `store_fallback`'s `a_declared_server_is_asked_only_where_the_operator_names_it`, `a_later_server_is_refused_before_an_earlier_store_is_asked`, `a_client_configured_from_the_repository_is_not_started`, `a_setting_cannot_carry_a_host_or_an_option` and `a_sync_reaches_the_declared_server_as_before`, and `cargo test -p safix-core --lib -- deliver::destination`.

- [ ] 2.6 Ask the operator only for what no store holds, under `prompt = true`, `--set-missing` and `--ask-missing`, and name both sources in one access record.
  Verify `cargo test -p safix --test supplied_values`.

## 3. Reports

- [x] 3.1 List entries resting on a fallback in `check`, `check --json` and `check --explain`, and leave their presence groups to the delivery.
  Verify `check_lists_an_entry_resting_on_a_fallback` and `cargo test -p safix --bins -- json`.

## 4. Documentation

- [x] 4.1 State the field, the stores that may be named, the refusals, the flag, the finding and the log member in the references, and add a guide section whose sample a snippet check holds to a resolved fixture.
  Verify `checks.safix-guide-process-delivery-snippets` and `checks.safix-declaration-file-agreement`.
