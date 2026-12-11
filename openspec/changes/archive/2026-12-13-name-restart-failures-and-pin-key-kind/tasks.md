# Tasks

Every `cargo test` below runs from the repository root with `-j 2`.
Each drill perturbs the code in place, is observed red for the stated reason, and is restored by the reverse substitution.

## 1. A Linux hook failure names the units left on old values

- [x] 1.1 Add `systemctl_hooks(systemctl, restart, reload, user_mode)` in `crates/safix-core/src/install.rs`, running systemctl once per unit and attempting every unit, and route `propagate`'s systemctl branch through it with `SAFIX_SYSTEMCTL`; build both platforms' refusal through `hook_refusal`.
  `cargo test -p safix-core --lib -- install::` passed, 56 tests, including the three new ones and the three darwin `kickstart` tests on the shared refusal.
- [x] 1.2 Generalise the darwin `launchctl_fixture` into `program_fixture(directory, name, body)`, keeping its `ETXTBSY` probe guard, and add `every_systemctl_hook_runs_one_unit_to_a_run_in_the_scope_s_manager`, `a_refused_systemctl_hook_names_its_unit_and_the_rest_still_run` and `a_systemctl_that_cannot_be_run_is_the_same_refusal_naming_every_unit`.
  Passed in the run of 1.1.
- [x] 1.3 Drill: `.take(1)` after the `filter_map`, so the first refusal stops the rest.
  `a_refused_systemctl_hook_names_its_unit_and_the_rest_still_run` went red on its assertion that `reload 'absent-too.service' (exit status: 5)` is named; the refusal read "… these units were not restarted or reloaded: restart 'absent.service' (exit status: 5)" alone.
- [x] 1.4 Drill: the systemctl branch's refusal built as `service manager refused a post-publication hook: <units>` without `hook_refusal`.
  `a_refused_systemctl_hook_names_its_unit_and_the_rest_still_run` and `a_systemctl_that_cannot_be_run_is_the_same_refusal_naming_every_unit` both went red on `said.contains("the new values are published")`.
- [x] 1.5 Read the NixOS VM test scripts under `modules/flake/checks/` for assertions on the old message.
  `rg -n "post-publication|service manager refused|could not run" modules/flake/checks` finds none; `installer-vm.nix` asserts the successful restart and reload of user units only, which one run per unit does not change.

## 2. `upload --to` takes the staging acknowledgement

- [x] 2.1 Add `allow_disk_staging` to `upload::Options`, pass it to `Staging::establish`, accept `--allow-disk-staging` in `upload_command` for the `--to` form only, and add it to `grammar::UPLOAD`'s form and flags and to `usage::UPLOAD`.
- [x] 2.2 Confirm no other verb reaching `Staging::establish` lacks the flag.
  `rg -n "Staging::establish|Files::staged|Tree::establish|typed::mint"` lists `deliver` (`run`), `edit`, `enroll`, `generate`, `inputs` and `typed` (both through `generate`, and `rotate` through `generate`), and `upload`; every verb but `upload` already took the flag.
- [x] 2.3 Add `a_remote_write_stages_only_under_the_acknowledgement_on_a_disk` and `the_directory_form_refuses_the_staging_acknowledgement` to `crates/safix/tests/upload.rs`, and teach the harness's `acknowledged` that `upload --to` stages.
  `cargo test -p safix --test upload` passed, 20 tests; the staging test ran its drill rather than reporting itself skipped (no skip line under `--nocapture`).
- [x] 2.4 Drill: `Staging::establish(false && allow_disk_staging)`.
  `a_remote_write_stages_only_under_the_acknowledgement_on_a_disk` went red: "staging the key under the acknowledgement exited Some(1)", with the `no memory-backed filesystem` refusal.
- [x] 2.5 Drill: the `if !allow_disk_staging` guard on the `--directory` arm dropped.
  `the_directory_form_refuses_the_staging_acknowledgement` went red: the run did not name the `--to` form, having gone on to write the tree.

## 3. A minted age identity is the kind asked for

- [x] 3.1 In `identity::generate_age`, pass `-pq=true` or `-pq=false` when `age-keygen --help` names `-pq`, classify the minted recipient, and refuse a kind other than the one asked for with the new `Error::KeygenKindMismatch` (`safix::keygen_kind_mismatch`) before appending; add its row to `docs/reference/refusals.md`.
  Both age versions accept the explicit form: `age-keygen -pq=false` minted `age1…` and `-pq=true` minted `age1pq1…` under age 1.3.2 (the flake's `nixpkgs#age`) and age 1.4.0 (the host's).
- [x] 3.2 Add `the_kind_minted_is_the_kind_asked_for_by_name` and `an_age_keygen_that_cannot_honour_the_kind_is_refused_and_appends_nothing` to `crates/safix/tests/keygen.rs`.
- [x] 3.3 Pin the harness's fixture identities to `-pq=false`, which `migrate`'s `a_raw_age_destination_is_written_to_hybrid_recipients_and_refused_a_mix` and `raw_age_roster`'s `an_x25519_recipient_keeps_the_file_unverifiable` needed.
  Before the pin, both failed under age 1.4.0: the first at the refusal it expected for a hybrid and classic mix, the second where `age` refused to encrypt to an SSH and a hybrid recipient together.
- [x] 3.4 Run `keygen`, `raw_age_roster`, `migrate` and `upload` under age 1.4.0 on `PATH` and under the pinned age 1.3.2 prefixed to `PATH`.
  Under age 1.3.2 (`PATH` prefixed with `/nix/store/axj41f634c02r6vqig62dy2p7pwnygic-age-1.3.2/bin`): `keygen` 5 passed, `migrate` 20 passed, `raw_age_roster` 9 passed, `upload` 20 passed.
  Under age 1.4.0: the same four, the same counts, all passed.
- [x] 3.5 Drill: `-pq=true` and `-pq=false` swapped.
  `the_kind_minted_is_the_kind_asked_for_by_name` and `keygen_hybrid_appends_beside_an_existing_identity_and_prints_only_the_recipient` both went red with `safix::keygen_kind_mismatch` where a success was expected.
- [x] 3.6 Drill: the kind check made unreachable (`minted != hybrid && false`).
  `an_age_keygen_that_cannot_honour_the_kind_is_refused_and_appends_nothing` went red: the classic-only stand-in asked for a hybrid identity exited 0 printing a classic `age1…` recipient.
- [x] 3.7 Correct `keygen -h`, `init -h`, `docs/reference/cli/people-and-identities.md`, `docs/reference/cli/writing-values.md`, `docs/guides/identity-backup.md` and both tutorials' sentences on the kind minted; register the four new integration tests as named checks in `modules/flake/checks/cli.nix`.

## 4. Activation key generation mints by kind

- [x] 4.1 Read what `safix.identity.generateKey` promises.
  The option and `docs/reference/profile-options.md` promised generation of an absent key file and nothing about its kind, and no option asks for a hybrid one; none was added, and the docs now point at `safix keygen --kind age --hybrid` for that.
- [x] 4.2 In `modules/consume/home.nix`, mint into a private `mktemp -d` beside the key file with `-pq=false` where `age-keygen --help` names `-pq`, read the recipient back with `-y`, refuse anything but a classic `age1…` recipient naming the tool and the kind, and hard-link the key into place, which fails rather than replaces; coreutils by store path.
  `shellcheck -s bash` on the generated `safix-install-secrets-user` text (read from its derivation's structured attributes): clean.
  Run outside Nix against age 1.3.2 and age 1.4.0: each installed a classic `age1…` key at mode 0600; against an `age-keygen` that mints hybrid whatever it is asked: exit 1, the message named the tool and the hybrid post-quantum kind, no key file, no scratch directory, no private line on either stream.
- [x] 4.3 Extend `safix-installer-overrides` in `modules/flake/checks/installer.nix`: the activation's mint asks for `-pq=false`; the key is classic; a stub whose default is hybrid yields a classic key; a stub that mints hybrid regardless fails the step naming itself and the kind, prints no private line, installs no key file and leaves no scratch directory.
  `nix eval .#checks.x86_64-linux.safix-installer-overrides.drvPath` evaluates; the new legs, run outside the sandbox against the real generated script with its paths pointed at a scratch directory and age 1.3.2 on `PATH`, passed, and `shellcheck` is clean on them and on both stubs.
  The first version of the hybrid-default stub passed `-pq=true` to `-y` too, which age refuses (`-pq cannot be used with -y`); both stubs now pass `--help` and `-y` through untouched.
- [x] 4.4 Drill on the same simulated run: the `-pq=false` request removed turned the first leg red ("the activation did not ask age-keygen for a classic identity by name") and, run alone, the hybrid-default leg ("did not mint a classic key on request"); the `age1pq1*` refusal removed turned the hybrid-only leg red ("the refusal did not name the tool and the kind it minted").

## 5. Closing

- [x] 5.1 `openspec validate name-restart-failures-and-pin-key-kind --strict`.
  Valid.
- [x] 5.2 `cargo check -p safix --all-targets` on the shared tree.
  Finished without error; `cargo test -p safix --test completions` passed, 15 tests, and `cargo test -p safix-core --lib -- error:: install:: identity::` passed, 72 tests.
