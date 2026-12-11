# Tasks

## 1. The header

- [x] 1.1 Establish what the third rewrite of the extended header was meant to produce: `git log -S"Raw age has no verifiable recipient roster" -- modules/flake/safix/policy.nix` names the one commit that introduced it, and the passage it targets sits inside the anchoring section's second item, indented five spaces, while the search string carried no indentation.
  The intended result is the item's last sentence replaced by the rewrite, indented as the item is.
- [x] 1.2 In `modules/flake/safix/policy.nix` (`headerFor`) and `crates/safix-core/src/declaration_file/policy.rs` (`EXTENDED_VARIANT`), match the third passage as indented and indent its rewrite; reflow the first two rewrites so no rewritten line runs past the header's width; remove the doc comment recording the deliberate miss.
- [x] 1.3 Reword the anchoring heading to "path rules stay anchored at both ends" with the opening line "Every rule is anchored at both ends, and each end guards against a different failure:" in `policy.nix` and `policy-header.txt`.
- [x] 1.4 Add `every_extended_passage_is_present_in_the_header` beside the declaration-file one in `policy.rs`; verify with `cargo test -p safix-core --lib -- declaration_file::policy`.
  5 passed.
- [x] 1.5 Severity drill for 1.4: restore the unindented third passage in `EXTENDED_VARIANT` alone.
  Observed: `every_extended_passage_is_present_in_the_header` failed at its assertion and the four other tests passed; restored and compared with `cmp`.
- [x] 1.6 Agreement: `nix eval --impure --json --file logs/toml-agreement/agree.nix` against a freshly built `safix-projection-dump`, compared with `logs/toml-agreement/agree.py` (paths redirected to a private scratch directory).
  `mismatches 0`; the six extended fixtures (`contract`, `formats`, `profiles`, `recipients`, `rotation`, `storage`) carry the rewritten passage and the seven keyed ones do not.
- [x] 1.7 Severity drill for 1.6: restore the unindented third passage in `policy.nix` alone.
  Observed: `policyText DIFFERS` for exactly the six extended fixtures, `mismatches 6`; restored, compared with `cmp`, and the comparison returned to `mismatches 0`.
- [x] 1.8 Confirm the reconstruction of the 0.4.0 header the tests use: every fixture's new `policyText`, with the heading change and, for the six extended fixtures, the three passage rewrites reversed, equals what the tree before this change renders (`git archive HEAD modules` evaluated with the same `agree.nix`).
  13 of 13 fixtures equal.
- [x] 1.9 Make the Rust choice between the two header variants the same condition as the Nix one: a rule keeps the base header only when its format is YAML and its pattern is the wildcard of its own file's directory (`directory_wildcard (dir_of file)`), rather than any pattern ending in `/[^/]*\.yaml$`.
  No `safix.toml` makes the two conditions disagree, because the resolver gives a wildcard only to keyed YAML rows built from the row's own file, and an exact pattern escapes `[`; the doc comment on `header` records that, and `only_the_wildcard_of_a_rules_own_directory_keeps_the_base_header` builds the disagreeing rule by hand.
  `cargo test -p safix-core --lib -- declaration_file::policy`: 6 passed.
- [x] 1.10 Severity drill for 1.9: restore the suffix condition in `header`.
  Observed: `only_the_wildcard_of_a_rules_own_directory_keeps_the_base_header` failed at its assertion and the five other tests passed; restored and compared with `cmp`.

## 2. Everything that pins the old bytes

- [x] 2.1 `fd -HI '^\.sops\.yaml$' --exclude target --exclude .git` finds no committed policy; `rg` for the old heading and the old passages finds them only in the two generators and `modules/flake/checks/fixture-policy.yaml`.
- [x] 2.2 Regenerate `modules/flake/checks/fixture-policy.yaml` with `nix eval --raw .#safix.lib.policyText`.
  The diff is the two heading lines becoming three; no rule moves.
- [x] 2.3 `safix-storage`'s `renamedPolicyHeader` rows and the examples checks compare evaluated text, not the old literals; nothing else needs regenerating.

## 3. What a consumer on 0.4.0 sees

- [x] 3.1 Scratch flake consumer (one person, one private entry) whose `.sops.yaml` was rendered by the tree before this change, with the `safix` input then moved to this tree and the binary built from it: `set`, `get --reason` and `list` succeed under the old header; `check` reports ".sops.yaml differs from the policy flake.safix.users implies." with `safix fix` and `git diff .sops.yaml` as remedies; `fix --yes` runs `sops updatekeys`, which reports the document already up to date; afterwards only `.sops.yaml` differs from the last commit, its non-comment lines are identical to the old file's, the ciphertext's SHA-256 is unchanged, and a second `check` reports no drift.
  No verb other than `check` is blocked by the old header.
- [x] 3.2 Add `a_keyed_policy_with_the_previous_header_converges_in_one_fix` and `an_extended_policy_with_the_previous_header_converges_in_one_fix` to `crates/safix/tests/declaration_file.rs`: the 0.4.0 header in, `set`, `get` and `list` under it, `check` naming `safix fix`, one `fix`, the current header out, rules byte-identical, no other file changed; verify with `cargo test -p safix --test declaration_file`.
  10 passed.
- [x] 3.3 Severity drill for 3.2: put the old heading back in `policy-header.txt` alone.
  Observed: both tests failed at the assertion that the current heading occurs exactly once in the generated policy, the assertion naming the heading; restored and compared with `cmp`.

## 4. The consumption spec's Purpose

- [x] 4.1 At archive, replace the Purpose of `openspec/specs/secret-consumption/spec.md` with: "How a resolved secret arrives in a running profile: the namespace a NixOS, nix-darwin or home-manager configuration names to receive its share of the declarations, what that namespace may and may not say, which wiring mistakes are refused at evaluation, the identity contract and the activation ordering that makes refusing it atomic, and the behaviour of a profile that resolves nothing."
  OpenSpec 2.4.0 carries a delta Purpose only into a spec that does not exist yet and warns that an existing spec's Purpose is edited directly, so this change carries the text here rather than in a delta.
- [x] 4.2 After archive, rename three scenarios of "Every rule is anchored, extension-terminated, and scoped to one directory level" in `openspec/specs/recipient-policy/spec.md` directly, because their names use a phrase this project's writing rules exclude:
  "Why the start anchor is load-bearing" -> "What the start anchor prevents";
  "Why the extension anchor is load-bearing" -> "What the extension anchor prevents";
  "Why one directory level is load-bearing" -> "What one directory level prevents".
  A MODIFIED delta cannot carry the rename: `openspec validate --strict` refuses a MODIFIED requirement that omits a scenario the current spec has ("omits scenario(s) the current spec still has … archive refuses to drop them"), so the renamed block was tried and removed.
  The same phrase occurs once more in `openspec/specs/secrets-vault/spec.md` ("which is why it is load-bearing rather than decorative"), inside a scenario step rather than a name; it can be reworded in the same edit.
  Done in the main specs: the three scenarios renamed, the `secrets-vault` step reworded to "so it carries the separation on its own", and the `documentation` requirement "The prose is plain, and each load-bearing rule is stated once" renamed to "… each rule the model rests on is stated once"; no delta of this change or of a change still open names any of them.

## 5. Validation

- [x] 5.1 `openspec validate correct-policy-header --strict`.
  `Change 'correct-policy-header' is valid`, after splitting the anchoring heading into a requirement of its own to keep each requirement's text under the length the validator warns at.
