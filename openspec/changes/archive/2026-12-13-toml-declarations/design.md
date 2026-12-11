# Design

## Context

See proposal.md, "Why".
The names and JSON shapes this design settles are collected in seam.md, which the dependent changes cite; this file gives the reasons.

The runtime has one view of declarations: `Workspace` evaluates one `safix.lib` attribute per question through `Nix::eval_json` or `Nix::eval_raw` and caches it (`crates/safix-core/src/workspace.rs:161-360`), and `model.rs` declares each answer as a schema that denies unknown fields.
Vault discovery evaluates `vaultDeclared` before anything else (`workspace.rs:607-622`).
`--entry` already swaps the flake for a plain nix file without changing an attribute spelling (`nix.rs:262-282`), and `lib.mkVault` already evaluates the resolver module with no flake (`lib/default.nix`).

The reference resolver is `modules/flake/safix/resolve.nix` (2,943 lines) and the policy renderer `modules/flake/safix/policy.nix`.
The parts a declaration file reaches are small: `audienceOf` (`resolve.nix:639-644`), `audienceFileOf`, `entryKey`, `entryFile` (`:657-717`), `audienceRows` and `audiencesIn` (`:723-750`), `placementsIn` (`:866-1034`), `rotationSeconds` and `rotationOf` (`:237-269`), the storage checks (`:279-338`), `recipientsOf` (`:164-167`), and in `policy.nix` `anchorsOf`, `audienceNote`, `plan`, `recipientScalar`, `renderGroups`, `headerFor` and `renderPlan` (`:135-298`).

`openspec/specs/rust-runtime/spec.md` "The evaluation seam is preserved" says the command shall not reimplement resolution.
This change revises that requirement (D1, and the `rust-runtime` delta).

secretspec's vocabulary is read from `docs/src/content/docs/reference/configuration.mdx` (`[project]` `:53-74`, `[profiles.*]` `:164-289`, composed `:290-347`, `[scopes]` `:349-491`, `as_path` `:812-853`, `encoding` `:855-908`, `extract` `:910-1019`, generation `:1376-1549`, inheritance `:1551-1560`), `concepts/profiles.mdx` and `concepts/inheritance.md`, at commit `23ace6d`.
No source text is copied from it.

## Goals / Non-Goals

Goals:

- A project with no Nix declares people, entries, sharing, storage roots, rotation policies, profiles and scopes in one file, and every verb that does not need Nix works on it.
- One parsed model of the secretspec fields, defined once, for the changes that consume them.
- The Rust resolver cannot silently diverge from the reference on anything both can express.
- No Nix consumer's projection, layout or policy text moves.

Non-Goals:

- Machines, services, groups, organizations, silos, `perHost`, `perTag`, vaults, bridges, mirrors and hooks in `safix.toml` (D4).
  A Nix consumer can declare any of them in Nix beside `declarationFile`.
- Delivery semantics of `as_path`, `composed`, `encoding`, `extract` and scopes; `process-delivery` defines them over the model this change parses.
- Typed generation; `builtin-generators` lifts this change's refusal of `generate`.
- Writing `safix.toml`; `import-and-init` does.
- A `safix.toml` below the repository root, as one project of several in a monorepo.

## Decisions

### D1. One file, two readers, and the Nix resolver stays the reference

`safix.toml` is read by Nix through `flake.safix.declarationFile` and by Rust through `safix_core::declaration_file`.
The Nix translator turns the file into ordinary `flake.safix.*` definitions, so everything downstream of the options is the reference resolver unchanged.
The Rust resolver produces the same projection for the subset the file can express, and a check compares the two (D12).
The `rust-runtime` requirement "The evaluation seam is preserved" is rewritten: under a Nix source the runtime still computes nothing; under a declaration-file source it computes the subset, and the guarantee the old requirement gave (one implementation, so no disagreement) is replaced by a check that the two implementations agree.

Rejected: requiring Nix to read `safix.toml` (`nix eval` over `builtins.fromTOML`).
It is the smallest change and it does not serve the user this change exists for, who has no Nix.

Rejected: embedding a Nix evaluator in the command.
It would bring the whole language and its store into a binary whose dependency policy is to delegate, for the sake of evaluating about four hundred lines of the resolver.

Rejected: a Rust-only file with no Nix reader.
A Nix consumer would then have two declaration languages that cannot merge, and the reference would have no way to judge the Rust resolver.

### D2. The declaration source is chosen once, in a fixed order

First match wins: `--entry`/`SAFIX_ENTRY` (a `.toml` file name means the declaration file, anything else a nix entry file as today); then `safix.toml` found from the working directory upward to the repository root, resolved in Rust unless it says `[project] resolver = "nix"`; then the flake.
`Workspace::discover_with` makes the choice before vault discovery, and `Workspace::declaration_source()` reports it.

Rejected: the flake first when `flake.nix` exists.
Many projects with no safix declarations in Nix have a `flake.nix` for a development shell; flake-first would evaluate `safix.lib` there and fail with `safix::nix_eval_failed` for a file sitting in plain view.
`resolver = "nix"` is the one-line opt-in for the project whose flake does read the file.

Rejected: an environment variable choosing the resolver.
The choice belongs to the repository, which is reviewed, not to the shell of whoever runs the command.

Opening a cloned repository whose `safix.toml` says `resolver = "nix"` evaluates that repository's flake, which is what running safix in a cloned flake repository does today; nothing is newly exposed.

### D3. The file sits at the repository root

Every path the resolver emits is repository-relative, `.sops.yaml` is written at the repository root, and every write commits there.
A `safix.toml` found below the root is refused with `safix::declaration_not_at_root` rather than used, because using it would place storage roots and the policy relative to a directory nothing else in the runtime knows about.

Rejected: making the file's directory the declaration root.
It changes what "repository-relative" means for every verb and for the vault design, which is a change of its own.

### D4. What the file carries, and what it refuses by name

Carried: `[project]`; `[users.<name>]` with `recipient`, `recipient_note` and `recovery_recipients.<anchor>.{key, note}`; `[storage]` with the three roots; `[rotation.<policy>] every`; `[profiles.<profile>]` and `[profiles.<profile>.defaults]`; `[scopes.<scope>]`.
A declaration carries the secretspec fields (D9), its custody (D5), and the entry fields `format`, `sops_key`, `rotation`, `mode`, `owner`, `group`, `needed_for_users`, `restart_units` and `reload_units`.
The last six matter only to a Nix consumer's profiles and installer; the Rust resolver projects the three the placement record carries and ignores none silently, because the placement schema has a field for each of them.

Refused with `safix::declaration_field_refused`, each with its reason in the message:

| Refused | Reason |
| --- | --- |
| `machines`, `services` | A machine is a host identity an activation decrypts with, and nothing installs onto a machine without Nix; a CI runner is a user with a recipient |
| `groups`, `organizations`, `silos`, `escrowed_to`, `managed_by` | Marked audience elements and delegation; declarable in Nix beside the file |
| `per_host`, `per_tag` | Host-scoped placement adjustments, with no host to scope to |
| `vault` | Opaque names are keyed hashes, and the runtime computes no hash (vault design V14) |
| `bridge`, `keepassxc`, `pass`, `bitwarden`, `onepassword` | Mappings are declared in Nix; their records stay empty under the Rust resolver |
| `onboarding_hook`, `enroll_hook`, `extra_governed_files` | Shell fragments and hand-named files belong to a Nix tree |
| `path` on a declaration | A function of the materializing configuration |
| a script `generator` table | The generator envelope resolves its tools through Nix, and a script names its outputs literally, which profile expansion renames |
| `providers`, `ref`, `refs`, `[providers]`, `[defaults]`, `profiles.<p>.defaults.providers` | Provider vocabulary; safix is the store |
| `prompt`, `from` with a conversion `type`, `credentials`, `format` (`pem`/`der`) | Not built; each is a refusal rather than an ignored field |
| an enabled `generate` | Typed generation lands with `builtin-generators`, which lifts this refusal |
| `require_reason` | The reason requirement and its audit log land with `reason-and-audit-log`, which lifts this refusal |

Every projection attribute the runtime reads has a value under the Rust resolver (seam.md, "Attributes and their values"); the empty records are the values the reference gives a declaration that declares none of the refused surfaces, and D12 pins them.

Rejected: carrying machines for CI runners.
A machine's whole purpose in safix is the installer, which needs Nix; as a recipient it is indistinguishable from a user, and the policy's anchor for it would differ (`<machine>-safix` earned only when a rule needs it, `policy.nix:127-134`), which is one more rule to port for no capability.

### D5. Custody is declared on the declaration

A declaration names its holders one of two ways:

- `held_by = "<user>"`, optionally with `shared_with = ["<user>", ...]`: one value, owned by that user and granted to the others.
  The translator writes `users.<u>.private.<placement>` and `users.<u>.sharedWith.<v>.<placement> = { }`.
- `carried_by = ["<user>", ...]`, optionally with `shared = true`: a catalogue entry each listed user carries; unshared means one value each, shared one value for all.
  The translator writes `catalogue.<placement>` and `users.<c>.carries.<placement> = { }`.

With neither, and exactly one user declared, that user holds it; otherwise the declaration is refused with `safix::declaration_invalid`, naming the two fields.
Both forms are the reference resolver's own sources (`resolve.nix:34-41`), so the audience algebra, the file a value lands in, and every collision refusal are the reference's.
A non-default profile may override custody like any other field, so `[profiles.production] DATABASE_URL = { shared_with = ["ci"] }` narrows or widens who holds the production value alone.

Rejected: a `[users.<u>.private]` table mirroring the Nix surface.
It would be a second way to say "this person holds this entry" beside the profile tables, and the profile tables are where secretspec users already write their declarations.

### D6. Names are normalized once, injectively

A profile key is env-shaped (`[A-Z][A-Z0-9_]*`) or safix-shaped (`[a-z0-9][a-z0-9_-]*`); anything else is refused.
An env-shaped key's entry name is its lowercase form and its variable is the key; a safix-shaped key's entry name is the key and its variable is its uppercase form with `-` written `_`.
`variable = "<name>"` replaces the derived variable.
Lowercasing is injective on env-shaped keys, and every result lies in `nameRegex`, so no name reaches the reference resolver that it would refuse.
Two keys reaching one entry name or one variable are refused with `safix::declaration_name_collision`, which also catches the cross-form case (`DB_URL` and `db_url`).

Rejected: mapping `_` to `-` so that `DATABASE_URL` becomes `database-url`.
It is not injective across the two forms without a further rule, and the underscore is already in the alphabet.

### D7. A profile is a set of placement names

The value of entry `e` in profile `p` lives under the placement name `e` when `p` is `default` and `e--p` otherwise.
The translator expands every effective declaration of every profile into an entry of that name before the reference resolver sees it, so a profile's value lands in the file its audience picks, under its own key, with its own stamps, records and rotation deadline.

Injectivity: an entry name may not contain `--` and may not end in `-`, and a profile name begins with `[a-z0-9]`, so the first `--` in a placement name is always the separator.
A Nix consumer with no declaration file has only `default`, every placement name is unchanged, and nothing on disk moves.

`--profile <name>`, else `SAFIX_PROFILE`, else `default`, selects the profile; a verb that takes an entry name resolves it through `contract.profiles.<profile>.<entry>.placement`.
When a profile is selected explicitly, `list` and `check` narrow to that profile's placements; otherwise they cover every placement, which is every profile.
`set --profile production db_url` writes `db_url--production`, `get` reads it, and `check --profile production` reports what production lacks.
A profile not declared is refused with `safix::unknown_profile`.

This matches secretspec's model, where each profile has its own value at `{project}/{profile}/{key}`, and keeps safix's: one value per placement per audience.

Rejected: a directory per profile under the encrypted root.
The three storage roots must be disjoint (`resolve.nix:303-338`) and the policy is one plan; a per-profile tree is either a fourth root or a second plan, and either moves the layout of every audience.

Rejected: a key prefix inside the entry's own file, with the entry's audience.
A production value could then never have a narrower audience than the development value, which is the first thing a team asks of a production profile.

Rejected: one declaration file per profile.
It loses inheritance from `default`, which is most of what a profile is for.

### D8. Inheritance follows secretspec's rules, inside the repository

Within one file: a non-default profile inherits every `[profiles.default]` declaration field by field unless `[profiles.<p>.defaults] inherit = false`; precedence is the declaration's own field, then the inherited field, then the profile's `defaults` (`required`, `default`).
Across files: `[project] extends` names files or directories holding a `safix.toml`; later sources win; a shared ancestor is applied once; a child declaration replaces the parent's for the same entry in the same profile; a child scope replaces the parent's of the same name; profile `defaults` merge field by field.
For safix's own tables: a child `[users.<u>]` or `[rotation.<p>]` replaces the parent's of the same name, `[storage]` merges field by field, and `[project]` is never inherited.
Every `extends` path, after symlinks are resolved, must lie inside the repository; one that does not, is missing, or forms a cycle is refused with `safix::declaration_extends_unresolvable`.

The repository boundary is safix's addition: a declaration outside the repository is outside the review that authorizes every other declaration.

### D9. The contract: secretspec's fields, parsed once

`safix.lib.contract` (seam.md) carries, per profile and entry, every field a later change reads: `variable`, `description`, `required`, `presence`, `default`, `type`, `generate`, `asPath`, `composed`, `encoding`, `extract`, plus `placement` and `holders`.
Validation happens at parse time and is secretspec's where it applies: `default` with explicit `required = true` is refused; `default` with `generate` is refused; a presence group has at least two members and one mode; `composed` references name declared variables, form no cycle, and use only `${NAME}` and `$$`; `extract.pointer` is an RFC 6901 pointer and `extract.format` is `json` or `ini`; `extract.from` and `composed` dependencies form one acyclic graph; `encoding` is one of three; `type` is one of secretspec's generation types.
A declaration whose value is derived (`composed`, or `extract` with `from`) has no placement: nothing is stored for it, so `placement` is `null`, and the translator creates no entry.

Named differences from secretspec, each stated in `docs/reference/declaration-file.md`:

- `extract` without `from` selects from the entry's own stored value; secretspec selects from a provider document addressed by `ref`, which safix has no notion of.
  The stored value is the whole document, and `set` writes the whole document.
- `require_reason` is refused by name in this change, as `generate` is; `reason-and-audit-log` lifts the refusal, maps the value onto `safix.lib.requireReason`, and owns the difference that `false` means "no strengthening" rather than "never ask".
- `description` is optional; secretspec requires it on the effective secret.
  safix has entries with no description today, and refusing them would make the Nix and TOML vocabularies disagree for no custody reason.

Consumers: `check` reads `required`, `default` and `presence` in this change (D17); `process-delivery` reads `variable`, `asPath`, `composed`, `encoding`, `extract` and scopes; `builtin-generators` reads `type` and `generate`; `machine-readable-output` reports `required` and `description`.
Until `process-delivery` lands, `get` prints the stored bytes of an entry that declares `encoding`, `extract` or `as_path`; the help for `get` says so, and `run` is where those fields take effect.

Plaintext: a `default` is a value written in a committed file, readable by everyone who can read the repository, as in secretspec; the contract carries it so the delivery verbs can use it.
No other field of the contract is a value.

### D10. The Rust resolver is a port of the reachable reference, not a reinterpretation

`crates/safix-core/src/declaration_file/` holds `parse.rs` (TOML into `DeclarationFile`, vocabulary, refusals, names), `merge.rs` (extends and profile inheritance), `expand.rs` (profiles and custody into the reference registry shape: users with `carries`, `private`, `sharedWith`, and catalogue), `resolve.rs` (the registry into placements, audiences, governed files, recipients, rotation), `policy.rs` (plan and text), `contract.rs`, and `composed.rs`.
`expand.rs` and `modules/flake/safix/declaration-file.nix` are the same function in two languages, and the registry shape between them is the reference's own input, so the only resolution logic ported is what the reference does with a people-only registry.
Each ported function names the reference function it follows in its doc comment, with the line range, and the string-producing ones follow Nix exactly: `lib.escapeRegex` escapes the characters `\[{()^$?*+|.` and nothing else; `builtins.toJSON` on a string escapes `"`, `\`, `\n`, `\r`, `\t`, `\b` and `\f`, other characters below `0x20` as `\u00xx` with lowercase hex, and nothing else, which `recipientScalar` relies on (both observed with the pinned nix); `commentLines` splits on `\n` after removing one trailing newline.
The resolver refuses everything the reference refuses for a people-only registry; task 3.1 enumerates `violationsIn` (`resolve.nix:1678-2366`) and `storageViolations` rule by rule, and each reachable rule gets a negative fixture (D12).

Rejected: deriving the Rust resolver from the Nix source mechanically.
The reachable subset is small and the risky part is string rendering, which a translator would get no more right than a port does; the agreement check is what makes either trustworthy.

### D11. One TOML crate: `toml_edit`

The syntax is read by `toml_edit` 0.25 with default features off and `parse` alone on; it lives in `safix-core` beside `serde_norway`.
The reader walks the parsed `toml_edit::Document` field by field rather than deserializing through `toml_edit::de`, because a deserializer's type error repeats the value it was handed, and a refusal here must never quote a `default` (D16); walking by hand also gives every refusal its table and key.
Dropping `serde` drops `serde_spanned` from the graph, so the build adds four crates.

- `toml` would serve reading equally, but `import-and-init` must edit `safix.toml` in place preserving comments, which needs `toml_edit`; both crates sit on the same `toml_parser`, so adopting `toml` now means two crates later where one serves.
- `basic-toml` is a reduced fork of an older `toml` with no editing and no spans in its errors.
- A hand-written parser is a new reader of untrusted bytes in a crate that delegates parsing elsewhere it can; TOML 1.1 is not small.

`toml_edit` 0.25.21, `toml_parser` 1.1.7, `toml_datetime` 1.1.3 and `winnow` 1.0.5 are MIT OR Apache-2.0, inside `deny.toml`'s allowed set, from crates.io, and none duplicates a version already in the graph.
The `display` feature, which pulls `toml_writer`, is not enabled here; `import-and-init` enables it and justifies it.
Task 1.2 verifies `cargo deny` passes with no new `skip` entry; if a duplicate version appears, that task stops and records it here.

### D12. Two resolvers that agree, as a check

`checks.safix-declaration-file-agreement` evaluates every fixture in `modules/flake/checks/declaration-file/fixtures/` twice:

- Nix: `mkVault { modules = [ { flake.safix.declarationFile = fixture; } ]; root = <fixture tree>; }`, each attribute rendered with `builtins.toJSON` (and `policyText` raw).
- Rust: `safix-projection-dump <fixture>`, a test binary beside the existing stubs in `crates/safix/Cargo.toml`, printing `Projection::json` for every attribute and `Projection::policy_text`.

Both JSON sides pass through one canonicalizer (the dump binary's `--canonicalize` mode: parse to `serde_json::Value`, print with sorted keys and no whitespace), and the check compares them byte for byte per attribute; `policyText` is compared raw, byte for byte, with no canonicalization.
The attributes compared are every `Attribute` variant except `onboardingHook` and `enrollHook`, which are siblings of `safix.lib` that a flake sets independently of any declaration file; the fixture flake sets neither and the Rust resolver emits `null` for both, which a separate assertion holds.
No shared attribute is exempt from byte equality.

The corpus, each fixture named for what it holds:

| Fixture | Holds |
| --- | --- |
| `minimal` | One user, one env-shaped entry, every default |
| `custody` | `held_by` with `shared_with`; `carried_by` shared and unshared; the sole-user default |
| `recipients` | Recovery recipients with notes; a hybrid `age1pq1` recipient; an SSH recipient (quoted by `recipientScalar`); a `pgp:` recipient (the `pgp` key group and the extended header) |
| `formats` | `yaml`, `json`, `dotenv`, `ini`, `binary`, `age`; an explicit `sops_key`; an empty `sops_key` on yaml |
| `storage` | All three roots renamed, one with a `.` that `escapeRegex` must escape |
| `rotation` | Two policies in `h`, `d` and `w`; an entry inheriting its policy into another profile |
| `profiles` | `default`, an inheriting profile overriding `required` and custody, an `inherit = false` profile, profile `defaults` |
| `extends` | A diamond of three files inside the fixture tree |
| `contract` | Presence groups, `composed`, `extract` with and without `from`, `encoding`, `as_path`, `variable`, scopes |
| `names` | Env-shaped and safix-shaped keys side by side |

Every refusal fixture under `fixtures/refused/` must be refused by both: the Nix side through `builtins.tryEval (builtins.deepSeq …)` returning `success = false`, the Rust side with the named code the fixture's file name records, asserted by `checks.safix-declaration-file-refusals`.
There is one refused fixture per reachable reference violation rule (task 3.1), per row of D4's table, and per rule of D6, D8 and D9.

### D13. The header names the declaration file

`policy.nix`'s header says its input is `flake.safix.users` and the subject records.
When a declaration file is in play the header instead says its input is `safix.toml`'s `[users]` and `[profiles]` tables together with any `flake.safix` declarations beside it, and the drift advice is unchanged.
The registry carries `declarationFile != null` as a boolean so `headerFor` can choose; the Rust resolver always renders this variant.
A consumer with no declaration file keeps the byte-identical header.

Rejected: one header for both.
The committed `.sops.yaml` is the file a reviewer reads to learn who can open what, and in a project with no Nix it would name options that do not exist there.

### D14. Tools on a machine without Nix

The runtime already finds each program through its variable (`SAFIX_SOPS`, `SAFIX_AGE`, `SAFIX_AGE_KEYGEN`, `SAFIX_GPG`, `SAFIX_SSH_TO_AGE`, `SAFIX_GIT`) and falls back to the program's name on `PATH` (`crates/safix-core/src/sops/mod.rs:70-75`, `ciphertext.rs:250,288`).
The packaged command sets every variable to a pinned store path (`modules/flake/rust.nix:94-112`), and that does not change.
A command built without the wrapper, which is how a machine without Nix runs it, resolves from `PATH`, exactly as such a build does today; nothing here is a new lookup.
Under a declaration-file source, `check` adds one non-failing finding per program it resolved from `PATH` rather than from a variable, naming the program and the path, so the unpinned posture is visible rather than assumed.
`nix` itself is never invoked under the Rust resolver; a test drives every supported verb with `SAFIX_NIX` pointing at a program that fails on any invocation.
The documented floor for a machine without Nix is the versions the pinned package carries, recorded by task 6.3 from `nix eval`; the runtime does not probe versions, because sops and age refuse what they do not support with their own diagnosis.

### D15. Verbs that need Nix refuse before they read anything

`adduser`, `enroll`, `group` and `rotation set`/`unset` scaffold Nix declarations and check them with `nix-instantiate --parse`; `upload` looks machines up in `subjects`.
Under the Rust resolver each refuses with `safix::needs_nix` before any write, naming the verb and the remedy: for the scaffolding verbs, the `safix.toml` lines that declare the same thing, rendered by the refusal (for `adduser alice age1…`, the `[users.alice]` table); for `upload`, that machines are declared in Nix.
`generate` refuses the same way for a generator that runs in the envelope; in this change none can be declared in `safix.toml`.
`sync` and `audit` run over empty records and report that nothing is declared.

Rejected: teaching the scaffolding verbs to edit `safix.toml` here.
In-place TOML editing is `import-and-init`'s, with its own dependency decision; two editors of one file in two changes would disagree about formatting.

### D16. Refusal codes

Eight variants in `crates/safix-core/src/error/`, each with a stable code in `code.rs` and prose in `prose.rs`, listed in seam.md.
A parse refusal names the file, the table, the key and, for syntax errors, the line and column `toml_edit` reports; it never quotes a `default` value, because the message reaches terminals and logs.

### D17. Requiredness becomes findings

`check` reads the contract.
`Finding::ValuelessName` fails only for a required placement; a missing value for an optional or defaulted placement becomes a new non-failing `Finding::ValuelessOptional`, naming whether a default covers it.
A new failing `Finding::PresenceUnsatisfied { profile, group, mode, members }` reports an `at_least_one` group with no member present or an `exactly_one` group with zero or more than one.
Presence is judged by the same document-key test `ValuelessName` uses today, so no value is decrypted.
With no declaration file the contract is empty, every placement is required, and `check` reports exactly what it reports today.

## Risks / Trade-offs

- [Two implementations drift] → The agreement check over a corpus that covers every header variant, quoting branch, format, sharing form and reachable refusal; each ported function cites its reference lines, so a change to `resolve.nix` or `policy.nix` that a fixture does not cover is visible in review.
- [A reference change lands without a matching Rust change] → The agreement check goes red on the next build, because the fixtures run through the changed reference.
- [Lowercasing surprises someone who expects `DATABASE_URL` as the verb argument] → a verb given a name the user does not hold refuses with `safix::unknown_name`, which under a declaration file states that verbs take the entry name and that `DATABASE_URL` is `database_url`, and lists every entry name the user holds; the verb does not translate an env-shaped name itself, so one name has one spelling on the command line.
- [Profiles multiply placements] → Every non-default profile adds one placement per inherited declaration; that is the number of distinct values the project actually has, and `inherit = false` is the way to declare fewer.
- [A `default` value is plaintext in git] → Stated in the reference page and in the contract's documentation; a value that must be secret is not a default.
- [Unpinned tools on a machine without Nix] → The `check` finding of D14, and the documented floor.

## Migration Plan

Nothing migrates: a consumer who writes no `safix.toml` and sets no `declarationFile` keeps every attribute, path and byte of policy text, and gains `safix.lib.contract` with an empty value.
A Nix consumer adopting the file sets `declarationFile`, runs `safix check`, and runs `safix fix` only if the header variant of D13 changes `.sops.yaml`, which it does once.
Rollback is removing the file and the option, then `safix fix` to restore the previous header.

## Depends on

- `reason-and-audit-log` owns `flake.safix.requireReason`, `safix.lib.requireReason` and their semantics, lifts this change's refusal of `[project] require_reason`, adds the mapping to both translators, and adds the attribute to the agreement check.
- `builtin-generators` owns the Nix fields `generator.type`, `generator.options` and `generator.files.<n>.output`, the translation of `type` and `generate` into them, the lifting of this change's `generate` refusal, the port of the generator plan into the Rust resolver, and typed-generator fixtures added to this change's corpus.
  It keeps D7's rule that every name a generator touches is profile-expanded.
- `process-delivery` owns `--scope`/`SAFIX_SCOPE`, the delivery semantics of the contract fields, and the defaults of those fields when the contract is empty.
- `machine-readable-output` reads `Workspace::declaration_source()` and `Workspace::profile()` and publishes the JSON Schema for `safix.toml`.
- `import-and-init` writes `safix.toml`, enabling `toml_edit`'s `display` feature.
- `fuzz-parsers` targets `declaration_file::parse` and `declaration_file::composed::parse`.
- `shell-completions` reads entry, profile and scope names through `declaration_file::load`.
- `secretspec-provider` resolves `{project}/{profile}/{key}` through the contract.
