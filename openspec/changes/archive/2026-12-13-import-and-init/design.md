# Design

## Context

See proposal.md for the motivation; this section records what the design builds on.

`safix set` is a fixed sequence in `crates/safix-core/src/set.rs:1-28`: resolve the name, refuse a repository state in which a commit would mislead, prepare a candidate beside the target, read the value through a `ValueSource`, write it through `sops` or `age`, refuse a candidate whose recipients drift from the declared audience, rename, stamp, and commit that one file.
`write_candidate` (`set.rs:251-293`) already decrypts the candidate and compares it with the supplied value before the rename.
`run_committing` (`set.rs:104-234`) exists so that a caller that is not a person typing can take the same path under its own commit subject; the clan bridge uses it, and its documentation says an imported value "takes the hand-set path's refusals because it *is* the hand-set path".

`safix migrate` (`crates/safix-core/src/migrate.rs`) decrypts every candidate byte for byte before publishing anything, refuses existing outputs, never removes its sources, and keeps a journal because its outputs are published as one set.

`keygen` (`crates/safix-core/src/keygen.rs`) appends to the managed identity file and never truncates; `keygen --show` prints the recipient of an identity already minted.
`adduser` writes a new Nix file under `safix/users/` and refuses to edit Nix the operator wrote (`adduser.rs:83-92,280-293`).
The text named `SCAFFOLD` in `crates/safix/src/usage.rs:1271` is the top-level `safix -h` overview, not a scaffold for declarations; its reserved-verb paragraph (`usage.rs:1420-1423`) and `docs/reference/cli.md:660-662` say `import` has "no scaffold and no partial parser" yet, and both change here.

The change `toml-declarations` defines the seam this design consumes (`openspec/changes/toml-declarations/seam.md`): `safix.toml` at the repository root resolved in Rust, `flake.safix.declarationFile` for a Nix consumer of the same file, the projection attribute `safix.lib.contract` carrying each entry's `placement`, `holders`, `variable` and `required` per profile, and the name rules (an env-shaped key `DATABASE_URL` is the entry `database_url` delivered as `DATABASE_URL`; `variable = "..."` overrides).
The change `process-delivery` exports each entry under `contract.profiles.<p>.<entry>.variable` and refuses loader- and shell-interpreted variable names through `safix_core::deliver::refused_variable`.

secretspec's behaviour was read, not its source text (`docs/src/content/docs/reference/cli.mdx`, `init` and `import` sections, release 0.22.0).
Its `import --delete-source` rewrites the dotenv file without the copied keys (`secretspec/src/provider/dotenv.rs:329-341`), with the process umask, dropping comments; this design does not do that.

## Goals / Non-Goals

Goals:

- A person with a `.env` and no safix reaches `safix run --all -- <cmd>` with the plaintext file gone in three commands.
- Importing a value is the `set` path, so every guarantee `set` has today holds for an imported value without a second implementation.
- The irreversible step, deleting the source, happens only after custody of every byte it held is proven from the committed ciphertext.
- Nothing this change adds prints, commits or writes a value in plaintext.

Non-Goals:

- Importing from a password manager, a cloud store or another secretspec provider; the five `sync` targets and `migrate` already cover the stores safix interoperates with.
- Importing from the process environment (see "Sources").
- Rewriting git history or erasing disk blocks; the design states both limits instead.
- Editing Nix code; safix prints Nix it would want added and never writes into a file the operator authored.
- A `check` that prompts; `check` stays a report.

## Decisions

### Match keys to entries through the contract's `variable`, never by recomputing a name

For each source key `K`, `import` looks up the entry in the selected profile whose `contract.profiles.<p>.<entry>.variable` equals `K` byte for byte, then writes to the placement that entry's `placement` names for the importing person.
Because `run` exports exactly that `variable`, `init --from .env`, then `import .env`, then `run` returns every original name, including a mixed-case one that `init` declared with `variable = "NodeEnv"`.
`init` writes each key as `safix.toml` would spell it: an env-shaped key (`[A-Z][A-Z0-9_]*`) verbatim, which derives both the entry name and the variable; any other key as its lowercase entry name with `variable = "<key>"`.
A key whose lowercase form is not a valid entry name (leading `_`, `--`, trailing `-`), or that `deliver::refused_variable` rejects (`PATH`, `LD_PRELOAD`, `SAFIX_ENTRY`, ...), is refused at `init` and at `import` with `safix::import_key_unmappable`, so neither verb declares something `run` would refuse.
`import --declare` also refuses, with the same code, a key that is not upper-case: it writes the key as written, and `safix.toml` derives a delivery variable from a key only when it is upper-case, so such a key is declared by hand with `variable = "<key>"`.

Alternative: map `K` to `lowercase(K)` and resolve that name directly.
Rejected because it is a second statement of the naming rule that can disagree with the resolver's, and it misses every entry whose variable is overridden.

### Sources: a dotenv file, a flat JSON object, or a dotenv stream on standard input

The source argument is a path or `-`.
A path ending in `.json` is read as JSON, anything else and `-` as dotenv; `--format dotenv|json` overrides.
The source is opened with `O_NOFOLLOW` through `rustix` (already a dependency), must be a regular file, and is read in full with a bound of 1 MiB (`ciphertext::read_bounded`'s discipline), into memory that is wiped on drop.
A JSON source must be one object whose every value is a string; it is parsed with `serde_json` (already a dependency) and the parsed tree is wiped with the existing `ciphertext::wipe_json` after the values are copied into `Secret`s.

Standard input is in scope because it is the one source that never touches disk: `op inject`, `doppler secrets download --format env` and similar tools can pipe straight into `safix import -`.
`--delete-source` is refused on a stream (`safix::import_delete_from_stream`), since there is nothing to delete.

Alternative: the process environment as a source, as secretspec's `import env` does.
Rejected: a value in the environment is already readable by the same uid, there is no file whose removal the verb would be protecting, `printenv NAME | safix set name` already covers the single case, and once `safix run` exists an import from the environment of a child of `run` would re-import custody into itself.

### A hand-written dotenv reader with a narrow, refusing grammar

The reader is `crates/safix-core/src/import/dotenv.rs`, `pub fn parse(bytes: &[u8]) -> Result<Vec<Assignment>>`, where `Assignment { key: String, line: usize, value: Secret }` keeps source order.
It accepts:

- blank lines and lines whose first non-blank character is `#`;
- an optional `export` followed by one or more blanks;
- a key matching `[A-Za-z_][A-Za-z0-9_]*`, blanks around `=` tolerated;
- an unquoted value, ending at the end of line or at a `#` preceded by a blank, with surrounding blanks trimmed;
- a single-quoted value, literal byte for byte, which may span lines;
- a double-quoted value, which may span lines, with `\"` and `\\` as its only escapes.

It refuses, naming the line and the key and never the value (`safix::import_source_unparsable`, with a reason):

- `$` anywhere outside single quotes, and a backtick outside single quotes, because shells expand them, python-dotenv and docker compose interpolate them, and other readers keep them literal;
- any other backslash escape inside double quotes, because `\n` is a newline to python-dotenv and docker compose and two characters to a POSIX shell;
- a key that appears twice, because readers disagree on which assignment wins;
- an unterminated quote, text after a closing quote other than a comment, a line that is not an assignment, and bytes that are not UTF-8.

The refusal is the design: an import is the one moment the value is read, and a reader that silently picks a convention stores a value the application never saw.
The operator's remedy for a refused line is to rewrite it single-quoted, which every convention reads the same way.

The reader has no encoder in production code: `init` writes names, and `import` never writes plaintext.

Tests:

- a committed corpus under `crates/safix-core/tests/corpus/dotenv/`, one `.env` file and one `.expected` file per case, the expected file listing each key and the hex of its value, or the refusal reason and line;
- a differential test that runs `env -i bash --noprofile --norc -c 'set -a; . ./case.env; env -0'` over every accepted corpus case without an unquoted blank inside a value, and compares the variables it adds with the reader's output byte for byte; bash is already in the checks' closure, and the shell is the oracle for the subset where every convention agrees;
- proptest properties: a round trip through a test-only encoder (single-quoted form, and double-quoted form with only the two escapes) returns the generated assignments, and no refusal's `Display` or `Debug` contains any byte of a generated canary value;
- the reader is a target of the `fuzz-parsers` change (agreed with that change's author).

Alternative: the `dotenvy` crate.
Rejected: it expands `${VAR}` by default from earlier assignments and from the process environment, so an import could store a value that is not in the file; it accepts `\n` escapes, picking one side of the disagreement above; and it would be a new crate in a closure where every crate is a recorded decision (`openspec/specs/rust-supply-chain/spec.md`) for a grammar of about two hundred lines.
Alternative: `dotenv-ng`, which secretspec uses.
Rejected for the same reasons, with a smaller review history.

### Plan everything, then write one entry at a time through `set`

`import` runs in two phases.

The plan phase writes nothing: read and parse the whole source; resolve the user; match every key; refuse undeclared keys, derived entries (`placement` is `null`), entries the person does not hold, refused variables and public outputs; judge the repository state for every target file with `set::refuse_bad_repository_state`; then classify each key as to import, already held with equal bytes, already held with different bytes, or empty in the source.
Classifying a held entry decrypts it with the operator's identities and compares bytes in memory; neither value is printed.
The plan is printed as one line per key: the key, the entry, the target file and key, and the classification.

The write phase calls `set::run_committing` once per key to import, with a `ValueSource` that hands over the already-parsed `Secret`, under the subject `chore(safix): import <entry> for <user> from <source file name>`.
Every refusal `set` has (recipient drift, no creation rule, mid-operation repository) is therefore the import's refusal too.

There is no journal.
Each entry's commit is durable on its own, and the plan phase of a re-run classifies a committed entry as already held with equal bytes, so an interrupted run resumes by running it again.
`migrate` needs its journal because it publishes many outputs as one set and must be able to abandon them together; here no entry depends on another.

Alternative: one commit for the whole import.
Rejected: it needs a second write path beside `set`'s, which is the one thing the reuse exists to avoid; its only gain is fewer commits.
Alternative: a journal as `migrate` keeps.
Rejected as state with nothing to record that the history does not already hold.

An empty value in the source (`KEY=`) is not written, because `set` refuses an empty value; it is reported as empty and counts as accounted for, since there is nothing in the source to lose.

### `--delete-source`: account for every key, verify from the committed file, then unlink

After the write phase, and only with `--delete-source`, the run checks in this order and stops at the first failure, keeping the file:

1. Every key in the source is accounted for: imported in this run, already held with equal bytes, or empty in the source.
   A key outside `--only`, a key held with different bytes, and a key whose write failed each keep the file (`safix::import_delete_unaccounted`, naming the keys).
2. Every accounted entry with a value is verified from what was published: its file is clean in git and identical to `HEAD`, it is decrypted from that working file with the operator's identities, and its bytes equal the source's; a SOPS document's recipients also equal the declared audience (`set::refuse_recipient_drift`).
   A mismatch refuses with `safix::import_verification_failed`, naming the entry and file.
3. The source is the file that was read: the open descriptor's device and inode equal those of the path, opened again with `O_NOFOLLOW`, and the SHA-256 of its current bytes equals the digest taken when it was read (`digest::sha256`); otherwise `safix::import_source_changed`.
4. The operator confirms on a terminal, or passed `--yes`; without either the run ends with every entry imported and the source kept, naming `--yes` (`safix::import_delete_unconfirmed`).
5. The path is unlinked and its parent directory is synced.

The verification runs over the committed file rather than relying on the check `write_candidate` already made, because it must also cover entries this run did not write, and because the candidate is not the file that was published.
It decrypts with the person running the import, which is the identity the declarations name as a holder; it cannot decrypt as the other members of an audience, and the recipient comparison is what covers them for SOPS documents.
A raw age file names its non-SSH recipients nowhere, so for one of those the guarantee is the one `set` already gives: it was encrypted by an explicit call naming the declared recipients.

Deletion is the whole file or nothing.
Alternative: rewrite the source without the imported keys, as secretspec does.
Rejected: it writes plaintext again, under the process umask, and discards the operator's comments, which is the opposite of the verb's purpose.
Alternative: overwrite before unlinking (`shred`).
Rejected: on copy-on-write and journaling filesystems and on flash storage an overwrite does not reach the original blocks, so it would buy a false claim; the run states plainly that it unlinked the file and did not erase it.

### Say what deletion cannot do, and name rotation

Whether or not `--delete-source` is given, when the source lies inside a git working tree the run asks git, read-only, whether the path is tracked (`git ls-files --error-unmatch`), whether it is ignored (`git check-ignore`), and how many reachable commits touch it (`git rev-list --all --count -- <path>`).
For a source in any commit it prints that deleting the working file does not remove it from history or from any clone or fork, that every value it ever held there is disclosed to everyone who could read the repository, and that the remedy is to replace each value at its issuer and then run `safix set` for the entry; it lists the entries.
For an untracked source that is not ignored, it notes that a later `git add` would commit it.
It does not stage the deletion of a tracked source, and it does not rewrite history: a rewrite cannot reach the clones that already hold the values.
`init --from` prints the same disclosure, before the first value is ever imported.

### Undeclared keys: refuse by default, declare into `safix.toml` with `--declare`

By default an undeclared key refuses the whole run before any write (`safix::import_undeclared`), naming each key, its line, and two remedies: `--only` with the declared keys, or `--declare`.
Where the declarations are Nix code, the refusal prints the `safix.toml` lines and the equivalent Nix attribute that would declare the keys, and writes nothing.

`--declare` is accepted only when the declaration source is a declaration file (`Workspace::declaration_source()` is `DeclarationFile`, or the flake reads `flake.safix.declarationFile`).
It inserts `KEY = { description = "imported from <source file name>" }` into `[profiles.<p>]` with `toml_edit`, keeping every other byte of the file; an entry inserted this way is held by the sole user, or by `held_by = "<user>"` when more than one user is declared.
The file is staged and `.sops.yaml` is regenerated from the new declarations and both are committed under `feat(safix): declare <n> entries imported from <source file name>` before the first value write, in the order `adduser` uses (`adduser.rs:172-211`) so that a flake evaluation sees the staged file.

The format-preserving edit needs `toml_edit`'s `display` feature on top of the `parse` feature `toml-declarations` enables; that change reads the document by hand rather than through `serde`, so no refusal can quote a value, and this change keeps it that way.
That feature adds one crate, `toml_writer` (MIT OR Apache-2.0, maintained in the same `toml-rs/toml` repository as `toml_edit`, about 900 lines, no dependencies, `#![forbid(unsafe_code)]`, read at 1.1.2).
It passes `deny.toml` as it stands: both licences are on the allow list, the source is crates.io, and it duplicates no version.
The insertion function lives in `toml-declarations`' module (`declaration_file::insert_declaration`) so that one module owns both reading and writing the file, kept apart from `parse` and `load` so that reading never needs `display`.
The edited text is checked with `declaration_file::load(path, repository_root)` before it replaces the file, so an insertion can never leave a file the resolver refuses (agreed with that change's author).

Alternative: append lines to the file as text.
Rejected: a profile table may be anywhere in the file, written inline or as dotted keys, and appending only works for the last table; finding the table by hand is a second TOML parser.
Alternative: deserialize, add, reserialize.
Rejected: it discards comments and order, which the operator wrote.

### `init` writes `safix.toml`, the identity's recipient and the policy, and commits them

`safix init [--from <dotenv>] [--user <name>] [--recipient <public-key>] [--project <name>] [--hybrid] [--yes]`:

1. Refuse unless inside a git repository (`safix::not_a_repository`, as today); refuse when `safix.toml` or `.sops.yaml` exists at the root, or when `--entry`/`SAFIX_ENTRY` names a Nix file (`safix::init_declarations_exist`).
   A `.sops.yaml` is refused rather than overwritten because it may be a plain-sops project's policy.
   The flake is not evaluated: a project that declares in Nix and has no `safix.toml` is not detected, and `init` beside a `flake.nix` only prints how to point the flake at the new file.
2. Parse `--from` with the dotenv reader and keep the keys only; the values are dropped as the reader's output is consumed, and the disclosure above is printed for the source.
   Refuse unmappable keys (above).
3. The user is `--user`, else `$USER`, validated against `[a-z0-9][a-z0-9_-]*`; a `$USER` outside that alphabet refuses naming `--user`.
4. The recipient is `--recipient` when given, checked for shape as `adduser` checks it (a hardware recipient is refused for the same reason); else the recipient of the identity this machine already holds (the `keygen --show` path); else, after the confirmation in step 7, `init` mints one with the identity module's generator (`keygen::run` needs a declared person), X25519 by default or hybrid with `--hybrid`, and says that it did and which file it appended to.
   It never replaces or truncates an identity.
5. Write `safix.toml` at the repository root: `[project] name` (`--project`, else the root directory's name) and `revision = "1.0"`, `[users.<user>] recipient`, and `[profiles.default]` with one line per key in source order.
   No `held_by` and no `required` are written: with one user declared, that user holds every entry, and `required` defaults to true.
6. Resolve the new file with the Rust resolver, refusing if it does not resolve; write `.sops.yaml` from its `policyText`.
7. Show the plan and, unless `--yes`, ask for confirmation, as `adduser` does (`safix::scaffold_declined` on anything but yes); the identity is minted only after a yes, so declining leaves nothing behind; then stage both files and commit them under `feat(safix): initialise declarations`.
8. Print the next commands: `safix import <source> --delete-source`, then `safix run --all -- <cmd>`; and, beside a `flake.nix`, the two forms that point the Nix surface at the file (`flake.safix.declarationFile = ./safix.toml;` for flake-parts, and `mkVault { modules = [ { flake.safix.declarationFile = ./safix.toml; } ]; root = ./.; }`), noting that until one of them is added the command resolves the file without Nix.

From nothing to a running process, in a git repository holding `.env`, a person runs:

1. `safix init --from .env` (mints the identity, writes and commits the declarations and the policy);
2. `safix import .env --delete-source` (imports, verifies, removes the file);
3. `safix run --all -- <cmd>`.

`keygen` and `fix` are not among them because `init` performs the first and makes the second unnecessary for a fresh policy; `fix` stays the verb for re-wrapping existing ciphertext.

Alternative: `init` also imports the values.
Rejected: `init`'s guarantee is that no value is read into any output or file, which a canary check can prove only if the verb never handles values for writing; keeping the value-moving verb separate also keeps a single place where the deletion gate lives.
Alternative: `init` runs `git init` when there is no repository.
Rejected: where a project's repository lives and what it tracks are the operator's decisions, and the refusal costs one command.
Alternative: refuse when no identity exists and name `keygen`.
Rejected: it adds a fourth command to the path for no safety gain, since `keygen` only appends; minting is announced instead.
Alternative: scaffold a Nix declaration module in a flake repository.
Rejected: one file serving both worlds is the decided shape, a second scaffold would be a second source of truth, and safix writes no Nix into a tree whose module layout it does not know.

### `set --missing`: prompt for each required, valueless, non-generated entry

`safix set --missing [<user>]` walks the person's entries in the selected profile in entry-name order (the projection lists entries sorted, so declaration order is not available), selecting those whose contract marks them required, whose file holds no value (the structure-only test `check` already uses, `check.rs:847-922`), and that have no generator, and runs the ordinary `set` for each with the terminal prompt.
Before each prompt it prints the file and key the value will land in, as `set` already logs.
An empty first answer skips the entry, rather than taking `set`'s empty-value refusal, so one unknown value does not end the sitting; skipped entries are named at the end.
Without a terminal it refuses (`safix::missing_needs_terminal`), naming `safix import -` for values arriving on a stream, because a stream cannot say which value belongs to which entry.
`check`'s finding for a valueless entry gains `safix set --missing` among its remedies; `check` itself still writes and asks nothing.

Alternative: secretspec's prompting `check`.
Rejected: `check` is documented as the verb that changes nothing and needs no identity (`docs/reference/cli.md:232-273`), and scripts rely on that.

### Refusal codes

New variants, each with a stable code listed in `docs/reference/refusals.md` under a new section, "Importing and initialising":

| Code | Meaning |
| --- | --- |
| `safix::import_source_unparsable` | The source is not a dotenv file or flat JSON object safix reads unambiguously; names the line and key, or the JSON key, and the reason |
| `safix::import_source_not_regular` | The source is a symbolic link, a directory, a device, or larger than the bound |
| `safix::import_key_unmappable` | A key maps to no valid entry name, or names a variable `run` refuses |
| `safix::import_undeclared` | Keys no declaration covers; names them and both remedies |
| `safix::import_entry_derived` | A key matches an entry whose value is composed or extracted, which holds no stored value |
| `safix::import_declare_needs_file` | `--declare` where the declarations are Nix code |
| `safix::import_delete_from_stream` | `--delete-source` on standard input |
| `safix::import_delete_unaccounted` | Keys still only in the source; the source is kept |
| `safix::import_verification_failed` | A committed entry does not decrypt to the source's bytes; the source is kept |
| `safix::import_source_changed` | The source changed after it was read; it is kept |
| `safix::import_delete_unconfirmed` | No terminal and no `--yes`; the source is kept |
| `safix::init_declarations_exist` | Declarations already exist; names where |
| `safix::missing_needs_terminal` | `set --missing` without a terminal |

A refusal after the write phase began exits non-zero with every committed entry kept; the closing line says how many entries were committed and that the source was kept.

## What plaintext this exposes, and to whom

- `import` reads values the operator already holds in a plaintext file, holds each in a `Secret` (no `Debug`, `Display` or `Serialize`; zeroized on drop), and hands it to `sops` or `age` on a pipe through the existing `set` path.
  The importing process and its uid see the values, as they do for `set`; no other party gains access.
- Comparing an already-held value decrypts it into the same kind of memory, with the operator's own identity, which could already `safix get` it.
- No value is printed, committed, placed in an argument vector or environment, or written to a file; the plan and every refusal carry keys, line numbers, entry names and file paths only.
- `init` reads values only as far as the reader must to find where each assignment ends, and drops them unused.
- `--delete-source` reduces exposure: after it, the only copies safix knows of are ciphertext; the run names the copies it cannot reach.

## Risks / Trade-offs

- A refusing reader will refuse real files that other tools accept → the refusal names the line and the single-quoted rewrite, and the corpus records every refused shape with its reason so the boundary is reviewable.
- One commit per entry makes a long history for a large `.env` → the subject names the source file, so the commits are recognisable as one import; the alternative costs a second write path.
- Verification decrypts as one holder only → recipients are compared for SOPS documents; for raw age the existing explicit-encryption guarantee is restated, not strengthened.
- An operator may run `--delete-source` on a file other programs still read → the confirmation names the file and the number of keys, and `--yes` is the explicit opt-out.
- A source ever committed is disclosed regardless of what this verb does → the run says so and names rotation; that is the limit of what custody can repair.

## Depends on

- `toml-declarations` (agreed with its author): the declaration source selection and `safix.toml` at the repository root; `safix.lib.contract` with `placement`, `holders`, `variable` and `required`; the name rules including `variable = "..."`; `[project] name`, `revision`, `[users.<u>] recipient`, `[profiles.<p>]` tables, one-user implicit custody, `held_by`; `--profile`/`SAFIX_PROFILE`; `Workspace::declaration_source()` and `Workspace::profile()`; `toml_edit` as the one TOML crate.
  This change assumes the `description` field is optional and writes one only on `--declare`; it adds `declaration_file::insert_declaration` to that module and enables the `display` feature.
- `process-delivery` (agreed with its author): `run` exports `contract...variable`, and `safix_core::deliver::refused_variable(name) -> bool` is the one list of variables `run` refuses; `init` and `import` call it.
- `fuzz-parsers` (told): `import::dotenv::parse` is one of its targets, with the round-trip and canary properties above as oracles.
- `reason-and-audit-log`: `import` reads values from a file rather than decrypting custody for display, so it is not one of the audited reading verbs; its decryption of an already-held value for comparison is not delivered anywhere. If that change audits every decryption, `import` passes its reason through; no flag is added here.
- The `safix-cli` requirement "Retired and reserved verbs are recorded rather than left mysterious" is also modified by `process-delivery` (the ongoing-delivery scenario); this delta changes only the `import` scenario, and the two deltas must be merged before either is archived.
