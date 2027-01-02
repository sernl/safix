# Contributing to safix

This page tells you how to run the checks, change the code and cut a release without breaking what the repository guarantees.

## The rule that has no exceptions

No real recipient, no real hostname and no real user name enters this repository.

Fixture people are `alice`, `bob` and `carol`.
Fixture recipients are strings shaped like an `age1` public key and are not keys; `modules/flake/checks/fixture-fleet.nix` holds them, and the note at the top of that file explains what each fixture person exists to exercise.
Every key that a test actually decrypts with is minted inside that test's own scratch directory and dies with it.

A real recipient has been carried into this repository twice and removed twice — see `adecf4d` and `e4a8ad1`.
Both arrived as an example beside a working change, which is the shape to watch for.

Local checks build or evaluate without activating a system.
The guarded host tests in `.github/host-ci` also deploy, switch generations and activate profiles on disposable GitHub runners and their guests.

## Getting a shell

```
nix develop
```

That gives you `sops`, `age`, `jq`, the `safix` command this repository builds, and the rust toolchain from the same pinned nixpkgs the flake's cargo checks compile with — so a local `cargo clippy` and the check named `safix-rs-clippy` are the same compiler on the same sources.

## Running the checks

```
nix flake check
```

Individual checks build on their own, which is what you want while iterating:

```
nix build .#checks.x86_64-linux.safix-rs-clippy
nix build .#checks.x86_64-linux.safix-set-new
```

`nix flake check` evaluates the current system only.
The declared platforms are `x86_64-linux`, `aarch64-linux` and `aarch64-darwin`; `nix flake show --all-systems` checks that each still exposes its output surface, not that every check builds.

## Where the suite stands

The evaluation half, the command, the exported checks, the materializations and the two consumption modules are all here and green under `nix flake check`.
Every push and pull request runs build gates on both Linux architectures and macOS, with the runner exclusions described below. A separate job evaluates the output surface for all three declared platforms.

Four platform conditions decide what a given machine actually runs, and each of them is a real gap rather than a formality.
A skipped check is not a passing one: it made no claim on that platform, so read the summary of the leg you are on before you read the green tick.

Ubuntu denies unprivileged user namespaces, and the checks that drive a generator are made of them.
`.github/workflows/check.yml` carries the one line a linux runner has to be told first, and a local linux machine with the namespaces enabled runs the same checks unaided.

The installer VM needs KVM. A Linux runner without `/dev/kvm` excludes checks whose derivations require that feature and lists them in its job summary.
GitHub's ARM Linux runner currently excludes `safix-installer-vm`; its x86_64 runner exposes KVM and runs the full surface.

darwin has no tmpfs, so `Staging::establish` refuses there and `--allow-disk-staging` is the acknowledgement the runtime documents.
The suite runs under that flag on darwin, and the refusal itself is asserted.
The tmpfs guarantee needs a memory-backed mount to compare against, so it is claimed on linux and absent on darwin rather than half-made there.

A GitHub macOS runner applies a trivial `sandbox-exec` profile and refuses the deny-by-default one a generator fragment runs inside, so the envelope cannot be applied on that runner.
Each test that runs a fragment asks the runtime's own probe first, and where the probe says no it prints `skipped for want of the envelope:` with its name and asserts nothing.
`SAFIX_TEST_REQUIRE_SANDBOX` turns that skip into a failure, and every linux check sets it.
The macOS leg builds the integration suite and every check built on it, lists the skipped tests in its summary, and leaves out only the checks whose single test was skipped.
Every leg, linux and macOS, builds the integration suite first, and where it fails, the leg leaves it and every check built from it out of the build, builds the rest, and fails the job for the suite afterwards, so the failure is reported once rather than rebuilt for each of them.
A Mac that can apply a sandbox profile skips nothing and gets the whole surface under `nix flake check`.

The shell runtime and its two python helpers are deleted, and `packages.safix` is the rust binary that replaced them.
The tests that compared the two runtimes became `crates/safix/tests/`, which drives the built binary against throwaway repositories and asserts against literals.
The five places the two runtimes deliberately differ are recorded in the changelog's "Known differences".

## Keeping the README honest

Three clauses of `README.md`'s own contract are mechanical, and each is a command you run rather than a check the flake declares.

```console
$ grep -nE 'safix-[a-z][a-z-]*' README.md
$ awk '/^```/{f=!f;next} f{next} /^[|#]/{next} {print}' README.md \
    | tr '\n' ' ' | sed 's/\([.!?]\)  */\1\n/g' \
    | awk '{ if (NF > 40) printf "%d words: %.90s\n", NF, $0 }'
$ grep -nEi '\b(thirteen|fourteen|fifteen|sixteen|two|three|five) (of )?(safix.s )?(subcommands?|verbs?|targets?|relationship families)' README.md
```

The first holds that no name only a contributor can use appears in the operator's document, since a reader cannot act on a check name and `nix flake check` prints the names itself.
It over-matches: a mapping mode and a sync-state name are declaration vocabulary rather than check attributes, so the document states each of those by the rule that builds it and the command stays at zero.
The second holds that no sentence runs past forty words, skipping fenced blocks, table rows and headings because none of those is a sentence.
The third holds that no sentence counts the verbs or the sync targets, which is the defect that let four disagreeing counts stand in one document.

None of the three is a flake check on purpose.
A word-count check's failure mode is rewording to please a counter, and a names-every-option check would have to read the module system from a check that exists to read prose.
A command named where contributors look holds the same three clauses without adding a mechanism that must itself be kept true.

A fourth clause is a flake check, because it compares text with text rather than judging prose.
`safix-readme-snippets` holds `README.md`, and the snippet checks beside it in `modules/flake/checks/` hold the tutorials and guides the same way, through `mk-snippets-check.nix`.
Each fenced block whose info string starts with `nix`, `toml`, `sh` or `console` and carries `title="examples/<path>"`, optionally with `#<region>` appended, is compared with that file under `examples/`.
A `nix` block with no title fails, naming the line it opens on; an untitled block of another kind is not compared.
A region is the lines strictly between `# --8<-- [start:<region>]` and `# --8<-- [end:<region>]` in the named file, the mkdocs-snippets convention, and those marker lines are stripped from a whole file as well as from a region before the comparison.
A `nix`, `toml` or `sh` block is diffed with its source byte for byte, so the two disagree over one space.
A `console` block is compared by its `$ ` lines alone, with the prompt removed, against the region's lines, so the output a block shows is not compared.
Edit the example file, run `nixfmt` over it if it is nix, and copy the region back into the document; retyping the block is what the check exists to catch.

## The fixture fleet

The checks drive the real `sops`, the real `age` and the real `git` against a throwaway repository built from scratch each run.
`crates/safix/tests/harness/mod.rs` is that recipe, and it is the one to copy from rather than a second one to write.

Every test builds a `Fixture`, which:

- Makes a scratch directory and removes it on every exit path, including a panicking one.
  It is mode 700 and on tmpfs, verified as tmpfs at runtime rather than assumed, because a value staged on a disk-backed `/tmp` outlives the directory being removed.
  A platform without one refuses unless `SAFIX_TEST_DISK_STAGING=1` says you accept disk-backed staging.
- Mints an age identity into that directory with `age-keygen`, and a second recipient for the shared audience so that "the audience is two people" is a claim a file encrypted to one key would fail.
- Writes a fixture `.sops.yaml` reproducing the two properties the command depends on: rules anchored with `^` and ending in `\.yaml$`, and no catch-all, so an unruled path fails closed exactly as it does in a real tree.
- Stubs `nix` only, because a flake evaluation is what a sandbox cannot do, and the stub asserts the attribute path it was asked for.
  `sops` is never stubbed: a check that stands a stub in for the backend stays green over a command calling something the tree no longer contains.

## Running one test locally

The suite is ordinary `cargo test`, so one test is one filter:

```
nix develop -c cargo test --test write_path set_new_creates_the_file_through_the_creation_rules
```

The target names are the files under `crates/safix/tests/`, and each named check runs exactly one of their tests — `modules/flake/checks/cli.nix` maps mode to target and test name, and `modules/flake/checks/single-runtime.nix` maps the four claims that were never comparisons to whole targets.
To run what a check runs, from the check's name, read the mapping there.

Two things about running it outside a build sandbox are worth knowing.
A terminal is one: the command reads a value from `/dev/tty` when it can open one, so the harness detaches runs whose value arrives on standard input into their own session with `setsid`, and a run that found your terminal would wait at a prompt the test never answers.
`strace` is the other: `crates/safix/tests/syscall_proof.rs` needs it, and it is in the devshell for that reason.

## Working on the rust half

The workspace is `crates/safix-core` (the runtime as a library, no terminal in it) and `crates/safix` (argument parsing, prompting, rendering, and nothing else).

Three things about it are not negotiable, and each is enforced rather than requested:

- Every crate declares `#![forbid(unsafe_code)]`.
- A plaintext value is a `Secret`. It has no `Debug`, no `Display`, no `serde::Serialize`, and no conversion from a `String` or a `&str`; those five absences are `const` assertions over a compile-time probe, so adding any of them fails the build with the message saying which. Do not work around the probe — if you need something the type does not offer, the type is what should change, along with the sentence at it.
- The library may not panic. `unwrap`, `expect`, `panic!` and slice indexing are denied in `crates/safix-core`; tests are exempt via `clippy.toml`. Every relaxation of the pedantic group is listed in the workspace manifest rather than as an attribute at a call site.

The minimum supported rust version is the toolchain the flake pins, and cargo enforces it.
The reasoning, and what it would take to lower it, is in the workspace manifest beside the field.

Before pushing:

```
cargo fmt --all
cargo clippy --locked --workspace --all-targets -- --deny warnings
cargo test --locked --workspace
cargo-deny --offline --all-features check bans licenses sources
```

## Writing a store adapter

`safix sync` and `safix audit` converge every store target other than clan in one engine, `crates/safix-core/src/converge.rs`.
A target is an adapter: a type implementing `endpoint::Endpoint` for one store's own tool.
The engine owns the selection, the per-mode decision, the hub across stores, the write order and the report; an adapter answers questions about its store and nothing else.

What an adapter answers, method by method:

- `target`: the word mapping modes and reports use, such as `pass`.
- `capabilities`: the channel each field travels on, read off `modules/flake/safix/fields.nix`'s `channels` table so the nix rules and the runtime cannot disagree.
- `read`: the value, the declared fields and, where the store keeps it on the item itself, the two-way memory, or `None` where the address holds nothing.
  An error here makes the mapping unjudgeable and withholds its entry across every store.
- `recall`: the memory, for a store that keeps it in a companion entry rather than on the item.
- `write`: the value, its declared fields and, when given, the memory, and nothing else; `existing` says whether `read` found something there.
- `remember`: the memory alone, for a pull into safix, without changing the value the store holds.
- `list` and `claims`: every address under the declared namespace, and the addresses one mapping accounts for, so the report can name what nobody declares.
- `unconfirmed`: the writes of the run that the store turns out not to hold as asked, asked once after the target's last write, for a store whose own answer to a write is not enough and whose list is slow to show it; most targets have none.
- `absent`, `refuses` and `failed`: the target's own refusals for an empty pulling side, for a read error that refuses the mapping rather than leaving the store unknown (an ambiguous address), and for a failed write.

The rules an adapter keeps, each of which a test must be able to fail on:

- A value and an entry-sourced field travel the tool's standard input, a pipe or another channel the tool documents as secure, never an argument vector, and never a child's environment unless the tool offers no other channel and the docs say so.
- The adapter never authenticates: it checks the session the operator established, in a preflight before any side is read, and refuses naming what the operator does.
- Nothing is deleted. A store whose only way to change an existing item's value is to delete and recreate it writes a new item and refuses an existing one, with a refusal saying what the operator does instead.
- An address that matches more than one item is refused, not resolved.
- Every write is read back through the tool, and a store that gives back anything else is a refusal.
- A mode the tool can serve only by exposing the value is refused at evaluation and again when the target opens.
- A refresh the tool needs before a read either succeeds or refuses the run.

keepassxc, pass, bitwarden and 1password are wired by hand through `sync.rs`, `audit.rs`, `render.rs` and `json/{sync,audit}.rs`, each with its own declaration, report and renderer.
Every target added since registers instead through one shared layer, `crates/safix-core/src/target_report.rs`, and touches, besides its own adapter module:

- `target_report.rs`: one `StoreTarget` variant, appended to `StoreTarget::ALL`, with its arm in `word`, `option`, `phrase` and `directed`, and one arm in `open`, which is handed the workspace a relative path resolves against, reads its settings and store halves (`StoreDeclared::settings`, `StoreMapping::side`), runs its preflight and returns its adapter boxed as a `StoreEndpoint`;
- its adapter, which implements `Endpoint` and `StoreEndpoint` (`address_of`, `location`, `is_companion`, `close`, and `staged` where a write waits to be deployed);
- `bridge::RESERVED_MAPPING_WORDS`, `modules/flake/safix/reserved.nix` and both JSON schemas' `propertyNames`, with its word appended;
- `modules/flake/safix/fields.nix`'s `channels`, with its row appended, and its nix module, a call to `modules/flake/safix/store-target.nix`'s `make`, registered by one line in `modules/flake/safix/store-targets.nix`; a new one sets `omittedWhenEmpty`, and `omitted_when_empty` in the runtime's half below, so a repository that maps nothing to it projects what it did before.

- `grammar::TARGETS` in `crates/safix/src/grammar.rs`, which shell completion offers, and the target list of `safix sync -h` and `safix audit -h` in `crates/safix/src/usage.rs`;
- a `Target` in `crates/safix-core/src/declaration_file/stores.rs` and its tables in `schema/declaration-file.schema.json`, which make it declarable in a `safix.toml`, with a mapping in `modules/flake/checks/declaration-file/fixtures/stores` and a fixture under `refused` for each rule of its own;
- a row in `modules/flake/checks/store-target-modes.nix`, which says which modes it serves and holds it to offering no intermediary;
- a `[[bin]]` in `crates/safix/Cargo.toml` and an arm in the harness's `store_stub` for its stand-in, which takes its records and switches from `tests/support/spool.rs`, and a row in `harness::stubbed::VARIABLES`, which refuses a test run that names no tool.

`target_report::run` starts a target's command with a value on its standard input, and `absent`, `refuses` and `failed` there give the shared refusals, `safix::store_*`, so a new target seldom needs a code of its own.
In nix, `sideProblem` refuses a store half, `mappingProblem` a mapping that contradicts the registry or the target's settings, `settingsProblems` the settings alone, and `refusedModes` a mode with no private channel; `checks.safix-store-targets` holds each refusal against a literal.

Nothing else names it: completion of its mappings' names, the option `flake.safix.<key>`, the projection `flake.safix.lib.stores.<word>`, the mirrors leg, the refusal check `safix-<word>-refusals`, `safix sync <word>` and `safix audit <word>`, the report, its rendering and its JSON section all follow from that registration.
Its links and results come after the first four targets', in `StoreTarget::ALL` order, in `links`, `run` and `findings` alike.
Tests declare its mappings with `Fixture::seed_store_mapping` and its settings with `Fixture::store_settings_are`.

A store that cannot run in a `nix build` sandbox is tested through a stand-in under `crates/safix/tests/support/`, and the stand-in has to prove claims rather than echo them:

- it answers the tool's documented interface for the version its header cites: the argument vectors, the output shape, the exit codes and the error text a refusal carries;
- it fails an invocation carrying a fixture value in its argument vector or environment, rather than recording it for a test to look for;
- it records every invocation, so a test can assert that a refused run made no mutation at all;
- it has a switch for each failure the adapter refuses on, such as signed out, locked, unreachable, an ambiguous address and a refused write;
- `harness::refuse_a_real_*` refuses a run whose override does not name the stand-in, so the suite never reaches a store of the operator's.

Where the real tool runs offline, a check runs it as well, as `store_cli.rs` does for `keepassxc-cli` and `withPass` in `modules/flake/checks/cli.nix` does for `pass`.
A claim the stand-in cannot make, such as a real server's behaviour, is stated as unobserved in the guide.

## Fuzzing the hand-written readers

Every reader safix wrote itself over bytes someone else can write has an oracle in `crates/safix-core/src/fuzzing/`, run as a seeded property test and a replay of committed inputs by `safix-rs-test`.
A change that adds such a reader adds its oracle, its row in `INVENTORY` and its seed inputs in the same change.
Fuzzing proper runs on demand with `nix run .#fuzz -- <target>`; `fuzz/README.md` says how to run a target, read a finding and promote it to a committed regression input.

## Cutting a release

A release is a signed tag on `main`, and the archives a user without Nix installs are attached to it by `.github/workflows/release.yml`.
The flake builds them: `nix build .#safix-release-archive` gives this platform's archive, and the checks `safix-release-archive`, plus `safix-release-static` on linux and `safix-release-system-libraries` on darwin, hold what it must be.
On Linux `nix build .#safix-release-packages` builds the `.deb` and `.rpm` from that archive and `checks.<system>.safix-release-packages` compares their contents with it.
Both packages go through the same two-build comparison and attestation as the archive.

1. Land the release commit on `main`. It changes the version in `[workspace.package]` and in the `safix-core` entry of `[workspace.dependencies]`, `Cargo.lock`, `CHANGELOG.md`, and the tag the README's install section names.
2. Wait for that commit to be green in `check.yml` on all three platforms, and for `release.yml`, which the version change triggers, to have built every archive and package twice, found each pair equal, and published nothing.
3. Create an annotated tag `v<version>` on that commit, signed with the release SSH key, and push it to GitHub; `git verify-tag v<version>` checks the signature first.
4. The tag's run refuses a tag whose version is not `Cargo.toml`'s or whose commit is not on `main`, and builds every archive and package twice again.
   It publishes them with `REPRODUCIBILITY`, `SHA256SUMS` and a provenance attestation for each, but only if both builds of every target agree.
5. Write the release notes with `gh release create v<version> --verify-tag --notes-file <notes>` before the run publishes, or `gh release edit v<version> --notes-file <notes>` after it.

Step 5 is safe in either order.
The run creates the release with a placeholder note when none exists, and otherwise uploads to the existing one with `--clobber`, so the release ends with the same assets either way.
Re-running a tag's run replaces every asset and the checksums file together, and attests the new digests.
If the published release has a notarised ZIP, a rerun must also notarise the command.

Each target is built by two jobs, on runners of different images, and the job `two builds of each target agree` compares their SHA-256.
Each build job reads only cache.nixos.org, writes no cache, and fails unless its store records that it compiled the dependency build, the command and the archive itself.
A pair that differs fails the run, so a dry run goes red and a tag publishes nothing.
The job summary then marks the target `DIFFERS`, and the `mismatch` artefact holds both files under `<target>/<runner>/`.
`diffoscope` on the two files shows where they differ: download the artefact with `gh run download <run> -n mismatch`, then run `nix run nixpkgs#diffoscope -- <first> <second>`.
Each build's own files are also kept as the artefact `build-<target>-<runner>`.

Check what was published as a user would, following `docs/guides/verifying-a-release.md`: `sha256sum --check` against `SHA256SUMS`, `gh attestation verify <archive> --repo sernl/safix`, and the `REPRODUCED` line of each target in `REPRODUCIBILITY`.

The workflow also runs on every push and pull request that touches the crates, the flake or the workflow, building and checking the archives and keeping them as workflow artefacts for fourteen days.
Only a `v*` tag publishes.
Release 0.5.2 is the first with archives; the flake at `v0.5.1` defines none, so that tag cannot be given any.

### Update the tap

After publishing, run `bash modules/flake/release/homebrew.sh --update` from the repository root with an authenticated GitHub CLI.
The script finds the newest stable release with archives, verifies the attestation on `SHA256SUMS` against the release workflow and tag, and writes `Formula/safix.rb`.
Run `bash modules/flake/release/homebrew.sh --check` and submit the generated change for review.
The host workflow checks the tap, not the tag publisher, so a tag can publish before the tap changes.
Do not edit versions or checksums by hand.

`modules/flake/release/package.nix` is a separate nixpkgs expression for a published source tag.
Update its tag version, source hash and Cargo vendor hash together and build `nix build .#checks.x86_64-linux.safix-nixpkgs` before proposing it upstream.

### Enable Mac notarisation

With an Apple Developer Program membership, create a [Developer ID Application certificate](https://developer.apple.com/help/account/certificates/create-developer-id-certificates/) for the team in Certificates, Identifiers & Profiles.
In Keychain Access export the certificate together with its private key as a password-protected PKCS#12 file.
In App Store Connect → Users and Access → Integrations → App Store Connect API, create a **team** key with the Developer role and download the `.p8` file when offered.
Record the Key ID and team Issuer ID.

In GitHub → Settings → Environments create `apple-notarisation`, restrict deployments to protected `v*` tags and require a release reviewer.
Store the following as environment secrets, never as repository files or command arguments.
For the two binary inputs, pipe `base64 < file | tr -d '\n'` directly to `gh secret set NAME --env apple-notarisation`.

| Name | Value |
| --- | --- |
| `APPLE_P12_BASE64` | Base64 of the exported `.p12` |
| `APPLE_P12_PASSWORD` | Its export password |
| `APPLE_API_KEY_BASE64` | Base64 of the downloaded `.p8` |
| `APPLE_KEY_ID` | App Store Connect key ID |
| `APPLE_ISSUER_ID` | App Store Connect team issuer UUID |

With no secrets, the job reports the skip in its summary.
A partial set, a signing failure or an Apple rejection stops publication.
The job signs a copy with hardened runtime and a timestamp, verifies it and waits for Apple to accept the ZIP.
The original archive remains unchanged.

## Reviewing compatibility

Read the [compatibility policy](docs/reference/compatibility.md) before changing a public interface.
The Rust test `compatibility::preserves_command_forms_and_codes` compares the compiled grammar and diagnostic codes with the recorded command forms.
The `safix-compatibility` check compares evaluated Nix option types and defaults and the structure of the published schemas.
An addition can pass without a new record, so record it before release to protect it next time.
Changing the records is not permission to break the policy.
Review the diff for omissions and add a behavioral test for the meaning of each change, including its exit status or refusal.

Run these commands from the repository root to record an approved change:

```sh
cargo test -p safix --bin safix compatibility::record_contract -- --ignored --exact
system=$(nix eval --impure --raw --expr builtins.currentSystem)
options=$(mktemp)
nix eval --json ".#checks.$system.safix-compatibility.surface" >"$options"
python3 modules/flake/checks/compatibility/compare.py "$options" schema modules/flake/checks/compatibility/floor.json --record
rm "$options"
git diff -- crates/safix/tests/support/compatibility.json modules/flake/checks/compatibility/floor.json
```

The hosted machine workflow also runs `.github/host-ci/upgrade.sh` on Linux and macOS.
Never run it on your own machine: it replaces a system executable and registers boot services.
After verifying a published release, append one `release` line beside the existing ones with the version, Linux x86_64 and macOS arm64 archive digests from `SHA256SUMS`, and the commit named by the verified tag.
Use the first release that can write each format.

## Testing Bitwarden and 1Password before a release

Both targets remain experimental until the relevant service job passes on the exact release commit.
Record the commit, run, date, client version and request count before changing the label.
Only the owner enters secrets, directly on GitHub.
Do not paste them into a command, message, issue, file or build log.

1. Under repository **Settings → Environments**, create or open `password-manager-tests` before entering any secret.
   GitHub can create an unprotected environment automatically.
   Under **Required reviewers**, select the owner and leave **Prevent self-review** off for this single-maintainer project.
   Disable administrator bypass.
   Under **Deployment branches and tags**, select **Selected branches and tags** and add two **Branch** rules: `main` and `release-*`.
   Add no tags and no other branches.
   Restrict who can write those branches and block deletion and force pushes.
   [GitHub environment protections](https://docs.github.com/en/actions/how-tos/deploy/configure-and-manage-deployments/manage-environments) include reviewers on public repositories on Free; a private repository needs Enterprise for this gate.
   If the gate is unavailable, do not add credentials.
2. For Bitwarden, create and verify a new Free personal account at [vault.bitwarden.com](https://vault.bitwarden.com) in the US region with a unique master password used nowhere else.
   Leave the vault, folders, archive and trash empty and join no organization.
   In **Settings → Security → Keys → View API key**, confirm your password.
   Use **Add environment secret** in the protected GitHub environment, not repository secrets.
   Enter the personal `client_id` beginning with `user.` as `BW_CLIENTID`, the `client_secret` as `BW_CLIENTSECRET` and the test master password as `BW_MASTER_PASSWORD`.
   [Personal API login](https://bitwarden.com/help/personal-api-key/) is [exempt from new-device email verification](https://bitwarden.com/help/new-device-verification/) but does not unlock the vault.
3. For 1Password, an existing paid Individual subscription suffices; a new subscription [costs money after the trial](https://1password.com/pricing/).
   On 1Password.com choose **Home → New Vault**, name it `SafixTest` and choose **Create Vault**.
   Leave it empty.
   In **Developer → Directory → Infrastructure Secrets Management → Other → Create a Service Account**, name the [service account](https://developer.1password.com/docs/service-accounts/get-started/) and disable vault creation.
   Select only `SafixTest` and use the settings icon to grant read and write items, not sharing.
   Select no Environments and choose **Create Account**.
   Save the one-time token in a different private vault and enter it as the GitHub environment secret `OP_SERVICE_ACCOUNT_TOKEN`.
   To change access, replace the service account.
4. Under **Actions → Password manager tests → Run workflow**, select the reviewed release branch and either service or both.
   The workflow file must already exist on the default branch.
   Before approving, compare the build summary's branch, service and full commit with the release under review.
   Reject any other workflow, trigger or commit.
   Do not approve a pull request or a temporary build branch.
5. Check the result for each service and inspect both test vaults for leftovers.
   Re-run failed jobs within one day or start a new run after the build artifact expires.
   A retry reports items from an earlier attempt of the same run and cleans only its own unique prefix.
   For Bitwarden, inspect and remove leftovers by hand before starting another run.
   For 1Password, use the cleanup procedure below.
   Revoke the service account and rotate the personal API key when retiring the tests.

Allow one full 1Password run a day on Individual or Families.
The workflow reserves an estimated 600 requests (570 reads and 30 writes), including checking inventory and removing test items.
The [service account limits](https://developer.1password.com/docs/service-accounts/rate-limits/) are shared across the account for the day and apply separately to each token for the hour.
The job checks the three remaining allowances reported by `op service-account ratelimit` and stops if any is short or unreadable.
To measure actual cost, subtract the daily usage printed before the run from the count afterwards, with no other service accounts active and no reset during the run.

If the run stops partway through, wait for the reported reset and open the same workflow on the reviewed branch.
Select **1password** and enter the old run's numeric ID from the Actions URL in **cleanup_run_id**.
Leave that field empty for a normal test.
If the form does not show it, run `gh workflow run password-managers.yml --ref release-password-managers -f service=1password -f cleanup_run_id=123`, substituting the reviewed branch and the actual ID.
Check both the commit and the old run ID before approving.
Cleanup does not build or run safix.
It checks the vault and all titles and reserves ten reads plus four reads and one write per matching item.
It deletes only items of that run from `SafixTest` by ID and lists the remaining run IDs.
Repeat it safely if interrupted.
Deleted test items can remain in **Recently Deleted**.

The cloud Bitwarden test does not cover organization items or collections.
Running Bitwarden's [self-hosted distribution](https://bitwarden.com/help/install-on-premise-linux/) would require an owner-issued installation ID and key from [bitwarden.com/host](https://bitwarden.com/host/), plus a disposable server.
That would exercise deployment and version differences, not the hosted account's login path.

For a manual check, use only disposable accounts and items outside the automated vaults.
Sign in with Bitwarden two-step login and verify that audit works after the challenge and refuses an expired session without writing.
In 1Password, approve the desktop prompt and check that audit distinguishes the same title in two vaults.
Archive a disposable item and check whether the client can still resolve it before attempting sync.
With Connect, verify that importing works and that a push is refused.
Add a disposable passkey to an unmarked Login and verify that safix refuses to edit it.
Without logging any field, inspect whether `op item get --format json` exposes a passkey marker and whether piping the object back through `op item edit` preserves the passkey.
Check in the app, then restore the previous version from item history.

## Commits and changes

Commits are atomic and use conventional-commit subjects; the existing log is the reference.

Substantive work is planned as an OpenSpec change under `openspec/changes/`, with a proposal, a design recording the decisions and their reasons, delta specs, and tasks.
`openspec validate --all --strict` must pass.

One discipline runs through all of it: no sentence describing a guarantee is written before the code enforcing it exists in the same commit.
If a claim is worth documenting it is worth a check, and if it cannot have one yet then say what was actually checked instead.
Where a check exists, the perturbation that makes it fail belongs beside it — a check nobody has seen go red is a check nobody has reason to trust.
