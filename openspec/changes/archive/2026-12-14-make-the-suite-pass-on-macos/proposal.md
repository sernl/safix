# Proposal

## Why

The first macOS run of the integration suite compiled it and ran it, and 77 tests failed.
Two of the causes are defects in safix itself on macOS, which had never run there before.
The envelope probe answered yes on a runner that then refused the first fragment's profile, so `generate` failed inside a fragment instead of refusing before one.
`safix upload` stamped the archive with `--group=root`, a group darwin does not have, so the host key travelled under the building user's group, 350.
The rest were the suite's own linux assumptions, and one cost: every check built from the failed suite rebuilt it, 31 rebuilds of about two minutes each, until the job was cancelled at its 90-minute limit.

## What Changes

- The envelope probe runs a command that does nothing inside the validation fragment's own envelope, spawned through nix as a fragment is, on both platforms; on darwin it used to apply `(allow default)` to `/usr/bin/true`.
- `safix upload` stamps the archive with `--owner=0 --group=0` rather than the names.
- The harness keeps a failed envelope probe as its answer, so every test that asks fails with the probe run's exit status and output rather than the first poisoning the cell for the rest.
- The harness reads darwin's process table through `/usr/bin/pgrep`; `/bin/ps` is setuid there and a darwin nix build is refused permission to execute it.
- A picker run, and every run that needs a controlling terminal, is led by the runtime's own session leader (`safix __card-session --`) on every platform, in place of util-linux's `setsid --ctty`, which darwin does not ship; `checks.safix-picker` is no longer linux-only.
- The install tests give each run both platforms' runtime-directory sources, `XDG_RUNTIME_DIR` and a `getconf` that answers `DARWIN_USER_TEMP_DIR`, and a new test holds a user-mode install with neither to the `install_runtime_dir_unknown` refusal.
- The secretspec provider tests read the claim from `~/Library/Application Support/SecretSpec/providers.d` on darwin, where the runtime writes it.
- Where staging is on disk, the harness stages under `<tmp>/safix-<uid>` when that is a directory only this user can enter, so a gpg-agent socket inside a staged home stays under darwin's 104-byte limit.
- The harness roots fixtures at the resolved path of the directory it chooses, because darwin's `/tmp` is a link and a fixture rooted through it names its repository two ways.
- The install fixture gives its runtime directory the test process's group, because darwin gives a new file its directory's group.
- The keyboard-interrupt test holds the sops that creates the file open through a test stand-in and signals once it has started, rather than polling for a sops that lives for milliseconds.
- The harness finds a run's descendants with their names in one `pgrep` per generation, and prints a failure's terminal output without carriage returns, which nix's log otherwise erases.
- The macOS job takes a failed suite and every check built from it out of the build, builds the rest of the surface, and fails the job for the suite in a step after the build.

## Capabilities

### New Capabilities

None.

### Modified Capabilities

- `secret-generators`: the probe that decides whether generation may start asks the question a fragment asks.
- `behavioural-suite`: a failed envelope probe fails every test that asks with its output, and the macOS job builds a failing suite once.

## Impact

- `crates/safix-core/src/sandbox.rs`: `envelope_runs` replaces `bubblewrap_runs` and `sandbox_exec_runs`.
- `crates/safix-core/src/upload.rs`: numeric owner and group.
- `crates/safix/tests/harness/mod.rs`, `install.rs`, `secretspec_provider.rs`.
- `modules/flake/checks/single-runtime.nix`, `gate-guard.nix`, `cli.nix`, `integration.nix` (comments and the picker's gate) and `.github/workflows/check.yml`.
