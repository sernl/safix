# Design

## Context

The first macOS run of `checks.aarch64-darwin.safix-integration` (workflow run 49134702398, job `build (aarch64-darwin)`) compiled the suite, ran every target to completion, and failed 77 tests in 15 targets.
The job was then cancelled at its 90-minute limit, so the scope step, its summary and the derived checks were not observed.

## D1. The probe asks the question a fragment asks

The darwin probe applied `(version 1)(allow default)` to `/usr/bin/true`; the runner accepted that, and refused the fragment's own profile with `sandbox-exec: sandbox_apply: Operation not permitted`, exit 71, inside the first fragment.
The linux probe already ran bubblewrap over the validation fragment's arguments.
Both now go through one function that takes `Envelope::confine(None, false)` — the words a validation fragment gets — and spawns them through `nix shell` over `bash -c :`, which is a fragment's spawn with the script replaced by nothing.
The runner should now refuse with `sandbox_unavailable` before any fragment; that is not observed.

## D2. A failed probe is an answer, not a poisoned cell

The harness asserted inside a `LazyLock` initialiser, so the first test that asked printed the probe run's output and every later one printed `LazyLock instance has previously been poisoned`.
The cell now holds `Result<bool, String>`, and each asker panics with the same message, which carries the run's exit status and both streams.

## D3. darwin's process table through pgrep

`/bin/ps` is setuid on darwin, and executing it from inside the darwin nix build was refused with `Operation not permitted`, which failed seven tests across `abort_residue`, `process_delivery` and `write_path`.
`/usr/bin/pgrep` is an ordinary executable reading the same table through `sysctl`: `-P` lists children, one generation at a time, and `-l -U <uid>` lists names.
That pgrep can be executed inside the build is inferred from its not being setuid and is not observed.

## D4. One session leader for a controlling terminal

`setsid --ctty` does not exist on darwin, and every picker test and `access_log::every_reading_verb_records_without_the_value` failed for want of it.
The runtime already ships the leader the harness needs: `safix __card-session -- <absolute program>` makes a session, takes its standard input as the controlling terminal and executes the program in place.
The harness uses it on every platform for the picker and for `run_with_a_controlling_terminal`; util-linux's `setsid` stays only for the linux-only runs that lead a session with no terminal and for a developer's own terminal.
`checks.safix-picker` is no longer linux-only, and `checks.safix-gate-guard` no longer expects it to be.

## D5. Each platform's runtime-directory source

On darwin a user-mode install asks `getconf DARWIN_USER_TEMP_DIR`, and inside the build that answered nothing, so eleven install tests that set `XDG_RUNTIME_DIR` were refused `install_runtime_dir_unknown`.
The tests now give each run both sources naming one directory: the variable, and a `getconf` ahead of the system's on `PATH` that answers that question.
The runtime is unchanged; the refusal it gave is the one it documents, and a new test holds both platforms to it.

## D6. The archive's group

`safix upload` passed `--group=root`, and the archive built on the runner recorded group 350, the build user's.
The ids are now given as `--owner=0 --group=0`, which GNU tar takes as numbers on any machine.
This is a defect in safix on macOS: a remote extraction as root keeps the archive's owner and group.

## D7. Where the secretspec claim lives

The provider writes its claim under `~/Library/Application Support/SecretSpec/providers.d` on darwin, where secretspec reads it, and the two registration tests read it from `XDG_CONFIG_HOME`; they now read the platform's directory.

## D8. Socket paths under disk staging

The typed openpgp generator and `identity backup pgp` both failed on the first macOS run with gpg-agent unable to start.
The staged gpg home on the runner was about 96 bytes deep, so `S.gpg-agent.browser` inside it was 114, past darwin's 104-byte socket limit.
Where staging is on disk the harness now roots its fixtures at `<tmp>/safix-<uid>` when that is a directory this user owns at mode `0700`, and at the temporary directory otherwise.
On the second macOS run the typed openpgp test passed with that shorter root, which supports the socket-length reading for it; `identity backup pgp` was then refused for the link of D10 before gpg ran, so it is not yet observed.
A Mac's own `$TMPDIR` is about 49 bytes, which leaves a staged home's longest socket at about 98; that margin is computed, not observed.

## D9. A failing suite is built once

Nix does not remember a failed build, and every derived check has the suite as an input, so each one rebuilt it: 31 rebuilds of about two minutes before cancellation.
When the suite fails on the macOS job, the scope step derives every check whose derivation has the suite among its requisites and leaves them and the suite out of the build; a step after the build fails the job for that first failure.
The suite is not built a second time, because a second attempt that passed would leave a green job that had built none of the checks made from it.
On x86_64-linux this derivation found 264 of 355 checks, including `safix-json-schemas`, which reads the suite's output without running a test of it, and took about 8 minutes, most of it evaluation.

## D10. Fixtures rooted at a resolved path

darwin's `/tmp` is a link to `/private/tmp`, and git reports a repository by its resolved path, so fixtures rooted at `/tmp/...` named every repository two ways.
The second macOS run failed 42 tests on it: identity files refused for a link in their path, backup directories refused for one, `.sops.yaml` rules no resolved path matched, a hook run at the resolved root where the test expected the other, and paths that no longer read as relative to the repository.
Rooting fixtures at `/tmp/safix-link-drill`, a link to `/dev/shm`, reproduced 32 of those failures on linux, and resolving the root made those targets and the other ten's pass there.
The harness now resolves whichever root it chooses, `/dev/shm` included.
The runtime's refusals here are its guarantees and stay as they are; one message is worth noting: with `SAFIX_REPO_ROOT` naming a path through a link, `import --declare` reported the component it stopped at as empty (`passes through , which is not a plain name`).

## D11. The group a darwin directory gives

darwin gives a new file its directory's group rather than the creating process's, and `/private/tmp` is group `wheel`, so a user-mode store made under a fixture there was group 0 with nothing chowned.
The install fixture now gives its runtime directory this process's group before the install runs, so the test still tells a chown to the manifest's gid 0 from no chown at all.

## D12. The sops creation window is held open

`a_keyboard_interrupt_while_sops_creates_the_file_is_an_interruption` interrupts while sops creates a file.
Waiting to see a real sops among the run's children is a race: that sops lives for milliseconds, and a run whose sops was missed waits for a value nobody types until the harness gives up.
The second macOS run lost it; with one `pgrep -l -P` per generation the third run lost it in the check `safix-abort-residue` and won it in the whole-suite run of the same job.
The test now puts the shim's `hold` role in front of sops: the creating `sops encrypt` creates a marker file and waits, the test signals the run's group once the marker exists, and the signal ends the stand-in as it would end sops.
A run that never makes that call never creates the marker, and the test fails at the harness's deadline naming the window.

The other window conditions in `abort_residue` and `write_path` are states that last until the signal: a candidate written while the run waits on standard input, or a staged output beside a `sleep 30`.
Two are bounded rather than held: `a_signal_during_a_validation_is_not_reported_as_a_rejection` waits to see the validation's `sleep 3`, and the exit-status generator test watches a staged output its script keeps for 3 seconds.
Each misses only if the test is starved for 3 seconds; both run inside the generator envelope, which a stand-in on the run's `PATH` cannot reach, and both are skipped on a runner that cannot apply it.

## D13. What a failure prints from a pseudo-terminal

A run on a pseudo-terminal ends each line `\r\n`, and nix's build log keeps only what follows a line's last carriage return, so every line such a run printed reached the macOS log empty.
The harness's failure messages now print the output with carriage returns dropped; the assertions read it unchanged.
