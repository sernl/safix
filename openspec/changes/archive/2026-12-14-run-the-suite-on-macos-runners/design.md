# Design

## D1. The probe is asked through the binary

`harness::envelope_applies` seeds one script generator in a throwaway fixture and runs `safix generate`, once per test binary.
Success is yes, `sandbox_unavailable` is no, and anything else fails the test that asked.
So the answer is `Envelope::probe`'s on that machine: on linux bubblewrap run over the probe's argument vector, on darwin a profile applied by `/usr/bin/sandbox-exec`.
Calling `Envelope::probe` in the test process instead would need a second construction of the evaluator handle, and could agree with itself while the binary disagreed.

On linux the stub evaluator's `SAFIX_TEST_UNRESOLVABLE=bubblewrap` makes the probe answer no.
The stub honours it and the runtime does not, so it is a seam in the suite and not in the product.

## D2. The requirement is linux-only

`SAFIX_TEST_REQUIRE_SANDBOX` is set by `suiteEnv` in `modules/flake/checks/integration.nix` on linux.
Every linux builder this flake is checked on runs bubblewrap nested in the build sandbox, so a skip there is a defect.
On darwin the answer belongs to the machine: a Mac applies the profile and a rented runner refuses to, and an evaluation cannot tell them apart.
So darwin runs without the requirement; a Mac skips nothing because its probe says yes.

## D3. Records past libtest's capture, and a file for the count

libtest captures `eprintln!` of a passing test, so the whole-suite run would hide every skip.
The record is written to the standard error handle directly and appended to `SAFIX_TEST_SKIP_LOG`, which `checks.safix-integration` sets, counts, prints and installs as `share/safix/envelope-skips`.

## D4. Vacuous per-test checks are excluded by derivation

A check that runs one skipped test would pass having run nothing.
Each `runOneWith` check carries `passthru.suiteTest = { target; filter; }`, and the workflow excludes the checks whose `target::filter` is in the skip list.
A check that runs a whole target keeps running it, because its other tests still assert, and the summary names it.
The alternative, failing such a check, would turn the macOS job red for a property of the runner.

## D5. Linux assumptions met on the way

- `editor.rs` reads `/proc/$$/cmdline` where it exists and the shell's own argument vector elsewhere.
- `harness::descendants` and `harness::process_name` read `/bin/ps` off linux.
- `process_delivery.rs`: the canary scans read other processes' environments through `/proc`, and the interrupt tests lead a session through util-linux's `setsid`; both are linux-only, with a non-linux test that states the absence, and their two checks are linux-only.
- `typed_generators.rs` asked for `bwrap` on `PATH` before running a fragment, which skipped those tests on every Mac; it now asks the probe.
- The harness inserted `--allow-disk-staging` for every staging verb but `rotate`, so on a Mac each rotation test would meet the staging refusal; `rotate` without `--dry-run` now gets it.

## D6. A fragment reads its own descriptors through /dev/fd

The descriptor-isolation test listed `/proc/$$/fd`, and that compared nothing on either platform.
On darwin there is no `/proc`. On linux the envelope binds the host's `/proc` into a pid namespace of its own, so `$$` (2) named the host's pid 2, whose descriptors a fragment cannot read, and both probes read nothing and agreed.
The probe now lists `/dev/fd`, which the fragment's shell expands for itself, and the test fails when either probe lists no descriptor.
The profile denied `/dev/fd`, which nix's own `sandbox-defaults.sb` grants every darwin build (`file*` on the subpath).
`/dev/fd` lists the calling process's descriptors alone, and opening `/dev/fd/N` duplicates N, refusing a mode wider than N's own (fd(4); xnu's `dupfdopen`), so a read-only allowance exposes nothing the fragment does not hold.
The profile takes that read-only allowance, narrower than nix's.
