# Machine update evidence

Each row names the source commit on `work` and the GitHub Actions run that exercised it.
The runs are not a single build of the branch tip.

| Target | Commit | Run | Observation |
| --- | --- | --- | --- |
| NixOS, systemd installer | `38658050` | 53275805975 | Booted a VM, switched policy, rebooted, changed another document while one was absent and returned offline. |
| NixOS, activation script | `4278fef0` | 53272621671 | Ran the generated installer against the updated selection and compared the installed value. |
| System Manager | `4278fef0` | 53272621671 | Ran the generated service command against that selection and compared the installed value. |
| Debian | `f6e004ab` | 53274162779 | Timer, concurrent SSH deployment, full and read-only state, hard reset during publication and refusal to reapply a rejected deployment. |
| Fedora | `7b0e174c` | 53272960760 | Timer, concurrent SSH deployment and hostile responses. |
| Alpine | `7b0e174c` | 53272961405 | OpenRC scheduling, concurrent SSH deployment and hostile responses. |
| macOS | `76492d90` | 53275122506 | Standalone launchd fetch, concurrent SSH deployment and fleet comparison. |
| Linux fleet | `7b0e174c` | 53273082578 | Failed restart on reinstall, protected rollback, unsigned 0.10.1 receiver, notification transitions and a slow transfer of 301 entries. |
| Fetch and managed models | `7b0e174c` | 53273082545 | TLC checked both models and found the expected invariant violation for each of the eight faulty variants. |
| nix-darwin | `80b3693b` | 53276055531 | Ran the generated installer on macOS, accepted a signed update, rejected the old bundle and reactivated without losing the update. |

The disposable Linux and macOS module checks invoke generated installers, not a complete system switch.
They evaluate the scheduler configuration but do not wait for a scheduled managed update.
The four standalone timer tests advance the local deadline, then wait for the actual scheduler.
They reject an untrusted certificate, a rewind, a signer fork, a document fork, another machine's bundle, missing files, a changed manifest, a mixed upload, redirection, denial, oversized data and a stalled response.
The Linux fixture moves the stored attempt and success times into the future rather than changing the runner clock.

The NixOS VM checks full and read-only state with and without the channel, rejects volatile and damaged state and compares installed files with the signed inputs.
Run 53275493817 at `1a88e08d` failed when switching to a different closure on read-only storage.
Run 53275805975 checked the fix on both full and read-only storage: the installer used the rotated document and a new closure document, warned, withheld evidence and refused delivery until writable activation.
