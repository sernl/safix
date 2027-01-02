# Adding one secret

The commit is the source tested by the GitHub Actions run, not the temporary commit that starts it.

| Environment | Commit | Run | Result |
| --- | --- | --- | --- |
| Debian stable and Ubuntu 24.04 | `51d9b738` | 53283136754 | Passed with the release `.deb` and no Nix. |
| Fedora | `51d9b738` | 53283136754 | Passed with the release `.rpm` and no Nix. |
| Alpine | `51d9b738` | 53283136754 | Passed with the standalone binary and no Nix. |
| macOS without Nix on `PATH` | `51d9b738` | 53283136190 | Passed with the standalone binary, Homebrew age and sops. |
| NixOS | `51d9b738` | 53283136502 | The standalone binary edited and resolved split Nix modules in a booted VM. |
| macOS with Nix | `51d9b738` | 53283136190 | The native Nix walkthrough, Darwin module check and 16 addition tests passed. |
| Linux with Nix | `51d9b738` | 53283349377 | All 17 generators produced readable entries with an issuer date in a native Nix project. |

## Values, declarations and refusals

On each system without Nix, `.github/host-ci/add.sh` starts from an empty repository, declares two people and a weekly policy, pipes in a value and generates a second one.
The second reader opens the generated value before and after rotation.
The script also checks a public companion, declaration without a value, a duplicate and missing tools.

The TOML suite runs every generator, including the two that use earlier outputs.
It checks a named profile with a machine, another reader, a description, generator settings, rotation and expiry together.
Native Nix has no profile table.
The Nix run checked each generated entry and public companion for nonempty output and a clean checkout.
The signed and separate vault cases exercise the publication paths, not every generator in each combination.

The TOML tests preserve comments, line endings, inline tables and dotted keys.
The Nix walkthrough compares the holder's module minus the inserted lines with its previous bytes and checks that the other modules did not change.
It covers dotted assignments, nested sets, `lib.mkMerge`, `let` and `with`.
A compact module or a misleading comment, string or unrelated set must yield the file name and literal assignments instead of an edit.

The terminal tests decline the guided proposal, close the terminal before confirmation, disconnect its master and send a hangup during input.
A rejected Git hook must preserve the original file mode, index and revision.
An edit made by another writer during encryption must survive without an addition.
On macOS the SSH key test first refuses disk staging, then checks cleanup after interruption and success with explicit consent.

## Interrupted publication

Run 53283046079 at `51d9b738` killed the process at 36 points in `.github/host-ci/add-interrupt.sh`.

| Project | Installations | Index updates | Commits |
| --- | ---: | ---: | ---: |
| TOML | 6 | 1 | 1 |
| Native Nix | 6 | 1 | 1 |
| Signed | 8 | 1 | 1 |
| Separate vault | 6 | 2 | 2 |

A read of the previous value left the checkout alone.
Recovery restored the previous tree or completed exactly one addition and left both the index and working tree clean.
The vault revision matched the outer Git link.
The signed case rejected damaged, non-private and foreign recovery records.
A tracked file named like the journal could not suppress rollback detection.
After an intervening pull and recovery, a rollback to the earlier signed state was refused.
The same run interrupted signed removal and service rotation after staging and read the restored state after recovery.

## Negative controls

- Run 53264287865 left a file in the checkout or changed the requested generator length and broke the corresponding addition tests.
- Run 53264585532 broke the TOML layout test, and 53266783799 failed the native Nix walkthrough.
- Run 53276470488 failed on concurrent edits, ignored output and rollback permissions before the fixes.
- Run 53283686510 substituted a future date for a past one and valid dates for invalid ones.
  Both tests failed with the substitutions and passed without them.
- Run 53277254694 exposed a signing refusal after interrupted removal.
  Run 53277869568 reproduced the service rotation refusal with the verified 0.10.1 binary after reading either the rotating entry or another entry in its file.
  The one-time read and a new signature restored access as described in the upgrade guide.
- Run 53282264753 failed to report an unsigned change to the exposure list in a signed project.
  The signed removal tests now check the latest change, claimed author, last acceptance, counts and an unexplained deletion.
