# Rotation evidence

Each result names the tested source commit and GitHub Actions run, not the temporary commit that starts the runner.

| Case | NixOS | nix-darwin | Debian | Ubuntu | Fedora | Alpine | macOS without Nix |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Interrupt a PostgreSQL change, retry, wait, retire and test both logins | `3694720a` / 53276080137 | `3694720a` / 53276080220 | `b049f93f` / 53270652573 | `3694720a` / 53276079069 | `6d5126b0` / 53271287344 | `b049f93f` / 53270651388 | `3694720a` / 53279194526 |
| Refuse rollback and failed restart | `3694720a` / 53276080137 | `3694720a` / 53276080220 | `b049f93f` / 53270652573 | `3694720a` / 53276079069 | `6d5126b0` / 53271287344 | `b049f93f` / 53270651388 | `3694720a` / 53279194526 |
| Run the account schedule with a failing notifier | `3694720a` / 53276080137 | `3694720a` / 53276080220 | `b049f93f` / 53270652573 | `3694720a` / 53276079069 | `6d5126b0` / 53271287344 | `6d5126b0` / 53271288045 | `5bff92f5` / 53265585250 |
| Reject absent, failed and interrupted startup before contacting the retirement hook | Not shown: managed boot uses a new receipt | No reboot on hosted Macs | `b049f93f` / 53270652573 | Isolated SSH receivers do not boot | Not exercised in the Fedora guest | `b049f93f` / 53270651388 | Simulated boot change and real startup faults, `3694720a` / 53279194526 |
| Reboot after confirmation and check the waiting period | `3694720a` / 53276080137 | No reboot on hosted Macs | `b049f93f` / 53270652573 | Isolated SSH receivers do not boot | Not exercised in the Fedora guest | Fault injection only, `b049f93f` / 53270651388 | No reboot on hosted Macs |

## What the runs establish

The Ubuntu run uses three Alpine SSH receivers and a real `pass` store.
It kills `safix rotate --due --yes --deploy --push` at verification, service change, promotion, copying, deployment and retirement, then retries the same command.
It also disconnects machines, blocks retirement at the service, rejects a push and checks that retrying does not mint or revoke twice.
The distribution guests run their own service managers without Nix.
The PostgreSQL service runs on the controller and tests each login over a connection that requires password authentication.
The tests advance the unsigned confirmation timestamp instead of changing a machine clock or sleeping through the waiting period.

The Debian run also replaces the index before installation and checks that an earlier successful report cannot authorize retirement.
A successful boot from an unchanged standalone index preserves the confirmation.
A managed boot must instead produce a new confirmation.
The hosted Mac can exercise launchd but cannot restart macOS.
The standalone Mac run tags the last report with a different boot session, removes the identity, removes the receiver's `sops`, blocks the mount point and kills the installer during decryption.
Each fault must leave both credentials usable and the retirement endpoint untouched until repair and a new confirmation.
On macOS, run 53265585250 exercised a failing notifier through `host setup` and a separate home-manager launch agent.
Run 53276080220 switched between nix-darwin generations and started the system LaunchAgent as the checkout owner.
The managed Linux and Mac runs both checked that the working generator committed, the broken one stayed due and the working one appeared in the warning window.

At `3694720a`, run 53276078983 passed clippy, treefmt, compatibility, both consumption checks, declaration file agreement, Secret Service CLI and integration tests.
The Secret Service test blocked publication, then checked that retrying published to a real keyring without rotating again.

## Model

At `3694720a`, run 53276079069 checked `Rollout.tla` and `Named.tla` with TLC.
The normal configurations passed with 468 and 32 distinct states respectively.
Early retirement, stale answers, unobserved personal stores, matching only the digest, trusting a previous boot and minting again during delivery each violated safety.
The stalled rollout violated progress.
The model assumes no concurrent rollback or store edit between the last observation and revocation.
