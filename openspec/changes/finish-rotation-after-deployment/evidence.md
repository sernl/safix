# Rotation evidence

Each result names the tested source commit and GitHub Actions run, not the temporary commit that starts the runner.

| Case | NixOS | nix-darwin | Debian | Ubuntu | Fedora | Alpine | macOS without Nix |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Interrupt a PostgreSQL change, retry, wait, retire and test both logins | `3694720a` / 53276080137 | `3694720a` / 53276080220 | `b049f93f` / 53270652573 | `3694720a` / 53276079069 | `6d5126b0` / 53271287344 | `b049f93f` / 53270651388 | `3694720a` / 53279194526 |
| Refuse rollback and failed restart | `3694720a` / 53276080137 | `3694720a` / 53276080220 | `b049f93f` / 53270652573 | `3694720a` / 53276079069 | `6d5126b0` / 53271287344 | `b049f93f` / 53270651388 | `3694720a` / 53279194526 |
| Run the account schedule with a failing notifier | `3694720a` / 53276080137 | `3694720a` / 53276080220 | `b049f93f` / 53270652573 | `3694720a` / 53276079069 | `6d5126b0` / 53271287344 | `6d5126b0` / 53271288045 | `5bff92f5` / 53265585250 |
| Reject absent, failed and interrupted startup before contacting the retirement hook | All four NixOS runs below | Owner's Mac before 1.0 | `51e3410c` / 53283415720 | `92deb2a8` / 53280971066 | `51e3410c` / 53283416472 | `92deb2a8` / 53280970897 | Simulated boot change and real startup faults, `3694720a` / 53279194526; owner's Mac before 1.0 |
| Reboot after confirmation and check the waiting period | All four NixOS runs below | Owner's Mac before 1.0 | `51e3410c` / 53283415720 | `92deb2a8` / 53280971066 | `51e3410c` / 53283416472 | `92deb2a8` / 53280970897 | Owner's Mac before 1.0 |

All four NixOS runs used `dbdcf0b0` and tested both startup faults and an ordinary reboot.

| Installer | Without `safix.updates` | With signed `safix.updates` |
| --- | --- | --- |
| Systemd unit | 53282523608 | 53283058434 |
| Activation script | 53282523675 | 53283058358 |

## What the runs establish

The Ubuntu rollout run 53276079069 uses three Alpine SSH receivers and a real `pass` store.
It kills `safix rotate --due --yes --deploy --push` at verification, service change, promotion, copying, deployment and retirement, then retries the same command.
It also disconnects machines, blocks retirement at the service, rejects a push and checks that retrying does not mint or revoke twice.
The distribution guests run their own service managers without Nix.
The PostgreSQL service runs on the controller and tests each login over a connection that requires password authentication.
The standalone boot trials use full guests, including Ubuntu 24.04.
Unsigned tests advance the confirmation age instead of sleeping through the waiting period.
For signed tests only the controller process sees a later wall clock, leaving the signed confirmation and machine clocks unchanged.

The Debian and Fedora runs also replace the index with an identical copy before both a skipped and a successful installation.
Neither replacement can preserve an earlier confirmation.
Before the fix, run 53282179960 lost the confirmation on a clean Fedora boot: Btrfs changed the device number from 52 to 53 without changing the inode or change time.
A successful Linux boot from an unchanged standalone index preserves the confirmation.
A managed boot must instead produce a new confirmation.
Each NixOS trial boots without running the installer, without its identity, with an unusable `sops`, with a blocked mount point and with the installer killed during decryption.
It checks for no installation in `host status`, an unknown machine in `deploy --status` and refusal in `rotate --deploy` even past the deadline.
After each repair the installer must confirm a new start of the waiting period.

The hosted Mac can exercise launchd but cannot restart macOS.
The standalone Mac run tags the last report with a different boot session, removes the identity, removes the receiver's `sops`, blocks the mount point and kills the installer during decryption.
Each fault must leave both credentials usable and the retirement endpoint untouched until repair and a new confirmation.
On macOS, run 53265585250 exercised a failing notifier through `host setup` and a separate home-manager launch agent.
Run 53276080220 switched between nix-darwin generations and started the system LaunchAgent as the checkout owner.
The managed Linux and Mac runs both checked that the working generator committed, the broken one stayed due and the working one appeared in the warning window.

At `3694720a`, run 53276078983 passed clippy, treefmt, compatibility, both consumption checks, declaration file agreement, Secret Service CLI and integration tests.
The Secret Service test blocked publication, then checked that retrying published to a real keyring without rotating again.

## Before 1.0: reboot a disposable Mac

Run both trials below on standalone macOS and again on nix-darwin, never on a production machine.
Use a separate controller, one SSH target `web` and a test service that accepts both logins, counts retirement requests and checks each login without printing it.
Disable scheduled rotations for the trial.
Use a due `alice/token` with automatic retirement and a wait long enough to reboot.
Start each trial with a fresh rotation: `safix rotate --due --yes --deploy --json`.
Rebuild nix-darwin if requested and repeat until safix reports a retirement deadline.
Check both logins and note the deadline, request count, `sysctl -n kern.bootsessionuuid` and the target entry's digest and `evidence` in `sudo safix host status --json` on the Mac.

1. **Clean boot.** Restart the Mac without switching configurations or deploying.
   Require a different boot UUID, a fresh `installation.generation`, the same ciphertext digest, successful service actions and a working client.
   Both Macs must have a new `since`: launchd cannot prove continuity across a reboot.
   The first retry must refuse and the next must set a fresh deadline.
   Run the same command after the applicable deadline and require one retirement request, only the new login working and no open rotation.
2. **Installer absent.** Before reboot, run `sudo launchctl disable system/org.safix.install` on standalone or `sudo launchctl disable system/org.nixos.safix-install-secrets` on nix-darwin.
   After the boot UUID changes, require `installation: null` and `lastAttempt: null`.
   After the original deadline, retry on the controller: require refusal naming `web`, no retirement request and both logins working.
   Restore the job with `sudo launchctl enable` and the same service target, then reboot and check the client.
   Require fresh evidence and a new full wait before retiring as in the first trial.

Stop at the first mismatch, restore any disabled job and keep both logins available.
Do not force retirement or edit receipts to continue.
Record the revision, macOS version, installation mode, boot changes, deadlines, outcomes and retirement counts, never credentials.

## Model

At `3694720a`, run 53276079069 checked `Rollout.tla` and `Named.tla` with TLC.
The normal configurations passed with 468 and 32 distinct states respectively.
Early retirement, stale answers, unobserved personal stores, matching only the digest, trusting a previous boot and minting again during delivery each violated safety.
The stalled rollout violated progress.
The model assumes no concurrent rollback or store edit between the last observation and revocation.
