# Rotation evidence

Each result names the tested source commit and GitHub Actions run, not the temporary commit that starts the runner.
A dash would hide a missing test, so cells without a pass say why.

| Case | NixOS | nix-darwin | Debian | Ubuntu | Fedora | Alpine | macOS without Nix |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Interrupt a PostgreSQL change, retry, wait, retire and test both logins | Stopped at restart, `b049f93f` / 53270652012 | Not shown: activation unverified | `b049f93f` / 53270652573 | `6d5126b0` / 53271287780 | `6d5126b0` / 53271287344 | `b049f93f` / 53270651388 | Running, `b049f93f` / 53270651598 |
| Refuse rollback and failed restart | Failed assertion, `b049f93f` / 53270652012 | Not shown: activation unverified | `b049f93f` / 53270652573 | `6d5126b0` / 53271287780 | `6d5126b0` / 53271287344 | `b049f93f` / 53270651388 | Running, `b049f93f` / 53270651598 |
| Run the account schedule with a failing notifier | Not reached, `b049f93f` / 53270652012 | Not shown: activation unverified | `b049f93f` / 53270652573 | `6d5126b0` / 53271287780 | `6d5126b0` / 53271287344 | `29a939b4` / 53267755486 | `5bff92f5` / 53265585250 |
| Reject absent, failed and interrupted startup before contacting the retirement hook | Not shown: managed boot uses a new receipt | No reboot on hosted Macs | `b049f93f` / 53270652573 | Isolated SSH receivers do not boot | Not exercised in the Fedora guest | `b049f93f` / 53270651388 | No reboot on hosted Macs |
| Reboot after confirmation and check the waiting period | Not reached, `b049f93f` / 53270652012 | No reboot on hosted Macs | `b049f93f` / 53270652573 | Isolated SSH receivers do not boot | Not exercised in the Fedora guest | Fault injection only, `b049f93f` / 53270651388 | No reboot on hosted Macs |

## What the runs establish

The Ubuntu run uses three SSH receivers and a real `pass` store.
It stops the controller during verification, service change, promotion, copying, deployment and retirement.
It also disconnects machines, blocks retirement at the service, rejects a push and checks that retrying does not mint or revoke twice.
The distribution guests run their own service managers without Nix.
The PostgreSQL service runs on the controller and tests each login over a connection that requires password authentication.
The tests advance the unsigned confirmation timestamp instead of changing a machine clock or sleeping through the waiting period.

The Debian run also replaces the index before installation and checks that an earlier successful report cannot authorize retirement.
A successful boot from an unchanged standalone index preserves the confirmation.
A managed boot must instead produce a new confirmation.
The hosted Mac can exercise launchd but cannot restart macOS.
The earlier Mac run exercised a failing notifier through `host setup` and a separate home-manager launch agent.
It did not exercise a nix-darwin switch.

## Model

At `6d5126b0`, run 53271287780 checked `Rollout.tla` and `Named.tla` with TLC.
The normal configurations passed.
Early retirement, stale answers, unobserved personal stores, matching only the digest, trusting a previous boot and minting again during delivery each violated safety.
The stalled rollout violated progress.
The model assumes no concurrent rollback or store edit between the last observation and revocation.
