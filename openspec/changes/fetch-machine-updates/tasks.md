# Tasks

## 1. Report installations

- [x] 1.1 Record the installed generation, ciphertext paths, service results and last attempt, and observe a machine over SSH.
- [x] 1.2 Publish the same evidence from module installations and test incomplete reports.
- [x] 1.3 Compare selected machines, skip current machines and restore an unhealthy deployment without advancing to the next machine.

## 2. Fetch signed updates

- [x] 2.1 Model competing updates, interruption, verification and trust, including rewind and fork counterexamples.
- [x] 2.2 Publish separate approved machine bundles without signing, decrypting or listing the fleet.
- [x] 2.3 Fetch one authenticated machine bundle over HTTPS with bounded transfers and an unprivileged account.
- [x] 2.4 Schedule retries and report freshness and failures through host status and notifications.

## 3. Verify platforms

- [ ] 3.1 Exercise fetch and deploy on Debian, Fedora, Alpine and macOS; test tampering, rewind, fork, wrong machine, interrupted upload, endless responses, disk exhaustion, wrong certificate, clock regression, interruption and races.
- [ ] 3.2 Document commands and failure handling, and run the affected checks.

## 4. Update system-managed installations

- [ ] 4.1 Verify an approved baseline and accept service values under the activated policy on NixOS, System Manager and nix-darwin.
- [ ] 4.2 Merge signed components independently across activation and reboot, preserve unrelated services and name withheld and early uses.
- [ ] 4.3 Refuse volatile or damaged state with recovery instructions and test the resulting behaviour in a virtual machine.
