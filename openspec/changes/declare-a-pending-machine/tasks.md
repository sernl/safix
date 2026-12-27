# Tasks

## 1. Declaration and projection

- [x] 1.1 Add `pending` to a machine, accept grants to it, encrypt to the rest of the audience, and refuse it beside a recipient.
- [x] 1.2 Build a pending machine's manifest without its documents, and refuse its `users`, `initrd` and `bootloader` entries.
  Verify `nix build .#checks.x86_64-linux.safix-pending-machine`.

## 2. Command

- [x] 2.1 Refuse the installation with `safix::machine_pending`, printing the host's recipients.
  Verify `cargo test -p safix --locked --test install pending`.
- [x] 2.2 Report the machine in `check`, its JSON document and the published schema, and disclose it in every write.
  Verify `cargo test -p safix --locked --test pending_machine`.
- [x] 2.3 Name `pending` in the upload refusal.
  Verify `cargo test -p safix --locked --test upload pending`.

## 3. A booted host

- [x] 3.1 Boot a pending host, enrol it, and mark it pending again, as a unit and as a script.
  Verify `nix build .#checks.x86_64-linux.safix-pending-machine-vm`.

## 4. Documentation

- [x] 4.1 Write one path for a new host in `docs/guides/unattended-hosts.md`, quoting `examples/new-host/`, and the reference rows.
  Verify `nix build .#checks.x86_64-linux.safix-guide-unattended-hosts-snippets`.
- [x] 4.2 Verify `openspec validate declare-a-pending-machine --strict`.
