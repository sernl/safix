# Tasks

## 1. The identity source

- [x] 1.1 Run the command without a shell, pipe its key to `ssh-to-age` on standard input, and refuse a failed, empty or unconvertible key.
  Verify `cargo test -j 2 -p safix-core --locked --lib install -- ssh_key_command` and `cargo test -j 2 -p safix --locked --test install -- ssh_key_printed`, which decrypts with real `ssh-keygen`, `ssh-to-age` and `sops`, and holds that the key text is not in the output.
- [x] 1.2 Refuse a relative program in the manifest and at evaluation, and check at activation that the program is executable.
- [x] 1.3 Document the option, the refusal and the exposure.
- [x] 1.4 Verify `openspec validate read-the-host-key-from-a-command --strict`.
