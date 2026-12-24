## ADDED Requirements

### Requirement: An RSA host key is uploaded to its own paths

When a machine's declared recipient is an `ssh-rsa` line, `safix upload` SHALL accept an RSA private key whose public half is that line, write it to `etc/ssh/ssh_host_rsa_key` with mode 0600 and its public half beside it, and write no ed25519 key; it SHALL refuse an RSA key whose public half is another, before anything is written.

#### Scenario: A pre-seed tree holds the RSA key

- **WHEN** `safix upload deck --directory <dir> --identity <rsa key>` runs for a machine declared with that key's `ssh-rsa` line
- **THEN** `<dir>/etc/ssh/ssh_host_rsa_key` holds the key's bytes with mode 0600, its `.pub` starts with the declared line, and no `ssh_host_ed25519_key` is written

#### Scenario: Another RSA key is refused

- **WHEN** the same command names a different RSA key
- **THEN** it is refused and the directory is not created
