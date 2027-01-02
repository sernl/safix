# Proposal

## Why

A copy of an unencrypted boot partition can contain both the encrypted disk key and the age identity that opens it.
An installer that supplies a key before the root filesystem mounts needs to keep that identity off the disk and preserve a way to boot if the hardware changes.

## What changes

- Offer TPM 2.0 protection for a separate initrd identity without making plaintext embedding a fallback.
- Keep the previous working boot image and the ordinary LUKS passphrase prompt available when provisioning or unsealing fails.
- Report the builder and protection before setup, the state of installed images afterwards and missing identity coverage during project checks.
- Exercise encrypted root filesystems in NixOS, Debian 13, Ubuntu 24.04 and Ubuntu 26.04 guests.

## Capabilities

### Modified capabilities

- `host-support`: machine setup, image refresh, rollback, removal and reporting on standalone Linux.
- `secret-installation`: protected early installation, recovery and lifetime of the identity on NixOS and standalone Linux.

## Impact

The host commands, installer options, initrd hooks, machine checks and boot guides change together.
Existing machines that explicitly accept an unencrypted identity keep that choice.
The change does not enable Secure Boot or change the protection of values deliberately given to the boot loader.
