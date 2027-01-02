# Tasks

## 1. Establish the boot path

- [x] 1.1 Compare `systemd-creds` with and without an emulated TPM, including host and empty keys, on NixOS, Debian 13, Ubuntu 24.04 and Ubuntu 26.04; record versions, boot results and the policy decision in the design.
- [ ] 1.2 Exercise the existing early installer against a LUKS root in each guest and verify that a wrong key does not open it.

## 2. Protect the identity on NixOS

- [x] 2.1 Seal in memory with an explicit TPM key, check the credential type at both boundaries and test rejection of empty and host keys, malformed credentials and absent hardware.
- [x] 2.2 Add NixOS options and recovery instructions; check incompatible choices at evaluation and verify the initrd opens the root before switching and retires its files.
- [x] 2.3 Boot the first image, a new kernel, a rotation and the previous generation; inspect a disk copy and exercise recovery after failed updates, missing or damaged credentials, a missing or cleared TPM, resealing and removal.

## 3. Protect standalone Linux installations

- [x] 3.1 Add sealed setup and resealing without changing existing plaintext consent; document and test refusal before writes without a usable TPM.
- [ ] 3.2 Install the boot hooks and preserve working images on Unix filesystems and FAT; verify failure recovery and retain the plaintext refusal on FAT.
- [ ] 3.3 Run the encrypted-root and disk-copy cases from NixOS on Debian and both Ubuntu releases, covering initramfs-tools and dracut, and document recovery at the passphrase prompt.
- [ ] 3.4 Install the keyscript on initramfs-tools, report broken references and reboot after removal both with and without a remaining reference.

## 4. Report boot readiness

- [x] 4.1 Show the builder, usable TPM and requested protection before setup and verify the preview against the resulting installation.
- [x] 4.2 Report protection and stale or missing images separately in host status; test a machine with two kernels and one stale image.
- [x] 4.3 Check each early entry against its intended identity, exercise both declaration formats and document actionable findings and release changes.
