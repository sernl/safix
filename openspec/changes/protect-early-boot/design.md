# Design

## Context

Values for the initial RAM disk need an age identity there.
Today that identity is unencrypted in the boot image, which usually lies on an unencrypted partition.
Nobody has yet unlocked a real encrypted disk with such a value in a test.
On Debian and Ubuntu, `/boot` on FAT is refused and only Debian is rebooted with an early value.
Alpine is outside this change.

## Decisions

### Seal the identity to the machine

On a machine with a TPM 2.0, store the boot identity sealed by it, so a copied disk or boot image does not reveal it.
Use the system's own tools, `systemd-creds` first, in the systemd initrd on NixOS, in dracut and in initramfs-tools; safix implements no sealing itself.
Seal at setup on the machine; the plain identity never touches a disk.
Keep the unencrypted form available behind the existing acceptance, and never fall back to it silently.

Decide from tests which measurements to bind to.
Binding to none still protects a stolen disk and survives updates.
Binding to firmware or boot loader state protects more and fails after an update, so it needs a documented recovery.
State plainly that a stolen whole machine can start and unseal by itself unless a PIN is added, and support a PIN if the tools allow it at that stage.

If unsealing fails, boot continues to the ordinary passphrase prompt, and the console says why.
Resealing after a replaced TPM or mainboard is one documented command.

### Prove the purpose, not only the file

Unlock a LUKS root disk with an early value in virtual machines with an emulated TPM, on NixOS, Debian and both Ubuntu releases already tested.
Cover the first boot, a kernel update, a rotated value, a rolled-back system, a cleared TPM, a missing identity and removal.
Keep a previously booting image through every change, and show that it boots.

Support the boot layouts these systems install by default, including an EFI system partition mounted at `/boot` where the image holds no secret, as with a sealed identity.
Keep refusing it for an unencrypted identity.

### Make it usable

`host setup` reports the boot builder, whether a TPM is usable, and what protection results, before changing anything.
`host status` states the protection and whether every installed kernel has a current image.
`check` reports an early entry whose machine has no suitable identity.
Give NixOS the same choices as options, with assertions that name the fix.

## Limits

This does not verify the boot chain; it says what Secure Boot adds and leaves enabling it to the person.
