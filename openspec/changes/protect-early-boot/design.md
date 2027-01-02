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

#### Credential experiments

The probe encrypted a public message with `systemd-creds encrypt --name=probe --with-key=tpm2 --tpm2-pcrs=` and compared the plaintext in the initrd after a reboot.
Each test also encrypted with `auto`, `auto-initrd`, `host` and `null`, first without a TPM and then with a software TPM 2.0 attached to QEMU.
The command `systemd-creds decrypt --with-key=tpm2` accepted host and null credentials.
That switch selects the key for encryption, not the types accepted for decryption.
Without a TPM, explicit TPM encryption failed, `auto` used the host key and `auto-initrd` used the null key.

- NixOS, systemd 262 (run 53256675102): the systemd initrd decrypted the credential before `cryptsetup-pre.target` with the TPM driver and systemd in the image.
  With the TPM present, `auto` used a combined host and TPM key, which requires the host secret on the root filesystem.
  Explicit TPM encryption produced the systemd credential type `CRED_AES256_GCM_BY_TPM2_HMAC_PINNED_SRK`.
- Debian 13, systemd 257.13 (run 53257247718): both initramfs-tools `init-premount` and dracut `pre-udev` decrypted the message with `systemd-creds`, its linked libraries and the dynamically loaded OpenSSL and TSS libraries in the image.
  The dracut image lacked `grep`, so the successful probe compared the public message with a shell built-in.
  Both automatic modes still chose non-TPM keys with `/dev/tpmrm0` present.
  Explicit TPM encryption produced `CRED_AES256_GCM_BY_TPM2_HMAC`.
- Ubuntu 24.04, systemd 255.4 (run 53258777622) and Ubuntu 26.04, systemd 259.9 (run 53259180470): both builders decrypted the message after a reboot on each release.
  Both automatic modes chose the same types as on Debian and explicit TPM encryption produced the same TPM-only type.
  Version 255 rejected `--with-key=null` for encryption, but `auto-initrd` produced the null-key type.

Before persisting or decrypting a credential, check the systemd format identifier on the same bytes that go to the tool.
Accept only the two TPM-only types observed above, not a host key, a combined key, a null key or an unknown type.
At enrollment, also verify that decrypting the result recovers the same age identity.
The system tools perform all sealing, authentication and unsealing.

#### Identity association

`installer.initrd_identity` in a declaration file and `installer.initrdIdentity` in a flake name an existing subject.
The subject supplies an expected public recipient, not another grant.
Require a separate age recipient per protected machine so that compromising one boot identity does not open another machine's entries.
Keep projects without an association working under the existing explicit plaintext consent.
Compare the recipient at setup and when reporting on an installed machine.
For NixOS, compare it with the identity selected by `safix.initrd.identity` rather than declaring a second key.

#### Enrolment

Run `safix host seal-initrd PATH --generate` on the machine to generate a new age identity in memory, seal it and print only its recipient on standard output.
Without `--generate`, the command reads an existing identity from non-terminal standard input.
Never replace an existing file until the new credential has been opened and its recipient compared with the input.
An identity change requires rewrapping existing entries.
After replacing the TPM, generate a new identity, change the recipient, run `safix fix` and deploy again.

`host setup --sealed-initrd-identity PATH` and NixOS `safix.initrd.identity.sealedFrom` take the resulting file, not an unsealed identity.
Refuse simultaneous plaintext embedding or acceptance.
Keep that path outside the Nix store.
Check that the credential opens at setup, status and NixOS activation, not just on first boot.

#### Recovery

Select `--with-key=tpm2 --tpm2-pcrs=` explicitly.
All four systems opened this credential before mounting root.
No platform measurements are required, so a kernel or firmware update need not reproduce the old measurements.
This protects a copied disk, not a stolen machine: any boot environment on that machine can ask its TPM to unseal.
Secure Boot can limit what starts but does not bind this credential to the booted software.
None of the tested `systemd-creds` commands exposed a PIN option.

If unsealing fails, boot continues to the ordinary passphrase prompt, and the console says why.
An administrator who kept a separate recovery copy can reseal it with the same command without `--generate`.

### Prove the purpose, not only the file

Unlock a LUKS root disk with an early value in virtual machines with an emulated TPM, on NixOS, Debian and both Ubuntu releases already tested.
Cover the first boot, a kernel update, a rotated value, a rolled-back system, a cleared TPM, a missing identity and removal.
Keep a previously booting image through every change, and show that it boots.

Support the boot layouts these systems install by default, including an EFI system partition mounted at `/boot` where the image holds no secret, as with a sealed identity.
Keep refusing it for an unencrypted identity.

On initramfs-tools, setup installs the keyscript, but the administrator owns the disk mapping in `/etc/crypttab`.
Do not guess which of several entries belongs to which disk.
Removal must retain the script as long as a mapping references it, so that the boot can ask for a passphrase.
Systemd cryptsetup in dracut and NixOS reads the key file directly.

### Make it usable

`host setup` reports the boot builder, whether a TPM is usable, and what protection results, before changing anything.
`host status` states the protection and whether every installed kernel has a current image.
`check` reports an early entry whose machine has no suitable identity.
Give NixOS the same choices as options, with assertions that name the fix.

## Limits

This does not verify the boot chain; it says what Secure Boot adds and leaves enabling it to the person.
