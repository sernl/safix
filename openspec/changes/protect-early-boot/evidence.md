# Early boot evidence

Each cell gives the GitHub Actions run number and the source commit under test, before the CI wrapper.
A dash means no passing evidence recorded.
A completed subtest counts only up to the first failed assertion.

| Case | NixOS | Debian 13 initramfs-tools | Debian 13 dracut | Ubuntu 24.04 | Ubuntu 26.04 | Fedora |
| --- | --- | --- | --- | --- | --- | --- |
| TPM-only credential decrypted in the initrd | 53256675102 / `b3109971` | 53257247718 / `fc7e341a` | 53257247718 / `fc7e341a` | 53258777622 / `d014ddd6` | 53259180470 / `d014ddd6` | 53282524828 / `39bb8100` |
| Unencrypted baseline opens LUKS; wrong key fails | 53269639359 / `64a0c026` | 53269463300 / `e126468b` | — | 53274113897 / `ea49eebd` | 53276703247 / `9f21ad5f` | — |
| Sealed first boot opens the encrypted root | 53280770963 / `0f819e7e` | 53280771541 / `0f819e7e` | 53270092432 / `0a84da68` | 53275116373 / `a9495d95` | 53277375043 / `ae9e6177` | 53282524828 / `39bb8100` |
| Boot files retired before switching roots | 53280770963 / `0f819e7e` | 53280771541 / `0f819e7e` | 53270092432 / `0a84da68` | 53275116373 / `a9495d95` | 53277375043 / `ae9e6177` | 53282524828 / `39bb8100` |
| New kernel boots with the first slot | 53280770963 / `0f819e7e` | 53280771541 / `0f819e7e` | 53270092432 / `0a84da68` | 53275116373 / `a9495d95` | 53277375043 / `ae9e6177` | 53282524828 / `39bb8100` |
| Rotation boots with the second slot | 53280770963 / `0f819e7e` | 53280771541 / `0f819e7e` | 53270092432 / `0a84da68` | 53275116373 / `a9495d95` | 53277375043 / `ae9e6177` | 53282524828 / `39bb8100` |
| Rollback boots the previous kernel and slot | 53280770963 / `0f819e7e` | 53280771541 / `0f819e7e` | 53270092432 / `0a84da68` | 53275116373 / `a9495d95` | 53277375043 / `ae9e6177` | 53282524828 / `39bb8100` |
| Missing credential leaves a bootable image | 53280770963 / `0f819e7e` | 53280771541 / `0f819e7e` | 53270092432 / `0a84da68` | 53275116373 / `a9495d95` | 53277375043 / `ae9e6177` | 53282524828 / `39bb8100` |
| Damaged credential leaves a bootable image | 53280770963 / `0f819e7e` | 53280771541 / `0f819e7e` | 53270092432 / `0a84da68` | 53275116373 / `a9495d95` | 53277375043 / `ae9e6177` | 53282524828 / `39bb8100` |
| Raw boot scan finds marker but neither identity nor key | 53280770963 / `0f819e7e` | 53280771541 / `0f819e7e` | 53270092432 / `0a84da68` | 53275116373 / `a9495d95` | 53277375043 / `ae9e6177` | 53282524828 / `39bb8100` |
| Unpacked boot image contains no key | 53280770963 / `0f819e7e` | 53280771541 / `0f819e7e` | 53270092432 / `0a84da68` | 53275116373 / `a9495d95` | 53277375043 / `ae9e6177` | 53282524828 / `39bb8100` |
| Snapshot without TPM asks for passphrase | 53280770963 / `0f819e7e` | 53280771541 / `0f819e7e` | 53270092432 / `0a84da68` | 53275116373 / `a9495d95` | 53277375043 / `ae9e6177` | 53282524828 / `39bb8100` |
| Snapshot with fresh TPM asks for passphrase | 53280770963 / `0f819e7e` | 53280771541 / `0f819e7e` | 53270092432 / `0a84da68` | 53275116373 / `a9495d95` | 53277375043 / `ae9e6177` | 53282524828 / `39bb8100` |
| Original TPM still boots after both snapshots | 53280770963 / `0f819e7e` | 53280771541 / `0f819e7e` | 53270092432 / `0a84da68` | 53275116373 / `a9495d95` | 53277375043 / `ae9e6177` | 53282524828 / `39bb8100` |
| TPM clear invalidates credential; re-enrolment boots | 53280770963 / `0f819e7e` | 53280771541 / `0f819e7e` | 53270092432 / `0a84da68` | 53275116373 / `a9495d95` | 53277375043 / `ae9e6177` | 53282524828 / `39bb8100` |
| Removal returns to passphrase prompt | 53280770963 / `0f819e7e` | 53280771541 / `0f819e7e` | 53270092432 / `0a84da68` | 53276492246 / `44fb0e67` | 53277375043 / `ae9e6177` | 53282524828 / `39bb8100` |
| Null credential refused | 53280770963 / `0f819e7e` | 53280771541 / `0f819e7e` | 53270092432 / `0a84da68` | 53270712573 / `c63e6d60` | 53277375043 / `ae9e6177` | 53282524828 / `39bb8100` |
| Setup reports builder and usable TPM | Not applicable: NixOS configures the systemd initrd in the module, not `host setup`. | 53280771541 / `0f819e7e` | 53270092432 / `0a84da68` | 53270712573 / `c63e6d60` | 53277375043 / `ae9e6177` | 53282524828 / `39bb8100` |
| Mismatched recipient refused before setup writes | Not applicable to setup: the module checks the declared recipient before installing the boot generation. | 53280771541 / `0f819e7e` | 53270092432 / `0a84da68` | 53270712573 / `c63e6d60` | 53277375043 / `ae9e6177` | 53282524828 / `39bb8100` |
| Status detects missing and stale kernel images | Not applicable: NixOS keeps generation-specific images instead of rebuilding a kernel list. Managed updates signal `pendingRebuild` instead. | 53280771541 / `0f819e7e` | 53270092432 / `0a84da68` | 53270712573 / `c63e6d60` | 53277375043 / `ae9e6177` | 53282524828 / `39bb8100` |
| Managed keyscript and broken line report | Not applicable: systemd cryptsetup reads the file directly. | 53280771541 / `0f819e7e` | — | 53270712573 / `c63e6d60` | 53277375043 / `ae9e6177` | — |
| Referenced script retained after removal | Not applicable: there is no keyscript to retain. | 53280771541 / `0f819e7e` | — | — | 53277375043 / `ae9e6177` | — |
| Unreferenced script removed before reboot | Not applicable: there is no keyscript to remove. | — | — | 53276492246 / `44fb0e67` | — | — |
| FAT accepts sealed images and refuses plaintext | Not applicable to standalone setup: NixOS installs generations on the EFI system partition. | 53270289921 / `9c732d6e` | — | — | — | — |

## Scope and failures

- 53268739690 / `d87ccb4e` covered Debian initramfs-tools from the first sealed boot through upgrade, rotation, rollback, missing and damaged credentials, boot scans, both snapshot prompts, return to the original TPM and removal, before the managed keyscript.
- 53269391123 / `154d8687` reached the NixOS disk inspection after the rollback and failed rebuild tests, then failed because `/mnt` was absent.
- 53269167239 / `93fd4b1d` passed the command compatibility and separate boot grant checks.
- 53270622189, 53270622277, 53270622545 and 53270622432 / `f7266243` failed before testing because the filtered source lacked the keyscript.
- 53270713053 / `c63e6d60` found line-number arithmetic in crypttab and the inherited `install/report.rs:96` clippy failure.
- 53267417979 / `3b1b0762` is the comparison for the inherited report lint and the deploy completion failure.
- 53270289921 tested FAT publication, backup and removal on a mounted partition, not a firmware reboot.
- 53270008332 / `94c2e8ac` passed the raw and unpacked image scans and displayed the real disk prompt without a TPM, but the test waited for a synthetic marker.
- Superseded runs cancelled: 53268739366 / `d87ccb4e`, 53269463050 / `e126468b`, 53269945162 / `46838f20`, 53270077427 / `94c2e8ac`, 53270214546 and 53270214917 / `b6a35e52`, 53270443757 / `d1323019`.
- 53270713732 / `c63e6d60` passed the full Debian initramfs-tools lifecycle with the managed keyscript. The final boot asked for a passphrase while the disk mapping still referenced it.
- 53270092432 / `0a84da68` passed Debian dracut using a systemd crypttab mapping with `x-initrd.attach` and a key file, without a keyscript.
- 53271899291 / `de1ac929` rejected a null credential without a TPM but did not print the builder or TPM availability.
- 53271591074 / `0729b713` passed both snapshot prompts, re-enrolment and removal on NixOS. The final null-key injection used a second loader entry that never appeared on the kernel command line; the original image booted.
- 53273232189 / `ea49eebd` passed all NixOS sealed cases, including the rejection and real passphrase prompt after appending the tampered archive to the boot image itself.
- 53272910817 / `d0a670cd` passed setup without a TPM, including the builder and unavailable TPM report before refusal, treefmt and the boot loader assertion checks. The only clippy finding was `install/report.rs:96`; declaration agreement could not run because its integration dependency failed only on `deploy` completion forms (comparison: 53267417979).
- 53270712573 / `c63e6d60` reached the Ubuntu 24.04 kernel install after a successful first boot and disk scan, then timed out.
- 53270712988 / `c63e6d60` reached the Ubuntu 26.04 encrypted root copy after setup and the image checks, then timed out.
- 53275116465 / `a9495d95` opened the Ubuntu 26.04 root, scanned the boot partition and image and refused the null key. Its archive has no `linux-image-kvm` package.
- 53275814754 / `9d8818d0` passed the direct comparison of Nix and Rust installation plans and the distinct boot grant test. The formatting check found the new fixture.
- 53275272267 and 53275272440 / `a9495d95` exposed Ubuntu 26.04 dracut’s `update-initramfs` wrapper and Ubuntu 24.04’s lack of a separate `systemd-cryptsetup` package.
- 53275116373 / `a9495d95` reached the Ubuntu 24.04 resealed boot after both snapshots. Removal ran, but the harness did not confirm the native passphrase prompt.
- 53274113897 / `ea49eebd` passed the Ubuntu 24.04 plaintext baseline but timed out copying the Ubuntu 26.04 root.
- 53275926277 / `daed6cf5` passed the Ubuntu 26.04 initramfs-tools kernel upgrade, rotation, rollback and both failed rebuilds through the absent TPM prompt. The next snapshot did not establish the required evidence.
- 53276492246 / `44fb0e67` removed the unreferenced script, checked all images and booted to the native Ubuntu 24.04 passphrase prompt.
- 53276157020 and 53276156927 / `4a32426b` passed the entire dracut sequence on Ubuntu 24.04 and 26.04 respectively: first boot, kernel installation, rotation, rollback, missing and damaged credentials, scans, both recovery prompts, original TPM, re-enrolment and removal. Ubuntu 26.04 uses dracut’s `update-initramfs` wrapper.
- 53277375043 / `ae9e6177` passed the entire Ubuntu 26.04 initramfs-tools sequence including the retained keyscript after removal.
- 53278093963 / `f3afa365` found Fedora 45 systemd 262 and dracut 111 with SELinux enforcing, `/boot` on Btrfs and no `/usr/lib64/libcrypto.so.3`.
- 53278772402 / `bcaf3ba2` found OpenSSL 4 in `/usr/lib64`; setup saw a usable TPM but dracut failed to build and the previous deployment was restored.
- 53279455665 / `6244868f` passed Fedora 45 setup and update with SELinux enforcing. Status reported a ready TPM identity and current images. The installed image contained the sealed credential, OpenSSL 4 and TSS. This run did not boot the new image.
- 53280771541 / `0f819e7e` repeated the sealed Debian 13 initramfs-tools sequence after merging `fa719d36`, from 6.12.123 through 6.12.124 and back, including both snapshots and the removal prompt.
- 53280497352 / `0f2b8381` reached the Fedora 45 encrypted root but the guest did not return to the test over SSH after the Btrfs root copy.
- 53280770963 / `0f819e7e` passed the installer, boot loader, GRUB, phases and sealed VMs after merging `fa719d36`.
- 53281452095 / `403977f7` booted the encrypted Fedora 45 root with SELinux enforcing and passed the raw and unpacked boot scans. DNF reported that both packages were already installed, so this run stopped before a kernel upgrade.
- 53280771187 / `0f819e7e` failed the Clippy line limit in the merged `host` parser.
- 53282524828 / `39bb8100` passed the Fedora 45 dracut sequence with SELinux enforcing, the cloud image’s Btrfs `/boot` subvolume and an ext4 root on LUKS. DNF upgraded 7.2.11 to 7.3.11. After rotating the slot, the previous kernel and slot booted again, including after both failed rebuilds. Both snapshots and removal reached a passphrase prompt, and re-enrolment after clearing the TPM booted the rotated slot.
