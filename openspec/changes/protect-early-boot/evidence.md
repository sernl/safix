# Early boot evidence

Each cell gives the GitHub Actions run number and the source commit under test, before the CI wrapper.
A dash means no passing evidence recorded.
A completed subtest counts only up to the first failed assertion.

| Case | NixOS | Debian 13 initramfs-tools | Debian 13 dracut | Ubuntu 24.04 | Ubuntu 26.04 | Fedora |
| --- | --- | --- | --- | --- | --- | --- |
| TPM-only credential decrypted in the initrd | 53256675102 / `b3109971` | 53257247718 / `fc7e341a` | 53257247718 / `fc7e341a` | 53258777622 / `d014ddd6` | 53259180470 / `d014ddd6` | — |
| Unencrypted baseline opens LUKS; wrong key fails | 53269639359 / `64a0c026` | 53269463300 / `e126468b` | — | — | — | — |
| Sealed first boot opens the encrypted root | 53270008332 / `94c2e8ac` | 53269462292 / `e126468b` | — | — | — | — |
| Boot files retired before switching roots | 53270008332 / `94c2e8ac` | 53269462292 / `e126468b` | — | — | — | — |
| New kernel boots with the first slot | 53270008332 / `94c2e8ac` | 53269462292 / `e126468b` | — | — | — | — |
| Rotation boots with the second slot | 53270008332 / `94c2e8ac` | 53269462292 / `e126468b` | — | — | — | — |
| Rollback boots the previous kernel and slot | 53270008332 / `94c2e8ac` | 53269462292 / `e126468b` | — | — | — | — |
| Missing credential leaves a bootable image | 53270008332 / `94c2e8ac` | 53269462292 / `e126468b` | — | — | — | — |
| Damaged credential leaves a bootable image | 53270008332 / `94c2e8ac` | 53269462292 / `e126468b` | — | — | — | — |
| Raw boot scan finds marker but neither identity nor key | 53270008332 / `94c2e8ac` | 53269462292 / `e126468b` | — | — | — | — |
| Unpacked boot image contains no key | 53270008332 / `94c2e8ac` | 53269462292 / `e126468b` | — | — | — | — |
| Snapshot without TPM asks for passphrase | 53270008332 / `94c2e8ac` | 53269462292 / `e126468b` | — | — | — | — |
| Snapshot with fresh TPM asks for passphrase | — | 53269462292 / `e126468b` | — | — | — | — |
| Original TPM still boots after both snapshots | — | 53269462292 / `e126468b` | — | — | — | — |
| TPM clear invalidates credential; re-enrolment boots | — | 53269462292 / `e126468b` | — | — | — | — |
| Removal returns to passphrase prompt | — | 53269462292 / `e126468b` | — | — | — | — |
| Null credential refused | 53270008332 / `94c2e8ac` | 53269462292 / `e126468b` | — | — | — | — |
| Setup reports builder and usable TPM | — | 53269462292 / `e126468b` | — | — | — | — |
| Mismatched recipient refused before setup writes | — | 53269462292 / `e126468b` | — | — | — | — |
| Status detects missing and stale kernel images | — | 53269462292 / `e126468b` | — | — | — | — |
| Managed keyscript and broken line report | — | — | — | — | — | — |
| Referenced script retained after removal | — | — | — | — | — | — |
| Unreferenced script removed before reboot | — | — | — | — | — | — |
| FAT accepts sealed images and refuses plaintext | — | 53270289921 / `9c732d6e` | — | — | — | — |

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
