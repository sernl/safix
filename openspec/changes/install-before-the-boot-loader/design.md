# Design

## Context

Read from the pinned nixpkgs, `0bb2eedc`: `switch-to-configuration-ng` runs the pre-switch checks, then `INSTALL_BOOTLOADER` for `switch` and `boot`, and activates after that for `switch` and `test`.
`nixos-install` enters the new root with `nixos-enter`, which activates it, and then runs `switch-to-configuration boot` there.

## Where the value is installed

The hook has to run for `switch`, `boot`, `nixos-install` and a rollback, run for no other action, and be unable to let the boot loader through after a failure.

- `system.preSwitchChecks` runs early enough, but `NIXOS_NO_CHECK=1` skips it, which is what an operator sets to get past a switch inhibitor. The boot loader would then copy an old value with nothing said. It also runs for `check`, `test` and `dry-activate`, where nothing may be installed.
- `extraInstallCommands` of systemd-boot and GRUB runs after the boot loader has read its files.
- GRUB's `extraPrepareConfig` is GRUB's alone.
- Wrapping `system.build.installBootLoader` runs immediately before the boot loader, in the program that would install it, whichever boot loader is chosen, and a failure ends that program first.

The last is chosen.
The option allows one definition, which the boot loader's module makes, so safix declares the option again with an `apply` alone; the module system merges the two declarations because NixOS's own has no `apply`.
With no bootloader-phase entry the function returns the definition unchanged.
A second module that also gave the option an `apply` would conflict with safix's by name at evaluation; none in nixpkgs does.

## A store of its own

Reusing the activation store would replace the running system's values on `nixos-rebuild boot`, where the new configuration is not activated.
A phase of its own has its own mount and link, so nothing of the running system is touched.
Nothing on the running system reads the store after the boot loader is installed, so it is removed then, whether or not the installation succeeded.

`boot.initrd.secrets` copies its sources with `cp -a`, which copies a symbolic link as a link.
A link at an explicit path would put a dangling link into the initrd with no error, so a bootloader-phase entry is refused a path outside its store.

A rollback runs the older generation's own program, which installs the values that generation was built with.
The boot loader appends each listed generation's secrets again on every installation, from the paths that generation names, so an older entry whose value still exists under the same name gets the installed value; that is NixOS's behaviour and is documented rather than changed.

## The initrd's copy

An initrd's `/run` is moved into the booted system, while the rest of its files are deleted.
`boot.initrd.network.ssh.hostKeys` with a string path uses that path as the destination in the initrd as well, so an entry's own path would come back after the boot as a directory at the store's link, holding the value, and `safix install` refuses to replace what is not its link.
That was observed: the first switch after such a boot failed.
Every phase's link is refused as a destination for that reason, whatever the source.
Elsewhere under `/run` only the value of a bootloader-phase entry is refused, because the phase promises that nothing of it stays; NixOS supports such destinations for other sources on purpose.

## Specialisations

Installing the boot loader for a configuration writes its specialisations' boot entries too, and each reads the same path.
Installing each one's own values first cannot serve one name with two values, short of a path per specialisation that every `boot.initrd.secrets` would have to know.
A difference is refused instead, in both directions, because switching to a specialisation writes its parent's boot entry from the specialisation's store.

## Signals and removal

bash runs an exit trap at once when a signal without a handler arrives, while the program it started goes on; with a handler it waits for that program.
The wrapper sets handlers for HUP, INT and TERM, so the store is there until the boot loader has ended.
A store that stays is a failure even though the boot loader was installed, because the phase promises its removal.

## Acceptance on the entry

The value ends up on the boot partition, which most machines do not encrypt, and NixOS's own program that builds the appended initrd also copies it through `$TMPDIR` or `/tmp`.
The entry says it accepts that, in the declarations, where the audience of the value is decided.
An acceptance on another phase accepts nothing and is refused, so a phase changed later does not leave one behind.
The field is projected only where it is set, so no existing projection changes.

## Which hosts are warned about hibernation

Read from the kernel at `a79543c1` and systemd at `7a26ac1a`:

- `saveable_page` in `kernel/power/snapshot.c` leaves out free, forbidden, offline, guard and some reserved pages, with no exception for a filesystem's pages, and `Documentation/power/swsusp.rst` says data kept out of swap is written by suspend to disk.
- `hibernation_available` refuses under `nohibernate`, which `hibernate=no` also sets, and under lockdown, which `lockdown=` turns on for `integrity` and `confidentiality` alone.
- `sleep.conf` can disallow each operation, and the combined operations follow the plain ones unless set.
- systemd ignores zram swap, uses the device of `resume=` alone where one is set, and otherwise refuses unless the machine booted with EFI, where it records the device in a variable the initrd resumes from.

The warning follows those rules over the options that decide them.
A swap device encrypted with a random key is not warned about, because the key does not outlive the power; neither is one on a LUKS volume declared with no key file.
What the configuration does not show, such as LVM on LUKS or a swap partition systemd finds by its partition type, is stated in the reference, and `safix.installer.acceptHibernation` covers the first.

A warning is chosen over a refusal because the host worked before, and whether it is ever hibernated is not in its configuration.
