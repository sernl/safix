# Tasks

- [x] 1.1 Read machines, services, groups, organizations, silos, overrides, vault, hooks, extra files and script generators in both resolvers.
- [x] 1.2 Read what a machine installs: paths, units, delivery, phases, templates, conversions, identity and installer settings.
- [x] 2.1 `safix bundle`, and the installer reading a bundle.
- [x] 2.2 `safix host setup`, `update`, `rollback`, `status` and `remove` for systemd, OpenRC and launchd, for the machine and for one user.
- [x] 2.3 `safix deploy`.
- [x] 2.4 The early phases, with dracut and initramfs-tools, and the hibernation warning.
- [x] 2.5 Direct SSH host recipients without `ssh-to-age`, and a named refusal if an age recipient requires conversion and the tool is absent.
- [x] 2.6 Scheduled rotation without home-manager.
- [x] 3.1 Script generators with the machine's own tools, on Linux and macOS.
- [x] 4.1 `adduser`, `enroll`, `group`, `rotation` and `upload` on a `safix.toml`.
- [x] 5.1 The System Manager module.
- [ ] 6.1 A check that runs every verb without a `nix` command and fails on `safix::needs_nix`.
- [ ] 6.2 Distribution containers, the runner's systemd, a Mac's launchd, and a Debian virtual machine.
- [ ] 7.1 Documentation that gives each kind of machine the same standing, and a table of what each supports.
