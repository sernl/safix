# Design

## The kinds of machine

| Machine | Declarations | Installs values with |
| --- | --- | --- |
| NixOS, Finix | nix or `safix.toml` | the existing modules |
| macOS with nix-darwin | nix or `safix.toml` | the existing module |
| Any Linux or Mac with home-manager | nix or `safix.toml` | the existing module |
| Debian, Ubuntu and others with System Manager | nix or `safix.toml` | a new module |
| Linux with systemd or OpenRC, no Nix | `safix.toml` | `safix host` and `safix deploy` |
| macOS, no Nix | `safix.toml` | `safix host` and `safix deploy` |

Windows is not among them: safix relies on Unix ownership, modes and memory filesystems.
Under WSL it is a Linux machine.

## D1. One vocabulary, two spellings

Every nix option has a twin in `safix.toml`, in snake case, with the same meaning, defaults and refusals.
Custody stays on each declaration, so a grant to a machine, service or group is a name in `shared_with`.

```toml
[machines.web]
recipient = "age1…"
owner = "alice"
tags = ["production"]

[services.grafana]
machines = ["web"]
owner = "alice"
user = "grafana"
group = "grafana"

[groups.oncall]
members = ["alice", "bob"]

[profiles.default]
GRAFANA_ADMIN = { held_by = "alice", shared_with = ["grafana"], restart_units = ["grafana.service"] }

[machines.web.templates.grafana-env]
content = "GF_SECURITY_ADMIN_PASSWORD=<safix:grafana/grafana_admin>"
owner = "grafana"
```

Both resolvers read the file, and the parity checks hold them to one projection.
What stays refused is what has no meaning without Nix: `[bridge]`, because it evaluates a clan flake, and what secretspec's providers express.

## D2. A bundle instead of a store path

A Nix build gives the installer a manifest whose ciphertext is in the store.
Without Nix, `safix bundle <machine> --output <dir>` resolves what the machine holds and writes a directory with the same manifest and a copy of each encrypted file.
The manifest's version and meaning are the existing ones, with paths relative to the bundle, so there is one installer.

A bundle holds ciphertext and names and no value, and needs no identity to build.
Building one is held to the checks a Nix build makes: every key is in its document, every mode and phase is valid.

## D3. Getting it onto the machine

- `safix deploy <machine> --to <user@host>` builds the bundle where the declarations are, copies it over `ssh`, and installs it there.
  The machine needs safix, sops or age, and its identity; it needs no git, no clone and no declarations.
- `safix host update --from <dir>` builds and installs on the machine itself, from a clone it holds, for machines that pull.

Both keep the previous bundle, switch to the new one only after it has installed, and go back with `safix host rollback`.
The transfer names no value, and the remote command line holds none.

## D4. At every boot

`safix host setup <machine>` runs once on the machine as root, records its name, shows what it will write, and asks.
Until then no bundle is accepted, and no sender can change the registered name.
It writes a unit that installs the current bundle early in the boot, before ordinary services: a systemd service, an OpenRC service, or a launchd daemon.
`safix host remove` takes away what it wrote except a generated identity.
The preview and the completion message name the file, explain that its holder can decrypt the machine's values and say how to delete it.

The store is the one NixOS uses: ramfs, or tmpfs mounted `noswap`, at `/run/safix`.
A kernel too old for `noswap` gets ramfs.
On macOS it is the tmpfs the nix-darwin module mounts, with the same limits.
Where a distribution has no `keys` group, the store belongs to root's group, and an entry is readable by the owner and group it declares.

With `--user` the same serves one person's own files through a user unit or a launchd agent, as home-manager does.
On Linux, the kernel must report tmpfs or ramfs under `XDG_RUNTIME_DIR`; warn if pages can reach swap not known to be encrypted.
On macOS, `sudo safix host setup --user-store NAME` provides a separate tmpfs at boot, owned by the local account with mode `0700`.
Verify the mount, owner and permissions on each installation, including when home-manager opts in.
Without it, refuse `host setup --user` unless the user explicitly accepts disk storage.
Do not use an unprivileged RAM disk: raw and block device nodes are readable by other accounts at creation.
Exclusive opens after restricting both nodes detect earlier readers, but cannot prevent the operating system resetting device permissions after mounting.
macOS may page memory to encrypted swap.

## D5. The early phases

| Phase | Linux without Nix | macOS |
| --- | --- | --- |
| `services` | the boot unit | the boot daemon |
| `users`, `activation` | installed at deploy, update and boot, ahead of `services`, in stores of their own | refused, as under nix-darwin |
| `initrd` | a hook for dracut and for initramfs-tools, whichever the machine has | refused: macOS has no such stage |
| `bootloader` | installed before the hook runs `update-initramfs`, `dracut` or `update-grub` | refused |

The conditions on unencrypted boot partitions and the hibernation warning are the NixOS ones, answered from the running machine: its swap devices, its resume parameter and whether the kernel is locked down.
Putting an identity in an initrd requires a separate age identity and explicit consent to embed it.
Verify the initrd documents against that identity alone before building the image; never include the SSH host key.
Package upgrades and manual rebuilds must obey the same rule.
Configure a persistent boot-time RAM mount for the build tree, refuse setup with insufficient memory and make the hook check the actual filesystem before including the key.
Fail the build rather than produce an image without its values.
Keep the previous boot entry bootable on failure, require root-only images and refuse unsupported debug, kept, unified or rescue copies.
When changing or removing the identity, rebuild every kernel's image and report any remaining backups and the risk from deleted blocks.

## D6. The machine's identity

Setup prints the public `ssh-ed25519` line for the host key.
For that recipient, age and sops read the SSH private key directly, as they do for `ssh-rsa`.
An `age1…` recipient derived from an SSH key requires `ssh-to-age`; if absent, install the tool or declare the public SSH line and run `safix fix`.
`safix host setup <machine> --generate-key` makes an age identity instead, and `pending = true` works as it does on NixOS.

## D7. Script generators

The sandbox is the existing one: bubblewrap or `sandbox-exec`, no network unless granted, one writable directory.
Without Nix, `runtime_inputs` names commands rather than packages, each is resolved on `PATH` before anything runs, and the system's program and library directories are readable in place of the store.
Home directories, `/etc` beyond what a program needs to start and to verify TLS, and every identity stay invisible.

A script may then behave differently on another machine, because its tools are that machine's; the definition record notes the names and not the versions, and the documentation says so.

## D8. Verbs that edit declarations

`adduser`, `enroll`, `group` and `rotation` edit `safix.toml` in place, keeping comments, order and formatting, and commit the file with the policy that follows from it, as `import --declare` does.
`upload` reads the machine from either form of declaration.

## D9. Proof on real machines

Containers of Debian, Ubuntu, Fedora, Arch and Alpine run the published static binary with each distribution's own packages and no Nix.
The units are proven on the runner's own systemd and on a Mac's own launchd.
A Debian virtual machine is booted for what a container cannot show: the store after a restart, both initramfs tools, and a boot loader update.
