---
title: "A Linux server without Nix"
---

Use the [Debian, Ubuntu or Fedora package](install-linux-packages.md) or install the [verified archive](verifying-a-release.md) at a stable, root-owned path on both machines.
Install `sops` for SOPS files, `age` for raw age files and `age-keygen` for age identities on the server.
Prefer the distribution's packages in `/usr/bin` and `/usr/sbin`.
For standalone binaries, verify the download and use `sudo install -o root -g root -m 755 safix sops /usr/local/bin/`.
Each executable and every directory above it must belong to root and deny other accounts write access.
Setup records the absolute tool paths; remove and set up again to change them.
Use the distribution's service manager (systemd or OpenRC), mount utilities and, on SELinux systems, `restorecon`.
The server does not need a checkout, git or Nix to receive a deployment.

## Give the server one value

On the server, register the service and note the public recipient.

```sh
sudo safix host setup web
```

With no `--from`, setup cannot check your declarations yet.
Use the printed Ed25519 public line directly, not a fingerprint.
Both Ed25519 and sufficiently large RSA keys work as SSH recipients without conversion.
If your declarations use an age recipient derived from SSH instead, install `ssh-to-age` or change the declaration to the SSH public line and run `safix fix`.
On a server without a host key use `--generate-key` at setup instead.
It creates `/var/lib/safix/identity.txt` and prints only the public recipient.

In the operator's [project](../tutorials/first-secret-without-nix.md), add the machine and grant it the value.
Replace the example recipient with the complete public line you verified on the server.
Merge `TOKEN` into your existing default profile rather than repeating the table.

```toml
[machines.web]
recipient = "ssh-ed25519 …"
templates.env = { content = "TOKEN=<safix:token>" }

[profiles.default]
TOKEN = { held_by = "alice", shared_with = ["web"] }
```

Commit the declaration, run `safix fix --yes` and commit any resulting policy changes.
If the value is new, run `safix set alice token` and enter it at the prompt.
If a machine has `pending = true`, declare the recipient and remove `pending` before deploying.

## Trust a signed project

For [signed projects](signing.md#sign-an-installation-plan), install OpenSSH with `ssh-keygen -Y verify` on the server before setup.
On your workstation, approve the new machine recipient with `safix sign --roster` before running `safix fix`.
Review `safix sign --machine web`, run `safix bundle web --output ./web-bundle` and copy the directory to the server.
On the server run `sudo safix host trust --from ./web-bundle` and compare the details with `safix trust --show` on the workstation before accepting.
You can install the bundle at the next prompt or deploy separately.
For a fresh setup with an existing identity, `sudo safix host setup web --from ./web-bundle` establishes the same trust without installing values.
The machine verifies the selected bundle offline at boot, including the early documents in a signed initrd installation.

## Deploy to the server

Verify the server's SSH host key independently and add it to your known hosts before deploying.
Use a trusted administrative account with noninteractive sudo, or `root@web`.
SSH can ask for a passphrase, password or second factor when you deploy one machine.
Treat permission to send a system bundle as root access: it controls file destinations, service actions and identity commands.
Never install a bundle from an untrusted source.

```sh
safix deploy web --to admin@web
```

On the server the token is `/run/safix/token` and the rendered template is `/run/safix/env`.
Check file permissions and service health without printing either file.
For systemd consumers that must never run without the store, set `Requires=safix.service` and `After=safix.service` in `[Unit]`.
On OpenRC add `need safix` to `depend()`.
A consumer opening multiple files should open the generation directory once and read relative to that descriptor.
A generation switch is atomic, but two independent opens can straddle a switch.
The store uses ramfs or tmpfs with `noswap`; encrypt the resume device or disable hibernation even with ramfs.

## Deploy three servers

Keep `web` as the first server to try and add two more, `api` and `worker`.
On each new server run `sudo safix host setup api` or `sudo safix host setup worker`, then verify each SSH host key as above.
Here all three services need the same token.
Replace the machine and token declarations from the first example with these, using each server's own public recipient:

```toml
[machines.web]
recipient = "ssh-ed25519 …"
deploy_to = "admin@web"
tags = ["production"]
templates.env = { content = "TOKEN=<safix:token>" }

[machines.api]
recipient = "ssh-ed25519 …"
deploy_to = "admin@api"
tags = ["production"]
templates.env = { content = "TOKEN=<safix:token>" }

[machines.worker]
recipient = "ssh-ed25519 …"
deploy_to = "admin@worker"
tags = ["production"]
templates.env = { content = "TOKEN=<safix:token>" }

[profiles.default]
TOKEN = { held_by = "alice", shared_with = ["web", "api", "worker"] }
```

Commit the declarations and run `safix fix --yes` so both new recipients can open the token.
In a signed project, approve the new recipients and destinations with `safix sign --roster` and `safix sign --declarations` before fixing, then [establish trust](#trust-a-signed-project) on each new server.
A deployment to several machines cannot prompt for SSH credentials.
Load the key into your SSH agent first, or open shared SSH connections to the three servers if you use a second factor.
Preview the production group, then name `web` first to choose which server goes alone:

```sh
safix deploy --tag production --dry-run
safix deploy web api worker --jobs 2
```

The preview shows proposed paths and any plan changes, not the contents of the servers.
Review all requested plans together before the first connection.
If `web` refuses the installation, neither `api` nor `worker` receives a bundle.
If `web` succeeds, the other two can install at the same time.
If a server stops answering, the final summary distinguishes machines that installed the bundle from those that did not acknowledge it or never started.
Run `safix host status` on any server with a missing reply: the installation might have succeeded.
Check service health before retrying a failed server by name.
Use `safix deploy --all` when any eligible machine can go first: automatic selection starts in name order, here `api`.

## Deploy from a flake

If your project already declares Alice in Nix, use the following instead of the TOML above.
In the module that declares `flake.safix`, set the recipient to the public key from setup.

```nix
{
  flake.safix.machines.web = {
    recipient = "ssh-ed25519…";
    templates.env.content = "TOKEN=<safix:token>";
  };
  flake.safix.users.alice.private.token = { };
  flake.safix.users.alice.sharedWith.web.token = { };
}
```

For the three-server example, set `deployTo = "admin@web";` and `tags = [ "production" ];` alongside `recipient`.
Declare `api` and `worker` the same way with their own addresses and recipients, and grant the token with `sharedWith.api.token` and `sharedWith.worker.token` alongside `sharedWith.web.token`.

Run the same commands from the flake on the operator's machine.
Only that machine needs Nix; send a bundle, not a flake checkout.
Use [machine settings](../reference/declarations.md#machine-installation) for the target, not local profile options.
Do not run the host installer and a Nix module against the same system store.

## Service access on Fedora and Alpine

On Fedora, keep SELinux enforcing.
Run `sudo restorecon /usr/local/bin/safix /usr/local/bin/sops` if you installed standalone binaries there.
Order the consumer after safix and give only the file it reads the type its policy allows.
For the system `nginx.service`, put the following in a systemd drop-in:

```ini
[Unit]
Requires=safix.service
After=safix.service
```

For example, to use `/run/safix/token` as nginx's `ssl_password_file`, install `policycoreutils-python-utils` and register the type before deploying:

```sh
sudo semanage fcontext -a -t httpd_config_t '/run/safix\.d/[0-9]+/token'
```

The rule names the actual file in each numbered generation, not the `/run/safix` symlink.
Safix applies the policy before switching generations.
Set `restart_units = ["nginx.service"]` on the entry so that updates and rollbacks ask systemd to restart nginx.
The restart is asynchronous; check `systemctl status nginx` before relying on the new value.
Check the service's own SELinux policy and inspect `sudo ausearch -m avc -i` for denials rather than disabling enforcement.

On Alpine, setup adds `safix` to OpenRC's `boot` runlevel.
Put the consumer in `default` and declare `need safix` in its `depend()` function.
Use the OpenRC service name, without a `.service` suffix, in `restart_units`.
Alpine's usual `mkinitfs` is not an initrd builder that safix supports.

## Let a server fetch signed updates

Approve each standalone machine plan on a trusted workstation as described under [Trust a signed project](#trust-a-signed-project).
For either a flake or `safix.toml`, run `safix bundle --all --output ./release` in the signed project.
This also works in CI without private keys after the approvals are committed.
Upload the complete tree under a fresh directory and switch the HTTPS server's document root to it in one rename.
Disable directory listings and allow each machine to read only its own directory.
Without access control, anyone who can reach the server can read names and ciphertext.
The server sees the bearer token, machine name, request times and files served.
The network can observe traffic timing and size.
Either can delay or withhold an update, and a server can keep serving the currently trusted release.
A recent successful fetch proves contact, not that the server disclosed the newest version.
Check against the operator's project with `safix deploy --status --all`.

On a new installation with an existing identity, copy `release/web` through a trusted channel.
Install curl and provision the server's bearer token as `/etc/safix/web.token` with owner root and mode `0600` outside the project.
The downloader runs as `nobody` without proxy environment variables.
Other processes sharing that account may read its memory where tracing is allowed.
Limit the token to reading this machine's ciphertext and metadata only.
Compare the roster with the workstation before accepting it.

```sh
sudo safix host setup web --from ./web --fetch https://updates.example.org/releases \
  --credential-file /etc/safix/web.token --every 1h --max-age 6h
sudo safix host fetch
sudo safix host status --json
```

The machine requests only `releases/web/` and verifies the plan, document signatures and history locally.
A partial upload, an untrusted certificate or an older or divergent signed update fails without selecting a new bundle.
Correct the server or the local clock and run `sudo safix host fetch` to retry immediately.
The scheduled check retries automatically.
You can still deploy over SSH; both paths use the same installation lock and trust history.

## Deliver offline or pull locally

On the operator's machine, `safix bundle web --output ./web-bundle` creates a new directory containing the manifest and encrypted documents, not your private key.
Transport the whole directory over an authenticated channel.
On the server run `sudo safix host update --from /root/web-bundle`.
Only projects using the built-in `safix.toml` resolver can pull from a local clone with `sudo safix host update web --from /srv/declarations`.
Root must own the clone, its ancestors, any nested vault and every file read, with no group or other write access or symbolic links.
Safix reads the checkout without running git, filters, hooks or Nix.
Use `sudo safix host status` to inspect the selection, and `sudo safix host rollback` to reinstall the previous bundle.
After an interrupted switch restart the safix service to reinstall the selected bundle before starting consumers.
If a host key changed, verify the new public key, update the declaration and run `safix fix` before redeploying.
An old bundle still needs its original identity.

## One person

With a systemd user manager, run `safix host setup alice --user` as Alice.
Use `safix deploy alice --user --to alice@web` on the operator's machine.
Add `--machine web` to both setup and deployment for machine and tag overrides.
The store is under `$XDG_RUNTIME_DIR`, which must be private and on ramfs or tmpfs.
A normal login tmpfs may use swap; encrypt it or disable it.
For automatic rotation add `--rotate /absolute/path/to/clone` to setup.
The daily timer runs `safix rotate --due --yes` in that checkout and never pushes the commits.
Ensure the service can access the identity and tools without a prompt.

## Early boot

Use `needed_for = "users"` or `"activation"` for root-only entries installed ahead of services.
For a bootloader entry, set `accept_unencrypted_boot = true` on that entry and install `update-grub`.
Keep `/boot` protected: generated configuration and images can survive a later removal.

An `initrd` entry requires an additional, dedicated age identity that can open the document by itself.
Never use an operator's identity or the machine's regular identity.
Keep a separate LUKS passphrase, verify that it works and have recovery media ready.
On the Linux machine, install `age`, `systemd-creds` and its TPM 2.0 runtime libraries.
Disable unencrypted disk swap.

```sh
sudo install -d -m 0700 /etc/safix
sudo safix host seal-initrd /etc/safix/early.cred --generate
```

Declare the printed recipient under `[users.early]` and set `installer.initrd_identity = "early"` under `[machines.web]`.
For the entry set `needed_for = "initrd"` and include both `"web"` and `"early"` in `shared_with`.
Run `safix fix`, check the changes and build the bundle.
On the target, with the bundle in `/root/bundle`:

```sh
sudo safix host setup web --from /root/bundle --sealed-initrd-identity /etc/safix/early.cred
sudo safix host update --from /root/bundle
sudo safix host status
```

Safix installs an early entry named `unlock` at `/run/safix-for-initrd/unlock` before the root opens.
On Debian and Ubuntu with initramfs-tools, install `cryptsetup-initramfs` and use the keyscript installed by setup.
Edit the existing root mapping in `/etc/crypttab`, keeping your own target, source and other disk options.
For example, for an entry named `unlock`:

```text
root UUID=DISK-UUID unlock luks,initramfs,keyscript=/lib/cryptsetup/scripts/safix
```

The third field is a plain entry name, not a path.
The script asks for the passphrase when the entry is unavailable or empty.
Run `sudo update-initramfs -u -k all` and check `sudo safix host status` before rebooting.
Keep the recovery passphrase at hand for the first boot.
If you remove safix while the row still names the script, removal keeps it so the disk can still prompt.
To remove the script too, restore the original passphrase mapping before `sudo safix host remove`.

With systemd cryptsetup in dracut on Debian 13, Ubuntu 24.04, Ubuntu 26.04 or Fedora 45, use the path to the early file instead of a keyscript.
The Fedora test uses the cloud image’s Btrfs `/boot` subvolume with SELinux enforcing.
Check the builder that setup reports: on Ubuntu 26.04, dracut also supplies an `update-initramfs` command.
Include the crypt module, systemd and your crypttab in the image.
For example:

```text
safixroot UUID=DISK-UUID /run/safix-for-initrd/unlock luks,x-initrd.attach
```

Keep the device name consistent with the root mapping on the kernel command line.
Rebuild the image, check `sudo safix host status` and keep the recovery passphrase ready for the first boot.

Safix does not format the disk or manage its key slots.
When rotating, add the new slot before publishing the value and retain the old slot through a successful reboot and the rollback period.

The TPM binds to no boot measurements and needs no PIN.
It protects a copied disk, not a machine stolen whole or somebody starting another system on the machine.
If the TPM is unavailable, use the recovery passphrase.
After replacing the TPM, run `sudo safix host seal-initrd /etc/safix/early.cred --generate --replace`, change the declared recipient, run `safix fix` and redeploy before rebooting.
If you kept a recovery copy, pipe the old identity into the same command without `--generate` instead.
Keep the previous credential until a successful boot.

Without a TPM, explicitly set `installer.accept_unencrypted_identity = true` and use `sudo safix host setup web --initrd-identity /root/initrd.txt --accept-unencrypted-identity` instead.
Keep the identity file root-only.
This authorizes a **plaintext identity in each boot image**; anyone who can read the image can decrypt everything granted to that identity.

Use a conventional `/boot` with initramfs-tools or dracut, a static safix binary, `age` and `sops`.
Allow at least 1 GiB of available memory for the private build mount and room for both a replacement and a recovery image on `/boot`.
For a sealed identity on a FAT EFI partition mounted at `/boot`, use `umask=0077` and root ownership.
For an unencrypted identity use a filesystem with hard links and Unix permissions.
Setup refuses `--initrd-identity` on FAT, including an EFI system partition mounted at `/boot`, even with a restrictive mount mask.
Safix saves the original image for each supported kernel under `/boot/.safix-previous/` until removal.
If the new image fails, boot recovery media, mount `/boot` and copy the matching original image back under its original name before rebooting.
The original image cannot supply values installed later.
An early decryption failure logs a warning and continues without the affected values.
Safix skips and names rescue and backup images, and checks them for the identity on removal.
Do not keep debug trees, unified images or backup copies of the identity.
Keep independent recovery media, inspect every kernel's image permissions after kernel changes and test a reboot before relying on the installation.

## Retire the server

Stop the consuming services first if they must forget cached values.
Run `sudo safix host remove` and review its list before confirming.
A modified service definition must be restored first.
Removal leaves the generated identity; back it up or delete it using the path in the message.
Inspect old boot images and backups, and rotate any exposed credentials: deletion does not erase old blocks.
See the [command reference](../reference/cli/hosts.md) for flags and failure handling.
