---
title: "Runbook: first activation on a Mac"
---

## Purpose

This runbook activates safix's nix-darwin module on a real Mac, once, with throwaway values, and records what macOS does.
Every check in this repository evaluates the module and nothing more: `checks.safix-darwin-module` reads the evaluated activation fragments, the launchd daemon's definition and the manifest, and builds no darwin derivation.
So none of the following has been observed before this runbook is run:

- `/sbin/mount_tmpfs` mounting the store, and `statfs` recognising it as a tmpfs that honours ownership.
- Owners and groups resolved through `dscl .` in the local directory node.
- The order of the activation: the installer inside the `openssh` fragment, before `launchd` loads the daemons.
- `launchctl kickstart -k` restarting a job whose value changed, and its refusal naming a job that is not loaded.
- The launchd daemon `org.nixos.safix-install-secrets` mounting a new store at boot and installing the values into it, because the store does not outlast a shutdown.
- `safix.installer.timeout` stopping an installation that does not finish, during activation and in the launchd job.
- What disabling the module removes, and whether macOS lets activation unmount the store.
- The integration suite on a Mac that can apply the generator sandbox, and whether macOS marks a release archive fetched with `curl` or a browser as downloaded.

A pass is a filled measurements table whose every row matches its expected column.

## Safety first

Read this section before changing anything.

### What the procedure changes on the Mac

- It adds a nix-darwin generation that imports safix's module and a test daemon, and in step 11 a generation whose installer never finishes, which it then replaces.
- It installs two launchd daemons: `/Library/LaunchDaemons/org.nixos.safix-install-secrets.plist` and `/Library/LaunchDaemons/org.nixos.safix-runbook-reader.plist`.
- It mounts a tmpfs of at most 128 MB at `/private/var/run/safix.d`, reached as `/run/safix.d` through the `run` entry nix-darwin keeps in `/etc/synthetic.conf`.
- It writes `/private/var/run/safix.d/age-keys.txt`, mode `0600`, owned by root: the Mac's ed25519 host private key in age form, converted by `ssh-to-age`.
  This is a copy of a real private key, in memory, for as long as the tmpfs is mounted.
- It writes the throwaway values under a numbered generation directory in that tmpfs, and the symlink `/run/safix` to it.
- It appends to `/var/log/safix-install-secrets.log`, which holds safix's log lines and refusals and never a value.
- It reads `/etc/ssh/ssh_host_ed25519_key` and does not change it.
  If that file does not exist, nix-darwin's own `openssh` activation fragment generates it.
- On your workstation side, which is the same Mac, it creates `~/safix-runbook/` holding a throwaway age identity, a throwaway vault repository and nothing else.

### Where plaintext and credentials exist during the run

- The throwaway values: in the tmpfs, and in pages of it that macOS may write to its swap files under `/private/var/vm`, which macOS encrypts.
- The host's private key: on disk at `/etc/ssh/ssh_host_ed25519_key` as before, and in age form in the tmpfs.
- The throwaway identity's private key: `~/safix-runbook/identity/keys.txt`, mode `0600`.
- Nothing else: the manifest and the template in the Nix store hold names, paths and placeholders, and the vault holds ciphertext.

### What is irreversible

Nothing the procedure does to the Mac is irreversible.
The values are encrypted to the Mac's real host key, so treat every value in the throwaway vault as known to anyone who holds that key, and never put a real value in it.

### Rules

- Use only the throwaway vault this runbook creates, never a real one.
- Type throwaway values only, such as `runbook-value-1`.
- Do not paste a value, a private key or the contents of `age-keys.txt` anywhere, including into an agent's chat.

### How to back out at each stage

| Stage reached | How to back out |
| --- | --- |
| Before step 5 | `rm -rf ~/safix-runbook` and revert the edits to your nix-darwin flake. Nothing on the system changed. |
| Step 11 with the stand-in in place | Remove `(import ./safix-runbook-hung.nix inputs)` from your modules list, delete `safix-runbook-hung.nix`, and switch, as at the end of step 11. |
| Step 5 or later | `sudo darwin-rebuild --rollback`, then follow step 17 from its clean-up commands onward. |
| Anything unexpected | Stop, record the row, and roll back as above. Do not continue to the next step. |

## Prerequisites

Record each of these in the table at the end before step 1.

| Item | Command | Requirement |
| --- | --- | --- |
| macOS version | `sw_vers` | macOS 11 or later, because the installer runs `/sbin/mount_tmpfs` |
| Architecture | `uname -m` | `arm64`; the flake publishes no `x86_64-darwin` package |
| nix-darwin revision | `darwin-version --darwin-revision` | any; record it |
| Nix version | `nix --version` | any; record it |
| safix version | `safix --version` (after step 1) | `safix 0.5.2` or later |
| ssh-to-age version | `ssh-to-age -version` (after step 1) | any; record it |

You also need a working nix-darwin flake for this Mac that you switch with `sudo darwin-rebuild switch --flake <path>#<name>`, and `sudo`.

## Steps

Each step says what to run, what you must see, and when to stop.
A stop means: record what you saw in the table, do not run the next step, and back out as the safety section says.

### 1. Open the working shell

```console
$ nix shell github:sernl/safix/v0.10.1#safix --inputs-from github:sernl/safix/v0.10.1 nixpkgs#ssh-to-age
$ export RUNBOOK="$HOME/safix-runbook"
$ export SAFIX_AGE_KEY_FILE="$RUNBOOK/identity/keys.txt"
$ export SOPS_AGE_KEY_FILE="$SAFIX_AGE_KEY_FILE"
$ export ME="$(id -un)"
$ safix --version
```

Expected: `safix 0.5.2` or a later version.
Stop if the version is earlier, or if `nix shell` fails.

Every later step runs in this shell.
The two `*_KEY_FILE` variables keep safix and sops away from your own identity file: everything this runbook mints goes into `$RUNBOOK/identity/keys.txt`.

### 2. Read the Mac's recipient

```console
$ ls -l /etc/ssh/ssh_host_ed25519_key.pub
$ export MAC_RECIPIENT="$(ssh-to-age < /etc/ssh/ssh_host_ed25519_key.pub)"
$ echo "$MAC_RECIPIENT"
```

Expected: the file exists, and `echo` prints one line beginning `age1`, the Mac's recipient.
If the file does not exist, run your usual `sudo darwin-rebuild switch` once without any change, which runs nix-darwin's host-key generation, and repeat this step.
Stop if it still does not exist.

### 3. Create the throwaway vault

```console
$ mkdir -p "$RUNBOOK/identity" "$RUNBOOK/vault/safix/users"
$ chmod 700 "$RUNBOOK/identity"
$ cd "$RUNBOOK/vault"
$ git init -q
$ git config user.name "$ME"
$ git config user.email "$ME@localhost"
```

Write `flake.nix`:

```nix
{
  inputs.safix.url = "github:sernl/safix/v0.10.1";

  outputs =
    { safix, ... }:
    {
      safix.lib = safix.lib.mkVault {
        modules = [ ./secrets.nix ];
        root = ./.;
      };
    };
}
```

Write your own declaration, with a placeholder recipient that step 4 replaces:

```console
$ cat > "safix/users/$ME.nix" <<EOF
{
  flake.safix.users.$ME = {
    recipient = "age1exampleaaa00000000000000000000000000000000000000000000000";
    carries = { };
    private = { };
  };
}
EOF
```

Write `secrets.nix`; the shell fills in `$ME` and `$MAC_RECIPIENT`:

```console
$ cat > secrets.nix <<EOF
{
  imports = [ ./safix/users/$ME.nix ];

  flake.safix.machines.runbook-mac = {
    recipient = "$MAC_RECIPIENT";
    recipientNote = "the Mac under test, the age form of its ed25519 host key";
    owner = "$ME";
  };

  flake.safix.users.$ME.private.runbook-token = {
    owner = "$ME";
    mode = "0440";
    restartUnits = [ "org.nixos.safix-runbook-reader" ];
  };
  flake.safix.users.$ME.sharedWith.runbook-mac.runbook-token = { };

  flake.safix.users.$ME.private.runbook-ssh.generator.type = "ssh_private_key";
}
EOF
$ git add -A
$ git commit -qm "runbook: throwaway vault"
```

Expected: the commit succeeds.
Stop if `git commit` refuses.

### 4. Mint the throwaway identity and write the values

```console
$ safix keygen
```

Expected: `safix: appended an identity for <you> to <...>/safix-runbook/identity/keys.txt`, then a recipient beginning `age1`.
Stop if the path it names is not under `$RUNBOOK/identity`.

Put the printed recipient in place of the placeholder, then commit, write the policy and the value:

```console
$ R="$(sed -n 's/^# public key: //p' "$SAFIX_AGE_KEY_FILE" | head -n 1)"
$ perl -pi -e "s/age1exampleaaa0+/$R/" "safix/users/$ME.nix"
$ grep recipient "safix/users/$ME.nix"
```

Expected: the `recipient` line holds the recipient `keygen` printed.
Then:

```console
$ git commit -qam "runbook: the operator's recipient"
$ safix fix
$ git add -A
$ git commit -qm "runbook: recipient policy"
$ safix set "$ME" runbook-token
$ safix check
```

Type `runbook-value-1` twice when `set` prompts.
Expected: `fix` prints `safix: wrote <...>/.sops.yaml`; `set` ends with `committed <hash> — the value is not in the message.`; `check` names `runbook-ssh` as holding no value and nothing else.
`runbook-ssh` is filled in step 12.
Stop on any other finding.

### 5. Wire the module into your nix-darwin flake

In your nix-darwin flake, add two inputs:

```nix
{
  inputs = {
    safix.url = "github:sernl/safix/v0.10.1";
    safix-runbook.url = "git+file:///Users/YOU/safix-runbook/vault";
    safix-runbook.inputs.safix.follows = "safix";
  };
}
```

Replace `YOU` with your login name.
Your `outputs` function must bind the inputs as `{ ... }@inputs`, and your configuration's `modules` list gains `(import ./safix-runbook.nix inputs)`.
Write `safix-runbook.nix` beside your `flake.nix` and `git add` it, because a flake reads only files git tracks:

```nix
inputs:
{ config, ... }:
{
  imports = [ inputs.safix.darwinModules.safix ];

  safix.flake = inputs.safix-runbook;
  safix.machine = "runbook-mac";
  safix.installer.log = [
    "keyImport"
    "secretChanges"
  ];

  safix.templates."runbook.env" = {
    content = "TOKEN=${config.safix.placeholder.runbook-token}\n";
    mode = "0400";
  };

  launchd.daemons.safix-runbook-reader = {
    script = ''
      /bin/wait4path /run/safix/runbook-token
      exec /bin/sleep 86400
    '';
    serviceConfig.RunAtLoad = true;
    serviceConfig.KeepAlive = true;
  };
}
```

The reader daemon reads nothing; it exists so that a restart has a process ID to change.

### 6. First activation

```console
$ cd <your nix-darwin flake>
$ sudo darwin-rebuild switch --flake .#<name> 2>&1 | tee "$RUNBOOK/activation-1.log"
```

Expected, in this order in the output:

1. `installing safix secrets...`
2. `safix: imported /etc/ssh/ssh_host_ed25519_key`
3. `safix: runbook-token changed` and `safix: runbook.env changed`: on a first install every entry counts as changed, and nothing is restarted because nothing was running.
4. `setting up launchd services...`, then `creating service org.nixos.safix-install-secrets` and `creating service org.nixos.safix-runbook-reader`.

The command exits zero, and no line says `safix: secret installation failed during activation; the refusal is above.`
Stop on that line, on any line beginning `safix::`, or on a non-zero exit.

### 7. Inspect the store

```console
$ mount | grep safix.d
$ sudo stat -f '%Sp %Su:%Sg' /private/var/run/safix.d
$ readlink /run/safix
$ sudo ls /run/safix.d
$ sudo stat -f '%Sp %Su:%Sg' /run/safix.d/age-keys.txt
$ sudo stat -f '%Sp %Su:%Sg' /run/safix/runbook-token
$ sudo stat -f '%Sp %Su:%Sg' /run/safix/runbook.env
$ sudo sh -c 'printf "TOKEN=%s\n" "$(cat /run/safix/runbook-token)" | cmp - /run/safix/runbook.env' && echo renders
$ sysctl vm.swapusage
```

Expected:

- `mount` shows a `tmpfs` on `/private/var/run/safix.d` whose options include `nodev`, `nosuid` and `noexec`.
- The store root is `drwxr-x--x root:wheel`, mode `0751`.
- `readlink` prints `/run/safix.d/<N>`, a number.
- `ls` lists exactly one number and `age-keys.txt`: the activation published one generation, the daemon loaded in step 6 published the next, and `keepGenerations` defaults to one.
- `age-keys.txt` is `-rw------- root:wheel`.
- `runbook-token` is `-r--r----- <you>:wheel`: owner and mode as declared in `secrets.nix`, and group `wheel` because no group was declared and gid 0 is `wheel`.
- `runbook.env` is `-r-------- root:wheel`.
- The `cmp` line prints `renders`: the template holds `TOKEN=` followed by the value, and no value was printed.
- `vm.swapusage` ends in `(encrypted)`.

Stop on any difference.

### 8. Inspect the daemons

```console
$ sudo launchctl print system/org.nixos.safix-install-secrets | grep -E 'state|runs|last exit code'
$ sudo tail -n 5 /var/log/safix-install-secrets.log
$ sudo launchctl print system/org.nixos.safix-runbook-reader | grep -E 'state|pid'
$ pgrep -lf 'wait4path /run/safix' || echo "not waiting"
```

Expected: the installer daemon's `last exit code = 0`; its log holds `safix: imported /etc/ssh/ssh_host_ed25519_key` and no `changed` line, because its run found the values unchanged; the reader's `state = running` with a `pid`; and `not waiting`.
Record the reader's pid as P1.
Stop if the installer daemon's last exit code is not 0.

### 9. Change the value and re-activate

```console
$ cd "$RUNBOOK/vault"
$ safix set "$ME" runbook-token
$ cd <your nix-darwin flake>
$ nix flake update safix-runbook
$ sudo darwin-rebuild switch --flake .#<name> 2>&1 | tee "$RUNBOOK/activation-2.log"
$ readlink /run/safix
$ sudo ls /run/safix.d
$ sudo launchctl print system/org.nixos.safix-runbook-reader | grep -E 'state|pid'
```

Type `runbook-value-2` twice.
Expected:

- The activation prints `safix: runbook-token changed` and `safix: runbook.env changed`, and `reloading service org.nixos.safix-install-secrets`, because the manifest changed.
- The generation number is higher than in step 7, and `ls` lists exactly one number and `age-keys.txt`, so the old generation is gone.
- The reader's pid differs from P1, which is `launchctl kickstart -k system/org.nixos.safix-runbook-reader` having run.

Record the new pid as P2.
Stop if the pid is unchanged or two generations are listed.

### 10. A failed restart names the job

Add a label that no daemon carries to the entry's restart list, in `$RUNBOOK/vault/secrets.nix`:

```nix
restartUnits = [
  "org.nixos.safix-runbook-reader"
  "org.nixos.safix-runbook-missing"
];
```

```console
$ cd "$RUNBOOK/vault"
$ git commit -qam "runbook: a label nothing loads"
$ safix set "$ME" runbook-token
$ cd <your nix-darwin flake>
$ nix flake update safix-runbook
$ sudo darwin-rebuild switch --flake .#<name> > "$RUNBOOK/activation-3.log" 2>&1; echo "exit $?"
$ cat "$RUNBOOK/activation-3.log"
$ sudo launchctl print system/org.nixos.safix-runbook-reader | grep -E 'pid'
```

Type `runbook-value-3` twice.
Expected:

- A refusal whose code line is `safix::document_operation`.
- Its message reads `validate installation failed for <manifest>: service manager refused a post-publication hook; the new values are published, and these jobs were not restarted: 'system/org.nixos.safix-runbook-missing'`, then launchctl's exit status in parentheses.
- The rest of the activation runs, then prints `safix: secret installation failed during activation; the refusal is above.`, and the exit status is not 0.

The reader's pid differs from P2: the label that exists was still restarted.
Stop if the refusal names the reader, or does not appear.

Then remove the missing label again from `$RUNBOOK/vault/secrets.nix` and commit it there with `git commit -qam`; in your nix-darwin flake, run `nix flake update safix-runbook` and switch.
Expected: a zero exit and no `changed` line, because the values did not change.

### 11. A hung installation is stopped at its bound

`safix.installer.timeout`, added in safix 0.5.3, bounds every installation: the activation's and the launchd job's.
This step replaces the installer with a stand-in that never finishes, under a five-second bound, through the module's own option `safix.installer.package`.
The stand-in runs the real `safix` for every verb except `install`, and `safix.installer.validationPackage` keeps the real package, so the manifest is still validated when it is built.
Nothing on disk outside your nix-darwin flake changes, and the host key is untouched.

First confirm that the bound runs the `timeout` from the Nix store rather than one on the Mac's `PATH`:

```console
$ cd <your nix-darwin flake>
$ INSTALLER="$(nix eval --raw .#darwinConfigurations.<name>.config.system.build.safix-installer)"
$ grep -o '/nix/store/[^ ]*-coreutils-[^/ ]*/bin/timeout' "$INSTALLER"
$ test -x "$(grep -o '/nix/store/[^ ]*-coreutils-[^/ ]*/bin/timeout' "$INSTALLER" | head -n 1)" && echo executable
```

Expected: one absolute path ending in `/bin/timeout` under a `coreutils` store path, then `executable`.
macOS ships no `timeout` command, and the module does not need one.
Stop if `grep` prints nothing.

Write `safix-runbook-hung.nix` beside `safix-runbook.nix`, `git add` it, and add `(import ./safix-runbook-hung.nix inputs)` to your configuration's `modules` list:

```nix
inputs:
{ pkgs, ... }:
let
  real = inputs.safix.packages.${pkgs.stdenv.hostPlatform.system}.safix;
in
{
  safix.installer.timeout = 5;
  safix.installer.package = pkgs.writeShellScriptBin "safix" ''
    if [ "''${1:-}" = install ]; then
      exec ${pkgs.coreutils}/bin/sleep 600
    fi
    exec ${real}/bin/safix "$@"
  '';
}
```

Then record the published generation and switch:

```console
$ readlink /run/safix > "$RUNBOOK/before-hung"
$ sudo darwin-rebuild switch --flake .#<name> > "$RUNBOOK/activation-hung.log" 2>&1; echo "exit $?"
$ cat "$RUNBOOK/activation-hung.log"
```

Expected, read from the module and not observed on a Mac:

- `installing safix secrets...`, then about five seconds later `safix: the installation was stopped after safix.installer.timeout (5 s); the store holds its previous generation, or the new one whole if it was published before the stop`.
- The activation does not stop there: the remaining fragments run, including `setting up launchd services...` and `reloading service org.nixos.safix-install-secrets`, because the job's script changed.
- The last line is `safix: secret installation failed during activation; the refusal is above.`, and the exit status is not 0, because `postActivation` exits 1 after recording the failure.

Stop if the switch has not returned 30 seconds after `installing safix secrets...`: the bound did not act.
Record it, wait for the switch to return, at most ten minutes when the stand-in's `sleep 600` ends, and back out with the stand-in row of the safety section.

The reload ran the job once under the same stand-in; give it the same five seconds, then:

```console
$ sleep 20
$ sudo launchctl print system/org.nixos.safix-install-secrets | grep -E 'state|runs|last exit code'
$ sudo tail -n 3 /var/log/safix-install-secrets.log
$ readlink /run/safix | cmp - "$RUNBOOK/before-hung" && echo "same generation"
$ sudo grep -qx runbook-value-3 /run/safix/runbook-token && echo "previous value readable"
```

Expected: `last exit code = 124`, the log's last lines hold the same `stopped after safix.installer.timeout (5 s)` line, `same generation`, and `previous value readable`.
`124` is the status `timeout` gives a command it stopped, and the module passes it on unchanged.
Stop if the generation changed or the value is not readable.

Restore the real installer: remove `(import ./safix-runbook-hung.nix inputs)` from the `modules` list, delete `safix-runbook-hung.nix`, `git add -A`, and switch:

```console
$ sudo darwin-rebuild switch --flake .#<name> > "$RUNBOOK/activation-restored.log" 2>&1; echo "exit $?"
$ grep -c 'stopped after safix.installer.timeout' "$RUNBOOK/activation-restored.log"
$ sleep 5
$ sudo launchctl print system/org.nixos.safix-install-secrets | grep -E 'last exit code'
$ readlink /run/safix; cat "$RUNBOOK/before-hung"
$ sudo grep -qx runbook-value-3 /run/safix/runbook-token && echo "value readable"
```

Expected: `exit 0`, a count of `0`, `last exit code = 0`, a generation number higher than the one recorded in `before-hung`, and `value readable`.
Stop on any difference, and do not continue with the stand-in in place.

### 12. Disk staging on macOS

The installer's store is the tmpfs of step 7.
This refusal test assumes the administrator has **not** mounted a [private tmpfs for your account](../macs-without-nix.md#install-for-one-account).
If one is mounted, run only the first generation command and `safix check`; expect generation to succeed without the flag.

```console
$ cd "$RUNBOOK/vault"
$ safix generate "$ME" runbook-ssh
$ safix generate --allow-disk-staging "$ME" runbook-ssh
$ ls -d "$TMPDIR"/safix-stage-* 2>/dev/null || echo "no staging root left"
$ safix check
```

Expected:

- The first refuses with `safix::staging_not_memory_backed`, its message beginning `no memory-backed filesystem is available to stage plaintext on; nothing ran.` and listing `/dev/shm` under `Tried:`.
- The second ends with `1 generator(s) ran.`, and `ls` prints `no staging root left`.
- `check` prints `safix: no drift. The policy, the recipients and the values all agree with the declarations.`

Stop if generation succeeds without the flag and without the private tmpfs.

### 13. Reboot

Restart the Mac, log in, open the working shell again (step 1), then:

```console
$ mount | grep safix.d
$ readlink /run/safix
$ sudo ls /run/safix.d
$ sudo stat -f '%Sp %Su:%Sg' /run/safix/runbook-token /run/safix/runbook.env
$ sudo launchctl print system/org.nixos.safix-install-secrets | grep -E 'state|runs|last exit code'
$ sudo tail -n 5 /var/log/safix-install-secrets.log
$ sudo launchctl print system/org.nixos.safix-runbook-reader | grep -E 'state|pid'
$ pgrep -lf 'wait4path /run/safix' || echo "not waiting"
```

The store is a tmpfs, so it and every value in it are gone when the Mac shuts down; nothing of it is kept on disk.
What this step observes is the launchd job mounting a new tmpfs at boot and installing the values into it again.

Expected:

- A tmpfs is mounted at `/private/var/run/safix.d` again, and `/run/safix` points at a generation that `ls` lists beside `age-keys.txt`.
- Both files carry the modes and owners of step 7.
- The installer daemon shows `last exit code = 0`, and its log's last lines hold `safix: imported /etc/ssh/ssh_host_ed25519_key` and `changed` lines for both entries.
- The reader is running, and `not waiting` was printed.

Record the generation number: it is 1 if macOS cleared `/private/var/run` at boot, and one more than before if the old symlink survived; either is a pass.
If `pgrep` prints a `wait4path` process, the reader is still waiting for a file that exists: record it as a failure of this row.
`/bin/wait4path` was written to wait for mount points, and whether it notices a file created inside a mount after that mount appeared has not been observed.

### 14. Run the integration suite on the Mac

The hosted macOS runner cannot apply the generator sandbox, so 25 tests skip there; this Mac can apply it.
This step changes nothing on the system, and its duration on a Mac has not been measured.

```console
$ git clone -q https://github.com/sernl/safix "$RUNBOOK/src"
$ cd "$RUNBOOK/src" && git checkout -q v0.10.1
$ nix build -L .#checks.aarch64-darwin.safix-integration > "$RUNBOOK/integration.log" 2>&1; echo "exit $?"
$ grep -A40 'skipped for want of the envelope' "$RUNBOOK/integration.log"
$ grep -E 'test .* FAILED$' "$RUNBOOK/integration.log"
$ grep -E 'test result:' "$RUNBOOK/integration.log" | grep -vc ' ok\.'
$ grep -E 'one_generator_sees_neither_the_stdin_nor_the_descriptors_of_another|a_keyboard_interrupt_while_sops_creates_the_file_is_an_interruption' "$RUNBOOK/integration.log"
$ grep -E 'test [a-z_:]*rotat[a-z_]* \.\.\. ' "$RUNBOOK/integration.log" | grep -vc ' ok$'
$ grep -A80 'Running tests/typed_generators.rs' "$RUNBOOK/integration.log" | grep -E 'test .* \.\.\. |test result' | sed '/test result/q'
```

`nix build -L` prefixes every line of the build's log with the derivation's name, so no pattern here is anchored at the start of a line.
The build writes nothing to the screen while it runs; `tail -f "$RUNBOOK/integration.log"` in terminal B follows it.

Expected:

- `exit 0`.
- `0 test(s) skipped for want of the envelope`, with no test name listed under it.
- No line ending `FAILED`, and `0` from the count of `test result:` lines that do not read `ok.`.
- Both named tests followed by `... ok`.
- `0`: every test whose name contains `rotat` passed.
- Every test of the `typed_generators` target followed by `... ok`.

Record the count printed, the name of every failing test, and the lines for each named test.
A count other than 0 names the tests this Mac skipped; record them.

### 15. Watch one generator's view of another's descriptors

```console
$ nix build .#checks.aarch64-darwin.safix-generate-isolation --print-build-logs > "$RUNBOOK/isolation.log" 2>&1; echo "exit $?"
$ grep -E 'one_generator_sees_neither|skipped for want of the envelope' "$RUNBOOK/isolation.log"
```

Expected: `exit 0`, the test followed by `... ok`, and the test not named as skipped.
This test has each generator list its own descriptors through `/dev/fd` and asserts that the one running last sees none of the first one's.
If the build was already in the store from step 14, `nix build` prints nothing; add `--rebuild` to run it again.

### 16. Whether macOS marks a downloaded archive

```console
$ mkdir -p "$RUNBOOK/dl" && cd "$RUNBOOK/dl"
$ curl -fLO https://github.com/sernl/safix/releases/download/v0.10.1/safix-0.10.1-aarch64-apple-darwin.tar.gz
$ xattr -l safix-0.10.1-aarch64-apple-darwin.tar.gz
$ mkdir curl && tar -xzf safix-0.10.1-aarch64-apple-darwin.tar.gz -C curl
$ xattr -l curl/safix-0.10.1-aarch64-apple-darwin/safix
```

Then download the same archive in Safari from the release page into `~/Downloads`, and run:

```console
$ xattr -l ~/Downloads/safix-0.10.1-aarch64-apple-darwin.tar.gz
$ mkdir browser && tar -xzf ~/Downloads/safix-0.10.1-aarch64-apple-darwin.tar.gz -C browser
$ xattr -l browser/safix-0.10.1-aarch64-apple-darwin/safix
$ rm ~/Downloads/safix-0.10.1-aarch64-apple-darwin.tar.gz
```

Expected: nothing to compare against, because [Verifying a release](../verifying-a-release.md) leaves both cases unstated.
Record, for each of the four `xattr -l` commands, whether it lists `com.apple.quarantine`.
If you use another browser as well, record its name and the same two lines.

### 17. Disable the module, remove it, and clean up

Run this step from your nix-darwin flake's directory.
First disable the module and keep it imported: in `safix-runbook.nix`, add the line `safix.enable = false;`, then:

```console
$ sudo darwin-rebuild switch --flake .#<name> 2>&1 | tee "$RUNBOOK/activation-4.log"
$ ls /Library/LaunchDaemons | grep -E 'safix-install' || echo "no installer daemon"
$ mount | grep safix.d || echo "no store mounted"
$ ls -ld /run/safix /private/var/run/safix.d /var/log/safix-install-secrets.log 2>&1
```

Expected from the code, and not observed on a Mac:

- `safix: removed the launchd job /Library/LaunchDaemons/org.nixos.safix-install-secrets.plist` and `safix: removed /run/safix`.
- `safix: unmounted and removed /private/var/run/safix.d`, or, when macOS refuses the unmount, `safix: emptied /private/var/run/safix.d, the host identity copy included, but macOS would not unmount it.` followed by a `safix: finish with:` line.
- `safix: removed /var/log/safix-install-secrets.log`, and no line beginning `safix::`.
- `no installer daemon`, `no store mounted`, and `ls` reporting that none of the three paths exists.

Record which of the two unmount lines appeared.
If the store stayed mounted, record `sudo ls -A /private/var/run/safix.d`, which is expected to print nothing, then run the printed `finish with` command.

Now remove `(import ./safix-runbook.nix inputs)` from your modules list and the two inputs from your nix-darwin flake, delete `safix-runbook.nix`, then:

```console
$ sudo darwin-rebuild switch --flake .#<name> 2>&1 | tee "$RUNBOOK/activation-5.log"
$ ls /Library/LaunchDaemons | grep -E 'safix' || echo "no safix daemons"
```

Expected: `removing service org.nixos.safix-runbook-reader` in the activation, and `no safix daemons`.
Then clean up what is left; each command is harmless when its path is already gone:

```console
$ sudo umount /private/var/run/safix.d 2>/dev/null; sudo rmdir /private/var/run/safix.d 2>/dev/null
$ sudo rm -f /run/safix /var/log/safix-install-secrets.log
$ rm -rf "$RUNBOOK"
$ mount | grep safix.d || echo "no store mounted"
$ ls /run/safix /run/safix.d 2>&1
```

Expected: `no store mounted`, and `ls` reports that neither path exists.

## Measurements

Copy this table and fill in the observed column.

| Row | Step | Expected | Observed | Pass or fail |
| --- | --- | --- | --- | --- |
| D0 | Prerequisites | macOS, nix-darwin revision, Nix, `safix 0.5.2` or later, ssh-to-age version recorded | | |
| D1 | 6 | Installer runs inside the activation, before `setting up launchd services...`; `imported` and both `changed` lines; zero exit | | |
| D2 | 7 | tmpfs at `/private/var/run/safix.d` with `nodev`, `nosuid`, `noexec` | | |
| D3 | 7 | Store root `drwxr-x--x root:wheel` | | |
| D4 | 7 | `/run/safix` names one generation; only that number and `age-keys.txt` listed | | |
| D5 | 7 | `age-keys.txt` `-rw------- root:wheel` | | |
| D6 | 7 | `runbook-token` `-r--r----- <you>:wheel` | | |
| D7 | 7 | `runbook.env` `-r-------- root:wheel`, and `renders` | | |
| D8 | 7 | Swap reported `(encrypted)` | | |
| D9 | 8 | Installer daemon `last exit code = 0`, log has `imported` and no `changed`; reader running, not waiting | | |
| D10 | 9 | `changed` lines; generation number higher; one generation listed; reader pid changed | | |
| D11 | 10 | `safix::document_operation` naming `'system/org.nixos.safix-runbook-missing'` only; failure line; non-zero exit; reader pid changed | | |
| D12 | 10 | After the label is removed: zero exit, no `changed` line | | |
| D13 | 12 | `safix::staging_not_memory_backed` without the flag; generation with it; no staging root left | | |
| D14 | 13 | After reboot: store mounted, entries with step 7's modes, daemon exit 0, reader running and not waiting | | |
| D15 | 17 | With `enable = false`: the removal's `safix:` lines; installer daemon, link, log and store gone; no `safix::` line | | |
| D16 | 17 | Whether `umount` succeeded during activation; if not, the store was empty and the printed command finished it | | |
| D17 | 17 | After the module is removed and the clean-up: no safix daemons, nothing mounted, no `/run/safix`, no `/run/safix.d` | | |
| D18 | 14 | Integration suite: exit 0 and `0 test(s) skipped for want of the envelope`; the count printed | | |
| D19 | 14 | Integration suite: the name of every failing test, or none | | |
| D20 | 14 | `one_generator_sees_neither_the_stdin_nor_the_descriptors_of_another` and `a_keyboard_interrupt_while_sops_creates_the_file_is_an_interruption` ok | | |
| D21 | 14 | Every rotation test and every `typed_generators` test ok | | |
| D22 | 15 | `safix-generate-isolation`: exit 0, the test ok and not skipped | | |
| D23 | 16 | `com.apple.quarantine` present or absent on the archive and on the extracted command, for `curl` and for Safari | | |
| D24 | 11 | The installer script names `timeout` by an absolute `/nix/store/...-coreutils-.../bin/timeout` path, and that file is executable | | |
| D25 | 11 | Activation under the stand-in: the stop line naming `safix.installer.timeout (5 s)` about five seconds after `installing safix secrets...` | | |
| D26 | 11 | Activation under the stand-in: the remaining fragments ran, the failure line followed, and the exit status was not 0 | | |
| D27 | 11 | The launchd job under the stand-in: `last exit code = 124`, and its log holds the same stop line | | |
| D28 | 11 | Under the stand-in: `/run/safix` names the generation recorded before, and the previous value is readable | | |
| D29 | 11 | Restored: exit 0, no stop line, job `last exit code = 0`, a higher generation, the value readable | | |

## What to send back

Send the filled table, the prerequisite versions, the `activation-*.log` files, `integration.log`, `isolation.log`, and the output of steps 7, 8, 11, 13, 16 and 17.

Redaction rule: never send a PIN, a passphrase, a private key, a value, or the contents of `age-keys.txt`, `keys.txt` or any file under `/run/safix`.
safix's own output names entries, paths and recipients and never a value, so its lines need no redaction; this runbook runs no verb that prints a value, such as `safix get`.
From other tools' output, cut any line beginning `AGE-SECRET-KEY-`.
Cut the output of any `cat` or `sops` you ran yourself on a file under `/run/safix`, `/run/safix.d` or `$RUNBOOK/identity`.
The activation logs and the output of `stat`, `ls`, `mount`, `launchctl print` and `readlink` carry no secret.
Recipients beginning `age1` are public and may stay.
