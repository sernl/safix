# The phases and the copy delivery, on booted machines. All keys and values
# below are disposable fixtures.
#
# `safix-installer-phases-vm` boots one NixOS machine from a disk with a boot
# loader. Its first boot holds the activation phase, read by an activation
# step ordered after it, and a copy on the ramfs `/run/keys`; a switch to a
# configuration without the copy removes it. It then embeds an initrd identity
# from a file on the running machine, installs the boot entry of a
# configuration with an initrd entry, crashes and boots again: an initrd unit
# ordered after the installer records what it read, and stage 2 holds that
# the record matched, that the initrd store was ramfs, and that neither the
# store, its link nor the identity reached the root filesystem.
#
# `safix-finix-vm` boots a Finix machine with finix's own test driver and
# holds that its activation steps install a users-phase entry before the
# account that reads it is created, an activation-phase entry before a step
# that reads it, and a services-phase entry with its owner.
#
# Drilled red: dropping the `conflicts` edge on the initrd unit leaves the
# store in the booted system's /run; ordering the activation step after its
# reader leaves the reader's record empty; and dropping the record of copies
# leaves the copy at /run/keys after the switch.
{
  config,
  inputs,
  lib,
  ...
}:
let
  flakeConfig = config;
in
{
  perSystem =
    { pkgs, self', ... }:
    let
      fixture =
        pkgs.runCommand "safix-phases-fixture"
          {
            outputs = [
              "out"
              "earlyKey"
            ];
            nativeBuildInputs = [
              pkgs.age
              pkgs.sops
            ];
          }
          ''
            mkdir -p $out
            export HOME="$TMPDIR"
            age-keygen -pq=false -o $out/identity.txt 2>/dev/null
            age-keygen -pq=false -o "$earlyKey" 2>/dev/null
            host=$(age-keygen -y $out/identity.txt)
            initrd=$(age-keygen -y "$earlyKey")
            printf 'activation-token: activation-value\ncopied-token: copied-value\nuser-password: %s\nservice-token: service-value\n' \
              '$6$safix-vm$VHlET0mnTccqPLIVZZEB4kFdjuWnAqGqoeradXAWoDVEPJikXUJW43ob9lq3F/.yB.DHSn2eyt/dcWSY1Zsep.' > host.yaml
            for generation in initrd rotated; do
              { printf 'disk-key: '; head -c 32 /dev/urandom | base64; } > "$generation.yaml"
              sops encrypt --age "$initrd" "$generation.yaml" > "$out/$generation.yaml"
            done
            sops encrypt --age "$host" host.yaml > $out/host.yaml
            export SOPS_AGE_KEY_FILE=$earlyKey
            for generation in initrd rotated; do
              sops decrypt --extract '["disk-key"]' "$out/$generation.yaml" | sha256sum | cut -d' ' -f1 > "$out/$generation.digest"
            done
          '';
      entry = document: key: extra: {
        ${key} = {
          inherit key;
          mode = "0400";
          sopsFile = "${fixture}/${document}";
        }
        // extra;
      };
      projection = entries: {
        violations = [ ];
        materialize = _args: _cfg: entries;
      };
      activationToken = entry "host.yaml" "activation-token" { neededFor = "activation"; };
      copiedToken = entry "host.yaml" "copied-token" {
        delivery = "copy";
        path = "/run/keys/copied-token";
        mode = "0440";
      };
      diskKey = generation: entry "${generation}.yaml" "disk-key" { neededFor = "initrd"; };

      initrdProbe = pkgs.writeShellScript "safix-initrd-probe" ''
        export PATH=${pkgs.coreutils}/bin
        {
          if sha256sum /run/safix-for-initrd/disk-key | cut -d' ' -f1 >/run/disk-key.digest; then
            echo match
          else
            echo mismatch
          fi
          stat -f -c %T /run/safix.d-for-initrd
          stat -L -c %a:%u /run/safix-for-initrd/disk-key
        } > /run/safix-initrd-probe 2>&1
      '';
      phases =
        sealed:
        pkgs.testers.runNixOSTest {
          name = if sealed then "safix-installer-sealed-vm" else "safix-installer-phases-vm";
          # A host brought up with nothing granted: it mints its identity at
          # its first activation, and a value encrypted to the recipient it
          # published installs once a configuration grants it.
          nodes.fresh =
            { lib, ... }:
            {
              imports = [ flakeConfig.flake.nixosModules.safix ];
              environment.systemPackages = [ pkgs.sops ];
              safix = {
                lib = projection { };
                user = "alice";
                hostname = "fresh";
                identity.keyFile = "/var/lib/safix/identity.txt";
                identity.generateKey = true;
                installer.package = self'.packages.safix;
              };
              specialisation.granted.configuration.safix = {
                lib = lib.mkForce (projection {
                  granted = {
                    key = "granted";
                    mode = "0400";
                    sopsFile = "/var/lib/safix-fixture/granted.yaml";
                  };
                });
                installer.validate = false;
              };
            };

          nodes.machine =
            { lib, extendModules, ... }:
            {
              imports = [ flakeConfig.flake.nixosModules.safix ];
              virtualisation = {
                useBootLoader = true;
                useEFIBoot = true;
                mountHostNixStore = true;
                emptyDiskImages = [ 1024 ];
                tpm.enable = true;
              };
              boot.loader.systemd-boot.enable = true;
              boot.initrd.compressor = "zstd";
              environment.systemPackages = [
                self'.packages.safix
                pkgs.zstd
                pkgs.age
                pkgs.cryptsetup
                pkgs.sops
              ];
              environment.etc."safix-identity.txt" = {
                source = "${fixture}/identity.txt";
                mode = "0400";
              };
              safix = {
                lib = projection (activationToken // copiedToken);
                user = "alice";
                hostname = "vm";
                identity.keyFile = "/etc/safix-identity.txt";
                installer = {
                  package = self'.packages.safix;
                  validate = true;
                };
              };
              system.activationScripts.safixActivationProbe =
                lib.stringAfter [ "safixInstallActivationSecrets" ]
                  ''
                    {
                      if [ "$(cat /run/safix-for-activation/activation-token)" = activation-value ]; then
                        echo match
                      else
                        echo mismatch
                      fi
                      stat -L -c %a:%u /run/safix-for-activation/activation-token
                    } > /run/safix-activation-probe 2>&1 || true
                  '';

              specialisation.withoutCopy.configuration.safix.lib = lib.mkForce (projection activationToken);
              system.build.withoutTPM =
                (extendModules {
                  modules = [ { virtualisation.tpm.enable = lib.mkForce false; } ];
                }).config.system.build.vm;
              system.build.encryptedRoots =
                let
                  encrypted =
                    generation: upgraded:
                    (extendModules {
                      modules = [
                        {
                          specialisation = lib.mkForce { };
                          safix.lib = lib.mkForce (
                            projection (activationToken // lib.optionalAttrs (generation != null) (diskKey generation))
                          );
                          boot.kernelPackages = lib.mkIf upgraded (lib.mkForce pkgs.linuxPackages_6_12);
                          virtualisation.rootDevice = "/dev/mapper/safixroot";
                          boot.initrd.luks.devices = lib.mkOverride 5 {
                            safixroot = {
                              device = "/dev/vdb";
                              keyFile = lib.mkIf (generation != null) "/run/safix-for-initrd/disk-key";
                            };
                          };
                          safix.initrd =
                            if generation == null then
                              { }
                            else if sealed then
                              {
                                identity.sealedFrom = "/var/lib/safix/early.cred";
                              }
                            else
                              {
                                identity.keyFile = "/etc/safix/initrd-identity";
                                identity.embedFrom = "/var/lib/safix/initrd-identity";
                                acceptUnencryptedIdentity = true;
                              };
                          boot.initrd.systemd.storePaths = [ initrdProbe ];
                          boot.initrd.systemd.paths.recovery-probe = {
                            wantedBy = [ "sysinit.target" ];
                            unitConfig.DefaultDependencies = false;
                            pathConfig.PathExistsGlob = "/run/systemd/ask-password/ask.*";
                          };
                          boot.initrd.systemd.services.recovery-probe = {
                            unitConfig.DefaultDependencies = false;
                            serviceConfig = {
                              Type = "oneshot";
                              RemainAfterExit = true;
                              ExecStart = pkgs.writeShellScript "safix-recovery-probe" ''
                                for file in /run/systemd/ask-password/ask.*; do
                                  while read -r line; do
                                    case "$line" in
                                      Id=cryptsetup:*) echo 'safix: disk passphrase requested' >/dev/console ;;
                                    esac
                                  done <"$file"
                                done
                              '';
                            };
                          };
                          boot.initrd.systemd.services.safix-initrd-probe = lib.mkIf (generation != null) {
                            wantedBy = [ "sysinit.target" ];
                            after = [ "safix-install-initrd-secrets.service" ];
                            requires = [ "safix-install-initrd-secrets.service" ];
                            before = [ "sysinit.target" ];
                            unitConfig.DefaultDependencies = false;
                            serviceConfig = {
                              Type = "oneshot";
                              ExecStart = "${initrdProbe}";
                            };
                          };
                        }
                      ];
                    }).config.system.build.toplevel;
                in
                {
                  initrd = encrypted "initrd" false;
                }
                // lib.optionalAttrs sealed {
                  upgrade = encrypted "initrd" true;
                  rotated = encrypted "rotated" true;
                  removed = encrypted null false;
                };
            };

          testScript =
            { nodes, ... }:
            let
              specialisations = "${nodes.machine.system.build.toplevel}/specialisation";
              roots = lib.mapAttrs (_: toString) nodes.machine.system.build.encryptedRoots;
            in
            ''
              import os
              from datetime import timedelta
              from test_driver.machine import QemuStartCommand

              # One machine at a time, so a loaded build host boots each
              # within the driver's bound on the guest shell.
              fresh.start()
              fresh.wait_for_unit("multi-user.target")

              with subtest("a host with nothing granted mints its identity and publishes its recipient"):
                  fresh.succeed("test -f /var/lib/safix/identity.txt")
                  fresh.fail("${self'.packages.safix}/bin/safix host seal-initrd /var/lib/safix/absent.cred --generate")
                  fresh.fail("test -e /var/lib/safix/absent.cred")
                  assert fresh.succeed("stat -c %a:%u /var/lib/safix/identity.txt").strip() == "600:0"
                  assert fresh.succeed("stat -c %a /var/lib/safix/identity.txt.pub").strip() == "444"
                  recipient = fresh.succeed("cat /var/lib/safix/identity.txt.pub").strip()
                  derived = fresh.succeed("${pkgs.age}/bin/age-keygen -y /var/lib/safix/identity.txt").strip()
                  assert recipient == derived and recipient.startswith("age1"), (recipient, derived)
                  fresh.fail("test -e /run/safix")

              with subtest("a value encrypted to the published recipient installs once granted"):
                  fresh.succeed(
                      "mkdir -p /var/lib/safix-fixture && printf 'granted: enrolled-value\\n' > /tmp/granted.yaml"
                      f" && sops encrypt --age {recipient} --input-type yaml --output-type yaml /tmp/granted.yaml"
                      " > /var/lib/safix-fixture/granted.yaml && rm /tmp/granted.yaml"
                  )
                  fresh.succeed("${nodes.fresh.system.build.toplevel}/specialisation/granted/bin/switch-to-configuration test")
                  assert fresh.succeed("cat /run/safix/granted") == "enrolled-value"
                  assert fresh.succeed("cat /var/lib/safix/identity.txt.pub").strip() == recipient, "the identity was not replaced"
              fresh.shutdown()

              machine.start()
              machine.wait_for_unit("multi-user.target")

              with subtest("the activation phase is installed before the step that reads it"):
                  probe = machine.succeed("cat /run/safix-activation-probe").split()
                  assert probe == ["match", "400:0"], probe
                  machine.succeed("findmnt -n -o FSTYPE /run/safix.d-for-activation | grep -qx ramfs")

              with subtest("a copy is a regular file with its mode, on the ramfs it was placed on"):
                  machine.succeed("test -f /run/keys/copied-token && ! test -L /run/keys/copied-token")
                  assert machine.succeed("stat -c %a:%u /run/keys/copied-token").strip() == "440:0"
                  assert machine.succeed("cat /run/keys/copied-token") == "copied-value"
                  machine.succeed("grep -q /run/keys/copied-token /run/safix.d/copies.json")
                  machine.fail("grep -q copied-value /run/safix.d/copies.json")

              with subtest("a copy whose entry is gone is removed by the next switch"):
                  machine.succeed("${specialisations}/withoutCopy/bin/switch-to-configuration test")
                  machine.fail("test -e /run/keys/copied-token")
                  machine.fail("grep -q /run/keys/copied-token /run/safix.d/copies.json")

              with subtest("only a TPM credential can replace an enrolled identity"):
                  machine.succeed("install -d -m 0700 /var/lib/safix")
                  seal = "safix host seal-initrd /var/lib/safix/early.cred"
                  read = "systemd-creds decrypt --name=safix-initrd /var/lib/safix/early.cred - | age-keygen -y"
                  generated = machine.succeed(seal + " --generate").strip()
                  assert generated.startswith("age1") and machine.succeed(read).strip() == generated
                  machine.fail(seal + " </dev/null")
                  assert machine.succeed(read).strip() == generated
                  machine.fail(seal + " --generate")
                  machine.fail(seal + " <${fixture.earlyKey}")
                  assert machine.succeed(read).strip() == generated
                  imported = machine.succeed(seal + " --replace <${fixture.earlyKey}").strip()
                  assert machine.succeed(read.replace("early.cred", "early.cred.previous")).strip() == generated
                  machine.fail(seal + " --generate --replace")
                  machine.succeed(seal + " <${fixture.earlyKey}")
                  assert imported == machine.succeed("age-keygen -y ${fixture.earlyKey}").strip()
                  assert imported != generated and machine.succeed(read).strip() == imported
                  for kind in ("host", "null"):
                      machine.succeed(
                          f"systemd-creds encrypt --with-key={kind} --name=safix-initrd "
                          "${fixture.earlyKey} /var/lib/safix/other.cred"
                      )
                      machine.fail("safix host verify-initrd /var/lib/safix/other.cred")
                      machine.succeed("rm /var/lib/safix/other.cred")
                  machine.succeed("safix host verify-initrd /var/lib/safix/early.cred")
                  machine.succeed("cp /var/lib/safix/early.cred /var/lib/safix/damaged.cred && truncate -s 40 /var/lib/safix/damaged.cred")
                  machine.fail("safix host verify-initrd /var/lib/safix/damaged.cred")

              with subtest("the initrd key opens the LUKS root and is retired before switching roots"):
                  if not ${if sealed then "True" else "False"}:
                      machine.succeed("install -D -m 0400 ${fixture.earlyKey} /var/lib/safix/initrd-identity")
                  machine.succeed(
                      "set -o pipefail; export SOPS_AGE_KEY_FILE=${fixture.earlyKey};"
                      " key() { sops decrypt --extract '[\"disk-key\"]' ${fixture}/initrd.yaml; };"
                      " key | cryptsetup luksFormat --batch-mode --pbkdf pbkdf2 --iter-time 50 --key-file - /dev/vdb"
                      " && key | cryptsetup open --key-file - /dev/vdb safixroot"
                  )
                  machine.fail("cryptsetup open --test-passphrase --key-file /dev/urandom --keyfile-size 32 /dev/vdb")
                  if ${if sealed then "True" else "False"}:
                      machine.succeed(
                          "export SOPS_AGE_KEY_FILE=${fixture.earlyKey};"
                          " key() { sops decrypt --extract '[\"disk-key\"]' ${fixture}/$1.yaml; };"
                          " cryptsetup luksAddKey --pbkdf pbkdf2 --iter-time 50 --key-file <(key initrd) /dev/vdb <(key rotated)"
                      )
                  systems = ${builtins.toJSON roots}

                  def select_generation(name, generation):
                      target = systems[name]
                      link = f"system-{generation}-link"
                      machine.succeed(
                          f"cd /nix/var/nix/profiles && ln -sfn {target} {link} && ln -sfn {link} system"
                      )

                  select_generation("initrd", 2)
                  machine.succeed(
                      "mkfs.ext4 -q /dev/mapper/safixroot && mount --mkdir /dev/mapper/safixroot /run/new-root"
                      " && cp -ax /. /run/new-root && umount /run/new-root && cryptsetup close safixroot"
                  )
                  machine.succeed(f"{systems['initrd']}/bin/switch-to-configuration boot")
                  machine.succeed("sync")
                  machine.crash()
                  machine.wait_for_unit("multi-user.target")
                  machine.succeed("findmnt -n -o SOURCE / | grep -qx /dev/mapper/safixroot")
                  machine.succeed("cryptsetup status safixroot | grep -F /dev/vdb")
                  probe = machine.succeed("cat /run/safix-initrd-probe").split()
                  assert probe == ["match", "ramfs", "400:0"], probe
                  machine.fail("test -e /run/safix.d-for-initrd")
                  machine.fail("test -e /run/safix-for-initrd")
                  machine.fail("test -e /etc/safix/initrd-identity")
                  machine.fail("findmnt /run/safix.d-for-initrd")
                  machine.fail("test -e /etc/safix-initrd/identity.cred")
                  machine.succeed("cmp -s /run/disk-key.digest ${fixture}/initrd.digest")

              if ${if sealed then "True" else "False"}:
                  # The test ESP is 256 MiB. Retain the running and next generations.
                  machine.succeed("rm -f /nix/var/nix/profiles/system-1-link")
                  old_kernel = machine.succeed("uname -r")

                  def boot_generation(name, key):
                      select_generation(name, {"initrd": 2, "upgrade": 3, "rotated": 4}[name])
                      machine.succeed(f"{systems[name]}/bin/switch-to-configuration boot && sync")
                      machine.crash()
                      machine.wait_for_unit("multi-user.target")
                      machine.succeed("findmnt -n -o SOURCE / | grep -qx /dev/mapper/safixroot")
                      machine.succeed(f"cmp -s /run/disk-key.digest ${fixture}/{key}.digest")
                      machine.fail("test -e /run/safix-for-initrd || test -e /run/safix.d-for-initrd")

                  with subtest("a new kernel and a rotated LUKS slot both boot; the previous generation still works"):
                      boot_generation("upgrade", "initrd")
                      assert machine.succeed("uname -r") != old_kernel
                      machine.succeed("rm /nix/var/nix/profiles/system-2-link")
                      machine.succeed(f"{systems['upgrade']}/bin/switch-to-configuration boot")
                      boot_generation("rotated", "rotated")
                      machine.succeed("rm /nix/var/nix/profiles/system-3-link")
                      machine.succeed(f"{systems['rotated']}/bin/switch-to-configuration boot")
                      boot_generation("initrd", "initrd")
                      assert machine.succeed("uname -r") == old_kernel

                  with subtest("a missing or damaged credential leaves a bootable previous image"):
                      path = "/var/lib/safix/early.cred"
                      tree = "find /boot -type f -exec sha256sum {} + | sort"
                      before = machine.succeed(tree)
                      machine.succeed(f"mv {path} {path}.saved")
                      select_generation("rotated", 4)
                      for damage in (False, True):
                          if damage:
                              machine.succeed(f"head -c 32 {path}.saved > {path}")
                          machine.fail(f"{systems['rotated']}/bin/switch-to-configuration boot")
                          assert machine.succeed(tree) == before
                      select_generation("initrd", 2)
                      machine.succeed(f"mv {path}.saved {path} && sync")
                      machine.crash()
                      machine.wait_for_unit("multi-user.target")
                      machine.succeed("cmp -s /run/disk-key.digest ${fixture}/initrd.digest")

                  with subtest("neither the boot volume nor its unpacked images contain an identity or LUKS key"):
                      machine.succeed(
                          "set -eu; mount --mkdir -t ramfs -o mode=0700 ramfs /mnt; trap 'umount /mnt' EXIT;"
                          " export SOPS_AGE_KEY_FILE=${fixture.earlyKey};"
                          " grep '^AGE-SECRET-KEY-' $SOPS_AGE_KEY_FILE >/mnt/values;"
                          " for name in initrd rotated; do sops decrypt --extract '[\"disk-key\"]' ${fixture}/$name.yaml >>/mnt/values; echo >>/mnt/values; done;"
                          " cat /proc/sys/kernel/random/uuid >/boot/inspection-marker; sync /boot/inspection-marker;"
                          " scan() { LC_ALL=C tr '\\0' '\\n' <$(findmnt -n -o SOURCE /boot) | LC_ALL=C grep -aFf $1 >/dev/null; };"
                          " set -o pipefail; scan /boot/inspection-marker; rm /boot/inspection-marker;"
                          " rc=0; scan /mnt/values || rc=$?; test $rc = 1;"
                          " for file in /boot/EFI/nixos/*initrd*; do zstd -dcqf $file >/mnt/unpacked;"
                          " rc=0; LC_ALL=C grep -aFf /mnt/values /mnt/unpacked >/dev/null || rc=$?; test $rc = 1; done"
                      )

                  def recovery_boot():
                      machine.start()
                      machine.wait_for_console_text("safix: cannot open the TPM boot identity", timeout=timedelta(seconds=60))
                      machine.wait_for_console_text("safix: disk passphrase requested", timeout=timedelta(seconds=60))
                      machine.crash()

                  with subtest("a disk copy requests the recovery passphrase without the enrolled TPM"):
                      machine.crash()
                      normal = machine.start_command
                      os.environ["QEMU_OPTS"] = "-snapshot"
                      machine.start_command = QemuStartCommand("${lib.getExe nodes.machine.system.build.withoutTPM}")
                      recovery_boot()
                      machine.start_command = normal
                      os.environ["NIX_SWTPM_DIR"] = "cleared-tpm"
                      recovery_boot()
                      del os.environ["NIX_SWTPM_DIR"], os.environ["QEMU_OPTS"]
                      machine.wait_for_unit("multi-user.target")
                      machine.succeed("cmp -s /run/disk-key.digest ${fixture}/initrd.digest")

                  with subtest("a cleared TPM rejects the old credential and boots after explicit re-enrolment"):
                      machine.succeed("rm /var/lib/safix/early.cred.previous && ${pkgs.tpm2-tools}/bin/tpm2_clear")
                      machine.fail("safix host verify-initrd /var/lib/safix/early.cred")
                      assert machine.succeed(seal + " --replace <${fixture.earlyKey}").strip() == imported
                      boot_generation("initrd", "initrd")

                  with subtest("removing the initrd entry restores normal passphrase recovery"):
                      machine.crash()
                      os.environ["QEMU_OPTS"] = "-snapshot"
                      machine.start(allow_reboot=True)
                      machine.wait_for_unit("multi-user.target")
                      machine.succeed("rm /nix/var/nix/profiles/system-4-link")
                      machine.succeed(f"{systems['initrd']}/bin/switch-to-configuration boot")
                      select_generation("removed", 5)
                      machine.succeed(f"{systems['removed']}/bin/switch-to-configuration boot && sync")
                      machine.reboot()
                      machine.wait_for_console_text("safix: disk passphrase requested", timeout=timedelta(seconds=90))
                      machine.crash()
                      del os.environ["QEMU_OPTS"]
                      machine.wait_for_unit("multi-user.target")
                      machine.succeed("cmp -s /run/disk-key.digest ${fixture}/initrd.digest")

                  with subtest("an initrd with a null-key credential asks for recovery even on the original machine"):
                      machine.succeed(
                          "set -eu; cd /run; mkdir -p etc/safix-initrd;"
                          " systemd-creds encrypt --with-key=null --name=safix-initrd - etc/safix-initrd/identity.cred </dev/null;"
                          " echo etc/safix-initrd/identity.cred | ${pkgs.cpio}/bin/cpio -o -H newc >/boot/override.cpio;"
                          " for file in /boot/loader/entries/*.conf; do echo 'initrd /override.cpio' >>$file; done; sync"
                      )
                      machine.crash()
                      recovery_boot()
            '';
        };
    in
    {
      checks = lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux {
        safix-installer-phases-vm = phases false;
        safix-installer-sealed-vm = phases true;

        safix-finix-vm =
          let
            testLib = import "${inputs.finix}/tests/lib" {
              inherit (pkgs) lib;
              inherit pkgs;
            };
          in
          testLib.mkTest {
            name = "safix-finix-vm";
            nodes.machine =
              { config, lib, ... }:
              {
                imports = [ flakeConfig.flake.finixModules.safix ];
                services.getty.enable = true;
                services.mdevd.enable = true;
                safix = {
                  lib = projection (
                    activationToken
                    // entry "host.yaml" "user-password" { neededFor = "users"; }
                    // entry "host.yaml" "service-token" { owner = "observer"; }
                  );
                  user = "alice";
                  hostname = "finix";
                  identity.keyFile = "/run/safix-fixture-identity";
                  installer = {
                    package = self'.packages.safix;
                    validationPackage = self'.packages.safix;
                    validate = true;
                    afterActivation = [ "safixFixtureIdentity" ];
                  };
                };
                users.users.observer = {
                  isNormalUser = true;
                  passwordFile = config.safix.secrets.user-password.path;
                };
                system.activation.scripts.safixFixtureIdentity = lib.stringAfter [ "specialfs" ] ''
                  install -m 0400 ${fixture}/identity.txt /run/safix-fixture-identity
                '';
                system.activation.scripts.safixActivationProbe =
                  lib.stringAfter [ "safixInstallActivationSecrets" ]
                    ''
                      cat /run/safix-for-activation/activation-token > /run/safix-activation-probe || true
                    '';
              };
            testScript = ''
              machine.start()
              machine.wait_for_console_text("entering runlevel 2")

              with subtest("the users phase is installed before the account that reads it"):
                  machine.succeed("test -f /run/safix-for-users/user-password")
                  machine.succeed("grep -q '^observer:\$6\$safix-vm\$' /etc/shadow")

              with subtest("the activation phase is installed before the step that reads it"):
                  assert machine.succeed("cat /run/safix-activation-probe") == "activation-value"

              with subtest("the services phase is installed with its owner"):
                  assert machine.succeed("cat /run/safix/service-token") == "service-value"
                  assert machine.succeed("stat -L -c %U /run/safix/service-token").strip() == "observer"

              machine.shutdown()
            '';
          };
      };
    };
}
