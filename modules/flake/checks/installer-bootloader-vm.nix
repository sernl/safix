# What the boot loader's installation reads, and what hibernation writes, on
# booted machines. All keys and values below are disposable fixtures.
#
# `safix-installer-bootloader-vm` switches a systemd-boot machine and holds
# that a value taken from the activation phase is missing from the initrd on
# the first switch and stale after a rotation, that a bootloader-phase value is
# in the initrd the same switch writes, that `boot` leaves the running
# system's activation store alone, that switching back writes the older
# generation's value, that a failed installation leaves the boot partition
# unchanged, and that a new root entered the way `nixos-install` enters it gets
# the value too. Each initrd on the partition is decompressed and searched. It
# then boots that initrd, whose own unit reads the value, finds nothing of it in
# the booted system, and switches once more. A signal to the boot loader's
# program waits for the boot loader, and a store that cannot be removed fails.
#
# `safix-installer-bootloader-grub-vm` holds the same for a GRUB password file.
#
# `safix-hibernation-vm` installs a value into the ramfs store, hibernates, and
# finds the value in the swap disk from the host's side.
#
# Drilled red: returning the boot loader's definition unwrapped fails the first
# switch to a bootloader-phase entry, as the activation-phase one fails, and a
# destination equal to the entry's path leaves the value in the booted system's
# /run and refuses the switch after that boot.
{ config, lib, ... }:
let
  flakeConfig = config;
in
{
  perSystem =
    { pkgs, self', ... }:
    let
      grubHash = digit: "grub.pbkdf2.sha512.10000.${lib.concatStrings (lib.replicate 8 digit)}.FFFFFFFF";
      fixture =
        pkgs.runCommand "safix-bootloader-fixture"
          {
            nativeBuildInputs = [
              pkgs.age
              pkgs.sops
            ];
            # The second output is read by the test driver and never by a guest.
            outputs = [
              "out"
              "plain"
            ];
          }
          ''
            mkdir -p $out $plain
            export HOME="$TMPDIR"
            age-keygen -pq=false -o $out/identity.txt 2>/dev/null
            host=$(age-keygen -y $out/identity.txt)
            document() {
              printf 'late-token: late-%s-value\nboot-token: boot-%s-value\nactivation-token: activation-%s-value\ngrub-hash: %s\n' \
                "$1" "$1" "$1" "$2" > "$1.yaml"
              sops encrypt --age "$host" "$1.yaml" > "$out/$1.yaml"
            }
            document first ${grubHash "A"}
            document rotated ${grubHash "B"}
            head -c 48 /dev/urandom | od -An -vtx1 | tr -d ' \n' > $plain/hibernated
            printf 'hibernated-token: %s\n' "$(cat $plain/hibernated)" > hibernated.yaml
            sops encrypt --age "$host" hibernated.yaml > $out/hibernated.yaml
          '';
      entry = document: key: extra: {
        ${key} = {
          inherit key;
          mode = "0400";
          sopsFile = "${fixture}/${document}.yaml";
        }
        // extra;
      };
      activation.neededFor = "activation";
      bootloader = {
        neededFor = "bootloader";
        acceptUnencryptedBoot = true;
      };
      projection = entries: {
        violations = [ ];
        materialize = _args: _cfg: entries;
      };
      base = entries: {
        imports = [ flakeConfig.flake.nixosModules.safix ];
        environment.etc."safix-identity.txt" = {
          source = "${fixture}/identity.txt";
          mode = "0400";
        };
        safix = {
          lib = projection entries;
          user = "alice";
          hostname = "vm";
          identity.keyFile = "/etc/safix-identity.txt";
          installer.package = self'.packages.safix;
        };
      };
      bootMachine = {
        useBootLoader = true;
        mountHostNixStore = true;
        memorySize = 1536;
      };
    in
    {
      checks = lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux {
        safix-installer-bootloader-vm = pkgs.testers.runNixOSTest {
          name = "safix-installer-bootloader-vm";
          nodes.machine =
            { extendModules, lib, ... }:
            let
              withToken =
                document: token: extra:
                { config, ... }:
                let
                  source = config.safix.secrets.${token}.path;
                  destination = "/etc/${token}";
                  # The digest, so that the record is not itself the value.
                  probe = pkgs.writeShellScript "safix-boot-token-probe" ''
                    ${pkgs.coreutils}/bin/sha256sum < ${destination} > /run/boot-token-digest
                  '';
                in
                {
                  safix.lib = lib.mkForce (
                    projection (entry document token extra // entry document "activation-token" activation)
                  );
                  boot.initrd.secrets.${destination} = source;
                  boot.initrd.systemd.storePaths = [
                    probe
                    pkgs.coreutils
                  ];
                  boot.initrd.systemd.services.safix-boot-token-probe = {
                    wantedBy = [ "sysinit.target" ];
                    after = [ "initrd-nixos-copy-secrets.service" ];
                    before = [ "sysinit.target" ];
                    unitConfig.DefaultDependencies = false;
                    serviceConfig = {
                      Type = "oneshot";
                      ExecStart = "${probe}";
                    };
                  };
                };
              # A boot loader that takes its time, so that a signal finds it at
              # work.
              slow = {
                boot.loader.systemd-boot.enable = lib.mkForce false;
                boot.loader.external = {
                  enable = true;
                  installHook = pkgs.writeShellScript "slow-boot-loader" ''
                    ${pkgs.coreutils}/bin/touch /run/loader-started
                    ${pkgs.coreutils}/bin/sleep 5
                    ${pkgs.coreutils}/bin/cat /run/safix-for-bootloader/boot-token > /run/loader-read
                  '';
                };
              };
              systemOf = modules: (extendModules { inherit modules; }).config.system.build;
            in
            {
              imports = [ (base (entry "first" "activation-token" activation)) ];
              virtualisation = bootMachine // {
                useEFIBoot = true;
                emptyDiskImages = [ 512 ];
              };
              boot.loader.systemd-boot.enable = true;
              boot.initrd.compressor = "zstd";
              environment.systemPackages = [
                pkgs.nixos-enter
                pkgs.dosfstools
                pkgs.zstd
              ];
              # Systems of their own rather than specialisations, which must
              # agree on what the boot loader reads.
              system.build.successors = {
                late = (systemOf [ (withToken "first" "late-token" activation) ]).toplevel;
                lateRotated = (systemOf [ (withToken "rotated" "late-token" activation) ]).toplevel;
                first = (systemOf [ (withToken "first" "boot-token" bootloader) ]).toplevel;
                rotated = (systemOf [ (withToken "rotated" "boot-token" bootloader) ]).toplevel;
                slowLoader =
                  (systemOf [
                    (withToken "first" "boot-token" bootloader)
                    slow
                  ]).installBootLoader;
              };
            };
          testScript =
            { nodes, ... }:
            let
              inherit (nodes.machine.system.build) successors;
            in
            ''
              import hashlib

              SYSTEMS = {
                  "late": "${successors.late}",
                  "lateRotated": "${successors.lateRotated}",
                  "first": "${successors.first}",
                  "rotated": "${successors.rotated}",
              }
              generation = 1


              # As nixos-rebuild does it: the profile first for an action that
              # installs the boot loader, then the new system's own program.
              def switch(name, action):
                  global generation
                  profile = ""
                  if action != "test":
                      generation += 1
                      link = f"system-{generation}-link"
                      profile = (
                          f"ln -s {SYSTEMS[name]} /nix/var/nix/profiles/{link}"
                          f" && ln -sfn {link} /nix/var/nix/profiles/system && "
                      )
                  return f"{profile}{SYSTEMS[name]}/bin/switch-to-configuration {action} 2>&1"


              # The guest's shell stops at a failing pipeline, so an initrd without
              # the value must not end the loop before the next is read.
              def written(value, where="/boot"):
                  found = machine.succeed(
                      f"for initrd in {where}/EFI/nixos/*initrd*; do zstd -dcqf \"$initrd\" | grep -aoF -- {value} || true; done | sort -u"
                  )
                  return found.strip() == value


              def store_is_gone():
                  machine.fail("test -e /run/safix-for-bootloader || test -L /run/safix-for-bootloader")
                  machine.fail("test -e /run/safix.d-for-bootloader")
                  machine.fail("findmnt /run/safix.d-for-bootloader")


              machine.start()
              machine.wait_for_unit("multi-user.target")

              with subtest("a value from the activation phase is missing on the first switch"):
                  output = machine.fail(switch("late", "switch"))
                  assert "/run/safix-for-activation/late-token" in output, output
                  assert not written("late-first-value")

              with subtest("nixos-rebuild test first is what makes that switch pass, and a rotation is then silently stale"):
                  machine.succeed(switch("late", "test"))
                  machine.succeed(switch("late", "switch"))
                  assert written("late-first-value")
                  machine.succeed(switch("lateRotated", "switch"))
                  assert machine.succeed("cat /run/safix-for-activation/late-token") == "late-rotated-value"
                  assert not written("late-rotated-value")

              with subtest("a bootloader-phase value is in the initrd the first switch writes"):
                  machine.succeed(switch("first", "switch"))
                  assert written("boot-first-value")

              with subtest("nothing of its store is left on the running system"):
                  store_is_gone()

              with subtest("boot writes the rotated value and leaves the running system's store alone"):
                  before = machine.succeed("readlink /run/safix-for-activation")
                  machine.succeed(switch("rotated", "boot"))
                  assert written("boot-rotated-value")
                  assert not written("boot-first-value")
                  assert machine.succeed("readlink /run/safix-for-activation") == before
                  assert machine.succeed("cat /run/safix-for-activation/activation-token") == "activation-first-value"

              with subtest("switching back writes the older generation's value"):
                  machine.succeed(switch("first", "switch"))
                  assert written("boot-first-value")
                  assert not written("boot-rotated-value")

              with subtest("a failed installation stops before the boot loader is written"):
                  tree = "find /boot -type f -exec sha256sum {} + | sort"
                  before = machine.succeed(tree)
                  machine.succeed("mv /etc/safix-identity.txt /etc/safix-identity.away")
                  output = machine.fail(switch("rotated", "switch"))
                  assert "the boot loader was not touched" in output, output
                  assert "nixos-rebuild test" in output, output
                  assert machine.succeed(tree) == before
                  assert machine.succeed("cat /run/safix-for-activation/activation-token") == "activation-first-value"
                  store_is_gone()
                  machine.succeed("mv /etc/safix-identity.away /etc/safix-identity.txt")

              with subtest("a new root entered as nixos-install enters it gets the value"):
                  machine.succeed(
                      "mkfs.vfat -n NEWBOOT /dev/vdb",
                      "mkdir -p /mnt && mount -t tmpfs tmpfs /mnt",
                      "mkdir -p /mnt/boot /mnt/etc /mnt/nix/store /mnt/nix/var/nix/profiles",
                      "mount /dev/vdb /mnt/boot",
                      "mount --bind /nix/store /mnt/nix/store",
                      "touch /mnt/etc/NIXOS",
                      f"ln -s {SYSTEMS['first']} /mnt/nix/var/nix/profiles/system-1-link",
                      "ln -s system-1-link /mnt/nix/var/nix/profiles/system",
                  )
                  machine.succeed(
                      "SYSTEMD_RELAX_ESP_CHECKS=1 NIXOS_INSTALL_BOOTLOADER=1 nixos-enter --root /mnt"
                      " -c '/run/current-system/bin/switch-to-configuration boot' >&2"
                  )
                  assert written("boot-first-value", "/mnt/boot")

              with subtest("a signal waits for the boot loader and stops the switch after it"):
                  status = machine.succeed(
                      "${successors.slowLoader} /nix/var/nix/profiles/system >&2 & loader=$!;"
                      " while [ ! -e /run/loader-started ]; do sleep 0.1; done;"
                      " kill -TERM $loader; status=0; wait $loader || status=$?; echo $status"
                  )
                  assert status.strip() == "143", status
                  assert machine.succeed("cat /run/loader-read") == "boot-first-value"
                  store_is_gone()

              with subtest("a store that cannot be removed fails the switch and says where it is"):
                  machine.succeed("mkdir -p /run/safix.d-for-bootloader/foreign")
                  output = machine.fail(switch("first", "switch"))
                  assert "/run/safix.d-for-bootloader" in output and "by hand" in output, output
                  machine.fail("grep -raF -D skip -- boot-first-value /run/safix.d-for-bootloader")
                  machine.succeed("rm -r /run/safix.d-for-bootloader")
                  machine.succeed(switch("first", "switch"))

              with subtest("the initrd it was written for reads it, and the booted system holds none of it"):
                  machine.succeed("sync")
                  machine.shutdown()
                  machine.start()
                  machine.wait_for_unit("multi-user.target")
                  digest = machine.succeed("cut -d' ' -f1 /run/boot-token-digest").strip()
                  assert digest == hashlib.sha256(b"boot-first-value").hexdigest(), digest
                  machine.fail("grep -rlaF -D skip -- boot-first-value /run /etc /tmp /dev/shm /root /var/lib")
                  machine.fail("test -e /etc/boot-token")
                  store_is_gone()

              with subtest("the next switch after that boot succeeds"):
                  machine.succeed(switch("rotated", "switch"))
                  assert written("boot-rotated-value")
                  store_is_gone()
            '';
        };

        safix-installer-bootloader-grub-vm = pkgs.testers.runNixOSTest {
          name = "safix-installer-bootloader-grub-vm";
          nodes.machine =
            { extendModules, lib, ... }:
            let
              withHash =
                document: extra:
                { config, ... }:
                {
                  safix.lib = lib.mkForce (projection (entry document "grub-hash" extra));
                  boot.loader.grub.users.root.hashedPasswordFile = config.safix.secrets.grub-hash.path;
                };
            in
            {
              imports = [ (base (entry "first" "activation-token" activation)) ];
              virtualisation = bootMachine;
              system.build.successors =
                lib.mapAttrs (_: module: (extendModules { modules = [ module ]; }).config.system.build.toplevel)
                  {
                    late = withHash "first" activation;
                    first = withHash "first" bootloader;
                    rotated = withHash "rotated" bootloader;
                  };
            };
          testScript =
            { nodes, ... }:
            let
              inherit (nodes.machine.system.build) successors;
            in
            ''
              GRUB = "/boot/grub/grub.cfg"

              machine.start()
              machine.wait_for_unit("multi-user.target")

              with subtest("a password file from the activation phase is missing on the first switch"):
                  output = machine.fail("${successors.late}/bin/switch-to-configuration switch 2>&1")
                  assert "/run/safix-for-activation/grub-hash" in output, output

              with subtest("a bootloader-phase password file is read by the first switch"):
                  machine.succeed("${successors.first}/bin/switch-to-configuration switch")
                  machine.succeed(f"grep -qF ${grubHash "A"} {GRUB}")
                  machine.fail("test -e /run/safix.d-for-bootloader")

              with subtest("a rotated one is read by the switch that brings it"):
                  machine.succeed("${successors.rotated}/bin/switch-to-configuration switch")
                  machine.succeed(f"grep -qF ${grubHash "B"} {GRUB}")
                  machine.fail(f"grep -qF ${grubHash "A"} {GRUB}")
            '';
        };

        safix-hibernation-vm = pkgs.testers.runNixOSTest {
          name = "safix-hibernation-vm";
          nodes.machine =
            { config, lib, ... }:
            {
              imports = [ (base (entry "hibernated" "hibernated-token" { })) ];
              safix.installer.acceptHibernation = true;
              powerManagement.powerDownCommands = "systemctl --no-block stop backdoor.service";
              powerManagement.resumeCommands = "systemctl --no-block restart backdoor.service";
              # An uncompressed image, so that the disk can be searched.
              boot.kernelParams = [ "hibernate=nocompress" ];
              virtualisation = {
                useEFIBoot = true;
                emptyDiskImages = [ (2 * config.virtualisation.memorySize) ];
                # The host's store is on a filesystem hibernation does not
                # support.
                useNixStoreImage = true;
                sharedDirectories = lib.mkForce { };
              };
              swapDevices = lib.mkOverride 0 [
                {
                  device = "/dev/vdc";
                  options = [ "x-systemd.makefs" ];
                }
              ];
            };
          testScript = ''
            from pathlib import Path

            token = Path("${fixture.plain}/hibernated").read_bytes()


            def on_the_swap_disk():
                tail = b""
                with (machine.state_dir / "empty0.qcow2").open("rb") as disk:
                    while chunk := disk.read(1 << 24):
                        if token in tail + chunk:
                            return True
                        tail = chunk[-len(token):]
                return False


            machine.wait_for_unit("multi-user.target")
            machine.wait_for_unit("swap.target")
            machine.succeed("test $(stat -L -c %s /run/safix/hibernated-token) = 96")
            machine.succeed("findmnt -n -o FSTYPE /run/safix.d | grep -qx ramfs")
            machine.succeed("sync")

            with subtest("the swap disk holds nothing of the value before hibernation"):
                assert not on_the_swap_disk()

            with subtest("the hibernation image holds the value of a ramfs store"):
                machine.execute("systemctl hibernate >&2 &", check_return=False)
                machine.wait_for_shutdown()
                assert on_the_swap_disk()
          '';
        };
      };
    };
}
