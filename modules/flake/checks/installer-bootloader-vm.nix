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
# the value too. Each initrd on the partition is decompressed and searched.
#
# `safix-installer-bootloader-grub-vm` holds the same for a GRUB password file.
#
# `safix-hibernation-vm` installs a value into the ramfs store, hibernates, and
# finds the value in the swap disk from the host's side.
#
# Drilled red: returning the boot loader's definition unwrapped fails the first
# switch to a bootloader-phase entry, as the activation-phase one fails.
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
      switchTo = node: "${node.system.build.toplevel}/specialisation/";
    in
    {
      checks = lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux {
        safix-installer-bootloader-vm = pkgs.testers.runNixOSTest {
          name = "safix-installer-bootloader-vm";
          nodes.machine =
            { lib, ... }:
            let
              withToken =
                document: token: extra:
                { config, ... }:
                {
                  safix.lib = lib.mkForce (
                    projection (entry document token extra // entry document "activation-token" activation)
                  );
                  boot.initrd.secrets."/etc/${token}" = config.safix.secrets.${token}.path;
                };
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
              specialisation = {
                late.configuration = withToken "first" "late-token" activation;
                lateRotated.configuration = withToken "rotated" "late-token" activation;
                first.configuration = withToken "first" "boot-token" bootloader;
                rotated.configuration = withToken "rotated" "boot-token" bootloader;
              };
            };
          testScript =
            { nodes, ... }:
            ''
              SPECIALISATIONS = "${switchTo nodes.machine}"


              def switch(name, action):
                  return f"{SPECIALISATIONS}{name}/bin/switch-to-configuration {action} 2>&1"


              # The guest's shell stops at a failing pipeline, so an initrd without
              # the value must not end the loop before the next is read.
              def written(value, where="/boot"):
                  found = machine.succeed(
                      f"for initrd in {where}/EFI/nixos/*initrd*; do zstd -dcqf \"$initrd\" | grep -aoF -- {value} || true; done | sort -u"
                  )
                  return found.strip() == value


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
                  machine.fail("test -e /run/safix-for-bootloader || test -L /run/safix-for-bootloader")
                  machine.fail("test -e /run/safix.d-for-bootloader")
                  machine.fail("findmnt /run/safix.d-for-bootloader")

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
                  machine.fail("test -e /run/safix.d-for-bootloader")
                  machine.succeed("mv /etc/safix-identity.away /etc/safix-identity.txt")

              with subtest("a new root entered as nixos-install enters it gets the value"):
                  machine.succeed(
                      "mkfs.vfat -n NEWBOOT /dev/vdb",
                      "mkdir -p /mnt && mount -t tmpfs tmpfs /mnt",
                      "mkdir -p /mnt/boot /mnt/etc /mnt/nix/store /mnt/nix/var/nix/profiles",
                      "mount /dev/vdb /mnt/boot",
                      "mount --bind /nix/store /mnt/nix/store",
                      "touch /mnt/etc/NIXOS",
                      f"ln -s {SPECIALISATIONS}first /mnt/nix/var/nix/profiles/system-1-link",
                      "ln -s system-1-link /mnt/nix/var/nix/profiles/system",
                  )
                  machine.succeed(
                      "SYSTEMD_RELAX_ESP_CHECKS=1 NIXOS_INSTALL_BOOTLOADER=1 nixos-enter --root /mnt"
                      " -c '/run/current-system/bin/switch-to-configuration boot' >&2"
                  )
                  assert written("boot-first-value", "/mnt/boot")
            '';
        };

        safix-installer-bootloader-grub-vm = pkgs.testers.runNixOSTest {
          name = "safix-installer-bootloader-grub-vm";
          nodes.machine =
            { lib, ... }:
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
              specialisation = {
                late.configuration = withHash "first" activation;
                first.configuration = withHash "first" bootloader;
                rotated.configuration = withHash "rotated" bootloader;
              };
            };
          testScript =
            { nodes, ... }:
            ''
              SPECIALISATIONS = "${switchTo nodes.machine}"
              GRUB = "/boot/grub/grub.cfg"

              machine.start()
              machine.wait_for_unit("multi-user.target")

              with subtest("a password file from the activation phase is missing on the first switch"):
                  output = machine.fail(f"{SPECIALISATIONS}late/bin/switch-to-configuration switch 2>&1")
                  assert "/run/safix-for-activation/grub-hash" in output, output

              with subtest("a bootloader-phase password file is read by the first switch"):
                  machine.succeed(f"{SPECIALISATIONS}first/bin/switch-to-configuration switch")
                  machine.succeed(f"grep -qF ${grubHash "A"} {GRUB}")
                  machine.fail("test -e /run/safix.d-for-bootloader")

              with subtest("a rotated one is read by the switch that brings it"):
                  machine.succeed(f"{SPECIALISATIONS}rotated/bin/switch-to-configuration switch")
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
