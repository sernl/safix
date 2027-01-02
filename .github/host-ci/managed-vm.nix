{
  source,
  settings,
  reviewed,
  system,
}:
let
  pkgs = source.inputs.nixpkgs.legacyPackages.${system};
  inherit (pkgs) lib;
  rotated = /. + builtins.getEnv "SAFIX_DELIVERY";
  original = /. + builtins.getEnv "SAFIX_ORIGINAL";
  later = /. + builtins.getEnv "SAFIX_LATER";
  meanwhile = /. + builtins.getEnv "SAFIX_MEANWHILE";
  closure = /. + builtins.getEnv "SAFIX_CLOSURE";
in
pkgs.testers.runNixOSTest {
  name = "safix-service-updates";
  nodes.machine = { config, ... }: {
    environment.etc."safix-test-install".source = config.system.build.safix-installer;
    imports = [
      source.nixosModules.safix
      (removeAttrs settings [ "nixpkgs" ])
    ];
    networking.hostName = lib.mkForce "web";
    environment.systemPackages = [
      pkgs.age
      pkgs.jq
      pkgs.e2fsprogs
      settings.safix.installer.package
    ];
    safix.updates.url = lib.mkForce null;
    safix.installer.useSystemdActivation = true;
    specialisation.offline.configuration = {
      safix.updates.enable = lib.mkForce false;
    };
    specialisation.earlier.configuration = {
      safix.lib = lib.mkForce (reviewed "SAFIX_PREVIOUS");
    };
    specialisation.back.configuration = {
      safix.lib = lib.mkForce (reviewed "SAFIX_BACK");
    };
  };
  testScript = ''
    from datetime import timedelta
    import os

    def verify(name, bundle):
        machine.succeed(f"set -o pipefail; path=$(jq -er '.secrets[] | select(.name == \"{name}\").sopsFile' {bundle}/manifest.json); age -d -i /etc/safix-ci.key {bundle}/$path | cmp -s - /run/safix/{name}", timeout=20)

    def installed():
        machine.succeed("safix host status --json | jq -e '.updates.staleConfiguration and (.updates.refusedEntries == [])'", timeout=20)
        for name in ("token", "other"):
            verify(name, "${rotated}")
        machine.succeed("test -s /run/safix/env", timeout=10)

    def boot_without_writes(channel, switching=False):
        installer = "/run/booted-system/etc/safix-test-install" if switching else "/etc/safix-test-install"
        for mode in ("readonly", "full"):
            machine.succeed(f"""unshare --mount sh -eu <<'EOF'
    state=/var/lib/safix
    if test {mode} = readonly; then
        mount --bind $state $state
        mount -o remount,bind,ro $state
    else
        truncate -s 32M /tmp/state.img
        mkfs.ext4 -qF -d $state /tmp/state.img
        mount -o loop,nodelalloc /tmp/state.img $state
        chmod 700 $state
        if test {switching} = True; then
            inactive=$((1 - $(jq -r .slot $state/managed.json)))
            mv "$state/managed-$inactive" "$state/occupied"
        fi
        dd if=/dev/zero of=$state/fill bs=4096 count=8192 status=none || :
    fi
    if dd if=/dev/zero of=$state/probe bs=4096 count=1 conv=fsync status=none; then exit 1; fi
    unlink /run/safix
    {installer} 2>/run/installer-log || {{ cat /run/installer-log >&2; exit 1; }}
    test -s /run/safix/token
    EOF""", timeout=45)
            if switching:
                machine.succeed("grep -F 'cannot record selection' /run/installer-log", timeout=10)
                machine.succeed("safix host status --json | jq -e '.installation == null'", timeout=10)
                machine.fail("safix host update --from ${rotated}", timeout=20)
                verify("token", "${rotated}")
                verify("later", "${closure}")
            elif channel:
                installed()
            else:
                verify("token", "${original}")

    machine.start()
    machine.wait_for_unit("multi-user.target", timeout=120)
    machine.fail("test -e /run/safix/token", timeout=10)
    machine.copy_from_host(os.environ["SAFIX_CI_KEY"], "/etc/safix-ci.key")
    machine.succeed("chmod 600 /etc/safix-ci.key; systemctl reset-failed", timeout=10)
    machine.succeed("/run/booted-system/specialisation/earlier/bin/switch-to-configuration test >&2", timeout=90)
    machine.succeed("safix host update --from ${rotated}", timeout=45)
    boot_without_writes(True, switching=True)
    machine.succeed("/run/booted-system/bin/switch-to-configuration test >&2", timeout=90)
    installed()
    machine.execute("poweroff", check_return=False, check_output=False, timeout=20)
    machine.wait_for_shutdown(timeout=timedelta(seconds=60))
    machine.start()
    machine.wait_for_unit("safix-install-secrets.service", timeout=120)
    installed()
    boot_without_writes(True)
    machine.succeed("safix host update --from ${later}", timeout=45)
    verify("later", "${later}")
    machine.succeed("/run/booted-system/specialisation/back/bin/switch-to-configuration test >&2", timeout=90)
    machine.fail("test -e /run/safix/later", timeout=10)
    verify("token", "${meanwhile}")
    machine.succeed("/run/booted-system/bin/switch-to-configuration test >&2", timeout=90)
    verify("token", "${meanwhile}")
    verify("later", "${later}")
    verify("other", "${rotated}")
    machine.fail("unshare --mount sh -ec 'mount -t tmpfs -o mode=0700 tmpfs /var/lib/safix; /etc/safix-test-install' 2>/run/refusal", timeout=45)
    machine.succeed("grep -F 'persist /var/lib/safix' /run/refusal && grep -F 'replay protection' /run/refusal", timeout=10)
    machine.succeed("printf x >> /var/lib/safix/managed.json", timeout=10)
    machine.fail("systemctl restart safix-install-secrets.service", timeout=45)
    machine.succeed("journalctl -b -u safix-install-secrets | grep -F 'damaged managed state'", timeout=10)
    machine.succeed("/run/booted-system/specialisation/offline/bin/switch-to-configuration test >&2", timeout=90)
    boot_without_writes(False)
  '';
}
