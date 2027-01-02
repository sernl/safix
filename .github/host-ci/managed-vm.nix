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
      settings.safix.installer.package
    ];
    safix.updates.url = lib.mkForce null;
    safix.installer.useSystemdActivation = true;
    specialisation.earlier.configuration = {
      safix.lib = lib.mkForce (reviewed "SAFIX_PREVIOUS");
    };
  };
  testScript = ''
    import os

    def installed():
        machine.succeed("safix host status --json | jq -e '.updates.staleConfiguration and (.updates.refusedEntries == [])'", timeout=20)
        for name in ("token", "other"):
            machine.succeed(f"set -o pipefail; path=$(jq -er '.secrets[] | select(.name == \"{name}\").sopsFile' ${rotated}/manifest.json); age -d -i /etc/safix-ci.key ${rotated}/$path | cmp -s - /run/safix/{name}", timeout=20)
        machine.succeed("test -s /run/safix/env", timeout=10)

    machine.start()
    machine.wait_for_unit("multi-user.target", timeout=120)
    machine.fail("test -e /run/safix/token", timeout=10)
    machine.copy_from_host(os.environ["SAFIX_CI_KEY"], "/etc/safix-ci.key")
    machine.succeed("chmod 600 /etc/safix-ci.key; systemctl reset-failed", timeout=10)
    machine.succeed("/run/booted-system/specialisation/earlier/bin/switch-to-configuration test >&2", timeout=90)
    machine.succeed("safix host update --from ${rotated}", timeout=45)
    machine.succeed("/run/booted-system/bin/switch-to-configuration test >&2", timeout=90)
    installed()
    machine.execute("poweroff", check_return=False, check_output=False, timeout=20)
    machine.wait_for_shutdown(timeout=60)
    machine.start()
    machine.wait_for_unit("safix-install-secrets.service", timeout=120)
    installed()
    machine.fail("unshare --mount sh -ec 'mount -t tmpfs tmpfs /var/lib/safix; /etc/safix-test-install' 2>/run/refusal", timeout=45)
    machine.succeed("grep -F 'volatile state loses replay protection' /run/refusal", timeout=10)
    machine.succeed("printf x >> /var/lib/safix/managed.json", timeout=10)
    machine.fail("systemctl restart safix-install-secrets.service", timeout=45)
    machine.succeed("journalctl -b -u safix-install-secrets | grep -F 'damaged managed state'", timeout=10)
  '';
}
