{ inputs, lib, ... }:
{
  perSystem =
    { pkgs, system, ... }:
    let
      # Only the check resolves this flake. Its inputs never enter a consumer's lock.
      manager = builtins.getFlake "github:numtide/system-manager/bb2d31bcb41516e7bdb60c4246283f291946118e";
      evaluate =
        extra:
        manager.lib.makeSystemConfig {
          modules = [
            inputs.self.systemManagerModules.safix
            {
              nixpkgs.hostPlatform = system;
              safix.installer.acceptHibernation = true;
              safix.identity.keyFile = "/etc/safix/key";
            }
            extra
          ];
        };
      refused = extra: !(builtins.tryEval (evaluate extra).drvPath).success;
      entry.sopsFile = ./fixture-policy.yaml;
      host = evaluate {
        safix.importedSecrets.token = entry;
        safix.importedSecrets.early = entry // {
          neededFor = "users";
        };
      };
      inherit (host.config.systemd) services;
      normal = services.safix-install-secrets;
      early = services.safix-install-users-secrets;
    in
    {
      checks = lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux {
        safix-system-manager = import ./mk-structural-check.nix pkgs {
          name = "system-manager";
          actual = {
            builds = builtins.isString host.drvPath;
            ordered = lib.elem "userborn.service" early.before && lib.elem "userborn.service" normal.after;
            boot = lib.all (s: lib.elem "sysinit.target" s.wantedBy) [
              early
              normal
            ];
            switch = lib.all (s: lib.elem "sysinit-reactivation.target" s.partOf) [
              early
              normal
            ];
            unsupported =
              lib.all
                (
                  neededFor:
                  refused {
                    safix.importedSecrets.token = entry // {
                      inherit neededFor;
                    };
                  }
                )
                [
                  "activation"
                  "bootloader"
                  "initrd"
                ];
            legacy = refused { safix.installer.useSystemdActivation = false; };
            noUsers = refused {
              services.userborn.enable = false;
              safix.importedSecrets.token = entry // {
                neededFor = "users";
              };
            };
            withoutUserborn =
              builtins.isString
                (evaluate {
                  services.userborn.enable = false;
                  safix.importedSecrets.token = entry;
                }).drvPath;
          };
          expected = {
            builds = true;
            ordered = true;
            boot = true;
            switch = true;
            unsupported = true;
            legacy = true;
            noUsers = true;
            withoutUserborn = true;
          };
        };
      };
    };
}
