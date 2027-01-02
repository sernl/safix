# System-scope selection. Registry policy and explicit ciphertext imports are
# resolved once; the installer owns activation and the independent stores.
{
  config,
  options,
  lib,
  pkgs,
  ...
}@args:
let
  common = import ./common.nix {
    inherit lib;
    scope = "system";
  };
  cfg = config.safix;
  systemManager = args.safixSystemManager or false;
  publicOnly = common.signed cfg && !cfg.enable;
  publicCheck = common.publicDependency { inherit cfg pkgs; };
in
{
  imports = [
    ./installer.nix
    {
      config = common.machineDefaults {
        inherit cfg;
        platform = if systemManager then "System Manager" else "NixOS";
      };
    }
    {
      config =
        if systemManager then
          {
            systemd.services.safix-verify-public = lib.mkIf publicOnly {
              script = publicCheck;
              wantedBy = [ "sysinit.target" ];
              requiredBy = [ "sysinit-reactivation.target" ];
              partOf = [ "sysinit-reactivation.target" ];
              before = [
                "sysinit-reactivation.target"
                "sysinit.target"
              ];
              after = [ "local-fs.target" ];
              unitConfig.DefaultDependencies = false;
              serviceConfig = {
                Type = "oneshot";
                RemainAfterExit = true;
              };
              restartIfChanged = false;
            };
          }
        else
          {
            system.activationScripts.safixVerifyPublic = lib.mkIf publicOnly (lib.stringAfter [ ] publicCheck);
          };
    }
  ]
  ++ lib.optional (!systemManager) (import ./rotation.nix { manager = "nixos"; });

  options.safix =
    common.sharedOptions {
      inherit cfg;
      userDefault = null;
      userDefaultText = lib.literalExpression "null";
      hostnameDefault = if systemManager then null else config.networking.hostName;
      hostnameDefaultText = lib.literalExpression (
        if systemManager then "null" else "config.networking.hostName"
      );
      secretsType = lib.types.attrsOf (common.secretEntryType { inherit cfg; });
    }
    // {
      secretspecProvider.enable = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = ''
          Register safix as secretspec's provider for `safix://` URIs for every
          user: put the package on `environment.systemPackages` and install the
          claim `safix provider register` writes as
          `/etc/secretspec/providers.d/safix.secretspec.json`, a copy of mode
          0444 rather than a link into the store.

          secretspec still reads only repositories whose root is on a user's
          provider-roots list (`safix provider allow <directory>`).
        '';
      };
    };

  config = {
    environment = {
      systemPackages = lib.optional (
        cfg.secretspecProvider.enable || (cfg.enable && cfg.updates.enable)
      ) cfg.installer.package;
      # `mode` makes the entry a copy: secretspec refuses a claim that is not
      # a regular, non-symlink file.
      etc."secretspec/providers.d/safix.secretspec.json" = lib.mkIf cfg.secretspecProvider.enable {
        source = common.secretspecClaim {
          inherit pkgs;
          package = cfg.installer.validationPackage;
          executable =
            if systemManager then "/run/system-manager/sw/bin/safix" else "/run/current-system/sw/bin/safix";
        };
        mode = "0444";
      };
    };

    safix.secrets =
      let
        resolved = common.resolvedFor {
          inherit cfg;
          target = config;
        };
        hasIdentity =
          cfg.identity.keyFile != null
          || cfg.identity.gnupgHome != null
          || cfg.identity.sshKeyPaths != [ ]
          || cfg.identity.sshKeyCommand != null
          || cfg.identity.derivedHostKeys != [ ];
      in
      if resolved != { } && !hasIdentity then
        throw (common.noSystemIdentityMessage { inherit cfg resolved; })
      else
        resolved;

    # These remain outside the enable gate. Imported entries must not hide an
    # explicitly misconfigured registry binding, even if installation is off.
    assertions = common.assertionsFor {
      inherit cfg;
      configured =
        common.wasSet options.safix.user
        || common.wasSet options.safix.machine
        || common.wasSet options.safix.hostname
        || common.wasSet options.safix.flake
        || common.wasSet options.safix.lib;
    };
  };
}
