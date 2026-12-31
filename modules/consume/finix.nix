# System scope on Finix, a NixOS-shaped system whose init is finit rather
# than systemd. The registry selection, the entry and template options and the
# manifest are the NixOS module's; the installation runs only as activation
# steps, because there are no units to run it in, and service hooks are
# refused, because finit's own manager is not one the installer drives.
{
  config,
  options,
  lib,
  pkgs,
  ...
}:
let
  common = import ./common.nix {
    inherit lib;
    scope = "system";
  };
  cfg = config.safix;
  entries = builtins.attrValues cfg.secrets;
  inPhase = phase: lib.filter (e: e.neededFor == phase) entries;
  hasEarly = inPhase "users" != [ ];
  hasActivation = inPhase "activation" != [ ];
  generateKey = cfg.identity.generateKey;
  sshKeyPaths = cfg.identity.sshKeyPaths;

  manifests = {
    services = common.makeManifest {
      inherit cfg pkgs sshKeyPaths;
      name = "safix-manifest.json";
      entries = inPhase "services";
      templates = common.templateManifests cfg;
    };
    users = common.makeManifest {
      inherit cfg pkgs sshKeyPaths;
      phase = "users";
      name = "safix-users-manifest.json";
      entries = inPhase "users";
      templates = [ ];
    };
    activation = common.makeManifest {
      inherit cfg pkgs sshKeyPaths;
      phase = "activation";
      name = "safix-activation-manifest.json";
      entries = inPhase "activation";
      templates = [ ];
    };
  };
  environment = common.toolEnvironment { inherit cfg pkgs; };
  makeScript =
    phase:
    pkgs.writeShellScript "safix-install-${lib.optionalString (phase != "services") "${phase}-"}secrets" ''
      set -euo pipefail
      ${common.exportEnvironment environment}
      ${lib.optionalString (inPhase phase != [ ]) (common.identityPreflight { inherit cfg sshKeyPaths; })}
      ${common.boundedInstall { inherit cfg pkgs; }
        "${cfg.installer.package}/bin/safix install ${
          lib.optionalString (phase != "services") "--ignore-passwd "
        }${manifests.${phase}}"
      }
    '';
  identityGenerator = pkgs.writeShellScript "safix-generate-identity" ''
    set -euo pipefail
    ${common.exportEnvironment environment}
    ${common.keyGeneration { inherit cfg pkgs; }}
  '';

  hasIdentity =
    cfg.identity.keyFile != null
    || cfg.identity.gnupgHome != null
    || cfg.identity.sshKeyPaths != [ ]
    || cfg.identity.sshKeyCommand != null;

  # What this platform cannot honour, refused by name rather than accepted and
  # dropped.
  finixRefusals =
    map
      (
        e:
        "safix: '${e.name}' names restartUnits or reloadUnits, which Finix has no systemd for, and finit's own service manager is not one safix's installer drives. Remove them, and restart the service from a script of your own."
      )
      (
        lib.filter (e: e.restartUnits != [ ] || e.reloadUnits != [ ]) (
          entries ++ common.templateManifests cfg
        )
      )
    ++ map (
      e:
      "safix: secret '${e.name}' sets neededFor = \"initrd\", which needs a systemd initrd; Finix has none. Remove neededFor."
    ) (inPhase "initrd")
    ++ map (
      e:
      "safix: secret '${e.name}' sets neededFor = \"bootloader\", which safix installs only before the boot loader installation of NixOS. Remove neededFor and acceptUnencryptedBoot."
    ) (inPhase "bootloader");
in
{
  options.safix =
    lib.recursiveUpdate
      (common.sharedOptions {
        inherit cfg;
        userDefault = null;
        userDefaultText = lib.literalExpression "null";
        hostnameDefault = config.networking.hostName;
        hostnameDefaultText = lib.literalExpression "config.networking.hostName";
        secretsType = lib.types.attrsOf (common.secretEntryType { inherit cfg; });
      })
      {
        installer = common.installerOptions { inherit cfg pkgs; } // {
          useTmpfs = lib.mkOption {
            type = lib.types.bool;
            default = false;
            description = "Use tmpfs, mounted noswap, instead of ramfs for every secret store; a kernel that refuses noswap gets ramfs instead.";
          };
          afterActivation = lib.mkOption {
            type = lib.types.listOf lib.types.str;
            default = [ ];
            description = "Activation steps every installer waits for, such as one that places the identity.";
          };
        };
      };

  config = lib.mkMerge [
    (common.machineDefaults {
      inherit cfg;
      platform = "Finix";
    })
    {
      system.activation.scripts.safixVerifyPublic = lib.mkIf (common.signed cfg && !cfg.enable) (
        lib.stringAfter [ ] (common.publicDependency { inherit cfg pkgs; })
      );
      safix.secrets =
        let
          resolved = common.resolvedFor {
            inherit cfg;
            target = config;
          };
        in
        if resolved != { } && !hasIdentity then
          throw (common.noSystemIdentityMessage { inherit cfg resolved; })
        else
          resolved;

      assertions = common.assertionsFor {
        inherit cfg;
        configured =
          common.wasSet options.safix.user
          || common.wasSet options.safix.machine
          || common.wasSet options.safix.hostname
          || common.wasSet options.safix.flake
          || common.wasSet options.safix.lib;
      };
    }
    (lib.mkIf generateKey {
      system.activation.scripts.safixGenerateIdentity = lib.stringAfter [ "specialfs" ] ''
        ${identityGenerator}
      '';
    })
    (lib.mkIf cfg.enable {
      assertions = map (message: {
        assertion = false;
        inherit message;
      }) (common.deploymentErrors cfg ++ finixRefusals);

      system.build.safix-manifest = manifests.services;
      system.build.safix-users-manifest = manifests.users;
      system.build.safix-activation-manifest = manifests.activation;

      system.activation.scripts =
        let
          after = lib.optional generateKey "safixGenerateIdentity" ++ cfg.installer.afterActivation;
        in
        {
          users.deps = lib.mkIf hasEarly [ "safixInstallUsersSecrets" ];
          safixInstallUsersSecrets = lib.mkIf hasEarly (
            lib.stringAfter ([ "specialfs" ] ++ after) ''
              ${makeScript "users"}
            ''
          );
          safixInstallActivationSecrets = lib.mkIf hasActivation (
            lib.stringAfter ([ "specialfs" ] ++ after) ''
              ${makeScript "activation"}
            ''
          );
          safixInstallSecrets =
            lib.stringAfter
              (
                [
                  "specialfs"
                  "users"
                ]
                ++ lib.optional hasEarly "safixInstallUsersSecrets"
                ++ after
              )
              ''
                [ -e /run/current-system ] || echo installing safix secrets...
                ${makeScript "services"}
              '';
        };
    })
  ];
}
