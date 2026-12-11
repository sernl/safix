# System scope on nix-darwin. Same registry selection and manifest schema as
# the NixOS module; one store, which the installer mounts as a tmpfs; installed
# during activation and again by a launchd daemon at every boot, because
# nix-darwin runs no activation at boot and the store does not survive one.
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
  templates = common.templateManifests cfg;
  identitySshKeyPaths =
    if cfg.identity.sshKeyPaths != [ ] then cfg.identity.sshKeyPaths else cfg.identity.derivedHostKeys;

  # The keys nix-darwin's own openssh module declares, which its activation
  # fragment generates whether or not the daemon is enabled. The fallback is
  # the one key macOS itself generates, for a nix-darwin whose option set has
  # no `hostKeys`.
  hostKeys =
    if options.services ? openssh && options.services.openssh ? hostKeys then
      config.services.openssh.hostKeys
    else
      [
        {
          type = "ed25519";
          path = "/etc/ssh/ssh_host_ed25519_key";
        }
      ];

  manifest = common.makeManifest {
    inherit cfg pkgs entries;
    inherit templates;
    name = "safix-manifest.json";
    sshKeyPaths = identitySshKeyPaths;
    # The store is always a tmpfs here; the field says so rather than
    # inheriting a NixOS option this module does not declare.
    useTmpfs = true;
  };
  environment = common.toolEnvironment { inherit cfg pkgs; };
  installerScript = pkgs.writeShellScript "safix-install-secrets" ''
    set -euo pipefail
    ${common.exportEnvironment environment}
    ${lib.optionalString (entries != [ ]) (
      common.identityPreflight {
        inherit cfg;
        sshKeyPaths = identitySshKeyPaths;
      }
    )}
    exec ${cfg.installer.package}/bin/safix install ${manifest}
  '';

  hasIdentity =
    cfg.identity.keyFile != null
    || cfg.identity.gnupgHome != null
    || cfg.identity.sshKeyPaths != [ ]
    || cfg.identity.derivedHostKeys != [ ];

  # What this platform cannot honour, refused by name rather than accepted and
  # dropped. Both messages are read by `safix-darwin-module`.
  earlyRefusals = map (
    e:
    "safix: secret '${e.name}' sets neededForUsers, which nix-darwin has no use for: it sets no user password from a file, so nothing reads a secret before user creation. Remove neededForUsers."
  ) (lib.filter (e: e.neededForUsers) entries);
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
        installer = common.installerOptions { inherit cfg pkgs; };
        identity.deriveHostKeys = lib.mkOption {
          type = lib.types.bool;
          default = true;
          description = "Derive SSH identities from the ed25519 host keys nix-darwin declares when no explicit identity is configured. nix-darwin generates every declared host key during activation whether or not the SSH daemon is enabled, so no daemon switch is consulted. Keys in safix's own store are excluded.";
        };
        identity.derivedHostKeys = lib.mkOption {
          type = lib.types.listOf lib.types.str;
          readOnly = true;
          internal = true;
          default =
            if
              cfg.identity.deriveHostKeys
              && cfg.identity.keyFile == null
              && cfg.identity.gnupgHome == null
              && cfg.identity.sshKeyPaths == [ ]
            then
              map (e: e.path) (
                lib.filter (
                  e:
                  e.type == "ed25519"
                  && !(lib.any (root: lib.hasPrefix root e.path) [
                    cfg.installer.symlinkPath
                    cfg.installer.secretsMountPoint
                  ])
                ) hostKeys
              )
            else
              [ ];
          defaultText = lib.literalMD "eligible ed25519 entries of `services.openssh.hostKeys`, when no explicit identity was supplied";
          description = "Derived host identity paths shared by the manifest and the preflight.";
        };
      };

  config = lib.mkMerge [
    {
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

      # Outside the enable gate, as at the NixOS scope: imported entries must
      # not hide an explicitly misconfigured registry binding.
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
    (lib.mkIf cfg.enable {
      assertions =
        map (message: {
          assertion = false;
          inherit message;
        }) (common.deploymentErrors cfg ++ earlyRefusals ++ common.darwinReloadRefusals cfg)
        ++ [
          {
            assertion = lib.all common.privatePath identitySshKeyPaths;
            message = "safix: derived private identity paths must be absolute and outside the Nix store.";
          }
        ];

      system.build.safix-manifest = manifest;
      system.build.safix-installer = installerScript;

      # nix-darwin's activation script splices a fixed list of fragment names
      # and nothing else, so a step of safix's own name would never run. This
      # is appended to the `openssh` fragment: the last one after `users`
      # creates accounts and the one that generates the host keys a derived
      # identity reads, and the last before `etc` and `launchd`, so a daemon
      # loaded during this activation starts with its secrets in place.
      #
      # The script runs under `set -e`; a failed install is recorded rather
      # than aborting the activation half-way, and fails it at the end.
      system.activationScripts.openssh.text = lib.mkAfter ''
        echo "installing safix secrets..." >&2
        if ! ${installerScript}; then
          safixInstallFailed=1
        fi
      '';
      system.activationScripts.postActivation.text = lib.mkAfter ''
        if [ "''${safixInstallFailed:-0}" = 1 ]; then
          echo 'safix: secret installation failed during activation; the refusal is above.' >&2
          exit 1
        fi
      '';

      # The boot half. launchd has no ordering between daemons, so this runs
      # beside, not before, every other daemon loaded at boot; a daemon that
      # needs a secret at start waits for its path. nix-darwin wraps `command`
      # in `/bin/wait4path /nix/store`, which is what orders this after the
      # store volume is mounted. Reloaded, and so run once more, whenever an
      # activation changes the manifest: a repeat install of unchanged values
      # publishes a generation and restarts nothing.
      launchd.daemons.safix-install-secrets = {
        command = "${installerScript}";
        serviceConfig = {
          RunAtLoad = true;
          KeepAlive = false;
          StandardOutPath = "/var/log/safix-install-secrets.log";
          StandardErrorPath = "/var/log/safix-install-secrets.log";
        };
      };
    })
  ];
}
