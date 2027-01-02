# System scope on nix-darwin. Same registry selection and manifest schema as
# the NixOS module; one store, which the installer mounts as a tmpfs; installed
# during activation and again by a launchd daemon at every boot, because
# nix-darwin runs no activation at boot and the store does not survive one.
# Disabled, every activation removes what an enabled one left behind.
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
  updates = import ./updates.nix { inherit lib cfg pkgs; };
  installerScript = pkgs.writeShellScript "safix-install-secrets" ''
    set -euo pipefail
    ${common.exportEnvironment environment}
    ${lib.optionalString (entries != [ ]) (
      common.identityPreflight {
        inherit cfg;
        sshKeyPaths = identitySshKeyPaths;
      }
    )}
    ${common.boundedInstall {
      inherit cfg pkgs;
    } "${cfg.installer.package}/bin/safix install ${manifest}"}
  '';

  hasIdentity =
    cfg.identity.keyFile != null
    || cfg.identity.gnupgHome != null
    || cfg.identity.sshKeyPaths != [ ]
    || cfg.identity.sshKeyCommand != null
    || cfg.identity.derivedHostKeys != [ ];

  # A script of its own, so that a refusal inside it ends it and not the
  # activation that calls it.
  identityGenerator = pkgs.writeShellScript "safix-generate-identity" ''
    set -euo pipefail
    ${common.exportEnvironment environment}
    ${common.keyGeneration { inherit cfg pkgs; }}
  '';

  # What this platform cannot honour, refused by name rather than accepted and
  # dropped. Both messages are read by `safix-darwin-module`.
  earlyRefusals =
    map (
      e:
      "safix: secret '${e.name}' sets neededFor = \"users\", which nix-darwin has no use for: it sets no user password from a file, so nothing reads a secret before user creation. Remove neededFor."
    ) (lib.filter (e: e.neededFor == "users") entries)
    ++ map (
      e:
      "safix: secret '${e.name}' sets neededFor = \"${e.neededFor}\", which nix-darwin does not have: it has no initrd, and its activation is a fixed sequence of fragments no step can be ordered against. Remove neededFor."
    ) (lib.filter (e: e.neededFor == "activation" || e.neededFor == "initrd") entries)
    ++ map (
      e:
      "safix: secret '${e.name}' sets neededFor = \"bootloader\", which nix-darwin does not have: it installs no boot loader. Remove neededFor and acceptUnencryptedBoot."
    ) (lib.filter (e: e.neededFor == "bootloader") entries);

  # What an enabled generation left behind, removed by every activation with
  # the module disabled; each step is guarded, so on a host that never ran
  # the installer it prints nothing and changes nothing. nix-darwin's own
  # `launchd` fragment unloads and deletes a daemon the new generation does
  # not declare, so the plist is normally gone by the time this runs after
  # it; the plist step is for the case where it is not. The store's files,
  # the host identity copy first and every copy the store's record names
  # outside it next, are deleted before the unmount is tried, so a store
  # macOS will not unmount is at least an empty one, and the one
  # command that finishes it is printed. No overwrite is attempted: a tmpfs
  # frees its pages with the mount, and on APFS an overwrite in place does
  # not reach the blocks a file had.
  removalText = ''
    safixMount=${lib.escapeShellArg cfg.installer.secretsMountPoint}
    safixLink=${lib.escapeShellArg cfg.installer.symlinkPath}
    safixPlist=/Library/LaunchDaemons/org.nixos.safix-install-secrets.plist
    safixLog=/var/log/safix-install-secrets.log
    if [ -e "$safixPlist" ]; then
      /bin/launchctl bootout system/org.nixos.safix-install-secrets 2>/dev/null || true
      rm -f "$safixPlist"
      echo "safix: removed the launchd job $safixPlist" >&2
    fi
    if [ -L "$safixLink" ]; then
      rm -f "$safixLink"
      echo "safix: removed $safixLink" >&2
    fi
    if [ -d "$safixMount" ]; then
      safixReal=$(cd -P "$safixMount" && pwd)
      rm -f "$safixReal/age-keys.txt"
      if [ -f "$safixReal/copies.json" ]; then
        ${pkgs.jq}/bin/jq -r '.[]' "$safixReal/copies.json" | while IFS= read -r safixCopy; do
          if [ -f "$safixCopy" ] && [ ! -L "$safixCopy" ]; then
            rm -f "$safixCopy"
            echo "safix: removed the copy $safixCopy" >&2
          fi
        done
      fi
      /usr/bin/find "$safixReal" -mindepth 1 -delete
      if /sbin/mount | /usr/bin/grep -qF " on $safixReal ("; then
        if /sbin/umount "$safixReal"; then
          rmdir "$safixReal"
          echo "safix: unmounted and removed $safixReal" >&2
        else
          echo "safix: emptied $safixReal, the host identity copy included, but macOS would not unmount it." >&2
          echo "safix: finish with: sudo /sbin/umount $safixReal && sudo rmdir $safixReal" >&2
        fi
      else
        rmdir "$safixReal"
        echo "safix: removed $safixReal" >&2
      fi
    fi
    if [ -e "$safixLog" ]; then
      rm -f "$safixLog"
      echo "safix: removed $safixLog" >&2
    fi
  '';
in
{
  imports = [ (import ./rotation.nix { manager = "darwin"; }) ];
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
        updates = updates.options;
        identity.deriveHostKeys = lib.mkOption {
          type = lib.types.bool;
          default = true;
          description = "Derive SSH identities from the host keys nix-darwin declares, of the types `safix.identity.deriveHostKeyTypes` names, when no explicit identity is configured. nix-darwin generates every declared host key during activation whether or not the SSH daemon is enabled, so no daemon switch is consulted. Keys in safix's own store are excluded.";
        };
        identity.deriveHostKeyTypes = lib.mkOption {
          type = lib.types.listOf (
            lib.types.enum [
              "ed25519"
              "rsa"
            ]
          );
          default = [ "ed25519" ];
          description = "The host key types a derived identity is taken from, in the order they are tried. An ed25519 key is converted to an age identity; an RSA key is not converted, because age and sops decrypt with it directly, and it decrypts only what is wrapped to its `ssh-rsa` line, which must be 2048 bits or more. The default derives from ed25519 host keys only; add `\"rsa\"` where a host's files are wrapped to its RSA host key, as on a host migrated from agenix that never had an ed25519 key.";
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
              && cfg.identity.sshKeyCommand == null
            then
              lib.concatMap (
                type:
                map (e: e.path) (
                  lib.filter (
                    e:
                    e.type == type
                    && !(lib.any (root: lib.hasPrefix root e.path) [
                      cfg.installer.symlinkPath
                      cfg.installer.secretsMountPoint
                    ])
                  ) hostKeys
                )
              ) cfg.identity.deriveHostKeyTypes
            else
              [ ];
          defaultText = lib.literalMD "eligible entries of `services.openssh.hostKeys` of the types `safix.identity.deriveHostKeyTypes` names, in that order, when no explicit identity was supplied";
          description = "Derived host identity paths shared by the manifest and the preflight.";
        };
        removal = lib.mkOption {
          type = lib.types.lines;
          readOnly = true;
          internal = true;
          default = removalText;
          description = "The shell text every activation runs while the module is disabled, removing what an enabled generation installed.";
        };
      };

  config = lib.mkMerge [
    (common.machineDefaults {
      inherit cfg;
      platform = "nix-darwin";
    })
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
      environment.systemPackages = lib.optional cfg.updates.enable cfg.installer.package;
      launchd.daemons.safix-fetch = lib.mkIf updates.scheduled updates.launchd;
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
    (lib.mkIf (!cfg.enable) {
      system.activationScripts.openssh.text = lib.mkIf (common.signed cfg) (
        lib.mkAfter (common.publicDependency { inherit cfg pkgs; })
      );
      system.activationScripts.postActivation.text = lib.mkAfter cfg.removal;
    })
    # Outside the enable gate, so a host brought up with no secrets mints the
    # identity it will be enrolled with; ordered ahead of the install the
    # enabled module appends to the same fragment.
    (lib.mkIf cfg.identity.generateKey {
      system.activationScripts.openssh.text = lib.mkOrder 1400 ''
        if ! ${identityGenerator}; then
          safixInstallFailed=1
        fi
      '';
      system.activationScripts.postActivation.text = lib.mkIf (!cfg.enable) (
        lib.mkAfter ''
          if [ "''${safixInstallFailed:-0}" = 1 ]; then
            echo 'safix: generating the machine identity failed during activation; the refusal is above.' >&2
            exit 1
          fi
        ''
      );
    })
  ];
}
