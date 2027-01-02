# Home scope uses the same manifest schema, without mounts or chown. Unit hooks
# are retained and run through systemctl --user by the installer.
{
  config,
  options,
  lib,
  pkgs,
  osConfig ? null,
  ...
}:
let
  common = import ./common.nix {
    inherit lib;
    scope = "user";
  };
  cfg = config.safix;
  hasIdentity =
    cfg.identity.keyFile != null
    || cfg.identity.gnupgHome != null
    || cfg.identity.sshKeyPaths != [ ]
    || cfg.identity.sshKeyCommand != null;
  hasSecrets = cfg.secrets != { };
  hasWork = hasSecrets || cfg.templates != { };
  rotation = cfg.rotation;
  diskFlag = lib.optional rotation.allowDiskStaging "--allow-disk-staging";
  rotate = [
    "${cfg.installer.package}/bin/safix"
    "rotate"
    "--due"
    "--yes"
  ]
  ++ diskFlag
  ++ lib.optionals (rotation.notify != [ ]) [
    "--notify"
    (builtins.toJSON rotation.notify)
  ];
  calendar = import ./launchd-calendar.nix lib rotation.onCalendar;
  manifest = common.makeManifest {
    inherit cfg pkgs;
    name = "safix-user-manifest.json";
    entries = builtins.attrValues cfg.secrets;
    templates = common.templateManifests cfg;
    sshKeyPaths = cfg.identity.sshKeyPaths;
  };
  identityPreflight = common.identityPreflight {
    inherit cfg;
    sshKeyPaths = cfg.identity.sshKeyPaths;
    generateKey = cfg.identity.generateKey;
  };
  keyGeneration = common.keyGeneration { inherit cfg pkgs; };
  # What `safix.identity.exportToSession` and `safix.identity.order` put in the
  # login session, so the `safix` command a person runs offers the identities
  # this profile declares rather than whatever it would find.
  sessionIdentity =
    lib.optionalAttrs cfg.identity.exportToSession (
      {
        SAFIX_AGE_SSH_KEY_PATHS = lib.concatStringsSep ":" cfg.identity.sshKeyPaths;
      }
      // lib.optionalAttrs (cfg.identity.keyFile != null) {
        SAFIX_AGE_KEY_FILE = toString cfg.identity.keyFile;
      }
      // lib.optionalAttrs (cfg.identity.gnupgHome != null) {
        SAFIX_GNUPGHOME = toString cfg.identity.gnupgHome;
      }
    )
    // lib.optionalAttrs (cfg.identity.order != null) {
      SAFIX_IDENTITY_ORDER = lib.concatStringsSep "," cfg.identity.order;
    };
  installScript = pkgs.writeShellScript "safix-install-secrets-user" ''
    set -euo pipefail
    ${common.exportEnvironment (common.toolEnvironment { inherit cfg pkgs; })}
    ${lib.optionalString cfg.installer.darwinUserStore "export SAFIX_DARWIN_USER_STORE=1"}
    ${keyGeneration}
    ${lib.optionalString hasSecrets (
      common.identityPreflight {
        inherit cfg;
        sshKeyPaths = cfg.identity.sshKeyPaths;
      }
    )}
    ${common.boundedInstall {
      inherit cfg pkgs;
    } "${cfg.installer.package}/bin/safix install --managed ${manifest}"}
  '';
in
{
  options.safix =
    lib.recursiveUpdate
      (common.sharedOptions {
        inherit cfg;
        userDefault = config.home.username;
        userDefaultText = lib.literalExpression "config.home.username";
        hostnameDefault =
          if osConfig == null || !(osConfig ? networking) then null else osConfig.networking.hostName;
        hostnameDefaultText = lib.literalExpression "osConfig.networking.hostName, where available; null standalone";
        secretsType = lib.types.attrsOf (common.secretEntryType { inherit cfg; });
      })
      {
        identityPreflight = lib.mkOption {
          type = lib.types.bool;
          default = true;
          description = "Check identity presence and readability before checkLinkTargets. This does not check decryption and cannot undo an enclosing NixOS switch.";
        };
        secretspecProvider.enable = lib.mkOption {
          type = lib.types.bool;
          default = false;
          description = ''
            Register safix as secretspec's provider for `safix://` URIs: put
            the package on `home.packages` and write the claim
            `safix provider register` writes, as a regular file, into
            secretspec's user `providers.d` directory at activation.

            Off by default, and independent of `safix.enable`. secretspec still
            reads only repositories whose root is on the provider-roots list
            (`safix provider allow <directory>`).
          '';
        };
        identity.order = lib.mkOption {
          type = lib.types.nullOr (
            lib.types.listOf (
              lib.types.enum [
                "file"
                "plugin"
                "ssh"
                "pgp"
              ]
            )
          );
          default = null;
          example = [
            "file"
            "ssh"
          ];
          description = ''
            Which kinds of identity the `safix` command offers when it
            decrypts, one after another in this order, exported to the login
            session as `SAFIX_IDENTITY_ORDER`: `file` for the age identities
            in the identity file, `plugin` for the identities a plugin answers
            for, such as a hardware key, `ssh` for SSH private keys and `pgp`
            for the GnuPG keyring. A kind left out is not offered. Null
            exports nothing, and the command offers every kind in that order.
          '';
        };
        identity.exportToSession = lib.mkOption {
          type = lib.types.bool;
          default = false;
          description = ''
            Export this profile's identity options to the login session, so
            the `safix` command offers the identities declared here rather
            than the ones it would find: `keyFile` as `SAFIX_AGE_KEY_FILE`,
            `sshKeyPaths` as `SAFIX_AGE_SSH_KEY_PATHS`, where an empty list
            offers no SSH key, and `gnupgHome` as `SAFIX_GNUPGHOME`.

            `SOPS_AGE_KEY_FILE` and `GNUPGHOME`, where a session sets them,
            still come first, as they do for every run.
          '';
        };
        rotation = {
          enable = lib.mkOption {
            type = lib.types.bool;
            default = false;
            description = ''
              Install a systemd user timer or a launchd agent running `safix rotate --due --yes`
              against `safix.rotation.repository`.

              Off by default, and independent of `safix.enable`: installing
              secrets and re-minting them are different acts on different
              machines. This is the operator's workstation, where the
              declarations and the git identity are; a machine that only
              consumes secrets holds neither.

              The identity it runs under must decrypt without a prompt and
              without a card. A unit has no terminal and no pinentry, so a
              rotation needing either fails the unit with the underlying
              refusal rather than hanging, and the repository is left
              uncommitted.

              The timer commits locally and pushes nothing. Reviewing and
              pushing are yours; machines receive the rotated values on their
              next rebuild.
              With service rotation the timer can change a password at the
              service before deployment. Single-password clients cannot
              reconnect until deployed. The timer never authorizes retirement.
            '';
          };

          allowDiskStaging = lib.mkOption {
            type = lib.types.bool;
            default = false;
            description = "Permit temporary plaintext on disk for scheduled generators when no memory-backed staging directory is available.";
          };

          repository = lib.mkOption {
            type = lib.types.nullOr lib.types.str;
            default = null;
            example = "/home/alice/fleet";
            description = ''
              The absolute path of the declaring repository the verb runs in,
              as the unit's `WorkingDirectory`.

              A string rather than a path: a nix path would copy the
              repository into the store at evaluation, and what is wanted is
              the mutable working tree on this machine.

              `safix generate` refuses a dirty tree, so a timer that fires over
              uncommitted work fails visibly and rotates nothing.
            '';
          };

          onCalendar = lib.mkOption {
            type = lib.types.str;
            default = "daily";
            example = "Mon *-*-* 03:00:00";
            description = ''
              A systemd OnCalendar expression on Linux. On macOS use hourly,
              daily, weekly, monthly, yearly or a time such as 03:00 or
              Mon *-*-* 03:00:00. Times are local.
            '';
          };

          notify = lib.mkOption {
            type = lib.types.listOf lib.types.str;
            default = [ ];
            description = ''
              Absolute program path and public arguments. On failure or manual
              work the program reads a JSON report on standard input.
            '';
          };

          environment = lib.mkOption {
            type = lib.types.attrsOf lib.types.str;
            default = { };
            example = lib.literalExpression ''{ SOPS_AGE_KEY_FILE = "/home/alice/.config/sops/age/keys.txt"; }'';
            description = ''
              Environment the rotation unit runs with: the identity the values
              are decrypted and re-encrypted under, and anything a generator's
              own script needs.

              It names no secret value. A key file's path is not its contents,
              and a value written here would be world-readable in the nix
              store.
            '';
          };
        };

        installer = common.installerOptions { inherit cfg pkgs; } // {
          darwinUserStore = lib.mkOption {
            type = lib.types.bool;
            default = false;
            description = "Require the private macOS tmpfs mounted by sudo safix host setup --user-store NAME, instead of the account's temporary directory.";
          };
          manifest = lib.mkOption {
            type = lib.types.package;
            readOnly = true;
            default = manifest;
            defaultText = lib.literalMD "the user-mode installer manifest";
            description = "Public manifest used by activation and the user unit; secret plaintext is never rendered in Nix.";
          };
        };
      };

  config = lib.mkMerge [
    {
      home.sessionVariables = sessionIdentity;
      home.activation.safixRetire =
        lib.mkIf (pkgs.stdenv.hostPlatform.isDarwin && !(cfg.enable && hasWork))
          (
            lib.hm.dag.entryAfter [ "writeBoundary" ] ''
              if [[ -n ''${oldGenPath:-} && -x $oldGenPath/home-files/.local/share/safix/retire ]]; then
                run "$oldGenPath/home-files/.local/share/safix/retire"
              fi
            ''
          );
      home.activation.safixVerifyPublic = lib.mkIf (common.signed cfg && !(cfg.enable && hasWork)) (
        lib.hm.dag.entryBefore [ "writeBoundary" ] (common.publicDependency { inherit cfg pkgs; })
      );
      assertions = [
        {
          assertion =
            !cfg.installer.darwinUserStore
            || (
              pkgs.stdenv.hostPlatform.isDarwin
              && cfg.installer.secretsMountPoint == "%r/safix.d"
              && cfg.installer.symlinkPath == "%r/safix"
            );
          message = "safix.installer.darwinUserStore requires macOS and the default runtime store paths.";
        }
        {
          assertion = cfg.identity.order != [ ];
          message = "safix.identity.order is an empty list, which offers no identity; name at least one kind, or leave it null to offer every kind.";
        }
      ];
    }
    {
      safix.secrets =
        let
          resolved = common.resolvedFor {
            inherit cfg;
            target = config;
          };
        in
        if resolved != { } && !hasIdentity then
          throw (common.noIdentityMessage { inherit cfg resolved; })
        else
          resolved;

      # Defaults for username/hostname are not explicit registry requests.
      # Conversely, imports must never suppress a broken explicit binding.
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
    # A workstation that rotates values need not install any.
    (lib.mkIf rotation.enable {
      assertions = [
        {
          assertion = rotation.repository != null && lib.hasPrefix "/" rotation.repository;
          message = "safix.rotation.repository must be an absolute path for scheduled rotation.";
        }
        {
          assertion = !pkgs.stdenv.hostPlatform.isDarwin || builtins.deepSeq calendar true;
          message = "safix.rotation.onCalendar is not a launchd schedule.";
        }
      ];
      warnings = lib.optional rotation.allowDiskStaging "safix rotation: --allow-disk-staging permits temporary plaintext on disk.";

      home.activation.safixCheckRotation = lib.hm.dag.entryBefore [ "writeBoundary" ] ''
        (
          cd -- ${lib.escapeShellArg rotation.repository}
          run ${pkgs.coreutils}/bin/env ${
            lib.escapeShellArgs (lib.mapAttrsToList (name: value: "${name}=${value}") rotation.environment)
          } ${cfg.installer.package}/bin/safix host check-rotation ${lib.escapeShellArgs diskFlag}
        ) || warnEcho "safix: scheduled rotation cannot run in "${lib.escapeShellArg rotation.repository}" yet, for the reason above."
      '';

      launchd.agents.safix-rotate = lib.mkIf pkgs.stdenv.hostPlatform.isDarwin {
        enable = true;
        config = {
          ProgramArguments = rotate;
          WorkingDirectory = rotation.repository;
          EnvironmentVariables = rotation.environment;
          StartCalendarInterval = calendar;
        };
      };
    })
    (lib.mkIf (rotation.enable && pkgs.stdenv.hostPlatform.isLinux) {

      systemd.user.services.safix-rotate = {
        Unit.Description = "Re-mint every safix value past its rotation deadline";
        Service = {
          Type = "oneshot";
          WorkingDirectory = cfg.rotation.repository;
          Environment = lib.mapAttrsToList (name: value: "${name}=${value}") cfg.rotation.environment;
          # `--yes` answers the cascade confirmation, which is the one decision
          # a unit answers on the operator's behalf: a rotation that stopped to
          # ask would hang a timer rather than fail it.
          ExecStart = lib.concatStringsSep " " (
            map (arg: lib.replaceStrings [ "$" "%" ] [ "$$" "%%" ] (builtins.toJSON arg)) rotate
          );
        };
      };

      systemd.user.timers.safix-rotate = {
        Unit.Description = "Schedule safix rotation";
        Timer = {
          OnCalendar = cfg.rotation.onCalendar;
          Persistent = true;
        };
        Install.WantedBy = [ "timers.target" ];
      };
    })
    (lib.mkIf cfg.secretspecProvider.enable {
      home.packages = [ cfg.installer.package ];
      # A copy rather than a link into the store: secretspec refuses a claim
      # that is not a regular, non-symlink file, which `xdg.configFile` would
      # give it.
      home.activation.safixSecretspecProvider = lib.hm.dag.entryAfter [ "writeBoundary" ] ''
        run install -D -m 0644 ${
          common.secretspecClaim {
            inherit pkgs;
            package = cfg.installer.validationPackage;
            executable = "${config.home.profileDirectory}/bin/safix";
          }
        } ${
          lib.escapeShellArg (
            if pkgs.stdenv.hostPlatform.isDarwin then
              "${config.home.homeDirectory}/Library/Application Support/SecretSpec/providers.d/safix.secretspec.json"
            else
              "${config.xdg.configHome}/secretspec/providers.d/safix.secretspec.json"
          )
        }
      '';
    })
    (lib.mkIf cfg.enable {
      assertions =
        map
          (message: {
            assertion = false;
            inherit message;
          })
          (
            common.deploymentErrors cfg
            # launchd, the darwin user manager, has no reload verb.
            ++ lib.optionals pkgs.stdenv.hostPlatform.isDarwin (common.darwinReloadRefusals cfg)
          );

      home.activation.safixInstall = lib.mkIf hasWork (
        lib.hm.dag.entryAfter [ "writeBoundary" ] ''
          run ${installScript}
        ''
      );
      home.activation.safixIdentityPreflight = lib.mkIf (cfg.identityPreflight && hasSecrets) (
        lib.hm.dag.entryBefore [ "checkLinkTargets" ] identityPreflight
      );

      home.file.".local/share/safix/retire" = lib.mkIf (pkgs.stdenv.hostPlatform.isDarwin && hasWork) {
        source = pkgs.writeShellScript "safix-retire" ''
          exec ${cfg.installer.package}/bin/safix install --retire --user
        '';
      };

      launchd.agents.safix = lib.mkIf (cfg.installer.darwinUserStore && hasWork) {
        enable = true;
        config = {
          ProgramArguments = [ "${installScript}" ];
          RunAtLoad = true;
        };
      };

      systemd.user.services = lib.mkIf (pkgs.stdenv.hostPlatform.isLinux && hasWork) {
        safix-cleanup = {
          Unit = {
            Description = "Retire the safix store when installation is disabled";
            DefaultDependencies = false;
            Before = [ "safix.service" ];
          };
          Service = {
            Type = "oneshot";
            RemainAfterExit = true;
            ExecStart = "${pkgs.coreutils}/bin/true";
            ExecStop = toString (
              pkgs.writeShellScript "safix-retire" ''
                if [[ ! -e ${lib.escapeShellArg "${config.xdg.configHome}/systemd/user/safix-cleanup.service"} ]]; then
                  ${common.waitForStops {
                    inherit pkgs;
                    systemctl = "${config.systemd.user.systemctlPath} --user";
                  }}
                  exec ${cfg.installer.package}/bin/safix install --retire --user
                fi
              ''
            );
            TimeoutStopSec = "2min";
          };
          Install.WantedBy = [ "default.target" ];
        };
        safix = {
          Unit = {
            Description = "Install safix secrets and render public templates";
            RefuseManualStop = false;
          };
          Service = {
            Type = "oneshot";
            RemainAfterExit = true;
            ExecStart = "${installScript}";
          };
          Install.WantedBy = [ "default.target" ];
        };
      };
    })
  ];
}
