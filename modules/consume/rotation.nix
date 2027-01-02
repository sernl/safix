{ manager }:
{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.safix;
  rotation = cfg.rotation;
  home = manager == "home";
  darwin = pkgs.stdenv.hostPlatform.isDarwin;
  calendar = import ./launchd-calendar.nix lib rotation.onCalendar;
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
  execStart = lib.concatStringsSep " " (
    map (
      arg:
      if builtins.match "[a-zA-Z0-9/._+-]+" arg != null then
        arg
      else
        lib.replaceStrings [ "$" "%" ] [ "$$" "%%" ] (builtins.toJSON arg)
    ) rotate
  );
  environment = lib.mapAttrsToList (name: value: "${name}=${value}") rotation.environment;
  agent = {
    ProgramArguments = rotate;
    WorkingDirectory = rotation.repository;
    EnvironmentVariables = rotation.environment;
    StartCalendarInterval = calendar;
  };
  timer = {
    OnCalendar = rotation.onCalendar;
    Persistent = true;
  };
  service = {
    Type = "oneshot";
    WorkingDirectory = rotation.repository;
    ExecStart = execStart;
  };
  description = "Rotate safix values past their deadlines";
  # nix-darwin installs user agents for all accounts. Check the account before
  # entering the checkout or exporting the operator's environment.
  launch = pkgs.writeShellScript "safix-rotate" ''
    set -eu
    test "$(/usr/bin/id -un)" = ${lib.escapeShellArg rotation.account} || exit 0
    cd -- ${lib.escapeShellArg rotation.repository}
    exec ${pkgs.coreutils}/bin/env ${lib.escapeShellArgs environment} ${lib.escapeShellArgs rotate}
  '';
in
{
  options.safix.rotation = {
    enable = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = ''
        Run `safix rotate --due --yes` as a user timer or launch agent on the
        workstation that owns the checkout, independent of `safix.enable`.
        Its identity must work without a prompt and without a card.
        The job commits locally and pushes nothing. Machines receive changes
        on their next rebuild or deployment. A service password may change
        before deployment; single-password clients cannot reconnect until then.
        The job never authorizes retirement.
      '';
    };
    repository = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      example = "/home/alice/fleet";
      description = "Absolute path of the working checkout, not a Nix store path. Uncommitted changes prevent rotation.";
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
    allowDiskStaging = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = "Permit temporary plaintext on disk for scheduled generators when no memory-backed staging directory is available.";
    };
    notify = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      description = "Absolute program path and public arguments. On failure or manual work the program reads a JSON report on standard input.";
    };
    environment = lib.mkOption {
      type = lib.types.attrsOf lib.types.str;
      default = { };
      example = lib.literalExpression ''{ SOPS_AGE_KEY_FILE = "/home/alice/.config/sops/age/keys.txt"; }'';
      description = "Public environment for the job. It names no secret value: use a key file's path, never its contents.";
    };
  }
  // lib.optionalAttrs (!home) {
    account = lib.mkOption {
      type = lib.types.strMatching "[a-zA-Z_][a-zA-Z0-9_.-]*";
      example = "alice";
      description = "Local account owning the working checkout and its identity. Never root.";
    };
  };

  config = lib.mkIf rotation.enable (
    lib.mkMerge [
      {
        assertions = [
          {
            assertion = rotation.repository != null && lib.hasPrefix "/" rotation.repository;
            message = "safix.rotation.repository must be an absolute path for scheduled rotation.";
          }
          {
            assertion = !darwin || builtins.deepSeq calendar true;
            message = "safix.rotation.onCalendar is not a launchd schedule.";
          }
          {
            assertion = home || rotation.account != "root";
            message = "safix.rotation.account must name the operator, not root.";
          }
          {
            assertion = rotation.notify == [ ] || lib.hasPrefix "/" (builtins.head rotation.notify);
            message = "safix.rotation.notify needs an absolute executable path.";
          }
        ];
        warnings = lib.optional rotation.allowDiskStaging "safix rotation: --allow-disk-staging permits temporary plaintext on disk.";
      }
      (lib.optionalAttrs home {
        home.activation.safixCheckRotation = lib.hm.dag.entryBefore [ "writeBoundary" ] ''
          (
            cd -- ${lib.escapeShellArg rotation.repository}
            run ${pkgs.coreutils}/bin/env ${lib.escapeShellArgs environment} ${cfg.installer.package}/bin/safix host check-rotation ${lib.escapeShellArgs diskFlag}
          ) || warnEcho "safix: scheduled rotation cannot run in "${lib.escapeShellArg rotation.repository}" yet, for the reason above."
        '';
        launchd.agents.safix-rotate = lib.mkIf darwin {
          enable = true;
          config = agent;
        };
        systemd.user = lib.mkIf (!darwin) {
          services.safix-rotate = {
            Unit.Description = description;
            Service = service // {
              Environment = environment;
            };
          };
          timers.safix-rotate = {
            Unit.Description = "Schedule safix rotation";
            Timer = timer;
            Install.WantedBy = [ "timers.target" ];
          };
        };
      })
      (lib.optionalAttrs (manager == "nixos") {
        systemd.user = {
          services.safix-rotate = {
            inherit description;
            environment =
              rotation.environment
              // lib.optionalAttrs (rotation.environment ? PATH) {
                PATH = lib.mkForce rotation.environment.PATH;
              };
            unitConfig.ConditionUser = rotation.account;
            serviceConfig = service;
          };
          timers.safix-rotate = {
            wantedBy = [ "timers.target" ];
            unitConfig.ConditionUser = rotation.account;
            timerConfig = timer;
          };
        };
      })
      (lib.optionalAttrs (manager == "darwin") {
        launchd.user.agents.safix-rotate.serviceConfig = {
          ProgramArguments = [ "${launch}" ];
          StartCalendarInterval = calendar;
        };
      })
    ]
  );
}
