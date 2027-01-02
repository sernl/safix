{
  lib,
  cfg,
  pkgs,
}:
let
  inherit (lib) types mkOption;
  settings = cfg.updates;
  command = "${cfg.installer.package}/bin/safix host fetch --due";
  optional =
    type: description:
    mkOption {
      type = types.nullOr type;
      default = null;
      inherit description;
    };
in
{
  options = {
    enable = lib.mkEnableOption "signed service value updates without rebuilding this machine";
    url = optional types.str "HTTPS directory containing one published subdirectory per machine. Without it the machine accepts only pushed updates.";
    every = mkOption {
      type = types.str;
      default = "1h";
      description = "Interval between successful fetches, for example 30m or 1h.";
    };
    maxAge = optional types.str "Mark fetches stale after this time without success, for example 1d.";
    credentialFile = optional types.str "Absolute path outside the store to the root-only file containing this machine's bearer token.";
    notify = optional (types.listOf types.str) "Absolute executable and arguments for fetch failure, staleness and recovery. Reads JSON from standard input.";
  };
  scheduled = cfg.enable && settings.enable && settings.url != null;
  systemd = {
    services.safix-fetch = {
      description = "Fetch signed safix updates";
      after = [
        "network-online.target"
        "safix-install-secrets.service"
      ];
      serviceConfig = {
        Type = "oneshot";
        ExecStart = command;
        TimeoutStartSec = "45min";
      };
    };
    timers.safix-fetch = {
      wantedBy = [ "timers.target" ];
      timerConfig = {
        OnActiveSec = "1min";
        OnUnitInactiveSec = "2min";
        AccuracySec = "5s";
        RandomizedDelaySec = "20s";
      };
    };
  };
  launchd = {
    inherit command;
    serviceConfig = {
      StartInterval = 120;
      StandardErrorPath = "/var/log/safix-fetch.log";
    };
  };
}
