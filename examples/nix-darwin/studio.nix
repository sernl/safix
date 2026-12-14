# The Mac `studio`, as `./flake.nix` builds it.
{ inputs, pkgs, ... }:
{
  imports = [ inputs.safix.darwinModules.safix ];

  nixpkgs.hostPlatform = "aarch64-darwin";
  system.stateVersion = 6;

  safix.flake = inputs.self;
  safix.machine = "studio";

  launchd.daemons.restic-backup = {
    script = ''
      /bin/wait4path /run/safix/restic-password
      exec ${pkgs.restic}/bin/restic --repo /Volumes/backup/restic \
        --password-file /run/safix/restic-password \
        backup /Users/alice/Documents
    '';
    serviceConfig.StartCalendarInterval = [
      {
        Hour = 3;
        Minute = 0;
      }
    ];
  };
}
