{
  config,
  inputs,
  pkgs,
  ...
}:
{
  imports = [ inputs.safix.systemManagerModules.safix ];
  nixpkgs.hostPlatform = "x86_64-linux";

  safix.flake = inputs.self;
  safix.machine = "archive";
  safix.identity.sshKeyPaths = [ "/etc/ssh/ssh_host_ed25519_key" ];

  systemd.services.archive-backup = {
    wantedBy = [ "system-manager.target" ];
    after = [ "safix-install-secrets.service" ];
    wants = [ "safix-install-secrets.service" ];
    serviceConfig = {
      Type = "oneshot";
      DynamicUser = true;
      StateDirectory = "archive-backup";
      LoadCredential = [ "password:${config.safix.secrets.restic-password.path}" ];
    };
    path = [ pkgs.restic ];
    script = ''
      export RESTIC_REPOSITORY="$STATE_DIRECTORY/repo"
      export RESTIC_PASSWORD_FILE="$CREDENTIALS_DIRECTORY/password"
      if [ ! -e "$RESTIC_REPOSITORY/config" ]; then restic --no-cache init; fi
      restic --no-cache backup /etc/os-release
    '';
  };
}
