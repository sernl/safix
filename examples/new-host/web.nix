{ config, inputs, ... }:
{
  imports = [ inputs.safix.nixosModules.safix ];

  safix.flake = inputs.self;
  safix.machine = "web";
  safix.identity.keyFile = "/var/lib/safix/identity.txt";
  safix.identity.generateKey = true;
  safix.installer.useSystemdActivation = true;

  systemd.services.api = {
    wantedBy = [ "multi-user.target" ];
    requires = [ "safix-install-secrets.service" ];
    after = [ "safix-install-secrets.service" ];
    serviceConfig.LoadCredential = "token:${config.safix.secrets.api-token.path}";
    script = ''
      test -s "$CREDENTIALS_DIRECTORY/token"
    '';
  };

  networking.hostName = "web";
  system.stateVersion = "26.05";
}
