# The host `web`, as `../flake.nix` builds it after the last step of
# `docs/tutorials/first-secret.md`.
{ config, inputs, ... }:
{
  # --8<-- [start:bind]
  imports = [ inputs.safix.nixosModules.safix ];

  safix.flake = inputs.self;
  safix.machine = "web";
  safix.identity.deriveHostKeys = true;

  networking.hostName = "web";
  services.openssh.enable = true;
  # --8<-- [end:bind]

  system.stateVersion = "24.05";

  # --8<-- [start:service]
  services.grafana.enable = true;
  services.grafana.settings.security = {
    admin_password = "$__file{/run/credentials/grafana.service/admin-password}";
    secret_key = "$__file{/run/credentials/grafana.service/secret-key}";
  };

  systemd.services.grafana.serviceConfig.LoadCredential = [
    "admin-password:${config.safix.secrets."grafana-admin-password".path}"
    "secret-key:${config.safix.secrets."grafana-secret-key".path}"
  ];
  # --8<-- [end:service]

  # --8<-- [start:home]
  users.users.alice.isNormalUser = true;

  home-manager.extraSpecialArgs = { inherit inputs; };
  home-manager.users.alice = ../home/alice.nix;
  # --8<-- [end:home]
}
