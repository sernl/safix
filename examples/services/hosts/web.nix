# The system-scope profile for the host `web`, as `../flake.nix` builds it.
#
# It declares no custody of its own: `safix.flake` reaches the flake output
# `safix.lib`, which is where `../secrets.nix` was bound. What is here is
# arrival: which declared machine this configuration is, which identity opens
# the files, and what reads the values once they land.
#
# A real host also carries its hardware configuration (file systems, boot
# loader); this file is the part safix adds to one.
{ config, inputs, ... }:
{
  # --8<-- [start:bind]
  imports = [ inputs.safix.nixosModules.safix ];

  safix.flake = inputs.self;
  safix.machine = "web";
  safix.identity.deriveHostKeys = true;
  # --8<-- [end:bind]

  # Outside safix's namespace and set for this host's own sake. The ed25519
  # host key the identity above derives from exists because sshd is enabled,
  # not because safix asked for it.
  networking.hostName = "web";
  services.openssh.enable = true;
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

  # A template, for a program that reads one file holding several values.
  # grafana above reads its two values as credentials instead, so nothing on
  # this host reads the rendered file; it is here to show the shape.
  # --8<-- [start:template]
  safix.templates."grafana.env" = {
    content = ''
      GF_SECURITY_ADMIN_PASSWORD=${config.safix.placeholder."grafana-admin-password"}
      GF_SECURITY_SECRET_KEY=${config.safix.placeholder."grafana-secret-key"}
    '';
    restartUnits = [ "grafana.service" ];
  };
  # --8<-- [end:template]

  # The same values as an ini file kept beside this one, for a program that
  # refuses to read a symbolic link: the template's text is the file's, and
  # the rendered output is a regular file, a copy, owned by grafana.
  # --8<-- [start:copy]
  safix.templates."grafana-security.ini" = {
    file = ./grafana-security.ini;
    delivery = "copy";
    owner = "grafana";
    group = "grafana";
    restartUnits = [ "grafana.service" ];
  };
  # --8<-- [end:copy]
}
