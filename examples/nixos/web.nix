{ config, inputs, ... }:
{
  imports = [ inputs.safix.nixosModules.safix ];

  safix.flake = inputs.self;
  safix.machine = "web";

  services.paperless.enable = true;
  services.paperless.passwordFile = config.safix.secrets.paperless-admin-password.path;

  # sshd creates the ed25519 host key the host decrypts with.
  services.openssh.enable = true;
  networking.hostName = "web";
  system.stateVersion = "26.05";
}
