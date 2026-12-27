# The host `web`: an SSH server in the initrd with a key safix installs just
# before the boot loader copies it, and no hibernation, which would write
# every installed value to the swap device.
{ config, inputs, ... }:
{
  imports = [ inputs.safix.nixosModules.safix ];

  safix.flake = inputs.self;
  safix.machine = "web";
  safix.identity.deriveHostKeys = true;

  networking.hostName = "web";
  services.openssh.enable = true;
  system.stateVersion = "24.05";

  # --8<-- [start:initrd]
  boot.initrd.network.enable = true;
  boot.initrd.network.ssh = {
    enable = true;
    hostKeys = [ config.safix.secrets.initrd-host-key.path ];
    authorizedKeys = config.users.users.root.openssh.authorizedKeys.keys;
  };
  # --8<-- [end:initrd]

  users.users.root.openssh.authorizedKeys.keys = [
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEXAMPLEEXAMPLEEXAMPLEEXAMPLEEXAMPLEEXAMPLE alice"
  ];

  # --8<-- [start:hibernation]
  security.protectKernelImage = true;
  # --8<-- [end:hibernation]
}
