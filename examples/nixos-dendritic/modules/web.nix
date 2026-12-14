# The host web: its recipient, and its NixOS configuration.
{
  flake.safix.machines.web = {
    recipient = "age1exampleweb00000000000000000000000000000000000000000000000";
    owner = "alice";
  };

  nixos.hosts.web = {
    nixpkgs.hostPlatform = "x86_64-linux";
    safix.machine = "web";

    # sshd creates the ed25519 host key the host decrypts with.
    services.openssh.enable = true;
    system.stateVersion = "26.05";
  };
}
