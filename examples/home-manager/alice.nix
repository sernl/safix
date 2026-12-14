{
  config,
  lib,
  pkgs,
  ...
}:
{
  # A string, not a nix path: a nix path would copy the key into the store.
  safix.identity.keyFile = "${config.home.homeDirectory}/.config/sops/age/keys.txt";

  # nix reads alice's GitHub token from the installed file. Inside NixOS,
  # home-manager already sets the package.
  nix.package = lib.mkDefault pkgs.nix;
  nix.extraOptions = "!include ${config.safix.secrets.nix-access-tokens.path}";

  home.username = "alice";
  home.homeDirectory = "/home/alice";
  home.stateVersion = "26.05";
}
