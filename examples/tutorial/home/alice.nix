# alice's home-manager profile on `web`, as `../hosts/web.nix` names it.
{ inputs, ... }:
{
  # --8<-- [start:bind]
  imports = [ inputs.safix.homeModules.safix ];

  safix.flake = inputs.self;
  safix.user = "alice";
  safix.identity.keyFile = "/home/alice/.config/sops/age/keys.txt";
  # --8<-- [end:bind]

  home.stateVersion = "24.05";
}
