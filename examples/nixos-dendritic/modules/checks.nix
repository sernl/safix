# safix's checks over the declarations, run by `nix flake check`.
{ config, ... }:
{
  systems = [ "x86_64-linux" ];

  perSystem =
    { pkgs, ... }:
    {
      checks = config.flake.safix.lib.mkChecks pkgs { };
    };
}
