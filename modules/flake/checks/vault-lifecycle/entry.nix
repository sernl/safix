# The fleet `./walk.sh` drives, through `SAFIX_ENTRY`: the real modules, with
# nixpkgs, home-manager and safix named by `NIX_PATH`. `vault.nix` is absent
# until the walk adopts a vault and again after it leaves one.
let
  lib = import <nixpkgs/lib>;
  safix = {
    lib = (import <safix/lib> { inherit lib; }).mkVault {
      root = ./.;
      modules =
        map (file: ./safix/users + "/${file}") (builtins.attrNames (builtins.readDir ./safix/users))
        ++ [
          {
            flake.safix.agePlugins.tpm = {
              interactive = false;
              generate = [
                "--generate"
                "--tpm-recipient"
              ];
            };
          }
        ]
        ++ lib.optional (builtins.pathExists ./vault.nix) ./vault.nix;
    };
  };
  pkgs = import <nixpkgs> { system = builtins.currentSystem; };
in
{
  inherit safix;

  # The manifest a home profile of alice's installs, as text. The two packages
  # are named by the derivation and not by its text, and nothing here is built.
  manifest =
    ((import <home-manager/lib> { inherit lib; }).homeManagerConfiguration {
      inherit pkgs;
      modules = [
        <safix/modules/consume/home.nix>
        (
          { config, ... }:
          {
            safix.lib = safix.lib;
            safix.hostname = "workstation";
            safix.installer.package = pkgs.emptyDirectory;
            safix.installer.validationPackage = pkgs.emptyDirectory;
            safix.identity.keyFile = "${config.home.homeDirectory}/.config/sops/age/keys.txt";
            home.username = "alice";
            home.homeDirectory = builtins.getEnv "HOME";
            home.stateVersion = "26.05";
          }
        )
      ];
    }).config.safix.installer.manifest.text;
}
