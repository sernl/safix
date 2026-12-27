# The first repository `./walk.sh` drives: the declarations `safix init` wrote,
# in a vault from the start.
{
  safix.lib = (import <safix/lib> { lib = import <nixpkgs/lib>; }).mkVault {
    root = ./.;
    modules = [
      { flake.safix.declarationFile = ./safix.toml; }
      ./vault.nix
    ];
  };
}
