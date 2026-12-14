{
  description = "a project declared in safix.toml, read by a plain flake";

  inputs.safix.url = "path:../../..";

  outputs =
    { safix, ... }:
    {
      # Every `safix` command reads this output once it exists.
      safix.lib = safix.lib.mkVault {
        modules = [ { flake.safix.declarationFile = ./safix.toml; } ];
        root = ./.;
      };
    };
}
