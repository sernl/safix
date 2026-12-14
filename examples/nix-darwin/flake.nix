{
  description = "safix on nix-darwin: one Mac, one secret";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixpkgs-unstable";

    nix-darwin.url = "github:nix-darwin/nix-darwin/master";
    nix-darwin.inputs.nixpkgs.follows = "nixpkgs";

    safix.url = "path:../..";
  };

  outputs =
    inputs@{ nix-darwin, safix, ... }:
    {
      # Every `safix` command reads this output.
      safix.lib = safix.lib.mkVault {
        modules = [ ./secrets.nix ];
        root = ./.;
      };

      darwinConfigurations.studio = nix-darwin.lib.darwinSystem {
        specialArgs = { inherit inputs; };
        modules = [ ./studio.nix ];
      };
    };
}
