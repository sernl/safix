{
  description = "safix on NixOS: one host, one secret, one service";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    safix.url = "path:../..";
  };

  outputs =
    inputs@{ nixpkgs, safix, ... }:
    {
      # Every `safix` command reads this output.
      safix.lib = safix.lib.mkVault {
        modules = [ ./secrets.nix ];
        root = ./.;
      };

      nixosConfigurations.web = nixpkgs.lib.nixosSystem {
        system = "x86_64-linux";
        specialArgs = { inherit inputs; };
        modules = [ ./web.nix ];
      };
    };
}
