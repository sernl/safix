{
  description = "safix tutorial: your first secret";

  # --8<-- [start:inputs]
  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";

    home-manager.url = "github:nix-community/home-manager";
    home-manager.inputs.nixpkgs.follows = "nixpkgs";

    safix.url = "path:../..";
  };
  # --8<-- [end:inputs]

  # --8<-- [start:outputs]
  outputs =
    { nixpkgs, home-manager, ... }@inputs:
    {
      safix.lib = inputs.safix.lib.mkVault {
        modules = [ ./secrets.nix ];
        root = ./.;
      };

      nixosConfigurations.web = nixpkgs.lib.nixosSystem {
        system = "x86_64-linux";
        specialArgs = { inherit inputs; };
        modules = [
          ./hosts/web.nix
          home-manager.nixosModules.home-manager
        ];
      };
    };
  # --8<-- [end:outputs]
}
