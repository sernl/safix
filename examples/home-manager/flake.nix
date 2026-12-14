{
  description = "safix in home-manager: alice's own secret, standalone and inside NixOS";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    home-manager.url = "github:nix-community/home-manager";
    home-manager.inputs.nixpkgs.follows = "nixpkgs";
    safix.url = "path:../..";
  };

  outputs =
    {
      self,
      nixpkgs,
      home-manager,
      safix,
      ...
    }:
    let
      # alice's profile, the same in both configurations below.
      alice = {
        imports = [
          safix.homeModules.safix
          ./alice.nix
        ];
        safix.flake = self;
      };
    in
    {
      safix.lib = safix.lib.mkVault {
        modules = [ ./secrets.nix ];
        root = ./.;
      };

      # Any Linux distribution with Nix: home-manager switch --flake .#alice
      homeConfigurations.alice = home-manager.lib.homeManagerConfiguration {
        pkgs = nixpkgs.legacyPackages.x86_64-linux;
        modules = [
          alice
          # Standalone, there is no NixOS configuration to read the hostname from.
          { safix.hostname = "workstation"; }
        ];
      };

      # NixOS, with home-manager as a NixOS module: nixos-rebuild switch --flake .#laptop
      nixosConfigurations.laptop = nixpkgs.lib.nixosSystem {
        system = "x86_64-linux";
        modules = [
          home-manager.nixosModules.home-manager
          {
            networking.hostName = "laptop";
            system.stateVersion = "26.05";
            users.users.alice.isNormalUser = true;
            home-manager.users.alice = alice;
          }
        ];
      };
    };
}
