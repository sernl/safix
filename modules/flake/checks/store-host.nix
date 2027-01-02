{ inputs, self, ... }:
{
  perSystem =
    {
      pkgs,
      lib,
      self',
      ...
    }:
    let
      darwin = inputs.nix-darwin.lib.darwinSystem {
        modules = [
          self.darwinModules.safix
          {
            nixpkgs.pkgs = pkgs;
            system.stateVersion = 6;
            environment.systemPackages = [ self'.packages.safix ];
          }
        ];
      };
      command = self'.packages.safix;
      walk = pkgs.writeShellApplication {
        name = "safix-store-host";
        runtimeInputs = [
          command
          pkgs.age
          pkgs.git
          pkgs.jq
          pkgs.nix
        ];
        text = ''
          export NIX_CONFIG="experimental-features = nix-command flakes"
          bash ${../../../.github/host-ci/store-mapping.sh} flake ${pkgs.path} ${self.outPath}
        '';
      };
    in
    {
      checks.safix-store-host =
        if pkgs.stdenv.hostPlatform.isLinux then
          pkgs.testers.runNixOSTest {
            name = "safix-store-host";
            nodes.machine = {
              imports = [ self.nixosModules.safix ];
              environment.systemPackages = [ walk ];
              nix.enable = true;
              nix.settings.substituters = lib.mkForce [ ];
              virtualisation.writableStore = true;
              virtualisation.memorySize = 2048;
            };
            testScript = ''
              machine.wait_for_unit("multi-user.target")
              machine.succeed("TMPDIR=/dev/shm safix-store-host")
            '';
          }
        else
          assert builtins.elem command darwin.config.environment.systemPackages;
          walk;
    };
}
