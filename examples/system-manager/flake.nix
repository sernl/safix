{
  description = "safix on System Manager: a backup service";

  inputs = {
    system-manager.url = "github:numtide/system-manager/bb2d31bcb41516e7bdb60c4246283f291946118e";
    safix.url = "path:../..";
  };

  outputs =
    inputs@{
      system-manager,
      safix,
      ...
    }:
    {
      safix.lib = safix.lib.mkVault {
        modules = [ ./secrets.nix ];
        root = ./.;
      };

      systemConfigs.archive = system-manager.lib.makeSystemConfig {
        specialArgs = { inherit inputs; };
        modules = [ ./archive.nix ];
      };

      packages.x86_64-linux.default = system-manager.packages.x86_64-linux.default;
    };
}
