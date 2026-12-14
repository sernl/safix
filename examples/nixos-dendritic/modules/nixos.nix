# NixOS hosts as values of the top-level configuration: `nixos.base` goes
# into every host, and each `nixos.hosts.<name>` becomes
# `nixosConfigurations.<name>`.
{
  config,
  inputs,
  lib,
  ...
}:
{
  options.nixos = {
    base = lib.mkOption {
      type = lib.types.deferredModule;
      default = { };
    };
    hosts = lib.mkOption {
      type = lib.types.lazyAttrsOf lib.types.deferredModule;
      default = { };
    };
  };

  config.flake.nixosConfigurations = lib.mapAttrs (
    name: host:
    inputs.nixpkgs.lib.nixosSystem {
      modules = [
        config.nixos.base
        host
        { networking.hostName = name; }
      ];
    }
  ) config.nixos.hosts;
}
