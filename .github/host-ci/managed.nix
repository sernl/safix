let
  source = builtins.getFlake (builtins.getEnv "SAFIX_SOURCE");
  inherit (source.inputs) nixpkgs;
  inherit (nixpkgs) lib;
  system = builtins.currentSystem;
  darwin = lib.hasSuffix "darwin" system;
  reviewed =
    name:
    let
      root = /. + builtins.getEnv name;
    in
    (import (source + "/lib") { inherit lib; }).mkVault {
      inherit root;
      modules = [ { flake.safix.declarationFile = root + "/safix.toml"; } ];
    };
  settings = {
    nixpkgs.hostPlatform = system;
    safix = {
      lib = reviewed "SAFIX_REVIEW";
      machine = "web";
      installer.package = source.packages.${system}.safix;
      identity.keyFile = "/etc/safix-ci.key";
      updates = {
        enable = true;
        url = "https://127.0.0.1:18443";
      };
    };
  };
  target = builtins.getEnv "SAFIX_TARGET";
  manager = builtins.getFlake "github:numtide/system-manager/bb2d31bcb41516e7bdb60c4246283f291946118e";
  config =
    if darwin then
      (source.inputs.nix-darwin.lib.darwinSystem {
        modules = [
          source.darwinModules.safix
          settings
          {
            system.stateVersion = 6;
            networking.hostName = "web";
          }
        ];
      }).config
    else if target == "manager" then
      (manager.lib.makeSystemConfig {
        modules = [
          source.systemManagerModules.safix
          settings
          { safix.installer.acceptHibernation = true; }
        ];
      }).config
    else
      (lib.nixosSystem {
        modules = [
          source.nixosModules.safix
          settings
          {
            system.stateVersion = "26.11";
            networking.hostName = "web";
            safix.installer.useSystemdActivation = target == "unit";
          }
        ];
      }).config;
in
if target == "vm" then
  (import ./managed-vm.nix {
    inherit
      source
      settings
      reviewed
      system
      ;
  }).driver
else
  assert
    if darwin then
      config.launchd.daemons.safix-fetch.serviceConfig.StartInterval > 0
    else
      config.systemd.timers ? safix-fetch;
  if target == "manager" then
    builtins.head config.systemd.services.safix-install-secrets.serviceConfig.ExecStart
  else
    config.system.build.safix-installer
