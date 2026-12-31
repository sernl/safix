{
  inputs = {
    safix.url = "path:./repo";
    system-manager.url = "github:numtide/system-manager/bb2d31bcb41516e7bdb60c4246283f291946118e";
    home-manager.follows = "safix/home-manager";
    nixpkgs.follows = "safix/nixpkgs";
  };

  outputs =
    {
      safix,
      system-manager,
      home-manager,
      nixpkgs,
      ...
    }:
    let
      system = builtins.readFile ./system;
      # Only the reboot fixture has a persistent identity and distinct early value.
      reboot = builtins.pathExists ./early.age;
      entry = {
        format = "age";
        key = "";
        sopsFile = ./token.age;
      };
      host =
        extra:
        system-manager.lib.makeSystemConfig {
          modules = [
            safix.systemManagerModules.safix
            { nixpkgs.hostPlatform = system; }
            extra
          ];
        };
    in
    {
      packages.${system}.default = system-manager.packages.${system}.default;
      systemConfigs = {
        installed = host (
          { config, pkgs, ... }:
          {
            safix.identity.keyFile = if reboot then "/root/safix-test-key" else "/run/safix-test-key";
            safix.importedSecrets = {
              token = entry // {
                owner = "safix-reader";
                group = "safix-reader";
                restartUnits = [ "safix-reader.service" ];
              };
              early = entry // {
                sopsFile = if reboot then ./early.age else ./token.age;
                neededFor = "users";
              };
            };
            users.groups.safix-reader = { };
            users.users.safix-reader = {
              isSystemUser = true;
              group = "safix-reader";
            };
            systemd.services.userborn.serviceConfig.ExecStartPre = [
              "${pkgs.coreutils}/bin/test -s ${config.safix.secrets.early.path}"
            ];
            systemd.services.safix-reader = {
              wantedBy = [ "system-manager.target" ];
              after = [ "safix-install-secrets.service" ];
              wants = [ "safix-install-secrets.service" ];
              serviceConfig = {
                User = "safix-reader";
                Type = "oneshot";
                RemainAfterExit = true;
                StandardOutput = "null";
                ExecStart = "${pkgs.coreutils}/bin/cat ${config.safix.secrets.token.path}";
              };
            };
          }
        );
        removed = host { };
      };
      homeConfigurations.reader = home-manager.lib.homeManagerConfiguration {
        pkgs = nixpkgs.legacyPackages.${system};
        modules = [
          safix.homeModules.safix
          {
            home = {
              username = "safix-home";
              homeDirectory = "/home/safix-home";
              stateVersion = "26.05";
            };
            safix.identity.keyFile = "/run/safix-home-key";
            safix.importedSecrets.token = entry;
          }
        ];
      };
    };
}
