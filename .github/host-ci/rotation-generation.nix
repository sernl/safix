let
  source = builtins.getFlake (builtins.getEnv "SOURCE");
  inherit (source.inputs) nixpkgs;
  inherit (nixpkgs) lib;
  platform = builtins.currentSystem;
  pkgs = nixpkgs.legacyPackages.${platform};
  mac = pkgs.stdenv.isDarwin;
  initial = builtins.getEnv "PROJECT" == "";
  checkout = /. + builtins.getEnv "PROJECT";
  root =
    if builtins.getEnv "LOCAL_PROJECT" == "1" then
      checkout
    else
      builtins.path {
        path = checkout;
        name = "encrypted-project";
        filter = path: _: builtins.baseNameOf path != ".git";
      };
  vault = source.lib.mkVault {
    inherit root;
    modules = [
      {
        flake.safix.declarationFile =
          /. + builtins.unsafeDiscardStringContext (toString root) + "/safix.toml";
      }
    ];
  };
  package = source.packages.${platform}.safix-standalone;
  account = if mac then builtins.getEnv "USER" else "alice";
  directory = if mac then builtins.getEnv "SCHEDULE_DIR" else "/home/alice/scheduled";
  path =
    if mac then
      "/private/var/db/safix-tools/bin:/usr/bin:/bin:/usr/sbin:/sbin"
    else
      "/run/current-system/sw/bin";
  common = {
    networking.hostName = "web";
    environment.systemPackages = [
      package
      pkgs.age
      pkgs.git
      pkgs.sops
      pkgs.openssl
      pkgs.jq
    ]
    ++ lib.optional (!mac) pkgs.bubblewrap;
    safix = lib.mkIf (!initial) {
      machine = "web";
      lib = vault;
      identity.keyFile = builtins.getEnv "MACHINE_IDENTITY";
      installer.package = package;
      rotation = {
        enable = true;
        inherit account;
        repository = directory;
        environment = {
          PATH = path;
          SAFIX_AGE_KEY_FILE = "${directory}/../identity";
        };
        notify = [
          "/bin/sh"
          "${directory}/../notify"
          "${directory}/../outcome"
        ];
        onCalendar = "03:12";
      };
    };
  };
  darwin = source.inputs.nix-darwin.lib.darwinSystem {
    modules = [
      source.darwinModules.safix
      common
      {
        nixpkgs.hostPlatform = platform;
        nix.enable = false;
        system.stateVersion = 6;
        system.primaryUser = account;
        launchd.daemons.client.serviceConfig = {
          RunAtLoad = true;
          ProgramArguments = [
            "/bin/sh"
            "-c"
            "test -s /var/run/safix/token && exec /bin/sleep 3600"
          ];
        };
      }
    ];
  };
  linux = lib.nixosSystem {
    system = platform;
    modules = [
      source.nixosModules.safix
      common
      (nixpkgs + "/nixos/modules/virtualisation/qemu-vm.nix")
      {
        system.stateVersion = "25.11";
        virtualisation = {
          memorySize = 3072;
          cores = 2;
          graphics = false;
          forwardPorts = [
            {
              from = "host";
              host.port = 2222;
              guest.port = 22;
            }
          ];
        };
        services.openssh.enable = true;
        users.users = {
          alice = {
            isNormalUser = true;
            linger = true;
          };
          root.openssh.authorizedKeys.keys = [ (builtins.readFile (builtins.getEnv "CLIENT_PUBLIC")) ];
        };
        systemd.services.client = lib.mkIf (!initial) {
          wantedBy = [ "multi-user.target" ];
          unitConfig.StartLimitIntervalSec = 0;
          serviceConfig = {
            Type = "oneshot";
            RemainAfterExit = true;
          };
          script = "test ! -e /run/block-client && test -s /run/safix/token";
        };
      }
    ];
  };
in
if mac then
  darwin.system
else if initial || builtins.getEnv "BOOT_VM" == "1" then
  linux.config.system.build.vm
else
  linux.config.system.build.toplevel
