# Which NixOS configurations are told that a value reaches a disk outside
# safix's stores, read off real `nixosSystem` evaluations.
#
# `safix-installer-hibernation` holds the hibernation warning to the hosts that
# can write an image in plaintext: each row of `hosts` is one configuration,
# and a row expecting `false` is as much the claim as one expecting `true`.
#
# `safix-installer-bootloader` holds the refusals and the warning of the
# bootloader phase, that an entry of it wraps whatever installs the boot
# loader, and that a host with none gets NixOS's own program back.
{
  config,
  inputs,
  lib,
  ...
}:
let
  flakeConfig = config;
  exampleRoot = ../../../examples/boot-loader;
  mkVault = (import ../../../lib { inherit lib; }).mkVault;
in
{
  perSystem =
    {
      pkgs,
      self',
      system,
      ...
    }:
    let
      mkStructuralCheck = import ./mk-structural-check.nix pkgs;
      document = pkgs.writeText "safix-fixture-host-disks.yaml" "fixture: encrypted\n";
      entry =
        extra:
        {
          sopsFile = document;
          key = "fixture";
        }
        // extra;

      host =
        modules:
        (inputs.nixpkgs.lib.nixosSystem {
          modules = [
            flakeConfig.flake.nixosModules.default
            {
              nixpkgs.hostPlatform = system;
              system.stateVersion = "24.05";
              fileSystems."/" = lib.mkDefault {
                device = "/dev/vda";
                fsType = "ext4";
              };
              safix = {
                identity.keyFile = "/var/lib/safix/identity.txt";
                installer = {
                  package = self'.packages.safix;
                  validate = false;
                };
              };
            }
          ]
          ++ modules;
        }).config;

      installs.safix.importedSecrets.token = entry { };
      efi.boot.loader.systemd-boot.enable = true;
      bios.boot.loader.grub.device = "/dev/vda";
      swap.swapDevices = [ { device = "/dev/vdb"; } ];
      swapFile.swapDevices = [
        {
          device = "/var/lib/swapfile";
          size = 1024;
        }
      ];
      resume.boot.resumeDevice = "/dev/vdb";
      luks = keyFile: {
        boot.initrd.luks.devices.crypt = {
          device = "/dev/vdb";
          inherit keyFile;
        };
      };
      able = [
        installs
        efi
        swap
      ];

      hosts = {
        # ── can hibernate ──
        efiWithSwap.modules = able;
        efiWithSwapFile.modules = [
          installs
          efi
          swapFile
        ];
        biosWithResumeDevice.modules = [
          installs
          bios
          swap
          resume
        ];
        resumeParameter.modules = [
          installs
          bios
          swap
          { boot.kernelParams = [ "resume=/dev/vdb" ]; }
        ];
        noresumeStillWritesAnImage.modules = able ++ [ { boot.kernelParams = [ "hibernate=noresume" ]; } ];
        encryptedSwapWithAKeyFile.modules = [
          installs
          efi
          (luks "/etc/swap.key")
          { swapDevices = [ { device = "/dev/mapper/crypt"; } ]; }
        ];
        onlyHibernateMasked.modules = able ++ [ { systemd.targets.hibernate.enable = false; } ];
        templatesAlone.modules = [
          efi
          swap
          { safix.templates.public.content = "text"; }
        ];

        # ── cannot, or not in plaintext ──
        noSwap.modules = [
          installs
          efi
        ];
        biosWithSwapAlone.modules = [
          installs
          bios
          swap
        ];
        zramAlone.modules = [
          installs
          efi
          { zramSwap.enable = true; }
        ];
        protectedKernelImage.modules = able ++ [ { security.protectKernelImage = true; } ];
        nohibernate.modules = able ++ [
          resume
          { boot.kernelParams = [ "nohibernate" ]; }
        ];
        hibernateNo.modules = able ++ [ { boot.kernelParams = [ "hibernate=no" ]; } ];
        lockdown.modules = able ++ [ { boot.kernelParams = [ "lockdown=integrity" ]; } ];
        zfs.modules = able ++ [
          {
            boot.supportedFilesystems.zfs = true;
            networking.hostId = "00000000";
          }
        ];
        sleepConfDenies.modules = able ++ [ { systemd.sleep.settings.Sleep.AllowHibernation = false; } ];
        everyTargetMasked.modules = able ++ [
          {
            systemd.targets = {
              hibernate.enable = false;
              hybrid-sleep.enable = false;
              suspend-then-hibernate.enable = false;
            };
          }
        ];
        randomKeySwap.modules = [
          installs
          efi
          {
            swapDevices = [
              {
                device = "/dev/vdb";
                randomEncryption = true;
              }
            ];
          }
        ];
        encryptedSwap.modules = [
          installs
          efi
          (luks null)
          { swapDevices = [ { device = "/dev/mapper/crypt"; } ]; }
        ];
        swapFileOnAnEncryptedRoot.modules = [
          installs
          efi
          (luks null)
          swapFile
          {
            fileSystems."/" = {
              device = "/dev/mapper/crypt";
              fsType = "ext4";
            };
          }
        ];
        container.modules = [
          installs
          swap
          { boot.isContainer = true; }
        ];
        nothingInstalled.modules = [
          efi
          swap
        ];
        acknowledged.modules = able ++ [ { safix.installer.acceptHibernation = true; } ];
      };
      warnedHosts = [
        "efiWithSwap"
        "efiWithSwapFile"
        "biosWithResumeDevice"
        "resumeParameter"
        "noresumeStillWritesAnImage"
        "encryptedSwapWithAKeyFile"
        "onlyHibernateMasked"
        "templatesAlone"
      ];

      # ../../../examples/boot-loader/, with the hardware half a real host adds.
      # The declarations are bound under an empty root, because this repository
      # commits no encrypted file for the installer to read.
      example =
        (inputs.nixpkgs.lib.nixosSystem {
          specialArgs.inputs = {
            self.safix.lib = mkVault {
              modules = [ (exampleRoot + "/secrets.nix") ];
              root = "";
            };
            safix = flakeConfig.flake;
          };
          modules = [
            (exampleRoot + "/web.nix")
            {
              nixpkgs.hostPlatform = system;
              safix.installer = {
                package = self'.packages.safix;
                validate = false;
              };
              fileSystems."/" = {
                device = "/dev/vda";
                fsType = "ext4";
              };
              boot.loader.systemd-boot.enable = true;
              swapDevices = [ { device = "/dev/vdb"; } ];
            }
          ];
        }).config;

      # ── the boot loader ──
      bootEntry = extra: {
        safix.importedSecrets.boot-token = entry (
          {
            neededFor = "bootloader";
            acceptUnencryptedBoot = true;
          }
          // extra
        );
      };
      failures =
        modules:
        lib.filter (lib.hasPrefix "safix:") (
          map (a: a.message) (lib.filter (a: !a.assertion) (host modules).assertions)
        );
      refused =
        needle: extra:
        lib.any (lib.hasInfix needle) (failures [
          efi
          (bootEntry extra)
        ]);
      loaderOf = modules: baseNameOf (toString (host modules).system.build.installBootLoader);
      wrapped = modules: lib.hasSuffix "-safix-install-boot-loader" (loaderOf modules);
      warned = needle: modules: lib.any (lib.hasInfix needle) (host modules).warnings;
      grubReading = phase: {
        boot.loader.grub.users.root.hashedPasswordFile = "/run/safix-for-${phase}/token";
      };
      tokenIn = phase: {
        safix.importedSecrets.token = entry {
          neededFor = phase;
          acceptUnencryptedBoot = phase == "bootloader";
        };
      };
      tooEarly = "is installed in the activation phase, and nixos-rebuild switch installs the boot loader before that";
    in
    {
      checks = lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux {
        safix-installer-hibernation = mkStructuralCheck {
          name = "safix-installer-hibernation";
          actual = lib.mapAttrs (_: { modules }: warned "this host can hibernate" modules) hosts;
          expected = lib.mapAttrs (name: _: builtins.elem name warnedHosts) hosts;
        };

        safix-installer-bootloader = mkStructuralCheck {
          name = "safix-installer-bootloader";
          actual = {
            example = {
              failures = map (a: a.message) (lib.filter (a: !a.assertion) example.assertions);
              warnings = lib.filter (lib.hasPrefix "safix:") example.warnings;
              initrdSecrets = lib.attrValues example.boot.initrd.secrets;
              wrapped = lib.hasSuffix "-safix-install-boot-loader" "${example.system.build.installBootLoader}";
            };
            accepted = failures [
              efi
              (bootEntry { })
            ];
            acceptedAsACopy = failures [
              efi
              (bootEntry { delivery = "copy"; })
            ];
            wraps = {
              systemdBoot = wrapped [
                efi
                (bootEntry { })
              ];
              grub = wrapped [
                bios
                (bootEntry { })
              ];
              external = wrapped [
                {
                  boot.loader.external = {
                    enable = true;
                    installHook = "/bin/true";
                  };
                }
                (bootEntry { })
              ];
              otherPhases = wrapped [
                efi
                (tokenIn "activation")
              ];
              disabled = wrapped [
                efi
                (bootEntry { })
                { safix.enable = lib.mkForce false; }
              ];
            };
            unwrappedIsNixosOwn =
              loaderOf [
                efi
                installs
              ] == loaderOf [ efi ];
            refusals = {
              unaccepted = refused "Set acceptUnencryptedBoot = true" { acceptUnencryptedBoot = false; };
              acceptedElsewhere = refused "takes; its phase is services" { neededFor = "services"; };
              linkOutsideTheStore = refused "outside the bootloader store" { path = "/etc/boot-token"; };
              copyOutsideTheStore = refused "outside the bootloader store" {
                delivery = "copy";
                path = "/run/keys/boot-token";
              };
              notRootOwned = refused "must be root-owned" { owner = "nobody"; };
            };
            warnings = {
              initrdSecretFromActivation = warned tooEarly [
                efi
                (tokenIn "activation")
                { boot.initrd.secrets."/etc/token" = "/run/safix-for-activation/token"; }
              ];
              grubPasswordFromActivation = warned tooEarly [
                bios
                (tokenIn "activation")
                (grubReading "activation")
              ];
              grubPasswordFromBootloader = warned "installs the boot loader before that" [
                bios
                (tokenIn "bootloader")
                (grubReading "bootloader")
              ];
              activationAlone = warned "installs the boot loader before that" [
                efi
                (tokenIn "activation")
              ];
            };
          };
          expected = {
            example = {
              failures = [ ];
              warnings = [ ];
              initrdSecrets = [ "/run/safix-for-bootloader/initrd-host-key" ];
              wrapped = true;
            };
            accepted = [ ];
            acceptedAsACopy = [ ];
            wraps = {
              systemdBoot = true;
              grub = true;
              external = true;
              otherPhases = false;
              disabled = false;
            };
            unwrappedIsNixosOwn = true;
            refusals = {
              unaccepted = true;
              acceptedElsewhere = true;
              linkOutsideTheStore = true;
              copyOutsideTheStore = true;
              notRootOwned = true;
            };
            warnings = {
              initrdSecretFromActivation = true;
              grubPasswordFromActivation = true;
              grubPasswordFromBootloader = false;
              activationAlone = false;
            };
          };
        };
      };
    };
}
