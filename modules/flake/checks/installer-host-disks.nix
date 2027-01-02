# Which NixOS configurations are told that a value reaches a disk outside
# safix's stores, read off real `nixosSystem` evaluations.
#
# `safix-installer-hibernation` holds the hibernation warning to the hosts that
# can write an image in plaintext, and `safix-installer-hibernation-silent` its
# absence to those that cannot: each row of `hosts` is one configuration.
#
# `safix-installer-bootloader` holds the refusals of the bootloader phase, that
# an entry of it wraps whatever installs the boot loader, and that a host with
# none gets NixOS's own program back.
# `safix-installer-bootloader-destinations` holds what an initrd destination and
# a specialisation may be, and `safix-installer-bootloader-warnings` the
# warnings, converted entries and containers.
# The checks are this many because each host is a whole NixOS evaluation, and CI
# bounds what evaluating one check may take.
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
        lockdownTheKernelIgnores.modules = able ++ [ { boot.kernelParams = [ "lockdown=none" ]; } ];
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
        "lockdownTheKernelIgnores"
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
      carriedTo =
        destination:
        failures [
          efi
          (bootEntry { })
          { boot.initrd.secrets.${destination} = "/run/safix-for-bootloader/boot-token"; }
        ];
      childFailures =
        configuration:
        failures [
          efi
          (bootEntry { })
          { specialisation.child = { inherit configuration; }; }
        ];
      childRefused =
        configuration:
        lib.any (lib.hasInfix "specialisation 'child' does not have the same") (
          childFailures configuration
        );
      embeddedAt = keyFile: {
        safix.initrd = {
          identity = {
            inherit keyFile;
            embedFrom = "/var/lib/safix/initrd-identity";
          };
          acceptUnencryptedIdentity = true;
        };
      };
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

      hibernation =
        name: expected:
        let
          held = lib.filterAttrs (host: _: builtins.elem host warnedHosts == expected) hosts;
        in
        mkStructuralCheck {
          inherit name;
          actual = lib.mapAttrs (_: { modules }: warned "this host can hibernate" modules) held;
          expected = lib.mapAttrs (_: _: expected) held;
        };
    in
    {
      checks = lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux {
        safix-installer-hibernation = hibernation "safix-installer-hibernation" true;

        safix-installer-hibernation-silent = hibernation "safix-installer-hibernation-silent" false;

        safix-installer-bootloader = mkStructuralCheck {
          name = "safix-installer-bootloader";
          actual = {
            example = {
              failures = map (a: a.message) (lib.filter (a: !a.assertion) example.assertions);
              warnings = lib.filter (lib.hasPrefix "safix:") example.warnings;
              initrdSecrets = example.boot.initrd.secrets;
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
              restartUnits = refused "never act on an entry of the bootloader phase" {
                restartUnits = [ "sshd.service" ];
              };
              reloadUnits = refused "never act on an entry of the bootloader phase" {
                reloadUnits = [ "sshd.service" ];
              };
            };
          };
          expected = {
            example = {
              failures = [ ];
              warnings = [ ];
              initrdSecrets."/etc/ssh/initrd_host_key" = "/run/safix-for-bootloader/initrd-host-key";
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
              restartUnits = true;
              reloadUnits = true;
            };
          };
        };

        safix-installer-bootloader-destinations = mkStructuralCheck {
          name = "safix-installer-bootloader-destinations";
          actual = {
            sealed =
              lib.mapAttrs
                (
                  _: options:
                  lib.any (lib.hasInfix "with safix.initrd.identity.sealedFrom remove") (failures [
                    efi
                    (tokenIn "initrd")
                    { safix.initrd.identity.sealedFrom = "/etc/safix/boot.cred"; }
                    { safix.initrd = options; }
                  ])
                )
                {
                  alone = { };
                  plain = {
                    identity.keyFile = "/etc/early";
                  };
                  embed = {
                    identity.embedFrom = "/etc/early";
                  };
                  accepted = {
                    acceptUnencryptedIdentity = true;
                  };
                };
            destinations =
              let
                said = lib.mapAttrs (_: carriedTo) {
                  link = "/run/safix-for-bootloader/boot-token";
                  mount = "/run/safix.d-for-bootloader/copy/boot-token";
                  otherLink = "/run/safix/boot-token";
                  elsewhereInRun = "/run/boot-token";
                  ownPath = "/etc/boot-token";
                  alikeName = "/etc/run/safix/boot-token";
                };
              in
              lib.mapAttrs (_: needle: lib.mapAttrs (_: lib.any (lib.hasInfix needle)) said) {
                refusedAsAStore = "a path of safix's own stores";
                refusedAsCarriedOver = "Give it a destination outside /run";
                refusedAtAll = "stay there after the boot";
              };
            specialisations = {
              inherited = childFailures { };
              otherValue = childRefused { safix.importedSecrets.boot-token.key = lib.mkForce "other"; };
              added = childRefused {
                safix.importedSecrets.second = entry {
                  neededFor = "bootloader";
                  acceptUnencryptedBoot = true;
                };
              };
              disabled = childRefused { safix.enable = lib.mkForce false; };
              otherServicesValue = childFailures { safix.importedSecrets.token = entry { }; };
            };
          };
          expected = {
            sealed = {
              alone = false;
              plain = true;
              embed = true;
              accepted = true;
            };
            destinations = {
              refusedAsAStore = {
                link = true;
                mount = true;
                otherLink = true;
                elsewhereInRun = false;
                ownPath = false;
                alikeName = false;
              };
              refusedAsCarriedOver = {
                link = false;
                mount = false;
                otherLink = false;
                elsewhereInRun = true;
                ownPath = false;
                alikeName = false;
              };
              refusedAtAll = {
                link = true;
                mount = true;
                otherLink = true;
                elsewhereInRun = true;
                ownPath = false;
                alikeName = false;
              };
            };
            specialisations = {
              inherited = [ ];
              otherValue = true;
              added = true;
              disabled = true;
              otherServicesValue = [ ];
            };
          };
        };

        safix-installer-bootloader-warnings = mkStructuralCheck {
          name = "safix-installer-bootloader-warnings";
          actual = {
            converted =
              let
                failuresWith =
                  acceptUnencryptedBoot:
                  failures [
                    efi
                    installs
                    {
                      safix.convertedSecrets."boot-key.pem" = {
                        from = "token";
                        type = "pkcs8_private_key";
                        neededFor = "bootloader";
                        inherit acceptUnencryptedBoot;
                      };
                    }
                  ];
              in
              {
                accepted = failuresWith true;
                unaccepted = lib.any (lib.hasInfix "Set acceptUnencryptedBoot = true") (failuresWith false);
              };
            container = lib.any (lib.hasInfix "has no boot loader to read it") (failures [
              { boot.isContainer = true; }
              (bootEntry { })
            ]);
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
              initrdHooks = warned "never act on an entry of the initrd phase" [
                efi
                {
                  safix.importedSecrets.disk = entry {
                    neededFor = "initrd";
                    restartUnits = [ "sshd.service" ];
                  };
                }
              ];
              initrdIdentityInRun = warned "the identity stays there after the boot" [
                efi
                installs
                (embeddedAt "/run/initrd-identity")
              ];
              initrdIdentityOutsideRun = warned "the identity stays there after the boot" [
                efi
                installs
                (embeddedAt "/etc/safix/initrd-identity")
              ];
              activationAlone = warned "installs the boot loader before that" [
                efi
                (tokenIn "activation")
              ];
            };
          };
          expected = {
            converted = {
              accepted = [ ];
              unaccepted = true;
            };
            container = true;
            warnings = {
              initrdSecretFromActivation = true;
              grubPasswordFromActivation = true;
              grubPasswordFromBootloader = false;
              initrdHooks = true;
              initrdIdentityInRun = true;
              initrdIdentityOutsideRun = false;
              activationAlone = false;
            };
          };
        };
      };
    };
}
