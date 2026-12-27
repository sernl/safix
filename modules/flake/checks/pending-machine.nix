# A machine declared before its recipient is known: what the declarations
# project, what each system scope builds for it, and a booted host going from
# pending to enrolled. Every recipient is a disposable fixture.
#
# Drilled red: dropping the `isPending` clause from `noRecipientKey` refuses the
# whole fleet; projecting `pending` where it is false fails `inert`; keeping the
# identity preflight on a pending machine fails `nixos.preflight`; and an
# installer that ignores `pendingMachine` fails the VM on its refusal code.
{
  config,
  inputs,
  lib,
  ...
}:
let
  flakeConfig = config;
in
{
  perSystem =
    { pkgs, self', ... }:
    let
      mkStructuralCheck = import ./mk-structural-check.nix pkgs;
      keyOf = name: "age1fixture-${name}-0000000000000000000000000000000000";

      # The projection of a small fleet, by the evaluation a consumer runs. Its
      # root holds no ciphertext, as a repository's does before a value is set.
      projectionOf =
        {
          web,
          alice ? { },
          entry ? { },
        }:
        flakeConfig.flake.lib.mkVault {
          root = "/var/lib/fleet";
          modules = [
            {
              flake.safix = {
                users.alice = {
                  recipient = keyOf "alice";
                  private.token = entry;
                  private.own = { };
                  sharedWith.web.token = { };
                }
                // alice;
                machines.web = web;
              };
            }
          ];
        };
      pending = projectionOf { web.pending = true; };
      enrolled = projectionOf { web.recipient = keyOf "web"; };
      file = "secrets/safix/shared/alice,web/secrets.yaml";

      onService = flakeConfig.flake.lib.mkVault {
        root = "/var/lib/fleet";
        modules = [
          {
            flake.safix = {
              users.alice = {
                recipient = keyOf "alice";
                private.token = { };
                sharedWith.api.token = { };
              };
              machines.web.pending = true;
              machines.db.recipient = keyOf "db";
              services.api.machines = [
                "db"
                "web"
              ];
            };
          }
        ];
      };

      # The guide's sample, as its host is declared before and after enrolment.
      examples = ../../../examples/new-host;
      exampleOf =
        machine:
        let
          projection = flakeConfig.flake.lib.mkVault {
            root = "/var/lib/fleet";
            modules = [
              (examples + "/secrets.nix")
              (examples + "/${machine}.nix")
            ];
          };
          system =
            (inputs.nixpkgs.lib.nixosSystem {
              specialArgs.inputs = {
                safix = flakeConfig.flake;
                self.safix.lib = projection;
              };
              modules = [
                (examples + "/web.nix")
                {
                  nixpkgs.pkgs = pkgs;
                  fileSystems."/" = {
                    device = "none";
                    fsType = "tmpfs";
                  };
                  boot.loader.grub.enable = false;
                  safix.installer.package = self'.packages.safix;
                  safix.installer.validate = false;
                }
              ];
            }).config;
        in
        {
          inherit (projection) violations;
          failedAssertions = failedAssertions system;
          pendingMachine = (manifestOf system.system.build.safix-manifest).pendingMachine or null;
          requires = system.systemd.services.api.requires;
        };

      hostOf =
        projection: extra:
        (inputs.nixpkgs.lib.nixosSystem {
          modules = [
            flakeConfig.flake.nixosModules.safix
            {
              nixpkgs.pkgs = pkgs;
              fileSystems."/" = {
                device = "none";
                fsType = "tmpfs";
              };
              boot.loader.grub.enable = false;
              system.stateVersion = "25.11";
              safix = {
                lib = projection;
                machine = "web";
                identity.keyFile = "/var/lib/safix/identity.txt";
                identity.generateKey = true;
                installer.package = self'.packages.safix;
              };
            }
            extra
          ];
        }).config;
      host = hostOf pending { };
      manifestOf = system: builtins.fromJSON (builtins.unsafeDiscardStringContext system.text);

      failedAssertions = system: map (a: a.message) (lib.filter (a: !a.assertion) system.assertions);
      earlyRefusal =
        neededFor:
        lib.any (lib.hasInfix "flake.safix.machines.web is pending") (
          failedAssertions (
            hostOf (projectionOf {
              web.pending = true;
              entry = {
                inherit neededFor;
              }
              // lib.optionalAttrs (neededFor == "bootloader") { acceptUnencryptedBoot = true; };
            }) { }
          )
        );

      mac =
        (inputs.nix-darwin.lib.darwinSystem {
          modules = [
            flakeConfig.flake.darwinModules.safix
            {
              nixpkgs.pkgs = inputs.nixpkgs.legacyPackages.aarch64-darwin;
              system.stateVersion = 6;
              safix = {
                lib = pending;
                machine = "web";
                identity.keyFile = "/var/lib/safix/identity.txt";
                identity.generateKey = true;
                installer.package = flakeConfig.flake.packages.aarch64-darwin.safix;
              };
            }
          ];
        }).config;
      macInstall = toString mac.system.build.safix-installer;
      before =
        first: second: text:
        let
          split = lib.splitString second text;
        in
        builtins.length split > 1 && lib.hasInfix first (builtins.head split);
      plain = builtins.unsafeDiscardStringContext;

      probe = name: extra: {
        ${name} = lib.recursiveUpdate {
          wantedBy = [ "multi-user.target" ];
          serviceConfig = {
            Type = "oneshot";
            RemainAfterExit = true;
          };
          script = ''
            if [ -e /run/safix/token ]; then echo present; else echo absent; fi > /run/probe-${name}
          '';
        } extra;
      };

      pendingNode =
        { lib, ... }:
        {
          imports = [ flakeConfig.flake.nixosModules.safix ];
          environment.systemPackages = [ pkgs.sops ];
          safix = {
            lib = pending;
            machine = "web";
            identity.keyFile = "/var/lib/safix/identity.txt";
            identity.generateKey = true;
            installer.package = self'.packages.safix;
            installer.useSystemdActivation = lib.mkDefault true;
          };
          systemd.services =
            probe "needs" {
              requires = [ "safix-install-secrets.service" ];
              after = [ "safix-install-secrets.service" ];
            }
            // probe "wants" {
              wants = [ "safix-install-secrets.service" ];
              after = [ "safix-install-secrets.service" ];
            }
            // probe "plain" { };
          specialisation.enrolled.configuration.safix = {
            lib = lib.mkForce enrolled;
            installer.validate = false;
          };
          specialisation.script.configuration.safix.installer.useSystemdActivation = false;
        };
    in
    {
      checks = lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux {
        safix-pending-machine = mkStructuralCheck {
          name = "safix-pending-machine";
          actual = {
            projection = {
              inherit (pending) violations;
              audience = pending.audiences.${file};
              inherit (pending.recipients) web;
              machine = pending.subjects.machines.web;
              anchors = map (a: a.anchor) pending.policyPlan.anchors;
            };
            inert = {
              audienceFields = builtins.attrNames enrolled.audiences.${file};
              ownFields = builtins.attrNames pending.audiences."secrets/safix/users/alice/secrets.yaml";
              machine = enrolled.subjects.machines.web;
            };
            # A service that runs on the machine and one that is enrolled.
            throughAService = {
              inherit (onService) violations;
              inherit (onService.audiences."secrets/safix/shared/%api,alice/secrets.yaml") pending recipients;
            };
            # Enrolment re-wraps the file the value is already in.
            fileAfterEnrolment = enrolled.placements.alice.token.file;
            both =
              (projectionOf {
                web = {
                  pending = true;
                  recipient = keyOf "web";
                };
              }).violations;
            onlyPendingReaders =
              (projectionOf {
                web.pending = true;
                alice.recipient = null;
              }).violations;
            nixos = {
              failedAssertions = failedAssertions host;
              path = host.safix.secrets.token.path;
              manifest = {
                inherit (manifestOf host.system.build.safix-manifest)
                  pendingMachine
                  manifestInputHash
                  ;
                secrets = map (e: e.sopsFile) (manifestOf host.system.build.safix-manifest).secrets;
              };
              preflight = lib.hasInfix "safixIdentityFailed" host.system.build.safix-installer.text;
              enrolledPreflight =
                lib.hasInfix "safixIdentityFailed"
                  (hostOf enrolled {
                    safix.installer.validate = false;
                  }).system.build.safix-installer.text;
              generationFirst = builtins.elem "safixGenerateIdentity" host.system.activationScripts.safixInstallSecrets.deps;
            };
            example = lib.genAttrs [ "machine-pending" "machine-enrolled" ] exampleOf;
            early = lib.genAttrs [ "users" "initrd" "bootloader" "activation" "services" ] earlyRefusal;
            darwin = {
              failedAssertions = failedAssertions mac;
              inherit (manifestOf mac.system.build.safix-manifest) pendingMachine;
              generationFirst = before "safix-generate-identity" (plain macInstall) (
                plain mac.system.activationScripts.openssh.text
              );
              failureRaised = lib.hasInfix "safixInstallFailed:-0" (
                plain mac.system.activationScripts.postActivation.text
              );
            };
          };
          expected = {
            projection = {
              violations = [ ];
              audience = {
                audience = [
                  "alice"
                  "web"
                ];
                dir = "secrets/safix/shared/alice,web";
                format = "yaml";
                legacy = true;
                pending = [ "web" ];
                recipients = [ (keyOf "alice") ];
              };
              web = [ ];
              machine = {
                owner = null;
                pending = true;
                tags = [ ];
              };
              anchors = [ "alice-safix" ];
            };
            inert = {
              audienceFields = [
                "audience"
                "dir"
                "format"
                "legacy"
                "recipients"
              ];
              ownFields = [
                "audience"
                "dir"
                "format"
                "legacy"
                "recipients"
              ];
              machine = {
                owner = null;
                tags = [ ];
              };
            };
            throughAService = {
              violations = [ ];
              pending = [ "web" ];
              recipients = [
                (keyOf "db")
                (keyOf "alice")
              ];
            };
            fileAfterEnrolment = file;
            both = [
              "flake.safix.machines.web declares both recipient and pending; pending is for a machine whose recipient is not known yet, so remove pending, then run `safix fix` to admit the machine to its files"
            ];
            onlyPendingReaders = [
              "flake.safix.users.alice declares 'own', but flake.safix.users.alice.recipient is null, so secrets/safix/users/alice/secrets.yaml has no recipient to encrypt it to"
              "flake.safix.users.alice declares 'token', but flake.safix.users.alice.recipient is null, so ${file} has no recipient to encrypt it to; flake.safix.machines.web, which it is granted to, is pending and cannot read it either, so declare flake.safix.users.alice.recipient before setting a value"
            ];
            nixos = {
              failedAssertions = [ ];
              path = "/run/safix/token";
              manifest = {
                pendingMachine = "web";
                manifestInputHash = null;
                secrets = [ "/var/lib/fleet/${file}" ];
              };
              preflight = false;
              enrolledPreflight = true;
              generationFirst = true;
            };
            example =
              let
                sample = pendingMachine: {
                  violations = [ ];
                  failedAssertions = [ ];
                  inherit pendingMachine;
                  requires = [ "safix-install-secrets.service" ];
                };
              in
              {
                machine-pending = sample "web";
                machine-enrolled = sample null;
              };
            early = {
              users = true;
              initrd = true;
              bootloader = true;
              activation = false;
              services = false;
            };
            darwin = {
              failedAssertions = [ ];
              pendingMachine = "web";
              generationFirst = true;
              failureRaised = true;
            };
          };
        };

        safix-pending-machine-vm = pkgs.testers.runNixOSTest {
          name = "safix-pending-machine-vm";
          nodes.web = pendingNode;
          # The same host where NixOS installs from an activation script.
          nodes.script = {
            imports = [ pendingNode ];
            safix.installer.useSystemdActivation = false;
          };
          testScript =
            { nodes, ... }:
            let
              system = nodes.web.system.build.toplevel;
              switch = path: "${system}${path}/bin/switch-to-configuration test 2>&1";
            in
            ''
              web.start()
              web.wait_for_unit("multi-user.target")

              with subtest("the host minted its identity and the installer refused, printing its recipient"):
                  recipient = web.succeed("${pkgs.age}/bin/age-keygen -y /var/lib/safix/identity.txt").strip()
                  assert web.succeed("cat /var/lib/safix/identity.txt.pub").strip() == recipient
                  assert web.succeed("systemctl show -P ActiveState safix-install-secrets").strip() == "failed"
                  journal = web.succeed("journalctl -b -o cat -u safix-install-secrets")
                  assert "safix::machine_pending" in journal, journal
                  assert recipient in journal.splitlines(), journal
                  assert "safix fix" in journal, journal
                  web.fail("test -e /run/safix")
                  web.fail("test -e /run/safix.d")

              with subtest("a unit that requires the installer is not started, one that only wants it is"):
                  web.fail("test -e /run/probe-needs")
                  web.succeed("journalctl -b -o cat | grep 'Dependency failed for .*needs'")
                  assert web.succeed("cat /run/probe-wants").strip() == "absent"
                  assert web.succeed("cat /run/probe-plain").strip() == "absent"

              with subtest("the enrolled configuration installs the real value and starts the unit that waited"):
                  web.succeed(
                      "mkdir -p '/var/lib/fleet/secrets/safix/shared/alice,web' && printf 'token: enrolled-value\\n' > /run/plain.yaml"
                      f" && sops encrypt --age {recipient} /run/plain.yaml"
                      " > '/var/lib/fleet/${file}' && rm /run/plain.yaml"
                  )
                  web.succeed("${switch "/specialisation/enrolled"}")
                  assert web.succeed("cat /run/safix/token") == "enrolled-value"
                  assert web.succeed("cat /run/probe-needs").strip() == "present"

              with subtest("going back to pending fails the switch and keeps the generation, as a unit and as a script"):
                  generation = web.succeed("readlink /run/safix")
                  for path in ["${system}", "${system}/specialisation/script"]:
                      status, output = web.execute(f"{path}/bin/switch-to-configuration test 2>&1")
                      print(output)
                      assert status != 0, path
                      assert web.succeed("readlink /run/safix") == generation
                      assert web.succeed("cat /run/safix/token") == "enrolled-value"
                      assert web.succeed("readlink /run/current-system") == web.succeed(f"readlink -f {path}")
                      if path == "${system}":
                          web.fail("systemctl is-active needs")
                  assert "safix::machine_pending" in output, output
              web.shutdown()

              with subtest("a pending host that installs from a script boots, and has no installer unit to require"):
                  script.start()
                  script.wait_for_unit("multi-user.target")
                  script.succeed("test -s /var/lib/safix/identity.txt.pub")
                  script.fail("test -e /run/safix")
                  assert script.succeed("cat /run/probe-plain").strip() == "absent"
                  script.fail("test -e /run/probe-needs")
            '';
        };
      };
    };
}
