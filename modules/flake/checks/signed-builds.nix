{
  config,
  inputs,
  lib,
  ...
}:
{
  perSystem =
    { pkgs, self', ... }:
    let
      inherit (pkgs.stdenv.hostPlatform) isLinux isDarwin;
      mkVault = (import ../../../lib { inherit lib; }).mkVault;
      fleet = {
        signing.required = true;
        users = {
          alice.private.token.format = "age";
          alice.sharedWith.web.token = { };
          alice.private.certificate.format = "binary";
          bob.private = {
            secret.generator = {
              script = ''
                age-keygen -o "$out/secret"
                age-keygen -y "$out/secret" > "$out/peer"
              '';
              files.peer.secret = false;
            };
            peer = { };
          };
        };
        vault.namingKey = builtins.hashString "sha256" "fixture";
      };
      layout = mkVault {
        root = /dev/null;
        modules = [
          { flake.safix = fleet; }
          {
            flake.safix = {
              vault.root = /dev;
              users.alice.recipient = "age1fixturevaultaaaa000000000000000000000000000000000000000000";
              machines.web.pending = true;
              users.bob.recipient = "age1fixturevaultbbbb000000000000000000000000000000000000000000";
            };
          }
        ];
      };
      fixture =
        pkgs.runCommand "safix-signed-vault"
          {
            nativeBuildInputs = [
              pkgs.age
              pkgs.openssh
              pkgs.openssl
              pkgs.sops
              pkgs.python3
            ];
          }
          ''
            export HOME="$TMPDIR"
            python ${./signed-vault.py} ${pkgs.writeText "placements.json" (builtins.toJSON layout.placements)}
          '';
      machineProjection =
        pending: revision:
        mkVault {
          root = "${fixture}/declarations";
          modules = [
            { flake.safix = fleet; }
            {
              flake.safix = {
                users.alice = {
                  recipient = builtins.readFile "${fixture}/recipient";
                  signingKey = builtins.readFile "${fixture}/alice.pub";
                };
                users.bob.recipient = builtins.readFile "${fixture}/recipient";
                machines.web =
                  if pending then { pending = true; } else { recipient = builtins.readFile "${fixture}/recipient"; };
                signing.signers.limited = {
                  key = builtins.readFile "${fixture}/limited.pub";
                  directories = [ "another-directory" ];
                };
                vault.root = "${fixture}/${revision}";
              };
            }
          ];
        };
      projection = machineProjection false;
      profile = revision: {
        lib = projection revision;
        user = "alice";
        hostname = "host";
        identity.keyFile = "/etc/safix-identity";
        convertedSecrets.der = {
          from = "certificate";
          type = "x509_certificate";
          format = "der";
        };
        templates.bundle.content = "<safix:certificate>";
      };
      refusals = {
        replaced = "differs from the signed statement";
        binary = "differs from the signed statement";
        missing = "Missing .safix/statements/";
        swapped = "another repository or file";
        outsider = "Unknown signer outsider";
        limited = "limited is not authorized";
        public = layout.placements.bob.peer.public;
        record = layout.placements.alice.token.audienceRecord;
      };
      home =
        args:
        (inputs.home-manager.lib.homeManagerConfiguration {
          inherit pkgs;
          modules = [
            config.flake.homeModules.safix
            {
              home = {
                username = "alice";
                homeDirectory = if isDarwin then "/Users/alice" else "/home/alice";
                stateVersion = "24.05";
              };
              safix = args;
            }
          ];
        }).config.safix.installer.manifest;
      systemBuild =
        args:
        (
          if isDarwin then
            inputs.nix-darwin.lib.darwinSystem {
              modules = [
                config.flake.darwinModules.safix
                {
                  nixpkgs.pkgs = pkgs;
                  system.stateVersion = 6;
                  safix = args;
                }
              ];
            }
          else
            inputs.nixpkgs.lib.nixosSystem {
              modules = [
                config.flake.nixosModules.safix
                {
                  nixpkgs.pkgs = pkgs;
                  safix = args;
                }
              ];
            }
        ).config.system.build;
      system = args: (systemBuild args).safix-manifest;
      phases = [
        "users"
        "activation"
        "initrd"
        "bootloader"
      ];
      early =
        revision:
        systemBuild (
          profile revision
          // {
            importedSecrets = lib.genAttrs phases (phase: {
              neededFor = phase;
              acceptUnencryptedBoot = phase == "bootloader";
              sopsFile = "${fixture}/${revision}/${layout.placements.alice.token.file}";
              format = "age";
              key = "";
            });
          }
        );
      web =
        pending: revision:
        system {
          lib = machineProjection pending revision;
          machine = "web";
          identity.keyFile = "/etc/safix-identity";
        };
      test =
        name: manifest:
        let
          bypass = manifest ((profile "first") // { installer.validate = false; });
          refused = lib.mapAttrs (rev: _: pkgs.testers.testBuildFailure (manifest (profile rev))) refusals;
        in
        pkgs.runCommand "safix-signed-${name}" { } ''
          test -s ${
            assert !(builtins.tryEval bypass.drvPath).success;
            manifest (profile "first")
          }
          ${lib.concatStringsSep "\n" (
            lib.mapAttrsToList (rev: reason: ''
              grep -F ${lib.escapeShellArg reason} ${refused.${rev}}/testBuildFailure.log
            '') refusals
          )}
          touch "$out"
        '';
      public =
        revision: (projection revision).verifyPublicOutputs (pkgs // { safix = self'.packages.safix; });
      # Pass the builder and all its inputs to the guest, not the whole .drv
      # graph (which would have to include the inputs for building Rust).
      candidate =
        revision:
        let
          manifest = system (profile revision);
          inputsFile = pkgs.writeText "manifest-inputs" (builtins.toJSON manifest.drvAttrs);
        in
        pkgs.writeText "candidate.nix" ''
          let
            inputs = builtins.storePath "${inputsFile}";
            json = builtins.unsafeDiscardStringContext (builtins.readFile inputs);
          in derivation (builtins.fromJSON json // { inherit inputs; })
        '';
      bad = lib.mapAttrs (rev: _: candidate rev) refusals;
    in
    {
      checks = {
        safix-signed-storage = pkgs.runCommand "safix-signed-storage" { } ''
          guard=${./signed-storage.pl}
          (cd ${../../../crates/safix-core/src} && ${pkgs.perl}/bin/perl "$guard" ${../../../crates/safix/src})
          echo 'fn bypass(ws: &Workspace) { std::fs::read(ws.vault_root().join("token.yaml")); }' > reader.rs
          echo 'fn print_name(name: &str) { eprintln!("{name}"); }' > printer.rs
          if ${pkgs.perl}/bin/perl "$guard" 2>refusal; then
            exit 1
          fi
          grep -F 'reader.rs:bypass: expected 0 raw access(es), saw 1' refusal
          grep -F 'core/printer.rs:print_name:terminal: expected 0 raw access(es), saw 1' refusal
          touch "$out"
        '';
        safix-signed-home = test "home" home;
        safix-signed-system = test "system" system;
        safix-signed-pending = pkgs.runCommand "safix-signed-pending" { } ''
          pending=${web true "missing"}
          ${pkgs.jq}/bin/jq -e '
            .pendingMachine == "web" and .manifestInputHash == null and
            (.secrets | any(.name == "token" and (.sopsFile | endswith("${layout.placements.alice.token.file}"))))
          ' "$pending"
          if ${self'.packages.safix}/bin/safix install "$pending" 2>refusal; then
            exit 1
          fi
          grep -F 'safix::machine_pending' refusal
          grep -F '(bob)' ${pkgs.testers.testBuildFailure (web true "public")}/testBuildFailure.log
          test -s ${web false "first"}
          grep -F 'Missing .safix/statements/' ${pkgs.testers.testBuildFailure (web false "missing")}/testBuildFailure.log
          grep -F 'differs from the signed statement' ${pkgs.testers.testBuildFailure (web false "replaced")}/testBuildFailure.log
          touch "$out"
        '';
        safix-signed-public = pkgs.runCommand "safix-signed-public" { } ''
          test -f ${
            assert
              (projection "first").publicValue "bob" "peer" != (projection "public").publicValue "bob" "peer";
            public "first"
          }
          grep -F '(bob)' ${pkgs.testers.testBuildFailure (public "public")}/testBuildFailure.log
          touch "$out"
        '';
      }
      // lib.optionalAttrs isLinux {
        safix-signed-phases =
          let
            good = early "first";
            badPhase = early "replaced";
          in
          pkgs.runCommand "safix-signed-phases" { } ''
            ${lib.concatMapStringsSep "\n" (
              phase:
              let
                name = "safix-${phase}-manifest";
                rejected = pkgs.testers.testBuildFailure badPhase.${name};
              in
              ''
                ${pkgs.jq}/bin/jq -e '.secrets | any(.neededFor == "${phase}")' ${good.${name}}
                grep -F 'differs from the signed statement' ${rejected}/testBuildFailure.log
              ''
            ) phases}
            touch "$out"
          '';
        safix-signed-builds-vm = pkgs.testers.runNixOSTest {
          name = "safix-signed-builds";
          nodes.machine = {
            imports = [ config.flake.nixosModules.safix ];
            safix = profile "first";
            environment.etc.safix-identity = {
              source = "${fixture}/identity";
              mode = "0400";
            };
            specialisation.rotated.configuration.safix.lib = lib.mkForce (projection "second");
            nix.enable = true;
            nix.settings.substituters = lib.mkForce [ ];
            virtualisation.writableStore = true;
            virtualisation.additionalPaths = builtins.attrValues bad;
          };
          testScript = ''
            machine.wait_for_unit("multi-user.target")
            machine.succeed("cmp /run/safix/token ${fixture}/first.expected")
            machine.succeed("cmp /run/safix/der ${fixture}/certificate.der")
            machine.succeed("cmp /run/safix/bundle /run/safix/certificate")
            previous = machine.succeed("readlink /run/safix")
            ${lib.concatStringsSep "\n" (
              lib.mapAttrsToList (rev: reason: ''
                with subtest("${rev}"):
                    status, output = machine.execute("nix-build --no-out-link ${bad.${rev}} 2>&1")
                    assert status != 0 and "${reason}" in output, output
                    machine.succeed("cmp /run/safix/token ${fixture}/first.expected")
                    assert machine.succeed("readlink /run/safix") == previous
              '') refusals
            )}
            machine.succeed("/run/current-system/specialisation/rotated/bin/switch-to-configuration test")
            machine.succeed("cmp /run/safix/token ${fixture}/second.expected")
          '';
        };
      };
    };
}
