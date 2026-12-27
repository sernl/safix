# Holds the nix-darwin consumption module against a real nix-darwin
# evaluation, for aarch64-darwin, on every system this flake checks: nothing
# here builds a darwin derivation, so the check is pure evaluation plus one
# JSON diff, and a linux runner holds it as well as the darwin one does.
#
# ── where the installer runs during activation ──
# nix-darwin's activation script splices a fixed list of named fragments
# (`modules/system/activation-scripts.nix` in nix-darwin) and nothing else, so
# the installer's place is a position in that sequence rather than an edge in
# a DAG. The sequence is read from that file of the pinned nix-darwin, and the
# installer's place in it from the evaluated `openssh` fragment: the `openssh`
# fragment follows `users`, which creates accounts, and precedes `etc` and
# `launchd`; inside it the installer is invoked once, after the host-key
# generation. So an owner named in a manifest exists, a derived identity has
# been generated, and a daemon loaded by the same activation starts with its
# secrets in place. The recorded failure is raised in `postActivation`, which
# follows `launchd`. The whole rendered script is not read: rendering it
# forces every package of a darwin system.
#
# ── the boot half ──
# The launchd daemon carries safix's own label, runs at load, is not kept
# alive, and runs the same installer script behind `/bin/wait4path /nix/store`,
# which is what orders it after the store volume at boot.
#
# ── what the manifest says ──
# The darwin manifest declares a tmpfs store at safix's own roots, system
# scope, and the derived identity is the ed25519 host key nix-darwin declares.
# A named identity and the switch turned off both derive nothing, and a host
# key moved inside safix's own store is excluded.
#
# ── what is refused ──
# `neededFor` naming any phase but services, and `reloadUnits` on an entry
# and on a template, are each refused by an evaluation assertion naming the
# entry and the remedy, because nix-darwin reads no early secret, has no
# initrd and no orderable activation step, and launchd has no reload verb.
#
# ── a host with nothing to install ──
# Importing the module and declaring nothing installs nothing: no daemon, no
# installer in the activation text.
#
# ── removal ──
# With the module disabled, `postActivation` carries the removal text, which
# runs after the `launchd` fragment that drops the daemon, deletes the host
# identity copy and every generation, unmounts the store or prints the one
# command that finishes it, and removes the link and the log. An enabled
# host carries none of it. `safix-darwin-removal` runs shellcheck over the
# text as a bash script, because the activation script is bash.
#
# ── the runbook's stand-in ──
# The Mac runbook's timeout stage replaces `safix.installer.package` with a
# command that sleeps at `install`, under `safix.installer.timeout = 5`. The
# rows hold that this reaches the one script activation and the job both run,
# bounded by the coreutils `timeout` of the closure, with the stop line, while
# `validationPackage` stays the real package.
#
# ── the example the guide shows ──
# `examples/nix-darwin/` is evaluated through a real `darwinSystem`, and
# `safix-nix-darwin-snippets` holds every nix block of
# `docs/guides/nix-darwin.md` byte for byte against its files.
#
# ── severity, each drill observed red ──
# Moving the activation call into `postActivation` reddens the order rows;
# dropping `RunAtLoad` reddens the daemon row; deleting either `neededFor`
# refusal reddens the refusal row; deleting the identity copy's line reddens
# the removal row; unquoting `$safixReal` in the `rmdir` reddens
# `safix-darwin-removal` with SC2086; a bare `timeout` in `boundedInstall`
# reddens the stand-in rows; a daemon path other than the entry's in the
# example host reddens the example row; and a guide block that differs from
# the example file reddens `safix-nix-darwin-snippets`.
{
  config,
  inputs,
  lib,
  ...
}:
{
  perSystem =
    { pkgs, ... }:
    let
      mkStructuralCheck = import ./mk-structural-check.nix pkgs;

      # One package set for every fixture, so the darwin nixpkgs is evaluated
      # once rather than once per configuration.
      darwinPkgs = inputs.nixpkgs.legacyPackages.aarch64-darwin;

      # Any committed file serves as the ciphertext: the manifest's check
      # phase is what would read it, and nothing here builds the manifest.
      document = ./fixture-policy.yaml;

      base = {
        nixpkgs.pkgs = darwinPkgs;
        system.stateVersion = 6;
        networking.hostName = "mac";
        users.users.alice.uid = 501;
        users.knownUsers = [ "alice" ];
      };

      withSecrets = {
        safix.importedSecrets.token = {
          sopsFile = document;
          owner = "alice";
          restartUnits = [ "org.nixos.web" ];
        };
        safix.convertedSecrets."tls.der" = {
          from = "token";
          type = "x509_certificate";
          format = "der";
        };
        safix.templates."app.env".content = "TOKEN=<safix:token>\n";
      };

      evaluate =
        extra:
        (inputs.nix-darwin.lib.darwinSystem {
          modules = [
            config.flake.darwinModules.safix
            base
            extra
          ];
        }).config;

      plain = builtins.unsafeDiscardStringContext;

      # The offset of a needle in a text, or -1.
      offsetOf =
        needle: text:
        let
          parts = builtins.split (lib.escapeRegex (plain needle)) (plain text);
        in
        if builtins.length parts == 1 then -1 else builtins.stringLength (builtins.head parts);

      occurrences =
        needle: text:
        (builtins.length (builtins.split (lib.escapeRegex (plain needle)) (plain text)) - 1) / 2;

      installed = evaluate withSecrets;
      fragments = installed.system.activationScripts;
      installer = toString installed.system.build.safix-installer;

      # The order nix-darwin splices its fragments in, read from its own
      # source rather than from a rendered script: rendering the whole script
      # forces every package of a darwin system and costs minutes of
      # evaluation, where the fragment holding the installer forces only
      # safix's own.
      activationSource = builtins.readFile "${inputs.nix-darwin}/modules/system/activation-scripts.nix";
      fragmentAt = name: offsetOf "\${cfg.activationScripts.${name}.text}" activationSource;
      opensshText = fragments.openssh.text;
      installerAt = offsetOf installer opensshText;
      daemon = installed.launchd.daemons.safix-install-secrets.serviceConfig;
      manifest = builtins.fromJSON (plain installed.system.build.safix-manifest.text);

      failedMessages =
        cfg:
        map (a: a.message) (
          lib.filter (a: !a.assertion && lib.hasPrefix "safix:" a.message) cfg.assertions
        );

      # One configuration carrying every refusal, because each fixture is
      # a whole nix-darwin evaluation. The early entry is root-owned and no
      # template references it, so what it draws is the platform's refusal
      # rather than the rules every scope applies to early entries.
      refused = failedMessages (evaluate {
        imports = [ withSecrets ];
        safix.importedSecrets.token = {
          neededFor = "users";
          owner = lib.mkForce null;
          reloadUnits = [ "org.nixos.web" ];
        };
        safix.importedSecrets.other.sopsFile = document;
        safix.importedSecrets.boot = {
          sopsFile = document;
          neededFor = "initrd";
        };
        safix.importedSecrets.loader = {
          sopsFile = document;
          neededFor = "bootloader";
          acceptUnencryptedBoot = true;
        };
        safix.templates."app.env" = {
          content = lib.mkForce "OTHER=<safix:other>\n";
          reloadUnits = [ "org.nixos.web" ];
        };
      });

      derivedWith = extra: (evaluate extra).safix.identity.derivedHostKeys;

      # The stand-in the Mac runbook's timeout stage writes, through the
      # module's own `safix.installer.package`: the real command for every verb
      # but `install`, which sleeps past a five-second bound.
      realPackage = inputs.self.packages.aarch64-darwin.safix;
      standInPackage = darwinPkgs.writeShellScriptBin "safix" ''
        if [ "''${1:-}" = install ]; then
          exec ${darwinPkgs.coreutils}/bin/sleep 600
        fi
        exec ${realPackage}/bin/safix "$@"
      '';
      hung = evaluate {
        imports = [ withSecrets ];
        safix.installer.timeout = 5;
        safix.installer.package = standInPackage;
      };
      hungInstaller = plain hung.system.build.safix-installer.text;

      # `examples/nix-darwin/`, the tree `docs/guides/nix-darwin.md` shows
      # whole. Its host file is evaluated through a real `darwinSystem`, with
      # `inputs` standing in for the flake's: `safix.lib` is `mkVault` over the
      # example's own declarations with an empty root, so no ciphertext path is
      # resolved, and the module is this flake's. `flake.nix` names
      # `path:../..` and is read as text, for the reason
      # `./examples-quickstart.nix` gives.
      exampleRoot = ../../../examples/nix-darwin;
      exampleFlake = builtins.readFile (exampleRoot + "/flake.nix");
      example =
        (inputs.nix-darwin.lib.darwinSystem {
          specialArgs.inputs = {
            self.safix.lib = (import ../../../lib { inherit lib; }).mkVault {
              modules = [ (exampleRoot + "/secrets.nix") ];
              root = "";
            };
            safix.darwinModules.safix = config.flake.darwinModules.safix;
          };
          modules = [
            (exampleRoot + "/studio.nix")
            { nixpkgs.pkgs = darwinPkgs; }
          ];
        }).config;

      empty = evaluate { };
      removal = plain empty.safix.removal;
      removalScript = pkgs.writeText "safix-darwin-removal.sh" ''
        #!/usr/bin/env bash
        set -euo pipefail
        ${removal}
      '';
    in
    {
      checks.safix-darwin-removal =
        pkgs.runCommand "safix-darwin-removal" { nativeBuildInputs = [ pkgs.shellcheck ]; }
          ''
            shellcheck --shell=bash ${removalScript}
            touch $out
          '';

      checks.safix-nix-darwin-snippets = import ./mk-snippets-check.nix pkgs {
        name = "nix-darwin-snippets";
        document = ../../../docs/guides/nix-darwin.md;
        documentName = "docs/guides/nix-darwin.md";
        examples = exampleRoot;
        examplesName = "examples/nix-darwin";
        description = "every nix block of the nix-darwin guide matches the example file it names";
      };

      checks.safix-darwin-module = mkStructuralCheck {
        name = "safix-darwin-module";
        actual = {
          activation = {
            fragmentOrder = {
              # Every lookup found its fragment, so no comparison below is
              # against a -1.
              allFound = lib.all (name: fragmentAt name >= 0) [
                "users"
                "openssh"
                "etc"
                "launchd"
                "postActivation"
              ];
              opensshAfterUsers = fragmentAt "users" < fragmentAt "openssh";
              opensshBeforeEtc = fragmentAt "openssh" < fragmentAt "etc";
              opensshBeforeLaunchd = fragmentAt "openssh" < fragmentAt "launchd";
              postActivationAfterLaunchd = fragmentAt "launchd" < fragmentAt "postActivation";
            };
            invokedOnceInOpenssh = occurrences installer opensshText;
            afterHostKeyGeneration =
              0 <= offsetOf ''"''${keygenArgs[@]}"'' opensshText
              && offsetOf ''"''${keygenArgs[@]}"'' opensshText < installerAt;
            failureRaisedInPostActivation = lib.hasInfix "safixInstallFailed:-0" (
              plain fragments.postActivation.text
            );
          };

          daemon = {
            inherit (daemon) Label RunAtLoad KeepAlive;
            runsTheInstallerAfterTheStore =
              plain (lib.last daemon.ProgramArguments) == "/bin/wait4path /nix/store && exec ${plain installer}";
            # The job and the activation both run this one script, which ends
            # in the installation under the default safix.installer.timeout.
            installerBounded = lib.hasInfix "/bin/timeout --kill-after=10 300 " (
              plain installed.system.build.safix-installer.text
            );
          };

          manifest = {
            inherit (manifest)
              secretsMountPoint
              symlinkPath
              useTmpfs
              userMode
              ageSshKeyPaths
              ;
            secrets = map (
              e:
              {
                inherit (e)
                  name
                  owner
                  restartUnits
                  neededFor
                  delivery
                  ;
              }
              // lib.optionalAttrs (e ? conversion) { inherit (e) conversion; }
            ) manifest.secrets;
            templates = map (t: t.name) manifest.templates;
          };

          identity = {
            named = derivedWith { safix.identity.keyFile = "/var/lib/safix/key.txt"; };
            switchedOff = derivedWith { safix.identity.deriveHostKeys = false; };
            insideSafixStore = derivedWith {
              services.openssh.hostKeys = [
                {
                  type = "ed25519";
                  path = "/run/safix/ssh_host_ed25519_key";
                }
              ];
            };
          };

          # The runbook's stand-in reaches the script the activation and the
          # job both run, under its own bound, and validation keeps the real
          # package, so the manifest of that generation is still checked.
          standIn = {
            boundedAtFive = lib.hasInfix "/bin/timeout --kill-after=10 5 ${plain standInPackage}/bin/safix install " hungInstaller;
            timeoutFromTheStore = lib.hasInfix "${plain darwinPkgs.coreutils}/bin/timeout " hungInstaller;
            stopLine = lib.hasInfix "safix: the installation was stopped after safix.installer.timeout (5 s)" hungInstaller;
            validationIsReal = plain hung.safix.installer.validationPackage == plain realPackage;
            jobRunsIt =
              plain (lib.last hung.launchd.daemons.safix-install-secrets.serviceConfig.ProgramArguments)
              == "/bin/wait4path /nix/store && exec ${plain hung.system.build.safix-installer}";
          };

          example = {
            secrets = lib.mapAttrs (
              _name:
              lib.getAttrs [
                "path"
                "restartUnits"
              ]
            ) example.safix.secrets;
            daemonReadsTheInstalledPath = lib.hasInfix example.safix.secrets.restic-password.path (
              plain example.launchd.daemons.restic-backup.script
            );
            installerDaemon = example.launchd.daemons ? safix-install-secrets;
            refusals = failedMessages example;
            flakeNamesBoth =
              lib.hasInfix "./secrets.nix" exampleFlake
              && lib.hasInfix "./studio.nix" exampleFlake
              && lib.hasInfix "darwinConfigurations.studio" exampleFlake;
          };

          refusals = refused;

          # Read off the fragment the installer would join rather than the
          # whole rendered script, which costs a second full evaluation.
          nothingDeclared = {
            daemon = empty.launchd.daemons ? safix-install-secrets;
            installerInActivation = lib.hasInfix "installing safix secrets" (
              plain empty.system.activationScripts.openssh.text
            );
          };

          removal = {
            whenDisabled = lib.hasInfix removal (plain empty.system.activationScripts.postActivation.text);
            whenEnabled = lib.hasInfix removal (plain fragments.postActivation.text);
            identityCopyFirst =
              0 <= offsetOf "rm -f \"$safixReal/age-keys.txt\"" removal
              &&
                offsetOf "rm -f \"$safixReal/age-keys.txt\"" removal
                < offsetOf "/sbin/umount \"$safixReal\"" removal;
            printsTheRemainder = lib.hasInfix "finish with: sudo /sbin/umount" removal;
            removesLinkAndLog =
              lib.hasInfix "rm -f \"$safixLink\"" removal && lib.hasInfix "rm -f \"$safixLog\"" removal;
            plistLabel = lib.hasInfix "org.nixos.safix-install-secrets.plist" removal;
          };
        };
        expected = {
          activation = {
            fragmentOrder = {
              allFound = true;
              opensshAfterUsers = true;
              opensshBeforeEtc = true;
              opensshBeforeLaunchd = true;
              postActivationAfterLaunchd = true;
            };
            invokedOnceInOpenssh = 1;
            afterHostKeyGeneration = true;
            failureRaisedInPostActivation = true;
          };

          daemon = {
            Label = "org.nixos.safix-install-secrets";
            RunAtLoad = true;
            KeepAlive = false;
            runsTheInstallerAfterTheStore = true;
            installerBounded = true;
          };

          manifest = {
            secretsMountPoint = "/run/safix.d";
            symlinkPath = "/run/safix";
            useTmpfs = true;
            userMode = false;
            ageSshKeyPaths = [ "/etc/ssh/ssh_host_ed25519_key" ];
            secrets = [
              {
                name = "tls.der";
                owner = null;
                restartUnits = [ ];
                neededFor = "services";
                delivery = "link";
                conversion = {
                  type = "x509_certificate";
                  format = "der";
                };
              }
              {
                name = "token";
                owner = "alice";
                restartUnits = [ "org.nixos.web" ];
                neededFor = "services";
                delivery = "link";
              }
            ];
            templates = [ "app.env" ];
          };

          identity = {
            named = [ ];
            switchedOff = [ ];
            insideSafixStore = [ ];
          };

          standIn = {
            boundedAtFive = true;
            timeoutFromTheStore = true;
            stopLine = true;
            validationIsReal = true;
            jobRunsIt = true;
          };

          example = {
            secrets.restic-password = {
              path = "/run/safix/restic-password";
              restartUnits = [ "org.nixos.restic-backup" ];
            };
            daemonReadsTheInstalledPath = true;
            installerDaemon = true;
            refusals = [ ];
            flakeNamesBoth = true;
          };

          refusals = [
            "safix: secret 'token' sets neededFor = \"users\", which nix-darwin has no use for: it sets no user password from a file, so nothing reads a secret before user creation. Remove neededFor."
            "safix: secret 'boot' sets neededFor = \"initrd\", which nix-darwin does not have: it has no initrd, and its activation is a fixed sequence of fragments no step can be ordered against. Remove neededFor."
            "safix: secret 'loader' sets neededFor = \"bootloader\", which nix-darwin does not have: it installs no boot loader. Remove neededFor and acceptUnencryptedBoot."
            "safix: 'token' names reloadUnits, which launchd has no verb for. Name the job's label in restartUnits instead, or deliver the signal the program expects from a script of your own."
            "safix: 'app.env' names reloadUnits, which launchd has no verb for. Name the job's label in restartUnits instead, or deliver the signal the program expects from a script of your own."
          ];

          nothingDeclared = {
            daemon = false;
            installerInActivation = false;
          };

          removal = {
            whenDisabled = true;
            whenEnabled = false;
            identityCopyFirst = true;
            printsTheRemainder = true;
            removesLinkAndLog = true;
            plistLabel = true;
          };
        };
      };
    };
}
