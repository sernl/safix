# Holds the four audience samples under ../../../examples/: `nixos`,
# `nixos-dendritic`, `home-manager` and `without-nix`, and the flake of the
# onboarding guide's project under `without-nix/shop`. The `commands` row holds
# the flake attribute each command README.md shows names, since a check cannot
# run `nixos-rebuild`, `home-manager switch` or `nix profile install`.
#
# ── how a sample flake is evaluated ──
# Each sample's `flake.nix` is imported and its `outputs` function applied to
# this repository's own pinned inputs, with this flake standing in for the
# sample's `safix` input and `self` tied back to the result, which is what nix
# does for a real flake. Nothing is fetched, so the file is evaluated as
# written rather than read as text.
#
# ── what a build would refuse ──
# Each NixOS host is extended with `standIn`, the root file system and boot
# loader a real host's hardware configuration supplies. Every profile is bound
# to the same declarations under an empty root, with
# `safix.installer.validate` off. A reader's tree holds the encrypted file
# `safix set` creates, and validation reads it at evaluation; this repository
# commits none, so both stand-ins are what let
# `config.system.build.toplevel.drvPath` be forced here. Forcing that path
# evaluates every module of the host, its assertions and warnings included;
# `toplevel` is true when it does. The home profile's
# `activationPackage.drvPath` is forced the same way. The
# `safix-example-walk-*` checks below are where validation stays on.
#
# ── the documented commands ──
# Every sample a document walks has a `walk.sh` whose regions the document
# quotes, run through `./walk-harness.sh`, which answers the prompts a person
# would on a pseudo-terminal. `safix-example-without-nix` runs
# ../../../examples/without-nix/walk.sh against the built command, sops, age
# and git. `safix-example-walk-<sample>` runs a flake sample's walk on a fresh
# copy with nix in the sandbox, then evaluates the installer's manifest with
# validation on and decrypts the value the walk set.
{
  inputs,
  lib,
  ...
}:
let
  examplesRoot = ../../../examples;
  mkVault = (import ../../../lib { inherit lib; }).mkVault;

  standIn = {
    fileSystems."/" = {
      device = "/dev/disk/by-label/nixos";
      fsType = "ext4";
    };
    boot.loader.grub.devices = [ "nodev" ];
  };

  failingAssertions =
    config: map (entry: entry.message) (lib.filter (entry: !entry.assertion) config.assertions);

  evaluates = drv: lib.hasSuffix ".drv" (builtins.unsafeDiscardStringContext drv.drvPath);

  # A sample flake's outputs, with `extra` naming the inputs it takes beyond
  # nixpkgs and safix, and `root` standing in for the flake's own source.
  sampleOutputsAt =
    name: extra: root:
    let
      sampleInputs = {
        self = outputs // {
          outPath = root;
          inputs = sampleInputs;
        };
        inherit (inputs) nixpkgs;
        safix = inputs.self;
      }
      // extra;
      outputs = (import (examplesRoot + "/${name}/flake.nix")).outputs sampleInputs;
    in
    outputs;

  sampleOutputs = name: extra: sampleOutputsAt name extra (toString (examplesRoot + "/${name}"));

  # The host, rebound to `projection` and given what its hardware
  # configuration would supply.
  hostFor =
    system: projection:
    (system.extendModules {
      modules = [
        standIn
        {
          safix.lib = lib.mkForce projection;
          safix.installer.validate = false;
        }
      ];
    }).config;

  entryFields = lib.getAttrs [
    "key"
    "path"
    "mode"
    "owner"
    "group"
    "sopsFile"
    "restartUnits"
  ];

  paperlessRows = host: {
    secrets = lib.mapAttrs (_: entryFields) host.safix.secrets;
    passwordFile = host.services.paperless.passwordFile;
    credential = host.systemd.services.paperless-scheduler.serviceConfig.LoadCredential;
    assertions = failingAssertions host;
    toplevel = evaluates host.system.build.toplevel;
  };

  paperlessExpected = {
    secrets.paperless-admin-password = {
      key = "paperless-admin-password";
      path = "/run/safix/paperless-admin-password";
      mode = "0400";
      owner = null;
      group = null;
      sopsFile = "/secrets/safix/shared/alice,web/secrets.yaml";
      restartUnits = [ "paperless-scheduler.service" ];
    };
    passwordFile = "/run/safix/paperless-admin-password";
    credential = "PAPERLESS_ADMIN_PASSWORD:/run/safix/paperless-admin-password";
    assertions = [ ];
    toplevel = true;
  };

  # ── nixos ──
  nixos = sampleOutputs "nixos" { };
  nixosHost = hostFor nixos.nixosConfigurations.web (mkVault {
    modules = [ (examplesRoot + "/nixos/secrets.nix") ];
    root = "";
  });

  # ── nixos-dendritic ──
  dendriticInputs = {
    inherit (inputs) flake-parts import-tree;
  };
  dendritic = sampleOutputs "nixos-dendritic" dendriticInputs;
  # The dendritic declarations live beside NixOS values in the same files, so
  # the empty-root projection is the flake's own evaluation with `self`
  # rooted at the empty string.
  dendriticEmptyRoot = (sampleOutputsAt "nixos-dendritic" dendriticInputs "").safix.lib;
  dendriticHost = hostFor dendritic.nixosConfigurations.web dendriticEmptyRoot;

  # ── home-manager ──
  homeManager = sampleOutputs "home-manager" {
    inherit (inputs) home-manager;
  };
  homeProjection = mkVault {
    modules = [ (examplesRoot + "/home-manager/secrets.nix") ];
    root = "";
  };
  homeRebound = {
    safix.lib = lib.mkForce homeProjection;
    safix.installer.validate = false;
  };
  standaloneHome =
    (homeManager.homeConfigurations.alice.extendModules {
      modules = [ homeRebound ];
    }).config;
  laptop =
    (homeManager.nixosConfigurations.laptop.extendModules {
      modules = [
        standIn
        { home-manager.users.alice.imports = [ homeRebound ]; }
      ];
    }).config;
  nestedHome = laptop.home-manager.users.alice;

  homeRows = home: {
    secrets = lib.mapAttrs (
      _:
      lib.getAttrs [
        "key"
        "path"
        "mode"
        "sopsFile"
      ]
    ) home.safix.secrets;
    include = home.nix.extraOptions;
    assertions = failingAssertions home;
  };

  homeExpected = {
    secrets.nix-access-tokens = {
      key = "nix-access-tokens";
      path = "/home/alice/.config/nix/access-tokens.conf";
      mode = "0400";
      sopsFile = "/secrets/safix/users/alice/secrets.yaml";
    };
    include = "!include /home/alice/.config/nix/access-tokens.conf";
    assertions = [ ];
  };

  # ── without-nix/shop ──
  # The onboarding guide's project, once a plain flake reads its safix.toml.
  shop = sampleOutputs "without-nix/shop" { };

  rows = {
    nixos = paperlessRows nixosHost;
    nixos-dendritic = paperlessRows dendriticHost // {
      hosts = builtins.attrNames dendritic.nixosConfigurations;
      checks = builtins.attrNames dendritic.checks.x86_64-linux;
      checksEvaluate = lib.all evaluates (builtins.attrValues dendritic.checks.x86_64-linux);
    };
    home-manager = {
      standalone = homeRows standaloneHome // {
        activation = evaluates standaloneHome.home.activationPackage;
      };
      nixos = homeRows nestedHome // {
        toplevel = evaluates laptop.system.build.toplevel;
        systemAssertions = failingAssertions laptop;
      };
    };
    shop = {
      files = lib.mapAttrs (_: placement: placement.file) shop.safix.lib.placements.alice;
      violations = shop.safix.lib.violations;
    };
    # The flake attribute each command README.md shows builds or installs.
    # A check cannot run the commands; it holds the attribute they name.
    commands = {
      "nix profile install github:sernl/safix/v0.10.1#safix" = inputs.self.packages.x86_64-linux ? safix;
      "sudo nixos-rebuild switch --flake .#web (examples/nixos)" = nixos.nixosConfigurations ? web;
      "sudo nixos-rebuild switch --flake .#web (examples/nixos-dendritic)" =
        dendritic.nixosConfigurations ? web;
      "home-manager switch --flake .#alice (examples/home-manager)" =
        homeManager.homeConfigurations ? alice;
    };
  };

  expected = {
    nixos = paperlessExpected;
    nixos-dendritic = paperlessExpected // {
      hosts = [ "web" ];
      checks = [
        "safix-age-dotenv-refusals"
        "safix-audience-separator"
        "safix-aws-parameter-store-refusals"
        "safix-aws-secrets-manager-refusals"
        "safix-azure-key-vault-refusals"
        "safix-bitwarden-refusals"
        "safix-bridge-refusals"
        "safix-bws-refusals"
        "safix-cloudflare-refusals"
        "safix-cloudflare-worker-refusals"
        "safix-custody-refusals"
        "safix-dashlane-refusals"
        "safix-doppler-refusals"
        "safix-ejson-refusals"
        "safix-fly-refusals"
        "safix-generator-tools"
        "safix-gitlab-refusals"
        "safix-google-secret-manager-refusals"
        "safix-gopass-refusals"
        "safix-hashicorp-vault-refusals"
        "safix-heroku-refusals"
        "safix-infisical-refusals"
        "safix-keepassxc-refusals"
        "safix-keeper-refusals"
        "safix-kubernetes-refusals"
        "safix-lastpass-refusals"
        "safix-macos-keychain-refusals"
        "safix-no-catch-all"
        "safix-onepassword-refusals"
        "safix-openbao-refusals"
        "safix-pass-refusals"
        "safix-passage-refusals"
        "safix-passbolt-refusals"
        "safix-protonpass-refusals"
        "safix-public-no-rule"
        "safix-rule-shape"
        "safix-scaleway-secret-manager-refusals"
        "safix-secret-service-refusals"
        "safix-setec-refusals"
        "safix-sops-file-refusals"
        "safix-vercel-refusals"
      ];
      checksEvaluate = true;
    };
    home-manager = {
      standalone = homeExpected // {
        activation = true;
      };
      nixos = homeExpected // {
        toplevel = true;
        systemAssertions = [ ];
      };
    };
    shop = {
      files = {
        db_password = "secrets/safix/users/alice/secrets.yaml";
        nodeenv = "secrets/safix/users/alice/secrets.yaml";
        stripe_key = "secrets/safix/users/alice/secrets.yaml";
      };
      violations = [ ];
    };
    commands = lib.mapAttrs (_: _: true) rows.commands;
  };
in
{
  perSystem =
    { pkgs, self', ... }:
    let
      # A fresh copy of one sample, walked with the commands its document
      # shows. The copy's `safix` input becomes this repository's source, which
      # is what a reader's `github:sernl/safix` resolves to, and every input is
      # locked to the copy this flake already holds, so nothing is fetched.
      # Installer validation stays on in the final evaluation: the manifest
      # reads the ciphertext the walk just committed, with a recipient and an
      # identity minted in the build and gone with it.
      #
      # The working directory and HOME are named by their resolved paths:
      # darwin's temporary directory is reached through a symbolic link, and
      # safix refuses a repository root, a vault root or an identity file
      # named through one. On linux the nested `nix` uses a store of its own
      # under HOME, because the sandbox gives it no daemon; darwin builds run
      # outside a sandbox, where it reaches the system daemon and the locked
      # inputs are already in that store.
      walkEnvironment = ''
        set -x
        work="$(cd "$TMPDIR" && pwd -P)"
        export HOME="$work/home"
        mkdir -p "$HOME"
        git config --global user.name alice
        git config --global user.email alice@example.com
        git config --global init.defaultBranch main
        # No pager in a build; a reader's terminal pages `git log`.
        git config --global core.pager cat
      '';
      walkTools = [
        self'.packages.safix
        pkgs.bash
        pkgs.git
      ];
      walkSample =
        name:
        {
          sampleInputs,
          manifest,
          user,
          entry,
          value,
        }:
        let
          overrides = lib.concatStringsSep " " (
            lib.mapAttrsToList (input: source: "--override-input ${input} path:${source}") (
              sampleInputs
              // lib.mapAttrs' (input: source: lib.nameValuePair "safix/${input}" source) (
                removeAttrs inputs [ "self" ]
              )
            )
          );
        in
        pkgs.runCommand "safix-example-walk-${name}"
          {
            nativeBuildInputs = walkTools ++ [
              pkgs.nix
              pkgs.openssh
              pkgs.ssh-to-age
            ];
            sample = examplesRoot + "/${name}";
            harness = ./walk-harness.sh;
            env = {
              NIX_CONFIG = "experimental-features = nix-command flakes";
              WALK_PYTHON = "${pkgs.python3}/bin/python3";
              WALK_VALUE = value;
            };
            meta.description = "the commands of examples/${name}/walk.sh, run on a fresh copy of the sample";
          }
          ''
            ${walkEnvironment}
            cp -r "$sample" "$work/copy"
            chmod -R u+w "$work/copy"
            cd "$work/copy"
            sed -i 's|safix.url = "path:../..";|safix.url = "path:${inputs.self}";|' flake.nix
            nix flake lock ${overrides}

            bash "$harness" ./walk.sh

            nix eval --raw ".#${manifest}.drvPath" >/dev/null
            test "$(safix get ${user} ${entry})" = "$WALK_VALUE"
            touch "$out"
          '';
    in
    {
      checks = {
        safix-examples-audiences = import ./mk-structural-check.nix pkgs {
          name = "examples-audiences";
          actual = rows;
          inherit expected;
        };

        safix-example-walk-home-manager = walkSample "home-manager" {
          sampleInputs = { inherit (inputs) nixpkgs home-manager; };
          manifest = "homeConfigurations.alice.config.safix.installer.manifest";
          user = "alice";
          entry = "nix-access-tokens";
          value = "access-tokens = github.com=ghp_0000000000000000000000000000000000000";
        };

        safix-example-walk-nix-darwin = walkSample "nix-darwin" {
          sampleInputs = { inherit (inputs) nixpkgs nix-darwin; };
          manifest = "darwinConfigurations.studio.config.system.build.safix-manifest";
          user = "alice";
          entry = "restic-password";
          value = "c0ffee-and-cream";
        };

        safix-example-without-nix =
          pkgs.runCommand "safix-example-without-nix"
            {
              nativeBuildInputs = walkTools ++ [
                pkgs.age
                pkgs.sops
              ];
              walk = examplesRoot + "/without-nix";
              harness = ./walk-harness.sh;
              env.WALK_PYTHON = "${pkgs.python3}/bin/python3";
              meta.description = "the commands of examples/without-nix/walk.sh, run against the built command";
            }
            ''
              ${walkEnvironment}
              mkdir "$work/myapp"
              cd "$work/myapp"
              bash "$harness" "$walk/walk.sh"
              touch "$out"
              mkdir "$work/start"
              cd "$work/start"
              bash "$harness" "$walk/first-steps.sh"
            '';
      }
      # The two NixOS walks evaluate a NixOS host and run nothing a Mac user
      # does, so they are linux-only; `./gate-guard.nix` lists them.
      // lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux {
        safix-example-walk-nixos = walkSample "nixos" {
          sampleInputs = { inherit (inputs) nixpkgs; };
          manifest = "nixosConfigurations.web.config.system.build.safix-manifest";
          user = "alice";
          entry = "paperless-admin-password";
          value = "c0ffee-and-cream";
        };

        safix-example-walk-nixos-dendritic = walkSample "nixos-dendritic" {
          sampleInputs = { inherit (inputs) nixpkgs flake-parts import-tree; };
          manifest = "nixosConfigurations.web.config.system.build.safix-manifest";
          user = "alice";
          entry = "paperless-admin-password";
          value = "c0ffee-and-cream";
        };
      };
    };
}
