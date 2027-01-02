{
  description = "safix — custody-first secrets management for nix, with age and SOPS";

  inputs = {
    nixpkgs.url = "github:nixos/nixpkgs/nixos-unstable";

    flake-parts.url = "github:hercules-ci/flake-parts";
    flake-parts.inputs.nixpkgs-lib.follows = "nixpkgs";

    treefmt-nix.url = "github:numtide/treefmt-nix";
    treefmt-nix.inputs.nixpkgs.follows = "nixpkgs";

    # The cargo builder for the rust runtime. It takes no nixpkgs of its own;
    # the toolchain comes from this flake's pinned nixpkgs, which is what makes
    # the workspace's stated minimum version the one anything is ever compiled
    # with.
    crane.url = "github:ipetkov/crane";

    # Read only by `safix-rs-audit`. It is an input rather than a fetch at build
    # time because the sandbox has no network, and pinning it here is what gives
    # a newly published advisory a date: it reddens that one check on the commit
    # that updates this lock, and not before.
    advisory-db.url = "github:rustsec/advisory-db";
    advisory-db.flake = false;

    # A check dependency only, and no output references it. Proving that the
    # identity preflight sorts ahead of `checkLinkTargets` means topologically
    # sorting a real profile's activation DAG, which needs a real home-manager
    # evaluation rather than the module evaluated on its own.
    home-manager.url = "github:nix-community/home-manager";
    home-manager.inputs.nixpkgs.follows = "nixpkgs";

    # A check dependency only, and no output references it. The darwin module
    # is held by evaluating a real nix-darwin system: its activation script is
    # a fixed sequence of fragments defined in nix-darwin's own
    # `activation-scripts.nix`, so where safix's installer lands in that
    # sequence, and what launchd daemon it declares, can only be read off a
    # real evaluation rather than off the module evaluated on its own. The
    # evaluation forces no darwin build, so the checks run on every system.
    # nix-darwin refuses to evaluate against a nixpkgs of another release, so
    # this names the release branch matching the pinned nixpkgs; a lock update
    # that moves nixpkgs to the next release reddens the darwin checks with
    # nix-darwin's own mismatch message until this branch moves with it.
    nix-darwin.url = "github:nix-darwin/nix-darwin/nix-darwin-26.11";
    nix-darwin.inputs.nixpkgs.follows = "nixpkgs";

    # A check dependency only, and no output references it. secretspec's IPC
    # conformance runner is not in its nixpkgs package, so it is built from the
    # source of the release the pinned nixpkgs packages; the check that runs it
    # refuses a tag whose version differs from `pkgs.secretspec.version`.
    # secretspec 0.22.0's source and CLI are fetched in
    # `modules/flake/checks/secretspec-releases.nix`.
    secretspec-src.url = "github:cachix/secretspec/v0.21.1";
    secretspec-src.flake = false;

    # A check dependency only, and no output references it. The dendritic
    # example loads its modules with import-tree, and evaluating that example
    # as written needs the library it names.
    import-tree.url = "github:vic/import-tree";

    # A check dependency only, and no output references it. The Finix module
    # is held by booting a Finix virtual machine with finix's own test driver,
    # which this input supplies; finix's modules are evaluated against this
    # flake's nixpkgs, as its test library takes them. Pinned to the revision
    # sops-nix tests against, because later revisions call make-initrd-ng with
    # an argument this flake's nixpkgs does not have.
    finix.url = "github:finix-community/finix/5c208948fb84f3576c725ff62ecba4cccc92c6eb";
    finix.flake = false;
  };

  outputs =
    inputs@{ flake-parts, ... }:
    let
      # One file per scope, published under both its names. The two names are
      # kept so that every `imports` line written against the previous surface
      # keeps resolving, which is what makes this a collapse rather than a
      # rename.
      #
      # Each published name is the file plus one wrapper whose whole content is
      # a default: `safix.installer.package`. The consumption modules import
      # nothing and hold no flake input, by contract, so they cannot reach
      # safix's own build themselves — their own default is `pkgs.safix`,
      # which is what a genuinely flakeless tree has to supply. Here
      # `packages` is in scope, so the flake supplies it, at `mkDefault`, and
      # a consumer of any published name needs no line of their own.
      # `validationPackage` is the build-platform build for the same reason
      # `installer.nix` splits the two: the manifest's check phase runs inside
      # the build where the activation runs on the host.
      #
      # The bare files stay importable with no flake at all: the wrapper's
      # `imports` names one file inside this package's own consumption
      # directory and nothing else.
      installerPackageDefaults =
        { pkgs, lib, ... }:
        {
          safix.installer.package =
            lib.mkDefault
              inputs.self.packages.${pkgs.stdenv.hostPlatform.system}.safix;
          safix.installer.validationPackage =
            lib.mkDefault
              inputs.self.packages.${pkgs.stdenv.buildPlatform.system}.safix;
        };

      homeModule = {
        imports = [
          ./modules/consume/home.nix
          installerPackageDefaults
        ];
      };

      darwinModule = {
        imports = [
          ./modules/consume/darwin.nix
          installerPackageDefaults
        ];
      };

      nixosModule = {
        imports = [
          ./modules/consume/nixos.nix
          installerPackageDefaults
        ];
      };

      finixModule = {
        imports = [
          ./modules/consume/finix.nix
          installerPackageDefaults
        ];
      };

      systemManagerModule = {
        imports = [
          ./modules/consume/system-manager.nix
          installerPackageDefaults
        ];
      };

      homeModules = {
        safix = homeModule;
        default = homeModule;
      };
    in
    flake-parts.lib.mkFlake { inherit inputs; } {
      systems = [
        # x86_64-darwin is absent because the pinned nixpkgs (26.11) dropped
        # the platform; listing it makes `nix flake show` fail on evaluation.
        "aarch64-darwin"
        "aarch64-linux"
        "x86_64-linux"
      ];

      imports = [
        ./modules/flake/checks/access-log.nix
        ./modules/flake/checks/bitwarden.nix
        ./modules/flake/checks/bitwarden-vaultwarden.nix
        ./modules/flake/checks/bridge.nix
        ./modules/flake/checks/bridge-sync.nix
        ./modules/flake/checks/cli.nix
        ./modules/flake/checks/compatibility.nix
        ./modules/flake/checks/consume-namespace.nix
        ./modules/flake/checks/consumption.nix
        ./modules/flake/checks/custody.nix
        ./modules/flake/checks/darwin.nix
        ./modules/flake/checks/declaration-file.nix
        ./modules/flake/checks/declaration-sources.nix
        ./modules/flake/checks/docs-snippets.nix
        ./modules/flake/checks/entrypoints.nix
        ./modules/flake/checks/envelope.nix
        ./modules/flake/checks/examples.nix
        ./modules/flake/checks/examples-audiences.nix
        ./modules/flake/checks/examples-profiles.nix
        ./modules/flake/checks/examples-services.nix
        ./modules/flake/checks/examples-tutorial.nix
        ./modules/flake/checks/exported.nix
        ./modules/flake/checks/gate-guard.nix
        ./modules/flake/checks/generators.nix
        ./modules/flake/checks/installer-vm.nix
        ./modules/flake/checks/installer.nix
        ./modules/flake/checks/installer-bootloader-vm.nix
        ./modules/flake/checks/installer-host-disks.nix
        ./modules/flake/checks/installer-phases-vm.nix
        ./modules/flake/checks/json.nix
        ./modules/flake/checks/keepassxc.nix
        ./modules/flake/checks/key-formats.nix
        ./modules/flake/checks/lastpass.nix
        ./modules/flake/checks/materialization.nix
        ./modules/flake/checks/mirrors.nix
        ./modules/flake/checks/namespace.nix
        ./modules/flake/checks/onepassword.nix
        ./modules/flake/checks/pass.nix
        ./modules/flake/checks/passbolt.nix
        ./modules/flake/checks/policy.nix
        ./modules/flake/checks/portability.nix
        ./modules/flake/checks/pending-machine.nix
        ./modules/flake/checks/process-delivery.nix
        ./modules/flake/checks/secretspec-provider.nix
        ./modules/flake/checks/secretspec-walk.nix
        ./modules/flake/checks/signed-builds.nix
        ./modules/flake/checks/guide-ci-blocks.nix
        ./modules/flake/checks/import.nix
        ./modules/flake/checks/readme-snippets.nix
        ./modules/flake/checks/recovery-keys.nix
        ./modules/flake/checks/reserved-words.nix
        ./modules/flake/checks/retirement.nix
        ./modules/flake/checks/single-runtime.nix
        ./modules/flake/checks/storage.nix
        ./modules/flake/checks/store-host.nix
        ./modules/flake/checks/store-target-modes.nix
        ./modules/flake/checks/store-targets.nix
        ./modules/flake/checks/system-manager.nix
        ./modules/flake/checks/subjects.nix
        ./modules/flake/checks/typed-generators.nix
        ./modules/flake/checks/typed-generator-tools.nix
        ./modules/flake/checks/vault-fixtures.nix
        ./modules/flake/checks/vault-lifecycle.nix
        ./modules/flake/checks/vault-projection.nix
        ./modules/flake/checks/vault.nix
        ./modules/flake/checks/vercel.nix
        ./modules/flake/checks/migrate-plan.nix
        ./modules/flake/checks/secret-stores.nix
        ./modules/flake/checks/cloud-secret-stores.nix
        ./modules/flake/checks/fly.nix
        ./modules/flake/checks/cloudflare.nix
        ./modules/flake/checks/cloudflare-worker.nix
        ./modules/flake/checks/gitlab.nix
        ./modules/flake/checks/heroku.nix
        ./modules/flake/devshell.nix
        ./modules/flake/fuzz.nix
        ./modules/flake/lib.nix
        ./modules/flake/release
        ./modules/flake/rust.nix
        ./modules/flake/safix
        ./modules/flake/treefmt.nix
      ];

      flake = {
        # The module a consumer imports at flake level, where custody is
        # declared. This flake imports it too, so the checks exercise the same
        # module a consumer gets rather than a second copy that agrees with it by
        # inspection.
        flakeModules.default = ./modules/flake/safix;

        # The modules a consumer imports into a profile, where resolved secrets
        # arrive. Each scope publishes one module under both names — `.safix`
        # and `.default` are one value — and every published form imports
        # nothing outside its own file, so any of them is importable as a plain
        # file path with no flake in the tree.
        #
        # Both names are retained so that every `imports` line written against
        # the previous surface keeps resolving. The split existed for one
        # reason: `imports` cannot depend on an option, so a tree without the
        # secret provisioner needed a form that imported it and a tree pinning
        # its own needed a form that did not. With no provisioner to import the
        # distinction has no content, and what is left is strictly the stronger
        # of the two properties it used to offer separately.
        #
        # Importing two distinct copies of one declaring module is an
        # evaluation error rather than a merge — `safix-module-collision` holds
        # that fact — and no configuration can repair it after the fact.
        inherit homeModules;
        homeManagerModules = homeModules;

        nixosModules = {
          safix = nixosModule;
          default = nixosModule;
        };

        # The system scope on nix-darwin: one value under both names, as for
        # the other two scopes. The darwin store is weaker than the linux one
        # and the module documents how; see `modules/consume/darwin.nix`.
        darwinModules = {
          safix = darwinModule;
          default = darwinModule;
        };

        # The system scope on Finix, which installs through activation steps
        # alone; see `modules/consume/finix.nix`.
        finixModules = {
          safix = finixModule;
          default = finixModule;
        };

        systemManagerModules = {
          safix = systemManagerModule;
          default = systemManagerModule;
        };
      };
    };
}
