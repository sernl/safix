# Regression guard for the platform gate, kept as narrow as Linux requires:
# `consumption.nix:428` conditions only `safix-consumption-system` on
# `isLinux`, and `portability.nix`'s split conditions only
# `safix-portability-system` the same way. Every other check this flake
# publishes is expected to exist for every system `flake.nix` declares.
#
# Nothing in either file enforces that boundary once it is drawn. A future
# edit that folds a platform-independent check back inside an `isLinux` block
# by habit — the way `safix-portability` used to bundle all three consumption
# shapes before this split — would shrink the published set on non-Linux
# systems without turning anything red on the system where the mistake was
# made. This check reads the published check names for every system
# `config.systems` names and asserts that every Linux system matches
# `x86_64-linux` exactly, and that `aarch64-darwin` is missing exactly the
# checks that genuinely need something a non-Linux evaluation cannot give
# them — a real `nixosSystem`, `nix shell --inputs-from` against a real
# builder, or a store realisation this repository's own checks perform.
#
# `config.flake.checks` is the top-level, flake-parts-transposed form of every
# system's `perSystem.checks` (`lib.mkTransposedPerSystemModule` in
# flake-parts' own `lib.nix`), captured here via closure from the outer
# module's `config` rather than the per-system one `perSystem`'s own function
# binds under the same name. Reading `builtins.attrNames` off it, including
# off this very check's own system, is not self-referential in any way that
# matters: attribute names are known from an attrset's structure without
# forcing any attribute's value, so this check's own derivation is never
# built merely to learn that its name is present.
{ config, lib, ... }:
{
  perSystem =
    { pkgs, ... }:
    let
      mkStructuralCheck = import ./mk-structural-check.nix pkgs;

      # Every check that is legitimately Linux-only today: the
      # `safix-installer-*` checks (each of which evaluates a real
      # `nixosSystem`), the VM tests (each of which boots one),
      # `safix-generate-envelope`, `safix-memory-backing`,
      # `safix-consumption-system` and `safix-portability-system`. Every other
      # check is expected on every system — including
      # `safix-portability-user-manifest`, which builds a home-scope manifest
      # and needs no NixOS evaluation at all.
      linuxOnlyChecks = [
        # Declared linux-only in secret-stores.nix, as `safix-openbao-cli` is.
        "safix-aws-cli"
        # A NixOS VM running a Vaultwarden server.
        "safix-bitwarden-vaultwarden"
        "safix-consumption-system"
        # Declared linux-only in examples-audiences.nix: each walks a sample
        # that evaluates a NixOS host, which a Mac user does not run.
        "safix-example-walk-nixos"
        "safix-example-walk-nixos-dendritic"
        # Declared linux-only in installer-phases-vm.nix, as
        # `safix-installer-phases-vm` is: each boots a VM.
        "safix-finix-vm"
        "safix-generate-envelope"
        # Declared linux-only in installer-bootloader-vm.nix, as the two
        # `safix-installer-bootloader-*` VM tests are.
        "safix-hibernation-vm"
        "safix-installer-bootloader"
        "safix-installer-bootloader-destinations"
        "safix-installer-bootloader-grub-vm"
        "safix-installer-bootloader-vm"
        "safix-installer-bootloader-warnings"
        "safix-installer-coexistence"
        "safix-installer-generate-key-kind"
        "safix-installer-hibernation"
        "safix-installer-hibernation-silent"
        "safix-installer-identity"
        "safix-installer-ordering"
        "safix-installer-overrides"
        "safix-installer-phases-vm"
        "safix-installer-refusals"
        "safix-installer-roundtrip"
        "safix-installer-schema"
        "safix-installer-sole"
        "safix-installer-store"
        "safix-installer-type"
        "safix-installer-vm"
        # Declared linux-only in typed-generator-tools.nix, for the same reason
        # as `safix-typed-generator-tools`.
        "safix-key-conversions"
        # Declared linux-only in lastpass.nix: the client's build on darwin was
        # not observed.
        "safix-lastpass"
        "safix-lastpass-mock"
        "safix-memory-backing"
        "safix-openbao-cli"
        "safix-pass-cli"
        "safix-pass-tree-cli"
        # Declared linux-only in passbolt.nix.
        "safix-passbolt-client"
        # Declared linux-only in pending-machine.nix: one evaluates a NixOS
        # host, the other boots one.
        "safix-pending-machine"
        "safix-pending-machine-vm"
        "safix-portability-system"
        # Only the Linux release ships static binaries and Debian and RPM packages.
        "safix-release-packages"
        "safix-release-static"
        "safix-retirement-vm"
        # Declared linux-only in process-delivery.nix: one scans other
        # processes' environments through /proc, the other needs `setsid`.
        "safix-run-canary"
        "safix-run-foreground-interrupt"
        "safix-secret-service-cli"
        # The conformance runners are built from secretspec's workspace and the
        # provider's end-to-end run is a NixOS VM; all are declared linux-only
        # in secretspec-provider.nix.
        "safix-secretspec-conformance"
        "safix-secretspec-conformance-0-22-0"
        "safix-secretspec-provider-vm"
        # A NixOS VM, as the provider's own end-to-end run is.
        "safix-secretspec-walk"
        # Disposable database servers, including a NixOS guest.
        "safix-service-rotation"
        "safix-service-rotation-vm"
        "safix-signed-builds-vm"
        # Only NixOS publishes all four early manifests.
        "safix-signed-phases"
        # System Manager evaluates a Linux systemd configuration.
        "safix-system-manager"
        # Declared linux-only in typed-generator-tools.nix: `wireguard-tools`
        # and the bubblewrap sandbox the `x509_identity` mint runs in.
        "safix-typed-generator-tools"
        # Declared linux-only in vault-lifecycle.nix.
        "safix-vault-lifecycle"
        # `safix-wrapper-path` is declared linux-only in rust.nix: the wrapper
        # text is the same on every platform, so one platform reads it.
        "safix-wrapper-path"
      ];

      isLinuxSystem = system: lib.hasSuffix "-linux" system;

      referenceSystem = "x86_64-linux";

      namesOf = system: builtins.attrNames config.flake.checks.${system};

      referenceNames = namesOf referenceSystem;

      # Either direction of drift from the reference system is a regression:
      # a name missing here that the reference has, or a name here the
      # reference lacks.
      diffAgainstReference = system: {
        missingHere = lib.subtractLists (namesOf system) referenceNames;
        extraHere = lib.subtractLists referenceNames (namesOf system);
      };

      # Every Linux system is expected to match the reference exactly, since
      # `isLinux` is the only gate either file applies; a non-Linux system is
      # expected to be missing exactly the checks that gate excludes it from.
      expectedDiffOf =
        system:
        if isLinuxSystem system then
          {
            missingHere = [ ];
            extraHere = [ ];
          }
        else
          {
            missingHere = linuxOnlyChecks;
            # The darwin archive is held to loading system libraries only,
            # which has no counterpart for a static linux executable.
            extraHere = [ "safix-release-system-libraries" ];
          };
    in
    {
      checks.safix-consumption-gate-guard = mkStructuralCheck {
        name = "safix-consumption-gate-guard";
        actual = lib.genAttrs config.systems diffAgainstReference;
        expected = lib.genAttrs config.systems expectedDiffOf;
      };
    };
}
