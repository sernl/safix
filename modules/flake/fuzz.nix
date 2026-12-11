# The on-demand fuzzer and the three checks that hold the fuzz crate to the
# rules the shipped crates follow.
#
# `fuzz/` is a cargo workspace of its own with its own lock file, so the fuzzing
# engine never enters the shipped graph or `safix-rs-deny`'s review; the checks
# below review it instead. No check here runs a fuzzer: coverage-guided
# mutation is not a function of the tree, so it runs only when a person starts
# `nix run .#fuzz`, and what it finds comes back as committed inputs that
# `safix-rs-test` replays.
{ inputs, ... }:
{
  perSystem =
    { pkgs, lib, ... }:
    let
      craneLib = inputs.crane.mkLib pkgs;

      # Both workspaces whole, with the manifests and policies at the root:
      # the library may embed any file beside its sources, and a filter by
      # extension here would be a second list to keep in step with them.
      src = lib.fileset.toSource {
        root = ../..;
        fileset = lib.fileset.unions [
          ../../Cargo.toml
          ../../Cargo.lock
          ../../clippy.toml
          ../../deny.toml
          ../../rustfmt.toml
          ../../crates
          # The library embeds the provider's OpenRPC document from here.
          ../../schema
          ../../fuzz
        ];
      };

      root = builtins.fromTOML (builtins.readFile ../../Cargo.toml);
      fuzz = builtins.fromTOML (builtins.readFile ../../fuzz/Cargo.toml);

      # Seed directories with no libFuzzer binary, each with its reason. The
      # picker's settings reader lives in the command's binary crate, which a
      # fuzz crate cannot link; its seeds are replayed by that crate's tests.
      replayedElsewhere = [ "picker_settings" ];

      bins = map (bin: bin.name) fuzz.bin;
      corpora = lib.attrNames (
        lib.filterAttrs (_: type: type == "directory") (builtins.readDir ../../fuzz/corpus)
      );

      lintsAgree = lib.assertMsg (
        root.workspace.lints == fuzz.workspace.lints
      ) "fuzz/Cargo.toml's [workspace.lints] differs from the root workspace's";
      targetsAgree = lib.assertMsg (
        lib.sort lib.lessThan bins == lib.subtractLists replayedElsewhere corpora
      ) "fuzz targets ${toString bins} do not match fuzz/corpus directories ${toString corpora}";

      common = {
        inherit src;
        pname = "safix-fuzz";
        version = "0.0.0";
        strictDeps = true;
        cargoVendorDir = craneLib.vendorMultipleCargoDeps {
          cargoLockList = [
            ../../Cargo.lock
            ../../fuzz/Cargo.lock
          ];
        };
      };

      # The engine and its dependencies, the shell builds them with; the
      # compiler is the one every check uses.
      fuzzTools = [
        pkgs.cargo
        pkgs.cargo-fuzz
        pkgs.clippy
        pkgs.rustc
        pkgs.rustfmt
        pkgs.stdenv.cc
      ];
    in
    {
      # The pinned stable compiler builds the fuzzer: with `--sanitizer none`,
      # `cargo fuzz` passes only stable codegen options, so neither this shell
      # nor the app below sets `RUSTC_BOOTSTRAP`.
      devShells.fuzz = pkgs.mkShell {
        packages = fuzzTools;
      };

      apps.fuzz = {
        type = "app";
        meta.description = "Run one fuzz target, or all of them in turn, for a bounded time";
        program = lib.getExe (
          pkgs.writeShellApplication {
            name = "safix-fuzz";
            runtimeInputs = fuzzTools ++ [
              pkgs.coreutils
              pkgs.gnugrep
            ];
            text = ''
              if [ "$#" -lt 1 ]; then
                echo "usage: nix run .#fuzz -- <target>|all [seconds]" >&2
                exit 2
              fi
              [ -f fuzz/Cargo.toml ] || { echo "run this from the repository root" >&2; exit 2; }
              seconds="''${2:-60}"
              if [ "$1" = all ]; then
                mapfile -t targets < <(cargo fuzz list)
              else
                targets=("$1")
              fi
              canary="SAFIX_FUZZ_""CANARY_DO_NOT_LOG"
              mkdir -p logs
              for target in "''${targets[@]}"; do
                log="logs/fuzz-$target-$(date +%Y%m%d-%H%M%S).log"
                status=0
                cargo fuzz run --sanitizer none "$target" -- -max_total_time="$seconds" 2>&1 | tee "$log" || status=$?
                if grep -qF "$canary" "$log"; then
                  echo "the canary appeared in $log" >&2
                  exit 1
                fi
                [ "$status" -eq 0 ] || { echo "$target failed; see $log" >&2; exit "$status"; }
              done
            '';
          }
        );
      };

      checks = {
        # The lint tables and the target list are compared at evaluation, so a
        # difference is reported before anything builds. Then clippy over the
        # fuzz crate and over the library under `cfg(fuzzing)`, which is the
        # configuration the fuzz crate compiles it in and the only one the
        # workspace's own clippy check never sees, and the fuzz crate's format.
        #
        # Severity drills: changing `indexing_slicing` to `warn` in the fuzz
        # crate's table failed evaluation naming the difference; deleting one
        # `[[bin]]` failed it naming the target lists.
        safix-fuzz-lints =
          assert lintsAgree;
          assert targetsAgree;
          craneLib.mkCargoDerivation (
            common
            // {
              pnameSuffix = "-lints";
              cargoArtifacts = null;
              doInstallCargoArtifacts = false;
              nativeBuildInputs = [
                pkgs.clippy
                pkgs.rustfmt
              ];
              RUSTFLAGS = "--cfg fuzzing";
              buildPhaseCargoCommand = ''
                cargo fmt --manifest-path fuzz/Cargo.toml --package safix-fuzz --check
                cargo clippy --manifest-path fuzz/Cargo.toml --locked --all-targets -- --deny warnings
                cargo clippy --locked -p safix-core --lib -- --deny warnings
              '';
              installPhaseCommand = "touch $out";
            }
          );

        # Severity drill: renaming the crate in the `libfuzzer-sys` licence
        # exception in `deny.toml` failed this on licenses, rejecting NCSA.
        # A git dependency cannot serve as the drill: vendoring it needs the
        # network, so evaluation fails before `cargo deny` runs.
        safix-fuzz-deny = craneLib.cargoDeny (
          common
          // {
            cargoDenyExtraArgs = "--manifest-path fuzz/Cargo.toml --config deny.toml";
            cargoDenyChecks = "bans licenses sources";
          }
        );

        safix-fuzz-audit = craneLib.cargoAudit {
          inherit src;
          inherit (inputs) advisory-db;
          pname = "safix-fuzz";
          cargoAuditExtraArgs = "--ignore yanked --file fuzz/Cargo.lock";
        };
      };
    };
}
