# The life of a vault, end to end: the packaged `safix` over two git
# repositories, with every projection evaluated from the modules this flake
# publishes. `./vault-lifecycle/walk.sh` is the sequence.
#
# The integration tests hand the command projections their harness writes, so a
# projection the modules spell differently is one they cannot see; this is the
# check that reads what a consumer's evaluation reads. `safix-vault-fixtures`
# holds the harness to the same evaluation.
#
# Drill: with `flake.safix.lib.audiences` keyed by the readable names again,
# the first `safix fix` fails with `safix::no_audience_for_file`.
{ inputs, lib, ... }:
{
  perSystem =
    { pkgs, self', ... }:
    {
      # linux-only, as `age-plugin-tpm` is; `./gate-guard.nix` lists it.
      checks = lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux {
        safix-vault-lifecycle =
          pkgs.runCommand "safix-vault-lifecycle"
            {
              nativeBuildInputs = [
                self'.packages.safix
                pkgs.age
                pkgs.age-plugin-tpm
                pkgs.bubblewrap
                pkgs.expect
                pkgs.git
                pkgs.jq
                pkgs.nix
                pkgs.openssh
                pkgs.openssl
                pkgs.sops
              ];
              walk = ./vault-lifecycle;
              env = {
                _AGE_TPM_SIMULATOR = "1";
                NIX_CONFIG = "experimental-features = nix-command";
                NIX_PATH = lib.concatStringsSep ":" [
                  "nixpkgs=${inputs.nixpkgs}"
                  "home-manager=${inputs.home-manager}"
                  "safix=${inputs.self}"
                ];
                SAFIX_NIXPKGS = "nixpkgs";
              };
              meta.description = "a vault adopted, written, repaired, enrolled into, rotated, renamed, installed from and left, over the real projections";
            }
            ''
              work="$(cd "$TMPDIR" && pwd -P)"
              export HOME="$work/home"
              mkdir -p "$work/walk"
              mkdir -m 700 "$HOME"
              git config --global user.name operator
              git config --global user.email operator@example.com
              git config --global init.defaultBranch main
              install -m 755 "$walk/offline-nix.sh" "$work/offline-nix"
              patchShebangs "$work/offline-nix"
              export SAFIX_NIX="$work/offline-nix"
              cd "$work/walk"
              bash -x "$walk/walk.sh"
              touch "$out"
            '';
      };
    };
}
