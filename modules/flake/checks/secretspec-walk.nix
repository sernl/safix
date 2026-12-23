# `safix-secretspec-walk`: the secretspec guide's second route, followed with
# the real secretspec CLI by a user of a NixOS machine.
#
# The conformance runner holds the wire cases any endpoint must meet, and
# `safix-secretspec-provider-vm` holds discovery through the system claim.
# Neither holds what the guide tells a person they get back, which is what this
# walks: the claim registered by hand, values with a trailing newline and with
# shell syntax crossing byte for byte through `secretspec run`, `secretspec
# check` decrypting and recording every key, the reason secretspec passes
# versus `SAFIX_REASON`, both refusals a coding-agent session can meet, not
# found versus permission denied versus a whole batch failing, a second
# profile, a binary value, refused writes leaving the repository byte-identical,
# an identity given only as `SOPS_AGE_KEY`, the provider-roots list, and no
# value in either log.
#
# It is a machine rather than a build because secretspec launches an endpoint
# only when every directory above it is owned by root or the caller, and in the
# build sandbox `/` belongs to the overflow uid, so no endpoint is ever started
# there. The script runs through `writeShellApplication`, so shellcheck holds it
# at build time as well.
#
# The endpoint meets whichever secretspec a user has, so the machine walks the
# route twice, with the release the pinned nixpkgs packages and with 0.22.0,
# both from `secretspec-releases.nix`; each walk starts from an empty home.
#
# Drills, observed on the same script run outside the machine against the
# same secretspec release: dropping `CLAUDECODE` from the registered claim's
# environment list fails at "an agent session read with SAFIX_REASON alone
# succeeded"; removing the `safix provider allow` fails at "secretspec run
# failed".
{ inputs, ... }:
{
  perSystem =
    {
      lib,
      pkgs,
      self',
      ...
    }:
    let
      releases = import ./secretspec-releases.nix { inherit pkgs inputs; };
      walkWith =
        secretspec:
        pkgs.writeShellApplication {
          name = "safix-secretspec-walk-${secretspec.version}";
          runtimeInputs = [
            pkgs.age
            pkgs.bash
            pkgs.coreutils
            pkgs.findutils
            pkgs.git
            pkgs.gnugrep
            pkgs.jq
            secretspec
            pkgs.sops
            self'.packages.safix
          ];
          text = builtins.readFile ./secretspec-walk.sh;
        };
      walks = map (release: walkWith release.cli) [
        releases."0.21.1"
        releases."0.22.0"
      ];
    in
    {
      checks = lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux {
        safix-secretspec-walk = pkgs.testers.runNixOSTest {
          name = "safix-secretspec-walk";
          nodes.machine = {
            users.users.alice.isNormalUser = true;
            environment.systemPackages = walks;
          };
          testScript = ''
            machine.wait_for_unit("multi-user.target")
          ''
          + lib.concatMapStrings (walk: ''
            print(machine.succeed("su - alice -c ${lib.getExe walk} 2>&1"))
          '') walks;
        };
      };
    };
}
