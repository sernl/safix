# Holds the two resolvers of a `safix.toml` to one answer.
#
# A declaration file is read by the nix translator in
# `modules/flake/safix/declaration-file.nix`, whose records go through the
# reference resolver, and by the Rust resolver in
# `crates/safix-core/src/declaration_file/`, which a project with no nix runs.
# `safix-declaration-file-agreement` resolves every accepted fixture under
# `./declaration-file/fixtures` both ways and compares every attribute the
# runtime reads, after both sides pass through one canonical JSON printer, and
# the policy text byte for byte. `safix-declaration-file-refusals` holds that
# every fixture under `fixtures/refused/` is refused by both, and by the Rust
# side with the code its directory name begins with.
#
# The nix side of the refusal check judges by `builtins.tryEval`, which sees
# a `throw` and nothing else. A file that is not TOML fails `builtins.fromTOML`
# with an error no evaluation can catch, so the `declaration_file_unparsable`
# fixtures are judged on the Rust side alone.
#
# ── severity, proven by perturbation ──
# Each drill below was applied to the Rust resolver, observed red, and
# restored. They were observed with the same comparison this check makes, run
# from a local `safix-projection-dump` build against one `nix eval` of the
# same fixtures, not by building this check.
#   - `audienceNote` with one word changed: `policyText` differs on every
#     accepted fixture.
#   - `.` dropped from `escapeRegex`'s set: `policyText` differs on `storage`,
#     `formats`, `profiles`, `rotation` and `contract`.
#   - the anchor order reversed: `policyText` differs on `recipients`,
#     `custody`, `extends`, `formats`, `profiles` and `storage`.
#   - `--<profile>` omitted from the expansion: `placements`, `audiences`,
#     `governedFiles` and `policyText` differ on `profiles` and `contract`.
#   - a `providers` field accepted by the Rust parser: the
#     `declaration_field_refused-providers` fixture resolves, which the
#     refusal check reports.
# These were observed by building `safix-declaration-file-agreement`:
#   - the Rust `password.length` default set to 31: `placements` differs on
#     `typed-defaults`.
#   - the Rust resolver projecting the declared options without the defaults
#     written out: `placements` differs on `typed-defaults`, `typed-options`
#     and `typed-profile`.
#   - `require_reason = false` read as `agents` by the Rust translator:
#     `requireReason` differs on `require-reason-never`.
#   - `require_reason` dropped from the nix translator's fields: evaluation
#     refuses `require-reason-agents` with `declaration_invalid`.
{ lib, ... }:
{
  perSystem =
    { pkgs, config, ... }:
    let
      fixtures = ./declaration-file/fixtures;

      # The fixture whose file is resolved, for each accepted fixture.
      accepted = {
        minimal = "minimal";
        custody = "custody";
        recipients = "recipients";
        formats = "formats";
        storage = "storage";
        rotation = "rotation";
        profiles = "profiles";
        extends = "extends/child";
        contract = "contract";
        names = "names";
        require-reason-always = "require-reason-always";
        require-reason-agents = "require-reason-agents";
        require-reason-never = "require-reason-never";
        typed-defaults = "typed-defaults";
        typed-options = "typed-options";
        typed-profile = "typed-profile";
        guide-password = "guide-password";
        guide-keypairs = "guide-keypairs";
        stores = "stores";
      };

      refused = builtins.attrNames (builtins.readDir (fixtures + "/refused"));

      vault =
        file:
        lib.evalModules {
          modules = [
            ../safix
            { _module.args.self = fixtures; }
            { flake.safix.declarationFile = file; }
          ];
        };

      # Every attribute the runtime reads, by the name the dump writes it under.
      attributes = [
        "placements"
        "audiences"
        "governedFiles"
        "recipients"
        "delegation"
        "generatorPlan"
        "nameRegex"
        "bridge"
        "keepassxc"
        "pass"
        "bitwarden"
        "onepassword"
        "subjects"
        "rotation"
        "vaultDeclared"
        "vaultCreationRulesText"
        "contract"
        "requireReason"
      ];

      nixSide =
        name: path:
        let
          evaluated = vault (fixtures + "/${path}/safix.toml");
          projection = evaluated.config.flake.safix.lib;
        in
        pkgs.linkFarm "safix-declaration-file-${name}-nix" (
          map (attribute: {
            name = "${attribute}.json";
            path = pkgs.writeText "${name}-${attribute}.json" (builtins.toJSON projection.${attribute});
          }) attributes
          ++ [
            {
              name = "policyText";
              path = pkgs.writeText "${name}-policyText" projection.policyText;
            }
            {
              name = "onboardingHook.json";
              path = pkgs.writeText "${name}-onboardingHook.json" (
                builtins.toJSON evaluated.config.flake.safix.onboardingHook
              );
            }
            {
              name = "enrollHook.json";
              path = pkgs.writeText "${name}-enrollHook.json" (
                builtins.toJSON evaluated.config.flake.safix.enrollHook
              );
            }
          ]
        );

      # A fixture the nix side refuses: forcing what a run reads throws, or
      # the declarations break a rule `violations` reports rather than throws,
      # which is where the reference keeps its storage-root rules. The
      # generator plan is forced too, because the typed generator rules throw
      # there and nowhere else.
      nixRefuses =
        name:
        let
          projection = (vault (fixtures + "/refused/${name}/safix.toml")).config.flake.safix.lib;
          forced = builtins.tryEval (
            builtins.deepSeq [
              projection.placements
              projection.audiences
              projection.contract
              projection.policyText
              projection.generatorPlan
              projection.keepassxc
              projection.pass
              projection.bitwarden
              projection.onepassword
            ] (projection.violations == [ ])
          );
        in
        !(forced.success && forced.value);

      rustOnly = name: lib.hasPrefix "declaration_file_unparsable-" name;

      notRefusedByNix = lib.filter (name: !(rustOnly name) && !(nixRefuses name)) refused;

      dump = "${config.checks.safix-integration}/libexec/safix-projection-dump";
    in
    {
      checks.safix-declaration-file-agreement =
        pkgs.runCommand "safix-declaration-file-agreement" { nativeBuildInputs = [ pkgs.diffutils ]; }
          ''
            set -eu
            failed=0
            ${lib.concatStrings (
              lib.mapAttrsToList (name: path: ''
                mkdir -p rust/${name} nix/${name}
                ${dump} resolve ${fixtures}/${path}/safix.toml ${fixtures} rust/${name}
                for attribute in ${lib.concatStringsSep " " attributes} onboardingHook enrollHook; do
                  ${dump} canonicalize ${nixSide name path}/$attribute.json nix/${name}/$attribute.json
                  if ! cmp -s rust/${name}/$attribute.json nix/${name}/$attribute.json; then
                    echo "${name}: $attribute differs between the Rust and the nix resolver:" >&2
                    diff <(tr ',' '\n' < nix/${name}/$attribute.json) <(tr ',' '\n' < rust/${name}/$attribute.json) >&2 || true
                    failed=1
                  fi
                done
                if ! cmp -s rust/${name}/policyText ${nixSide name path}/policyText; then
                  echo "${name}: policyText differs between the Rust and the nix resolver:" >&2
                  diff ${nixSide name path}/policyText rust/${name}/policyText >&2 || true
                  failed=1
                fi
              '') accepted
            )}
            [ "$failed" = 0 ]
            touch "$out"
          '';

      checks.safix-declaration-file-refusals =
        pkgs.runCommand "safix-declaration-file-refusals"
          {
            notRefusedByNix = lib.concatStringsSep " " notRefusedByNix;
          }
          ''
            set -eu
            failed=0
            for name in $notRefusedByNix; do
              echo "$name: the nix translator accepts a file it should refuse" >&2
              failed=1
            done
            for directory in ${fixtures}/refused/*/; do
              name="$(basename "$directory")"
              expected="safix::''${name%%-*}"
              if ! got="$(${dump} refusal "$directory/safix.toml" ${fixtures})"; then
                echo "$name: the Rust resolver accepts a file it should refuse" >&2
                failed=1
              elif [ "$got" != "$expected" ]; then
                echo "$name: refused with $got, expected $expected" >&2
                failed=1
              fi
            done
            [ "$failed" = 0 ]
            touch "$out"
          '';
    };
}
