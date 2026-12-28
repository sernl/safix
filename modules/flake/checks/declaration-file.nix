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
        typed-conversions = "typed-conversions";
        guide-conversions = "guide-conversions";
        typed-profile = "typed-profile";
        guide-password = "guide-password";
        guide-keypairs = "guide-keypairs";
        guide-stores = "guide-stores";
        guide-recovery-keys = "guide-recovery-keys";
        guide-asked = "guide-asked";
        guide-key-formats = "guide-key-formats";
        stores = "stores";
        delivery = "delivery";
        asked = "asked";
        asked-extends = "asked-extends/child";
        asked-delivery = "asked-delivery";
        age-plugins = "age-plugins";
        recovery-keys = "recovery-keys/child";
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
        "stores"
        "subjects"
        "rotation"
        "vaultDeclared"
        "vaultCreationRulesText"
        "contract"
        "requireReason"
        "agePlugins"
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
              projection.stores
            ] (projection.violations == [ ])
          );
        in
        !(forced.success && forced.value);

      rustOnly = name: lib.hasPrefix "declaration_file_unparsable-" name;

      notRefusedByNix = lib.filter (name: !(rustOnly name) && !(nixRefuses name)) refused;

      dump = "${config.checks.safix-integration}/libexec/safix-projection-dump";

      # ── the nix form's delivery declarations ──
      #
      # `fixtures/delivery/module.nix` declares in `flake.safix.delivery` what
      # `fixtures/delivery/safix.toml` declares in `[profiles.default]` and
      # `[scopes]`, over the same users and custody. The two contracts are
      # compared byte for byte without `project`, which only a declaration
      # file has; the Rust resolver is held to the second by the agreement
      # check above, where `delivery` is an accepted fixture.
      moduleForm =
        module:
        lib.evalModules {
          modules = [
            ../safix
            { _module.args.self = fixtures; }
            module
          ];
        };

      contractJson =
        name: contract: pkgs.writeText "safix-delivery-${name}.json" (builtins.toJSON contract);

      withoutProject = contract: builtins.removeAttrs contract [ "project" ];

      tomlContract = form: (vault (fixtures + "/${form}/safix.toml")).config.flake.safix.lib.contract;
      nixContract = form: (moduleForm (fixtures + "/${form}/module.nix")).config.flake.safix.lib.contract;

      # The fixtures declared in both forms.
      twoForms = [
        "delivery"
        "asked-delivery"
        "guide-key-formats"
      ];

      alice = {
        recipient = "age1fixturedeclaaa0000000000000000000000000000000000000000000000";
        private = {
          token = { };
          other = { };
          minted.generator.type = "password";
        };
      };

      # A repository declaring users and entries and no delivery.
      undeclared =
        (moduleForm { flake.safix.users = { inherit alice; }; }).config.flake.safix.lib.contract;
      emptyContract = {
        project = null;
        profiles = { };
        scopes = { };
        redactedScopes = [ ];
      };

      # Each refused by the nix form, named after the declaration-file
      # refusal it mirrors where one exists.
      nixFormRefusals = {
        declaration_invalid-composed-unknown.token.composed = "x\${NOPE}";
        declaration_invalid-composed-malformed.token.composed = "x\${";
        declaration_invalid-composed-cycle = {
          token.composed = "\${OTHER}";
          other.composed = "\${TOKEN}";
        };
        composed-with-encoding.token = {
          composed = "x";
          encoding = "hex";
        };
        declaration_invalid-encoding.token.encoding = "base32";
        declaration_invalid-extract-format.token.extract = {
          format = "yaml";
          pointer = "/a";
        };
        declaration_invalid-extract-pointer.token.extract = {
          format = "json";
          pointer = "a";
        };
        declaration_invalid-extract-from-unknown.token.extract = {
          format = "json";
          pointer = "/a";
          from = "missing";
        };
        declaration_invalid-extract-cycle = {
          token.extract = {
            format = "json";
            pointer = "/a";
            from = "other";
          };
          other.extract = {
            format = "json";
            pointer = "/a";
            from = "token";
          };
        };
        declaration_field_refused-conversion-type.token = {
          type = "pkcs12";
          from = "other";
        };
        declaration_field_refused-conversion-from.token.from = "other";
        declaration_field_refused-conversion-format.token.format = "pem";
        declaration_invalid-conversion-without-from.token.type = "x509_certificate";
        declaration_invalid-conversion-from-unknown.token = {
          type = "x509_certificate";
          from = "missing";
        };
        declaration_invalid-conversion-ciphertext-format.token = {
          type = "x509_certificate";
          from = "other";
          format = "binary";
        };
        declaration_invalid-conversion-der-variable.token = {
          type = "x509_certificate";
          from = "other";
          format = "der";
        };
        declaration_invalid-conversion-der-chain.token = {
          type = "x509_certificate_chain";
          from = "other";
          format = "der";
          asPath = true;
        };
        declaration_invalid-conversion-encoding.token = {
          type = "x509_certificate";
          from = "other";
          encoding = "base64";
        };
        conversion-generated-type.token.type = "password";
        ciphertext-format.token.format = "json";
        from-beside-extract.token = {
          from = "other";
          extract = {
            format = "json";
            pointer = "/a";
          };
        };
        declaration_invalid-presence-one-member.token.required.atLeastOne = [ "lonely" ];
        declaration_invalid-presence-two-modes = {
          token.required.atLeastOne = [ "group" ];
          other.required.exactlyOne = [ "group" ];
        };
        variable-shape.token.variable = "1BAD";
        variable-collision = {
          token.variable = "SAME";
          other.variable = "SAME";
        };
        entry-key-shape.Bad-Key = { };
        defaults-entry.defaults.description = "not an entry";
        stored-without-placement.unheld.description = "no user holds this";
        # `token` is held by alice, and `minted` is her password generator's.
        stored-false-beside-a-placement.token.stored = false;
        declaration_invalid-stored-with-prompt-off.code = {
          stored = false;
          prompt = false;
        };
        declaration_invalid-stored-composed.code = {
          stored = false;
          composed = "x\${TOKEN}";
        };
        declaration_invalid-prompt-optional.token = {
          prompt = true;
          required = false;
        };
        declaration_invalid-prompt-composed.code = {
          prompt = true;
          composed = "x\${TOKEN}";
        };
        prompt-table-on-a-stored-entry.token.prompt.type = "line";
        prompt-on-a-generated-entry.minted.prompt = true;
      };

      nixFormScopeRefusals = {
        declaration_invalid-scope-unknown.only.secrets = [ "missing" ];
        declaration_invalid-scope-empty.only.secrets = [ ];
      };

      refusedByNixForm =
        delivery:
        let
          contract =
            (moduleForm {
              flake.safix = {
                users = { inherit alice; };
                inherit delivery;
              };
            }).config.flake.safix.lib.contract;
          forced = builtins.tryEval (builtins.deepSeq contract true);
        in
        !forced.success;

      besideDeclarationFile =
        let
          contract =
            (moduleForm {
              flake.safix = {
                declarationFile = fixtures + "/minimal/safix.toml";
                delivery.scopes.only.secrets = [ "token" ];
              };
            }).config.flake.safix.lib.contract;
        in
        !(builtins.tryEval (builtins.deepSeq contract true)).success;

      acceptedByNixForm =
        lib.attrNames (
          lib.filterAttrs (_: entries: !(refusedByNixForm { inherit entries; })) nixFormRefusals
        )
        ++ lib.attrNames (
          lib.filterAttrs (
            _: scopes:
            !(refusedByNixForm {
              entries.token = { };
              inherit scopes;
            })
          ) nixFormScopeRefusals
        )
        ++ lib.optional (!besideDeclarationFile) "beside-declaration-file";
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

      # The nix form's delivery declarations project the contract the same
      # declarations in a `safix.toml` project; a repository declaring none
      # projects the empty contract; and each rule the declaration file's
      # delivery tables are judged by refuses the nix form too, while one
      # valid declaration over the same users is accepted.
      # Drill: `moduleContract` reading `asPath` as null turns the first
      # comparison red on `db-password`.
      checks.safix-delivery-contract-agreement =
        pkgs.runCommand "safix-delivery-contract-agreement"
          {
            nativeBuildInputs = [ pkgs.diffutils ];
            acceptedByNixForm = lib.concatStringsSep " " acceptedByNixForm;
            controlRefused =
              if
                refusedByNixForm {
                  entries = {
                    token.description = "a valid declaration";
                    other.prompt = true;
                    code.stored = false;
                  };
                }
              then
                "1"
              else
                "";
          }
          ''
            set -eu
            failed=0
            ${lib.concatMapStrings (
              form:
              let
                toml = contractJson "${form}-toml" (withoutProject (tomlContract form));
                nix = contractJson "${form}-nix" (withoutProject (nixContract form));
              in
              ''
                if ! cmp -s ${toml} ${nix}; then
                  echo "${form}: the nix form and the declaration file project different contracts:" >&2
                  diff <(tr ',' '\n' < ${toml}) <(tr ',' '\n' < ${nix}) >&2 || true
                  failed=1
                fi
              ''
            ) twoForms}
            if ! cmp -s ${contractJson "undeclared" undeclared} ${contractJson "empty" emptyContract}; then
              echo "a nix-form repository declaring no delivery projects $(cat ${contractJson "undeclared" undeclared})" >&2
              failed=1
            fi
            for name in $acceptedByNixForm; do
              echo "$name: the nix form accepts a delivery declaration it should refuse" >&2
              failed=1
            done
            if [ -n "$controlRefused" ]; then
              echo "the nix form refuses a valid delivery declaration" >&2
              failed=1
            fi
            [ "$failed" = 0 ]
            touch "$out"
          '';
    };
}
