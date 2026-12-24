# `flake.safix.mirrors`: which entries a mirror selects, the mappings it expands
# into, and every refusal of an expansion, held against literals.
#
# The expansion is ordinary mappings, so what this has to pin is the selection
# (users, a group's people, glob patterns over held names), the substitution of
# `{user}` and `{name}`, the typing that gives an expanded mapping a
# hand-written one's defaults, and that an expansion colliding with a
# hand-written mapping — by id or by address — is refused naming the mirror.
{
  perSystem =
    { pkgs, lib, ... }:
    let
      mirrors = import ../safix/mirrors.nix { inherit lib; };
      types = import ../safix/types.nix { inherit lib; };
      mkStructuralCheck = import ./mk-structural-check.nix pkgs;

      typed =
        optionType: definition:
        (lib.evalModules {
          modules = [
            { options.value = lib.mkOption { type = optionType; }; }
            { value = definition; }
          ];
        }).config.value;

      record =
        target: extra: definition:
        typed (lib.types.submodule {
          options = {
            mappings = lib.mkOption {
              type = lib.types.attrsOf mirrors.targets.${target}.library.mapping;
              default = { };
            };
          }
          // extra;
        }) definition;

      str =
        default:
        lib.mkOption {
          type = lib.types.nullOr lib.types.str;
          inherit default;
        };

      users = typed (lib.types.attrsOf types.profile) {
        alice = {
          recipient = "age1fixtureaaa00000000000000000000000000000000000000000000000";
          private.api-token = { };
          private.api-key = { };
          private.grafana = { };
          private.minted.generator.script = ''printf '%s' x > "$out/minted"'';
        };
        bob = {
          recipient = "age1fixturebbb00000000000000000000000000000000000000000000000";
          private.api-token = { };
        };
      };
      groups.oncall.members = [ "bob" ];
      registry = { inherit users groups; };

      cfgOf =
        {
          mirrored,
          keepassxc ? { },
          pass ? { },
        }:
        {
          mirrors = typed (lib.types.attrsOf mirrors.mirror) mirrored;
          keepassxc = record "keepassxc" {
            group = str "safix";
            database = str null;
          } keepassxc;
          pass = record "pass" { store = str "~/.password-store"; } pass;
          bitwarden = record "bitwarden" { server = str null; } { };
          onepassword = record "onepassword" { account = str null; } { };
        }
        // lib.mapAttrs (target: _: record target { } { }) (
          import ../safix/store-targets.nix { inherit lib; }
        );

      work = {
        users = [ "alice" ];
        group = "oncall";
        names = [ "api-*" ];
        keepassxc = {
          mode = "two-way";
          kdbx.path = "{user}/{name}";
        };
        bitwarden = {
          mode = "two-way";
          bitwarden = {
            folder = "safix";
            item = "{user}-{name}";
          };
        };
      };

      expanded = mirrors.mappingsOf registry (cfgOf {
        mirrored.work = work;
      });

      summary = map (m: {
        inherit (m) id mode;
        safix = "${m.safix.user}.${m.safix.name}";
      });

      refusals = definition: mirrors.refusalsOf registry (cfgOf definition);

      hand = mode: user: name: path: {
        inherit mode;
        safix = { inherit user name; };
        kdbx.path = path;
      };
    in
    {
      checks.safix-mirrors = mkStructuralCheck {
        name = "safix-mirrors";
        actual = {
          keepassxc = summary expanded.keepassxc;
          keepassxcPaths = map (m: m.kdbx.path) expanded.keepassxc;
          # Typed through the target's own mapping type, so a field the
          # declaration left out carries the default a hand-written mapping gets.
          keepassxcFields = map (m: m.kdbx.fields) expanded.keepassxc;
          bitwarden = map (m: "${m.bitwarden.folder}/${m.bitwarden.item}") expanded.bitwarden;
          untouched = {
            pass = expanded.pass;
            onepassword = expanded.onepassword;
          };

          globs = {
            star = map (n: builtins.match (mirrors.globRegex "api-*") n != null) [
              "api-key"
              "api-"
              "xapi-key"
            ];
            question = builtins.match (mirrors.globRegex "a?c") "abc" != null;
            literalDot = builtins.match (mirrors.globRegex "a.c") "abc" != null;
          };

          soundRefusals = refusals { mirrored.work = work; };

          handWrittenId = refusals {
            mirrored.work = work;
            keepassxc.mappings."work.alice.api-key" = hand "two-way" "alice" "grafana" "alice/grafana";
          };

          handWrittenAddress = refusals {
            mirrored.work = work;
            keepassxc.mappings.mine = hand "safix-to-keepassxc" "alice" "grafana" "alice/api-key";
          };

          ontoGenerated = refusals {
            mirrored.mint = {
              users = [ "alice" ];
              names = [ "minted" ];
              pass = {
                mode = "two-way";
                pass.path = "{name}";
              };
            };
          };

          declaration = refusals {
            mirrored = {
              nobody = {
                names = [ "*" ];
                pass = {
                  mode = "two-way";
                  pass.path = "{name}";
                };
              };
              strangers = {
                users = [ "carol" ];
                group = "night";
              };
            };
          };

          refusedExpansionThrows =
            (builtins.tryEval (
              builtins.deepSeq (mirrors.mappingsOf registry (cfgOf {
                mirrored.work = work;
                keepassxc.mappings.mine = hand "safix-to-keepassxc" "alice" "grafana" "alice/api-key";
              })) "resolved"
            )).success;
        };
        expected = {
          keepassxc = [
            {
              id = "work.alice.api-key";
              mode = "two-way";
              safix = "alice.api-key";
            }
            {
              id = "work.alice.api-token";
              mode = "two-way";
              safix = "alice.api-token";
            }
            {
              id = "work.bob.api-token";
              mode = "two-way";
              safix = "bob.api-token";
            }
          ];
          keepassxcPaths = [
            "alice/api-key"
            "alice/api-token"
            "bob/api-token"
          ];
          keepassxcFields = [
            {
              notes = null;
              tags = [ ];
              url = null;
              username = null;
            }
            {
              notes = null;
              tags = [ ];
              url = null;
              username = null;
            }
            {
              notes = null;
              tags = [ ];
              url = null;
              username = null;
            }
          ];
          bitwarden = [
            "safix/alice-api-key"
            "safix/alice-api-token"
            "safix/bob-api-token"
          ];
          untouched = {
            pass = [ ];
            onepassword = [ ];
          };
          globs = {
            star = [
              true
              true
              false
            ];
            question = true;
            literalDot = false;
          };
          soundRefusals = [ ];
          handWrittenId = [
            "flake.safix.mirrors.work expands to the keepassxc mapping 'work.alice.api-key', which flake.safix.keepassxc.mappings already declares"
          ];
          handWrittenAddress = [
            "flake.safix.mirrors: an expanded mapping is refused: flake.safix.keepassxc.mappings mine and work.alice.api-key both name the entry safix/alice/api-key"
          ];
          ontoGenerated = [
            "flake.safix.mirrors: an expanded mapping is refused: flake.safix.pass.mappings.mint.alice.minted is two-way into flake.safix.users.alice.minted, which a generator also produces — two producers for one value, and the winner is whichever ran last"
          ];
          declaration = [
            "flake.safix.mirrors.nobody covers no user: declare users, a group, or both"
            "flake.safix.mirrors.strangers.users names 'carol', which flake.safix.users does not declare"
            "flake.safix.mirrors.strangers.group names 'night', which flake.safix.groups does not declare"
            "flake.safix.mirrors.strangers names no target: declare at least one of ${lib.concatStringsSep ", " (lib.attrNames mirrors.targets)}"
          ];
          refusedExpansionThrows = false;
        };
      };
    };
}
