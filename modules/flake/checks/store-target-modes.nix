# The store targets registered in ../safix/store-targets.nix, as evaluation
# judges them: which modes each serves, which it refuses and on which address,
# and which fields it cannot carry, held against literals.
#
# A mode a store's own command cannot serve without exposing a value has to be
# refused before anything runs. The runtime refuses it as well, and the
# integration suites hold that half; dropping a line from a target's
# `refusedModes` turns this red and leaves them green.
{
  perSystem =
    { pkgs, lib, ... }:
    let
      targets = import ../safix/store-targets.nix { inherit lib; };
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

      registry = {
        users = typed (lib.types.attrsOf types.profile) {
          alice = {
            recipient = "age1fixtureaaa00000000000000000000000000000000000000000000000";
            private.api-token = { };
          };
        };
        groups = { };
      };

      # The refusals of one mapping named `m`, its store half `side`.
      refusalsOf =
        key: mode: side:
        targets.${key}.violationsOf registry (
          typed targets.${key}.declaration.type (
            settings.${key} or { }
            // {
              mappings.m = {
                inherit mode;
                safix = {
                  user = "alice";
                  name = "api-token";
                };
                ${key} = side;
              };
            }
          )
        );

      # What a target asks for beside its mappings.
      settings = {
        ageDotenv.files.team = {
          path = "deploy/team.env.age";
          allRecipientsAfterWrite = [ "age1fixtureaaa00000000000000000000000000000000000000000000000" ];
        };
        kubernetes.context = "fixture";
        setec.server = "https://secrets.example.ts.net";
      };

      sound = {
        sopsFile = {
          file = "/srv/billing/secrets.yaml";
          key = "billing/token";
        };
        ageDotenv = {
          file = "team";
          key = "API_TOKEN";
        };
        gopass.path = "team/web";
        passage.path = "team/web";
        ejson = {
          file = "app.ejson";
          key = "api/token";
        };
        kubernetes = {
          namespace = "app";
          secret = "web";
          key = "token";
        };
        macosKeychain = {
          service = "web";
          account = "alice";
        };
        setec.name = "prod/token";
        secretService.attributes.service = "api";
        lastpass.name = "safix/api";
        protonpass = {
          vault = "Work";
          title = "api";
        };
        dashlane.title = "api";
        bws = {
          project = "e325ea69-a3ab-4dff-836f-b02e013fe530";
          key = "team/API";
        };
        passbolt.id = "11111111-1111-4111-8111-111111111111";
        keeper.uid = "-AAAAAAAAAAAAAAAAAAAA_";
      };

      modesOf =
        key:
        let
          word = targets.${key}.word;
          names = {
            push = "safix-to-${word}";
            pull = "${word}-to-safix";
            two-way = "two-way";
            backup = "backup";
          };
        in
        lib.mapAttrs (_: mode: refusalsOf key mode sound.${key} == [ ]) names;

      tagged =
        key:
        refusalsOf key "${targets.${key}.word}-to-safix" (sound.${key} // { fields.tags = [ "work" ]; });

      every = {
        push = true;
        pull = true;
        two-way = true;
        backup = true;
      };

      pullOnly = {
        push = false;
        pull = true;
        two-way = false;
        backup = false;
      };
    in
    {
      checks.safix-store-target-modes = mkStructuralCheck {
        name = "safix-store-target-modes";
        actual = {
          # Every registered target, so one added without a row here is red.
          served = lib.mapAttrs (key: _: modesOf key) targets;
          tagless = lib.filter (key: tagged key == [ ]) (lib.attrNames targets);

          refusal = refusalsOf "keeper" "two-way" sound.keeper;
          addresses = {
            lastpassFolder = refusalsOf "lastpass" "two-way" { name = "safix/"; };
            lastpassCompanion = refusalsOf "lastpass" "two-way" { name = "api.safix-sync-state"; };
            lastpassDigits = refusalsOf "lastpass" "two-way" { name = "1234"; };
            bwsProject = refusalsOf "bws" "bws-to-safix" {
              project = "infrastructure";
              key = "API";
            };
            bwsKey = refusalsOf "bws" "bws-to-safix" (sound.bws // { key = ""; });
            passboltName = refusalsOf "passbolt" "passbolt-to-safix" { id = "grafana"; };
            secretServiceEverything = refusalsOf "secretService" "backup" { attributes = { }; };
            keeperTitle = refusalsOf "keeper" "keeper-to-safix" { uid = "grafana"; };
          };
        };
        expected = {
          served = {
            secretService = every;
            sopsFile = every;
            ageDotenv = every;
            gopass = every;
            passage = every;
            ejson = pullOnly;
            kubernetes = every;
            macosKeychain = every;
            setec = every;
            lastpass = every;
            protonpass = {
              push = true;
              pull = true;
              two-way = false;
              backup = true;
            };
            dashlane = pullOnly;
            bws = pullOnly;
            passbolt = pullOnly;
            keeper = pullOnly;
          };
          tagless = [
            "gopass"
            "passage"
          ];

          refusal = [
            "flake.safix.keeper.mappings.m is two-way, which Keeper cannot honour, because Keeper Commander writes a password only in an argument vector, in a file of commands, or on the standard input its own login prompts read"
          ];
          addresses = {
            lastpassFolder = [
              "flake.safix.lastpass.mappings.m names 'safix/', which ends with '/', so it names a folder"
            ];
            lastpassCompanion = [
              "flake.safix.lastpass.mappings.m names api.safix-sync-state, and '.safix-sync-state' is the suffix safix reserves for the account a two-way mapping records its last agreement in"
            ];
            lastpassDigits = [
              "flake.safix.lastpass.mappings.m names '1234', which is all digits, so lpass reads it as an account id rather than a name"
            ];
            bwsProject = [
              "flake.safix.bws.mappings.m names 'infrastructure/API', which does not name its project by UUID"
            ];
            bwsKey = [
              "flake.safix.bws.mappings.m names 'e325ea69-a3ab-4dff-836f-b02e013fe530/', which leaves the key empty"
            ];
            passboltName = [
              "flake.safix.passbolt.mappings.m names 'grafana', which is not a UUID, the one thing the client reads a resource by"
            ];
            secretServiceEverything = [
              "flake.safix.secretService.mappings.m names '', which is no attribute at all, so it names every item"
            ];
            keeperTitle = [
              "flake.safix.keeper.mappings.m names 'grafana', which is not a record UID: 22 letters, digits, '-' and '_'"
            ];
          };
        };
      };
    };
}
