# The evaluation refusals of ../safix/cloud-secret-stores.nix, against fleets
# built to break each one: a container left to the client's own configuration,
# a name the service does not admit, two names the service reads as one, the
# companion's suffix, a mode no target has and a field no store carries.
#
# Each refusal is asserted as the message it produces and a well-formed
# declaration as none, so a rule that stopped firing and a rule that fired for
# another reason both fail. Nothing here reaches a service: none of the three
# runs offline, and the runtime half is tested against stand-ins under
# ../../../crates/safix/tests/support/.
{
  perSystem =
    { pkgs, lib, ... }:
    let
      targets = import ../safix/cloud-secret-stores.nix { inherit lib; };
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

      users = typed (lib.types.attrsOf types.profile) {
        alice = {
          recipient = "age1fixtureaaa00000000000000000000000000000000000000000000000";
          private.one = { };
          private.two = { };
        };
      };

      violations =
        key: record:
        targets.${key}.violationsOf { inherit users; } (typed targets.${key}.declaration.type record);

      mapping = key: name: side: {
        mode = "safix-to-${targets.${key}.word}";
        safix = {
          user = "alice";
          inherit name;
        };
        ${key} = side;
      };

      google =
        settings: name:
        violations "googleSecretManager" (
          settings // { mappings.a = mapping "googleSecretManager" "one" { inherit name; }; }
        );
      azure =
        names:
        violations "azureKeyVault" {
          vault = "example";
          mappings = lib.mapAttrs (secret: name: mapping "azureKeyVault" secret { inherit name; }) names;
        };
      scaleway =
        settings: side:
        violations "scalewaySecretManager" (
          settings // { mappings.a = mapping "scalewaySecretManager" "one" side; }
        );
      placed = {
        project = "p";
        region = "fr-par";
      };
    in
    {
      checks.safix-cloud-secret-stores = mkStructuralCheck {
        name = "safix-cloud-secret-stores";
        actual = {
          wellFormed =
            google { project = "p"; } "app-db"
            ++ azure { one = "app-db"; }
            ++ scaleway placed { name = "db"; }
            ++ scaleway placed {
              name = "db";
              path = "/app/prod";
            };
          noMappings = lib.concatMap (key: violations key { }) (lib.attrNames targets);

          googleWithoutProject = google { } "app-db";
          azureWithoutVault = violations "azureKeyVault" {
            mappings.a = mapping "azureKeyVault" "one" { name = "app-db"; };
          };
          scalewayWithoutPlace = scaleway { } { name = "db"; };

          googleNames = map (name: google { project = "p"; } name == [ ]) [
            "app_db-1"
            "app/db"
            "app.db"
            "-app"
            "projects/p/secrets/app"
          ];
          azureNames = map (name: azure { one = name; } == [ ]) [
            "app-db-1"
            "app_db"
            "app.db"
            "app/db"
            "@app"
          ];
          scalewaySides = map (side: scaleway placed side == [ ]) [
            { name = "app_db.1"; }
            { name = "app/db"; }
            {
              name = "db";
              path = "app";
            }
            {
              name = "db";
              path = "/app/";
            }
          ];

          azureCase = azure {
            one = "App-Db";
            two = "app-db";
          };
          companion = azure { one = "app-Safix-Sync-State"; };
          field = scaleway placed {
            name = "db";
            fields.username = "alice";
          };
          unknownMode =
            (builtins.tryEval (
              builtins.deepSeq (violations "googleSecretManager" {
                project = "p";
                mappings.a = mapping "googleSecretManager" "one" { name = "db"; } // {
                  mode = "safix-to-gcloud";
                };
              }) true
            )).success;
        };
        expected = {
          wellFormed = [ ];
          noMappings = [ ];

          googleWithoutProject = [
            "flake.safix.googleSecretManager.project is null while mappings are declared, and the same name is another secret in every project"
          ];
          azureWithoutVault = [
            "flake.safix.azureKeyVault.vault is null while mappings are declared, and the same name is another secret in every vault"
          ];
          scalewayWithoutPlace = [
            "flake.safix.scalewaySecretManager.project is null while mappings are declared, and the same path and name are another secret in every project"
            "flake.safix.scalewaySecretManager.region is null while mappings are declared, and the same path and name are another secret in every region"
          ];

          googleNames = [
            true
            false
            false
            false
            false
          ];
          azureNames = [
            true
            false
            false
            false
            false
          ];
          scalewaySides = [
            true
            false
            false
            false
          ];

          azureCase = [ "flake.safix.azureKeyVault.mappings one and two both name app-db" ];
          companion = [
            "flake.safix.azureKeyVault.mappings.one names app-safix-sync-state, and a name ending in '-safix-sync-state' is where safix keeps a two-way mapping's last agreement"
          ];
          field = [
            "flake.safix.scalewaySecretManager.mappings.a declares the field 'username', and scaleway-secret-manager cannot carry it: accepting the declaration would mean writing less than it says"
          ];
          unknownMode = false;
        };
      };
    };
}
