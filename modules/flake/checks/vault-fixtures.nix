# Holds what the integration tests take a vault's projections to be.
#
# The tests stand in for nix, so `crates/safix/tests/harness` derives a vault's
# placements, audiences and creation rules itself. `../../../crates/safix/tests/support/vault-projection.json`
# is what the modules evaluate to over the fleet below, and is held from both
# sides: this check compares it with the modules, and `the_harness_projects_a_vault_as_the_modules_do`
# in crates/safix/tests/vault_opaque_names.rs compares it with the harness,
# whose own fixture declares the same fleet. A projection that moves on one
# side alone fails one of the two.
#
# After an intended change of the projection, copy the `actual` side of the
# diff into the file.
{ lib, ... }:
let
  aliceKey = "age1fixturealice";
  bobKey = "age1fixturebob";

  projection = (import ../../../lib { inherit lib; }).mkVault {
    root = /dev/null;
    modules = [
      {
        flake.safix = {
          vault = {
            root = /dev;
            namingKey = "fc84b416cd03fedc2c02116b068d75c543d327361f19e3d18d9e8aa3de0f4ad2";
          };
          catalogue = {
            api-token = { };
            fleet-token.shared = true;
          };
          users.alice = {
            recipient = aliceKey;
            carries = {
              api-token = { };
              fleet-token = { };
            };
            private = {
              mail-password = { };
              aliased-secret.sopsKey = "custom-key";
              deploy-key.format = "age";
              host-secret.generator = {
                script = "true";
                files.host-key.secret = false;
              };
              host-key = { };
            };
          };
          users.bob = {
            recipient = bobKey;
            carries.fleet-token = { };
            private.wifi-psk = { };
            sharedWith.alice.wifi-psk = { };
          };
        };
      }
    ];
  };

  # The fields a vault decides. The rest of a placement is the declaration's.
  namedBy = lib.getAttrs [
    "file"
    "key"
    "public"
    "definitionRecord"
    "stampRecord"
    "audienceRecord"
    "logicalFile"
    "logicalKey"
    "logicalPublic"
    "logicalRecord"
    "logicalStamp"
    "logicalAudience"
  ];
in
{
  perSystem =
    { pkgs, ... }:
    {
      checks.safix-vault-fixtures = import ./mk-structural-check.nix pkgs {
        name = "vault-fixtures";
        actual = {
          inherit (projection) audiences governedFiles vaultCreationRulesText;
          placements = lib.mapAttrs (_: lib.mapAttrs (_: namedBy)) projection.placements;
        };
        expected = lib.importJSON ../../../crates/safix/tests/support/vault-projection.json;
      };
    };
}
