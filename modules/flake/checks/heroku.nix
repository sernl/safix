# Holds the refusals of ../safix/heroku.nix: a store half Heroku would not
# accept, or keeps for itself, is refused by name, and so is the name a two-way
# mapping's record is kept under.
#
# Each refusal is asserted as the message it produces, against a literal, and
# the sound declaration is asserted to produce none, so a refusal that stopped
# firing and one that fired on everything both fail here. What happens at the
# service is `crates/safix/tests/heroku.rs`'s, against a stub.
{
  perSystem =
    { pkgs, lib, ... }:
    let
      heroku = import ../safix/heroku.nix { inherit lib; };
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
          private.tok = { };
          private.other = { };
        };
      };

      mapping = mode: entry: app: name: {
        inherit mode;
        safix = {
          user = "alice";
          name = entry;
        };
        heroku = { inherit app name; };
      };

      violations =
        mappings:
        heroku.violationsOf { inherit users; } {
          mappings = typed (lib.types.attrsOf heroku.mapping) mappings;
        };
    in
    {
      checks.safix-heroku = mkStructuralCheck {
        name = "safix-heroku";
        actual = {
          sound = violations {
            a = mapping "two-way" "tok" "web-1" "DB_PASSWORD";
            b = mapping "safix-to-heroku" "other" "worker" "_db1";
          };
          app = violations { a = mapping "backup" "tok" "web/x" "DB"; };
          name = violations { a = mapping "backup" "tok" "web" "1DB"; };
          reserved = violations { a = mapping "backup" "tok" "web" "HEROKU_APP_ID"; };
          record = violations { a = mapping "backup" "tok" "web" "DB_SAFIX_SYNC_STATE"; };
          oneAddress = violations {
            a = mapping "backup" "tok" "web" "DB";
            b = mapping "backup" "other" "web" "DB";
          };
        };
        expected = {
          sound = [ ];
          app = [
            "flake.safix.heroku.mappings.a names 'web/x/DB', which names an app that is not lowercase letters, digits and hyphens"
          ];
          name = [
            "flake.safix.heroku.mappings.a names 'web/1DB', which names a var that is not letters, digits and underscores, beginning with no digit"
          ];
          reserved = [
            "flake.safix.heroku.mappings.a names 'web/HEROKU_APP_ID', which names a var beginning with '__' or 'HEROKU_', which Heroku reserves"
          ];
          record = [
            "flake.safix.heroku.mappings.a names 'web/DB_SAFIX_SYNC_STATE', which ends in '_SAFIX_SYNC_STATE', which is where safix keeps a two-way mapping's last agreement"
          ];
          oneAddress = [ "flake.safix.heroku.mappings a and b both name web/DB" ];
        };
      };
    };
}
