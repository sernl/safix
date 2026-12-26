# Holds the refusals of ../safix/fly.nix: `backup` is the one mode it admits,
# every other is refused with the reason, and a store half Fly would not accept
# is refused by name.
#
# Each refusal is asserted as the message it produces, against a literal, and
# the sound declaration is asserted to produce none, so a refusal that stopped
# firing and one that fired on everything both fail here. What happens at the
# service is `crates/safix/tests/fly.rs`'s, against a stub.
{
  perSystem =
    { pkgs, lib, ... }:
    let
      fly = import ../safix/fly.nix { inherit lib; };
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
        fly = { inherit app name; };
      };

      violations =
        mappings:
        fly.violationsOf { inherit users; } { mappings = typed (lib.types.attrsOf fly.mapping) mappings; };
    in
    {
      checks.safix-fly = mkStructuralCheck {
        name = "safix-fly";
        actual = {
          sound = violations {
            a = mapping "backup" "tok" "web-1" "DB_PASSWORD";
            b = mapping "backup" "other" "worker" "DB_PASSWORD";
          };
          push = violations { a = mapping "safix-to-fly" "tok" "web" "DB"; };
          pull = violations { a = mapping "fly-to-safix" "tok" "web" "DB"; };
          both = violations { a = mapping "two-way" "tok" "web" "DB"; };
          appIsAPath = violations { a = mapping "backup" "tok" "web/x" "DB"; };
          nameHasAHyphen = violations { a = mapping "backup" "tok" "web" "db-password"; };
          oneAddress = violations {
            a = mapping "backup" "tok" "web" "DB";
            b = mapping "backup" "other" "web" "DB";
          };
        };
        expected = {
          sound = [ ];
          push = [
            "flake.safix.fly.mappings.a is safix-to-fly, which Fly.io app secrets cannot honour, because Fly never returns a stored value, so safix cannot tell a value it should replace from one that already matches; declare backup, which creates a name the app does not have and replaces none"
          ];
          pull = [
            "flake.safix.fly.mappings.a is fly-to-safix, which Fly.io app secrets cannot honour, because Fly never returns a stored value, so there is nothing to pull; declare backup, which creates a name the app does not have"
          ];
          both = [
            "flake.safix.fly.mappings.a is two-way, which Fly.io app secrets cannot honour, because Fly never returns a stored value, so safix cannot tell which side changed; declare backup, which creates a name the app does not have and replaces none"
          ];
          appIsAPath = [
            "flake.safix.fly.mappings.a names 'web/x/DB', which names an app that is not lowercase letters, digits and hyphens"
          ];
          nameHasAHyphen = [
            "flake.safix.fly.mappings.a names 'web/db-password', which names a secret that is not letters, digits and underscores, the only ones Fly admits"
          ];
          oneAddress = [ "flake.safix.fly.mappings a and b both name web/DB" ];
        };
      };
    };
}
