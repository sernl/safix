# Holds the refusals of ../safix/vercel.nix: `backup` is the one mode it admits,
# every other is refused with the reason, and a store half Vercel would not
# accept is refused by name.
#
# Each refusal is asserted as the message it produces, against a literal, and
# the sound declaration is asserted to produce none, so a refusal that stopped
# firing and one that fired on everything both fail here. What happens at the
# service is `crates/safix/tests/vercel.rs`'s, against a stub.
{
  perSystem =
    { pkgs, lib, ... }:
    let
      vercel = import ../safix/vercel.nix { inherit lib; };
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

      mapping = mode: entry: side: {
        inherit mode;
        safix = {
          user = "alice";
          name = entry;
        };
        vercel = {
          project = "web";
          name = "DB";
          targets = [ "production" ];
        }
        // side;
      };

      violations =
        mappings:
        vercel.violationsOf { inherit users; } {
          mappings = typed (lib.types.attrsOf vercel.mapping) mappings;
        };
    in
    {
      checks.safix-vercel = mkStructuralCheck {
        name = "safix-vercel";
        actual = {
          # One key for every branch, for one branch and for production.
          sound = violations {
            a = mapping "backup" "tok" { };
            b = mapping "backup" "other" { targets = [ "preview" ]; };
            c = mapping "backup" "other" {
              targets = [ "preview" ];
              branch = "feature-1";
            };
          };
          push = violations { a = mapping "safix-to-vercel" "tok" { }; };
          pull = violations { a = mapping "vercel-to-safix" "tok" { }; };
          both = violations { a = mapping "two-way" "tok" { }; };
          teamIsASlug = violations { a = mapping "backup" "tok" { team = "acme"; }; };
          projectIsAPath = violations { a = mapping "backup" "tok" { project = "web/x"; }; };
          noTarget = violations { a = mapping "backup" "tok" { targets = [ ]; }; };
          branchInProduction = violations { a = mapping "backup" "tok" { branch = "main"; }; };
          oneAddress = violations {
            a = mapping "backup" "tok" {
              targets = [
                "preview"
                "production"
              ];
            };
            b = mapping "backup" "other" {
              targets = [
                "production"
                "preview"
              ];
            };
          };
          overlap = violations {
            a = mapping "backup" "tok" { };
            b = mapping "backup" "other" {
              targets = [
                "production"
                "preview"
              ];
            };
          };
        };
        expected = {
          sound = [ ];
          push = [
            "flake.safix.vercel.mappings.a is safix-to-vercel, which Vercel environment variables cannot honour, because Vercel never returns a sensitive value, so safix cannot tell a value it should replace from one that already matches; declare backup, which creates a variable the project does not have and replaces none"
          ];
          pull = [
            "flake.safix.vercel.mappings.a is vercel-to-safix, which Vercel environment variables cannot honour, because Vercel never returns a sensitive value, so there is nothing to pull; declare backup, which creates a variable the project does not have"
          ];
          both = [
            "flake.safix.vercel.mappings.a is two-way, which Vercel environment variables cannot honour, because Vercel never returns a sensitive value, so safix cannot tell which side changed; declare backup, which creates a variable the project does not have and replaces none"
          ];
          teamIsASlug = [
            "flake.safix.vercel.mappings.a names 'acme/web/DB@production', which names a team that is not an id, 'team_' and letters and digits"
          ];
          projectIsAPath = [
            "flake.safix.vercel.mappings.a names 'web/x/DB@production', which names a project that is not letters, digits and '._-', beginning with none of '.' and '-'"
          ];
          noTarget = [
            "flake.safix.vercel.mappings.a names 'web/DB@', which names no environment"
          ];
          branchInProduction = [
            "flake.safix.vercel.mappings.a names 'web/DB@production:main', which names a branch, which Vercel takes only where preview is the one environment"
          ];
          oneAddress = [
            "flake.safix.vercel.mappings a and b both name web/DB@production,preview"
          ];
          overlap = [
            "flake.safix.vercel.mappings.a is backup for 'web/DB@production', which covers an environment that b covers too, for one variable"
          ];
        };
      };
    };
}
