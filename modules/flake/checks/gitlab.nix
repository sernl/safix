# Holds the refusals of ../safix/gitlab.nix: no mode replaces a value, a store
# half GitLab could not have is refused by name, and the instance is reached
# over https alone.
#
# Each refusal is asserted as the message it produces, against a literal, and
# the sound declaration is asserted to produce none, so a refusal that stopped
# firing and one that fired on everything both fail here. What happens at the
# service is `crates/safix/tests/gitlab.rs`'s, against a stub.
{
  perSystem =
    { pkgs, lib, ... }:
    let
      gitlab = import ../safix/gitlab.nix { inherit lib; };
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

      over =
        settings: mappings:
        gitlab.violationsOf { inherit users; } (
          typed gitlab.declaration.type (settings // { inherit mappings; })
        );
      violations = over { };

      mapping = mode: entry: side: {
        inherit mode;
        safix = {
          user = "alice";
          name = entry;
        };
        gitlab = {
          key = "DB";
        }
        // side;
      };
      shop.project = "acme/shop";
    in
    {
      checks.safix-gitlab = mkStructuralCheck {
        name = "safix-gitlab";
        actual = {
          sound = violations {
            a = mapping "backup" "tok" (
              shop
              // {
                environment = "review/$" + "{x}*";
                hidden = true;
              }
            );
            b = mapping "gitlab-to-safix" "other" shop;
            c = mapping "backup" "other" { project = "42"; };
            d = mapping "backup" "other" { group = "acme"; };
          };
          push = violations { a = mapping "safix-to-gitlab" "tok" shop; };
          both = violations { a = mapping "two-way" "tok" shop; };
          hiddenPull = violations {
            a = mapping "gitlab-to-safix" "tok" (shop // { hidden = true; });
          };
          noHolder = violations { a = mapping "backup" "tok" { }; };
          twoHolders = violations { a = mapping "backup" "tok" (shop // { group = "acme"; }); };
          bareProject = violations { a = mapping "backup" "tok" { project = "shop"; }; };
          dots = violations { a = mapping "backup" "tok" { group = "acme/.."; }; };
          key = violations { a = mapping "backup" "tok" (shop // { key = "db-password"; }); };
          scope = violations { a = mapping "backup" "tok" (shop // { environment = "a,b"; }); };
          oneAddress = violations {
            a = mapping "backup" "tok" shop;
            b = mapping "backup" "other" shop;
          };
          clear = over { address = "http://gitlab.example.com"; } { a = mapping "backup" "tok" shop; };
          slash = over { address = "https://gitlab.example.com/"; } { a = mapping "backup" "tok" shop; };
          unmapped = over { address = "https://gitlab.example.com/"; } { };
          defaults = removeAttrs (typed gitlab.mapping (mapping "backup" "tok" shop)).gitlab [ "fields" ];
        };
        expected = {
          sound = [ ];
          push = [
            "flake.safix.gitlab.mappings.a is safix-to-gitlab, which GitLab CI/CD variables cannot honour, because GitLab replaces a variable's value without a condition and keeps no earlier one, so a change another writer made just before would be lost for good; declare backup, which creates a variable that is not there and replaces none, or gitlab-to-safix"
          ];
          both = [
            "flake.safix.gitlab.mappings.a is two-way, which GitLab CI/CD variables cannot honour, because a run that found safix's side changed would replace GitLab's value, which GitLab does without a condition and without keeping the earlier one; declare backup, which creates a variable that is not there and replaces none, or gitlab-to-safix"
          ];
          hiddenPull = [
            "flake.safix.gitlab.mappings.a is gitlab-to-safix for 'projects/acme/shop#DB@*', which asks for a hidden variable, and GitLab never returns the value of one"
          ];
          noHolder = [
            "flake.safix.gitlab.mappings.a names '#DB@*', which names both a project and a group, or neither"
          ];
          twoHolders = [
            "flake.safix.gitlab.mappings.a names '#DB@*', which names both a project and a group, or neither"
          ];
          bareProject = [
            "flake.safix.gitlab.mappings.a names 'projects/shop#DB@*', which names a project or a group that is neither an id nor a full path"
          ];
          dots = [
            "flake.safix.gitlab.mappings.a names 'groups/acme/..#DB@*', which names a project or a group that is neither an id nor a full path"
          ];
          key = [
            "flake.safix.gitlab.mappings.a names 'projects/acme/shop#db-password@*', which names a key that is not 1 to 255 letters, digits and underscores"
          ];
          scope = [
            "flake.safix.gitlab.mappings.a names 'projects/acme/shop#DB@a,b', which names an environment scope GitLab does not accept"
          ];
          oneAddress = [ "flake.safix.gitlab.mappings a and b both name projects/acme/shop#DB@*" ];
          clear = [
            "flake.safix.gitlab.address is 'http://gitlab.example.com', which is not https:// and a host, with no '/' at its end"
          ];
          slash = [
            "flake.safix.gitlab.address is 'https://gitlab.example.com/', which is not https:// and a host, with no '/' at its end"
          ];
          unmapped = [ ];
          defaults = {
            project = "acme/shop";
            group = null;
            key = "DB";
            environment = "*";
            protected = false;
            masked = false;
            hidden = false;
          };
        };
      };
    };
}
