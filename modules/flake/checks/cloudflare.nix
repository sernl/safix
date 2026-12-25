# Holds the refusals of ../safix/cloudflare.nix: `backup` is the one mode it admits,
# every other is refused with the reason, and a store half Cloudflare would not
# accept is refused by name.
#
# Each refusal is asserted as the message it produces, against a literal, and
# the sound declaration is asserted to produce none, so a refusal that stopped
# firing and one that fired on everything both fail here. What happens at the
# service is `crates/safix/tests/cloudflare.rs`'s, against a stub.
{
  perSystem =
    { pkgs, lib, ... }:
    let
      cloudflare = import ../safix/cloudflare.nix { inherit lib; };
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

      account = "985e105f4ecef8ad9ca31a8372d0c353";
      store = "023e105f4ecef8ad9ca31a8372d0c353";

      mapping = mode: entry: store: name: {
        inherit mode;
        safix = {
          user = "alice";
          name = entry;
        };
        cloudflare = { inherit account store name; };
      };

      violations =
        mappings:
        cloudflare.violationsOf { inherit users; } {
          mappings = typed (lib.types.attrsOf cloudflare.mapping) mappings;
        };
    in
    {
      checks.safix-cloudflare = mkStructuralCheck {
        name = "safix-cloudflare";
        actual = {
          sound = violations {
            a = mapping "backup" "tok" store "DB_PASSWORD";
            b = mapping "backup" "other" store "db-password";
          };
          push = violations { a = mapping "safix-to-cloudflare" "tok" store "DB"; };
          pull = violations { a = mapping "cloudflare-to-safix" "tok" store "DB"; };
          both = violations { a = mapping "two-way" "tok" store "DB"; };
          storeIsAName = violations { a = mapping "backup" "tok" "default" "DB"; };
          nameHasASpace = violations { a = mapping "backup" "tok" store "my secret"; };
          oneAddress = violations {
            a = mapping "backup" "tok" store "DB";
            b = mapping "backup" "other" store "DB";
          };
          scopes = (typed cloudflare.mapping (mapping "backup" "tok" store "DB")).cloudflare.scopes;
        };
        expected = {
          sound = [ ];
          push = [
            "flake.safix.cloudflare.mappings.a is safix-to-cloudflare, which Cloudflare Secrets Store cannot honour, because Cloudflare never returns a stored value, so safix cannot tell a value it should replace from one that already matches; declare backup, which creates a name the store does not have and replaces none"
          ];
          pull = [
            "flake.safix.cloudflare.mappings.a is cloudflare-to-safix, which Cloudflare Secrets Store cannot honour, because Cloudflare never returns a stored value, so there is nothing to pull; declare backup, which creates a name the store does not have"
          ];
          both = [
            "flake.safix.cloudflare.mappings.a is two-way, which Cloudflare Secrets Store cannot honour, because Cloudflare never returns a stored value, so safix cannot tell which side changed; declare backup, which creates a name the store does not have and replaces none"
          ];
          storeIsAName = [
            "flake.safix.cloudflare.mappings.a names '985e105f4ecef8ad9ca31a8372d0c353/default/DB', which names a store that is not an id of 32 lowercase hexadecimal digits"
          ];
          nameHasASpace = [
            "flake.safix.cloudflare.mappings.a names '985e105f4ecef8ad9ca31a8372d0c353/023e105f4ecef8ad9ca31a8372d0c353/my secret', which names a secret that is not letters, digits, hyphens and underscores"
          ];
          oneAddress = [
            "flake.safix.cloudflare.mappings a and b both name 985e105f4ecef8ad9ca31a8372d0c353/023e105f4ecef8ad9ca31a8372d0c353/DB"
          ];
          scopes = [ "workers" ];
        };
      };
    };
}
