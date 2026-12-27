# Holds the refusals of ../safix/cloudflare-worker.nix: `backup` is the one mode it admits,
# every other is refused with the reason, and a store half Cloudflare would not
# accept is refused by name.
#
# Each refusal is asserted as the message it produces, against a literal, and
# the sound declaration is asserted to produce none, so a refusal that stopped
# firing and one that fired on everything both fail here. What happens at the
# service is `crates/safix/tests/cloudflare_worker.rs`'s, against a stub.
{
  perSystem =
    { pkgs, lib, ... }:
    let
      cloudflareWorker = import ../safix/cloudflare-worker.nix { inherit lib; };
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

      mapping = mode: entry: worker: name: {
        inherit mode;
        safix = {
          user = "alice";
          name = entry;
        };
        cloudflareWorker = { inherit account worker name; };
      };

      violations =
        mappings:
        cloudflareWorker.violationsOf { inherit users; } {
          mappings = typed (lib.types.attrsOf cloudflareWorker.mapping) mappings;
        };
    in
    {
      checks.safix-cloudflare-worker = mkStructuralCheck {
        name = "safix-cloudflare-worker";
        actual = {
          sound = violations {
            a = mapping "backup" "tok" "web" "DB_PASSWORD";
            b = mapping "backup" "other" "web" "OTHER";
          };
          push = violations { a = mapping "safix-to-cloudflare-worker" "tok" "web" "DB"; };
          pull = violations { a = mapping "cloudflare-worker-to-safix" "tok" "web" "DB"; };
          both = violations { a = mapping "two-way" "tok" "web" "DB"; };
          workerIsAPath = violations { a = mapping "backup" "tok" "web/x" "DB"; };
          nameHasAHyphen = violations { a = mapping "backup" "tok" "web" "my-secret"; };
          oneAddress = violations {
            a = mapping "backup" "tok" "web" "DB";
            b = mapping "backup" "other" "web" "DB";
          };
        };
        expected = {
          sound = [ ];
          push = [
            "flake.safix.cloudflareWorker.mappings.a is safix-to-cloudflare-worker, which a Cloudflare Worker cannot honour, because Cloudflare never returns a stored value, so safix cannot tell a value it should replace from one that already matches; declare backup, which stages a secret the Worker does not have and replaces none"
          ];
          pull = [
            "flake.safix.cloudflareWorker.mappings.a is cloudflare-worker-to-safix, which a Cloudflare Worker cannot honour, because Cloudflare never returns a stored value, so there is nothing to pull; declare backup, which stages a secret the Worker does not have"
          ];
          both = [
            "flake.safix.cloudflareWorker.mappings.a is two-way, which a Cloudflare Worker cannot honour, because Cloudflare never returns a stored value, so safix cannot tell which side changed; declare backup, which stages a secret the Worker does not have and replaces none"
          ];
          workerIsAPath = [
            "flake.safix.cloudflareWorker.mappings.a names '985e105f4ecef8ad9ca31a8372d0c353/web/x/DB', which names a Worker that is not lowercase letters, digits, '_' and '-', or begins with '-'"
          ];
          nameHasAHyphen = [
            "flake.safix.cloudflareWorker.mappings.a names '985e105f4ecef8ad9ca31a8372d0c353/web/my-secret', which names a secret that is not letters, digits and underscores, or begins with a digit"
          ];
          oneAddress = [
            "flake.safix.cloudflareWorker.mappings a and b both name 985e105f4ecef8ad9ca31a8372d0c353/web/DB"
          ];
        };
      };
    };
}
