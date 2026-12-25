# Cloudflare Secrets Store, a target built by ./store-target.nix's `make`.
#
# The account-level store other Cloudflare services bind to, not a Worker's own
# secrets. Cloudflare never returns a stored value, so this target reads names
# and no values, and `backup` is the only mode it can serve: the one write is a
# create the service refuses where the name exists.
# `crates/safix-core/src/secret_store/cloudflare.rs` is the runtime half and
# says where that was read.
{ lib }:
let
  storeTarget = import ./store-target.nix { inherit lib; };
  fields = import ./fields.nix { inherit lib; };

  id =
    description:
    lib.mkOption {
      type = lib.types.str;
      example = "023e105f4ecef8ad9ca31a8372d0c353";
      inherit description;
    };
  isId = value: builtins.match "[0-9a-f]{32}" value != null;
in
storeTarget.make {
  word = "cloudflare";
  key = "cloudflare";
  title = "Cloudflare Secrets Store";
  capabilities = fields.channels.secretStore;
  sideOptions = {
    account = id "The id of the Cloudflare account holding the store.";
    store = id "The store's id, as `wrangler secrets-store store list --remote` prints it.";
    name = lib.mkOption {
      type = lib.types.str;
      example = "DATABASE_PASSWORD";
      description = "The secret's name in the store, which a binding names it by.";
    };
    scopes = lib.mkOption {
      type = lib.types.listOf (
        lib.types.enum [
          "workers"
          "ai_gateway"
          "dex"
          "access"
          "containers"
          "websearch"
          "agents"
        ]
      );
      default = [ "workers" ];
      description = ''
        The Cloudflare services that may use the secret, set when safix creates
        it and never changed or compared afterwards. An empty list lets none.
      '';
    };
  };
  sideDescription = "The secret in Cloudflare Secrets Store: an account, a store in it, and a name.";
  addressOf = side: "${side.account}/${side.store}/${side.name}";
  refusedModes = {
    safix-to-cloudflare = "Cloudflare never returns a stored value, so safix cannot tell a value it should replace from one that already matches; declare backup, which creates a name the store does not have and replaces none";
    cloudflare-to-safix = "Cloudflare never returns a stored value, so there is nothing to pull; declare backup, which creates a name the store does not have";
    two-way = "Cloudflare never returns a stored value, so safix cannot tell which side changed; declare backup, which creates a name the store does not have and replaces none";
  };
  sideProblem =
    side:
    if !(isId side.account) then
      "names an account that is not an id of 32 lowercase hexadecimal digits"
    else if !(isId side.store) then
      "names a store that is not an id of 32 lowercase hexadecimal digits"
    else if builtins.match "[A-Za-z0-9_-]+" side.name == null then
      "names a secret that is not letters, digits, hyphens and underscores"
    else
      null;
}
