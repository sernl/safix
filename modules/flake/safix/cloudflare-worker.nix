# A Cloudflare Worker's own secrets, a target built by ./store-target.nix's
# `make`.
#
# Cloudflare never returns a stored value, and the endpoint `wrangler secret
# put` uses replaces one unconditionally, so the only write is a new version of
# the Worker that nobody has deployed, and `backup` the only mode.
# `crates/safix-core/src/secret_store/cloudflare_worker.rs` is the runtime half
# and says where that was read.
{ lib }:
let
  storeTarget = import ./store-target.nix { inherit lib; };
  fields = import ./fields.nix { inherit lib; };

  text =
    example: description:
    lib.mkOption {
      type = lib.types.str;
      inherit example description;
    };
in
storeTarget.make {
  word = "cloudflare-worker";
  key = "cloudflareWorker";
  title = "a Cloudflare Worker";
  capabilities = fields.channels.secretStore;
  omittedWhenEmpty = true;
  sideOptions = {
    account = text "023e105f4ecef8ad9ca31a8372d0c353" "The id of the Cloudflare account holding the Worker.";
    worker = text "web-production" "The Worker's name.";
    name = text "DATABASE_PASSWORD" "The secret's name, which the Worker reads it by.";
  };
  sideDescription = "The secret in a Cloudflare Worker: an account, a Worker in it, and a name.";
  addressOf = side: "${side.account}/${side.worker}/${side.name}";
  refusedModes = {
    safix-to-cloudflare-worker = "Cloudflare never returns a stored value, so safix cannot tell a value it should replace from one that already matches; declare backup, which stages a secret the Worker does not have and replaces none";
    cloudflare-worker-to-safix = "Cloudflare never returns a stored value, so there is nothing to pull; declare backup, which stages a secret the Worker does not have";
    two-way = "Cloudflare never returns a stored value, so safix cannot tell which side changed; declare backup, which stages a secret the Worker does not have and replaces none";
  };
  sideProblem =
    side:
    if builtins.match "[0-9a-f]{32}" side.account == null then
      "names an account that is not an id of 32 lowercase hexadecimal digits"
    else if builtins.match "[a-z0-9_][a-z0-9_-]*" side.worker == null then
      "names a Worker that is not lowercase letters, digits, '_' and '-', or begins with '-'"
    else if builtins.match "[A-Za-z_][A-Za-z0-9_]*" side.name == null then
      "names a secret that is not letters, digits and underscores, or begins with a digit"
    else
      null;
}
