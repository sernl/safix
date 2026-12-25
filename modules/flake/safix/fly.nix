# Fly.io app secrets, a target built by ./store-target.nix's `make`.
#
# Fly never returns a stored value, so this target reads names and no values,
# and `backup` is the only mode it can serve: the one write is a create the
# service refuses where the name exists.
# `crates/safix-core/src/secret_store/fly.rs` is the runtime half and says where
# that was read.
{ lib }:
let
  storeTarget = import ./store-target.nix { inherit lib; };
  fields = import ./fields.nix { inherit lib; };
in
storeTarget.make {
  word = "fly";
  key = "fly";
  title = "Fly.io app secrets";
  capabilities = fields.channels.secretStore;
  sideOptions = {
    app = lib.mkOption {
      type = lib.types.str;
      example = "web-production";
      description = "The Fly app the secret belongs to.";
    };
    name = lib.mkOption {
      type = lib.types.str;
      example = "DATABASE_PASSWORD";
      description = "The secret's name, which is the environment variable the app reads.";
    };
  };
  sideDescription = "The secret in Fly.io: an app, and a secret's name in it.";
  addressOf = side: "${side.app}/${side.name}";
  refusedModes = {
    safix-to-fly = "Fly never returns a stored value, so safix cannot tell a value it should replace from one that already matches; declare backup, which creates a name the app does not have and replaces none";
    fly-to-safix = "Fly never returns a stored value, so there is nothing to pull; declare backup, which creates a name the app does not have";
    two-way = "Fly never returns a stored value, so safix cannot tell which side changed; declare backup, which creates a name the app does not have and replaces none";
  };
  sideProblem =
    side:
    if builtins.match "[a-z0-9][a-z0-9-]*" side.app == null then
      "names an app that is not lowercase letters, digits and hyphens"
    else if builtins.match "[A-Za-z0-9_]+" side.name == null then
      "names a secret that is not letters, digits and underscores, the only ones Fly admits"
    else
      null;
}
