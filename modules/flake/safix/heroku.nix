# Heroku config vars, a target built by ./store-target.nix's `make`.
#
# Heroku returns every value, and documents a condition a change can carry, so
# all four modes are declared here. The runtime holds the service to that
# condition before it writes anything:
# `crates/safix-core/src/secret_store/heroku.rs` says how. Each change makes a
# release and restarts the app.
{ lib }:
let
  storeTarget = import ./store-target.nix { inherit lib; };
  fields = import ./fields.nix { inherit lib; };

  # `heroku::STATE_SUFFIX`.
  stateSuffix = "_SAFIX_SYNC_STATE";
in
storeTarget.make {
  word = "heroku";
  key = "heroku";
  title = "Heroku config vars";
  capabilities = fields.channels.secretStore;
  omittedWhenEmpty = true;
  sideOptions = {
    app = lib.mkOption {
      type = lib.types.str;
      example = "web-production";
      description = "The Heroku app, by name or id. Every change to one of its vars restarts it.";
    };
    name = lib.mkOption {
      type = lib.types.str;
      example = "DATABASE_PASSWORD";
      description = "The config var's name, which is the environment variable the app reads.";
    };
  };
  sideDescription = "The config var in Heroku: an app, and a var's name in it.";
  addressOf = side: "${side.app}/${side.name}";
  sideProblem =
    side:
    if builtins.match "[a-z0-9][a-z0-9-]*" side.app == null then
      "names an app that is not lowercase letters, digits and hyphens"
    else if builtins.match "[A-Za-z_][A-Za-z0-9_]*" side.name == null then
      "names a var that is not letters, digits and underscores, beginning with no digit"
    else if lib.hasPrefix "__" side.name || lib.hasPrefix "HEROKU_" side.name then
      "names a var beginning with '__' or 'HEROKU_', which Heroku reserves"
    else if lib.hasSuffix stateSuffix side.name then
      "ends in '${stateSuffix}', which is where safix keeps a two-way mapping's last agreement"
    else
      null;
}
