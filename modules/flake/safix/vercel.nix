# Vercel sensitive environment variables, a target built by
# ./store-target.nix's `make`.
#
# Vercel never returns a sensitive value, so this target reads names and no
# values, and `backup` is the only mode it can serve: the one write is a create
# the service refuses where the variable exists.
# `crates/safix-core/src/secret_store/vercel.rs` is the runtime half and says
# where that was read.
#
# A variable is a key, the environments it applies to and a Git branch
# together. Two mappings can therefore have different addresses and still name
# one variable, which `mappingProblem` refuses.
{ lib }:
let
  storeTarget = import ./store-target.nix { inherit lib; };
  fields = import ./fields.nix { inherit lib; };

  environments = [
    "production"
    "preview"
    "development"
  ];

  addressOf =
    side:
    lib.optionalString (side.team != null) "${side.team}/"
    + "${side.project}/${side.name}@"
    + lib.concatStringsSep "," (lib.filter (one: lib.elem one side.targets) environments)
    + lib.optionalString (side.branch != null) ":${side.branch}";

  overlapping =
    one: other:
    one.team == other.team
    && one.project == other.project
    && one.name == other.name
    && one.branch == other.branch
    && lib.intersectLists one.targets other.targets != [ ];
in
storeTarget.make {
  word = "vercel";
  key = "vercel";
  title = "Vercel environment variables";
  capabilities = fields.channels.secretStore;
  omittedWhenEmpty = true;
  sideOptions = {
    team = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      example = "team_1a2b3c4d5e6f7g8h9i0j1k2l";
      description = "The id of the team that owns the project, or null for a project of the token's own account.";
    };
    project = lib.mkOption {
      type = lib.types.str;
      example = "web";
      description = "The project's name or id.";
    };
    name = lib.mkOption {
      type = lib.types.str;
      example = "DATABASE_PASSWORD";
      description = "The variable's key, which a deployment reads it by.";
    };
    targets = lib.mkOption {
      type = lib.types.listOf (lib.types.enum environments);
      example = [ "production" ];
      description = ''
        The environments the variable applies to, at least one. They identify
        the variable together with its key and branch: one that exists for any
        of these environments is taken.
      '';
    };
    branch = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      example = "feature-1";
      description = "The one Git branch the variable applies to, where `targets` is `[ \"preview\" ]`, or null for every branch.";
    };
  };
  sideDescription = "The variable in Vercel: a project, a key, and the environments and branch it applies to.";
  inherit addressOf;
  refusedModes = {
    safix-to-vercel = "Vercel never returns a sensitive value, so safix cannot tell a value it should replace from one that already matches; declare backup, which creates a variable the project does not have and replaces none";
    vercel-to-safix = "Vercel never returns a sensitive value, so there is nothing to pull; declare backup, which creates a variable the project does not have";
    two-way = "Vercel never returns a sensitive value, so safix cannot tell which side changed; declare backup, which creates a variable the project does not have and replaces none";
  };
  sideProblem =
    side:
    if side.team != null && builtins.match "team_[A-Za-z0-9]+" side.team == null then
      "names a team that is not an id, 'team_' and letters and digits"
    else if builtins.match "[A-Za-z0-9_][A-Za-z0-9._-]*" side.project == null then
      "names a project that is not letters, digits and '._-', beginning with none of '.' and '-'"
    else if builtins.match "[A-Za-z_][A-Za-z0-9_]*" side.name == null then
      "names a variable that is not letters, digits and underscores, or begins with a digit"
    else if side.targets == [ ] then
      "names no environment"
    else if side.branch != null && lib.any (target: target != "preview") side.targets then
      "names a branch, which Vercel takes only where preview is the one environment"
    else if
      side.branch != null
      && (
        builtins.match "[A-Za-z0-9._/#+=@][A-Za-z0-9._/#+=@-]*" side.branch == null
        || builtins.stringLength side.branch > 250
      )
    then
      "names a branch that is not at most 250 letters, digits and '._/#+=@-', or begins with '-'"
    else
      null;
  mappingProblem =
    _: record: m:
    let
      others = lib.filter (
        id:
        id > m.id
        && addressOf record.mappings.${id}.vercel != addressOf m.vercel
        && overlapping record.mappings.${id}.vercel m.vercel
      ) (lib.attrNames record.mappings);
    in
    if others == [ ] then
      null
    else
      "covers an environment that ${lib.concatStringsSep " and " others} covers too, for one variable";
}
