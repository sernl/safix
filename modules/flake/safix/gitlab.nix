# GitLab CI/CD variables, a target built by ./store-target.nix's `make`.
#
# GitLab returns a value and refuses a create where the key and scope are
# taken, so `backup` and `gitlab-to-safix` are sound. An update has no
# condition and leaves no earlier value behind, so no mode sends one.
# `crates/safix-core/src/secret_store/gitlab.rs` is the runtime half and says
# where that was read.
{ lib }:
let
  storeTarget = import ./store-target.nix { inherit lib; };
  fields = import ./fields.nix { inherit lib; };

  flag =
    description:
    lib.mkOption {
      type = lib.types.bool;
      default = false;
      inherit description;
    };
  holder =
    example: description:
    lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      inherit example description;
    };

  segment = "[A-Za-z0-9_.-]+";
  matches = pattern: value: builtins.match pattern value != null;
  isPath =
    value:
    matches "${segment}(/${segment})*" value
    && !(lib.any (part: part == "." || part == "..") (lib.splitString "/" value));
in
storeTarget.make {
  word = "gitlab";
  key = "gitlab";
  title = "GitLab CI/CD variables";
  capabilities = fields.channels.secretStore;
  omittedWhenEmpty = true;
  settingsOptions = {
    address = lib.mkOption {
      type = lib.types.str;
      default = "https://gitlab.com";
      example = "https://gitlab.example.com";
      description = "The GitLab instance, over https and without a final slash.";
    };
    prefix = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      example = "DB_";
      description = ''
        The key prefix under which a report lists variables no mapping declares,
        in each project and group a mapping names, the empty string for every
        one, or null to list nothing.
      '';
    };
  };
  sideOptions = {
    project = holder "acme/shop" ''
      The project the variable belongs to: its full path or its numeric id.
      A mapping names a project or a group.
    '';
    group = holder "acme" ''
      The group the variable belongs to: its full path or its numeric id.
    '';
    key = lib.mkOption {
      type = lib.types.str;
      example = "DATABASE_PASSWORD";
      description = "The variable's key, which is the name a job reads it by.";
    };
    environment = lib.mkOption {
      type = lib.types.str;
      default = "*";
      example = "production";
      description = ''
        The environment scope, part of the address: a key can hold another
        value in each scope. The default covers every environment. A group's
        variable has a scope of its own only in GitLab's paid tiers.
      '';
    };
    protected = flag ''
      Whether only jobs on protected branches and tags get the variable. Set
      when safix creates it and never changed or compared afterwards.
    '';
    masked = flag ''
      Whether GitLab masks the value in job logs. Set when safix creates it and
      never changed or compared afterwards.
    '';
    hidden = flag ''
      Whether GitLab masks the value and never shows it again, safix included.
      Set when safix creates it; a mapping that reads GitLab cannot ask for it.
    '';
  };
  sideDescription = "The variable in GitLab: a project or a group, a key and an environment scope.";
  addressOf =
    side:
    let
      held =
        if side.project != null && side.group == null then
          "projects/${side.project}"
        else if side.group != null && side.project == null then
          "groups/${side.group}"
        else
          "";
    in
    "${held}#${side.key}@${side.environment}";
  refusedModes = {
    safix-to-gitlab = "GitLab replaces a variable's value without a condition and keeps no earlier one, so a change another writer made just before would be lost for good; declare backup, which creates a variable that is not there and replaces none, or gitlab-to-safix";
    two-way = "a run that found safix's side changed would replace GitLab's value, which GitLab does without a condition and without keeping the earlier one; declare backup, which creates a variable that is not there and replaces none, or gitlab-to-safix";
  };
  sideProblem =
    side:
    if (side.project == null) == (side.group == null) then
      "names both a project and a group, or neither"
    else if
      (
        side.project != null
        && !(matches "[0-9]+" side.project || (lib.hasInfix "/" side.project && isPath side.project))
      )
      || (side.group != null && !(isPath side.group))
    then
      "names a project or a group that is neither an id nor a full path"
    else if !(matches "[A-Za-z0-9_]{1,255}" side.key) then
      "names a key that is not 1 to 255 letters, digits and underscores"
    else if
      !(matches "[A-Za-z0-9_/\${}. *-]{1,255}" side.environment)
      || lib.hasPrefix " " side.environment
      || lib.hasSuffix " " side.environment
    then
      "names an environment scope GitLab does not accept"
    else
      null;
  mappingProblem =
    _: _: m:
    if m.gitlab.hidden && m.mode == "gitlab-to-safix" then
      "asks for a hidden variable, and GitLab never returns the value of one"
    else
      null;
  settingsProblems =
    record:
    lib.optional (
      record.mappings != { }
      && (
        !(matches "https://[A-Za-z0-9_-][A-Za-z0-9.:/_-]*" record.address)
        || lib.hasSuffix "/" record.address
      )
    ) ".address is '${record.address}', which is not https:// and a host, with no '/' at its end";
}
