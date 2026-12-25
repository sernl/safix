# Doppler and Infisical: services that hold a project's settings and secrets by
# environment, each a target built by ./store-target.nix's `make`.
#
# A target names one Doppler config or one Infisical folder, declared here and
# passed to the client on every invocation, so a repository's own
# `doppler.yaml` or `.infisical.json` never decides where a value goes. A
# mapping names one secret in it. Doppler's default naming admits no dot, so
# the companion suffix is spelled with underscores.
# `crates/safix-core/src/secret_store/doppler.rs` and `infisical.rs` are the
# runtime half.
{ lib }:
let
  storeTarget = import ./store-target.nix { inherit lib; };
  fields = import ./fields.nix { inherit lib; };

  stateSuffix = "_SAFIX_SYNC_STATE";

  setting =
    example: description:
    lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      inherit example description;
    };

  prefix = setting "APP_" ''
    The name prefix under which a report lists secrets no mapping declares, the
    empty string for every one, or null to list nothing.
  '';

  make =
    {
      word,
      title,
      settingsOptions,
      # Each setting a mapping cannot be reached without, and the pattern it
      # has to match.
      required,
      nameProblem,
    }:
    let
      target = storeTarget.make {
        inherit word title settingsOptions;
        key = word;
        capabilities = fields.channels.secretStore;
        sideOptions.name = lib.mkOption {
          type = lib.types.str;
          example = "DB_PASSWORD";
          description = "The secret's name in ${title}.";
        };
        sideDescription = "The secret in ${title}, by name.";
        addressOf = side: side.name;
        reservedSide = {
          test = side: lib.hasSuffix stateSuffix side.name;
          why = "a name ending in '${stateSuffix}' is where safix keeps a two-way mapping's last agreement";
        };
        sideProblem = side: nameProblem side.name;
      };

      settingProblem =
        record: name: pattern:
        let
          value = record.${name};
        in
        if value == null then
          "flake.safix.${word}.${name} is not set, and safix reaches ${title} only where the declaration says"
        else if builtins.match pattern value == null then
          "flake.safix.${word}.${name} is '${value}', which does not match ${pattern}"
        else
          null;

      settingViolations =
        record:
        lib.optionals (record.mappings != { }) (
          lib.filter (problem: problem != null) (lib.mapAttrsToList (settingProblem record) required)
        );
    in
    target
    // {
      violationsOf = registry: record: target.violationsOf registry record ++ settingViolations record;
    };
in
{
  doppler = make {
    word = "doppler";
    title = "Doppler";
    settingsOptions = {
      project = setting "backend" ''
        The project's identifier, passed as `--project`. Required once a
        mapping is declared.
      '';
      config = setting "prd" ''
        The config in that project, passed as `--config`. Required once a
        mapping is declared.
      '';
      inherit prefix;
    };
    required = {
      project = "[A-Za-z0-9_][A-Za-z0-9_.-]*";
      config = "[A-Za-z0-9_][A-Za-z0-9_.-]*";
    };
    nameProblem =
      name:
      let
        upper = lib.toUpper name;
      in
      if builtins.match "[A-Za-z0-9_/:.][A-Za-z0-9_/:.-]*" name == null then
        "is not made of the characters Doppler admits (letters, digits and _/:.-) or begins with '-'"
      else if builtins.stringLength name > 200 - builtins.stringLength stateSuffix then
        "is longer than 183 characters, which leaves no room for '${stateSuffix}' in the 200 Doppler admits"
      else if
        builtins.elem upper [
          "DOPPLER_PROJECT"
          "DOPPLER_ENVIRONMENT"
          "DOPPLER_CONFIG"
          "DOPPLER_CLI"
        ]
        || lib.hasPrefix "DOPPLER_CLI_" upper
      then
        "is a name Doppler reserves"
      else
        null;
  };

  infisical = make {
    word = "infisical";
    title = "Infisical";
    settingsOptions = {
      address = lib.mkOption {
        type = lib.types.str;
        default = "https://app.infisical.com";
        example = "https://infisical.example.com";
        description = ''
          The instance, passed as `--domain`. It is always passed, so a
          repository's `.infisical.yaml` cannot send the token or a value to
          another one.
        '';
      };
      project = setting "3c90c3cc-0d44-4b50-8888-8dd25736052a" ''
        The project's id, passed as `--projectId`. Required once a mapping is
        declared.
      '';
      environment = setting "prod" ''
        The environment's slug, passed as `--env`. Required once a mapping is
        declared.
      '';
      path = lib.mkOption {
        type = lib.types.str;
        default = "/";
        example = "/backend";
        description = "The folder the secrets are in, passed as `--path`.";
      };
      inherit prefix;
    };
    required = {
      address = "https?://[^[:space:]]+";
      project = "[A-Za-z0-9_][A-Za-z0-9_-]*";
      environment = "[A-Za-z0-9_][A-Za-z0-9_-]*";
      path = "/|(/[A-Za-z0-9_-]+)+";
    };
    nameProblem =
      name:
      if builtins.match "[A-Za-z_][A-Za-z0-9_.-]*" name == null then
        "is not made of letters, digits and _.-, beginning with a letter or '_'"
      else if builtins.stringLength name > 500 - builtins.stringLength stateSuffix then
        "is longer than 483 characters, which leaves no room for '${stateSuffix}' in the 500 Infisical admits"
      else
        null;
  };
}
