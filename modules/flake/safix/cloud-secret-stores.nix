# Google Secret Manager, Azure Key Vault and Scaleway Secret Manager, each a
# target built by ./store-target.nix's `make`.
#
# Each holds a value under a name inside a container its client may otherwise
# choose from its own configuration: a project, a vault, a project and a
# region. Which container is part of what a mapping's name means, so a target
# with mappings and no container is refused here rather than left to whatever
# the client is configured for on the machine that runs the sync.
#
# The companion secret of a two-way mapping is named with a hyphen, because
# neither Google nor Azure admits a dot in a name.
# `crates/safix-core/src/secret_store/cloud.rs` holds the same suffix.
{ lib }:
let
  storeTarget = import ./store-target.nix { inherit lib; };
  fields = import ./fields.nix { inherit lib; };
  resolve = import ./resolve.nix { inherit lib; };

  stateSuffix = "-safix-sync-state";

  nullableString =
    example: description:
    lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      inherit example description;
    };

  reservedSide = {
    test = side: lib.hasSuffix stateSuffix (lib.toLower side.name);
    why = "a name ending in '${stateSuffix}' is where safix keeps a two-way mapping's last agreement";
  };

  # A target whose `required` settings, each with the reason it is needed, may
  # not be null once a mapping is declared.
  make =
    { required, ... }@arguments:
    let
      target = storeTarget.make (
        removeAttrs arguments [ "required" ]
        // {
          capabilities = fields.channels.secretStore;
          inherit reservedSide;
        }
      );
      unset =
        record:
        lib.concatLists (
          lib.mapAttrsToList (
            setting: why:
            lib.optional (
              (record.${setting} or null) == null
            ) "flake.safix.${target.key}.${setting} is null while mappings are declared, and ${why}"
          ) required
        );
    in
    target
    // {
      violationsOf =
        registry: record:
        lib.optionals (record.mappings != { } && resolve.violations registry == [ ]) (unset record)
        ++ target.violationsOf registry record;
    };
in
{
  googleSecretManager = make {
    word = "google-secret-manager";
    key = "googleSecretManager";
    title = "Google Secret Manager";
    required.project = "the same name is another secret in every project";
    sideOptions.name = lib.mkOption {
      type = lib.types.str;
      example = "app-db";
      description = "The secret's name in the project.";
    };
    sideDescription = "The secret in Google Secret Manager, by name.";
    settingsOptions = {
      project = nullableString "example-production" "The project's ID, passed as `--project`. Required once a mapping is declared.";
      location = nullableString "europe-west1" ''
        The location of the project's regional secrets, passed as `--location`,
        or null for its global secrets. The two are separate: a regional secret
        and a global one may share a name.
      '';
      account = nullableString "deploy@example.com" ''
        The credentialed account to act as, passed as `--account`, or null for
        the CLI's active account.
      '';
      prefix = nullableString "app-" ''
        The name prefix under which a report lists secrets no mapping declares,
        or null to list nothing.
      '';
    };
    addressOf = side: side.name;
    sideProblem =
      side:
      if builtins.match "[A-Za-z0-9_][A-Za-z0-9_-]{0,237}" side.name == null then
        "is not a letter, digit or underscore followed by up to 237 letters, digits, underscores and hyphens, the names Secret Manager admits with room for the '${stateSuffix}' companion"
      else
        null;
  };

  azureKeyVault = make {
    word = "azure-key-vault";
    key = "azureKeyVault";
    title = "Azure Key Vault";
    required.vault = "the same name is another secret in every vault";
    sideOptions.name = lib.mkOption {
      type = lib.types.str;
      example = "app-db";
      description = "The secret's name in the vault. Key Vault ignores its case.";
    };
    sideDescription = "The secret in Azure Key Vault, by name.";
    settingsOptions = {
      vault = nullableString "example-production" "The vault's name, passed as `--vault-name`. Required once a mapping is declared.";
      subscription = nullableString "00000000-0000-0000-0000-000000000000" ''
        The subscription, by name or ID, passed as `--subscription`, or null for
        the CLI's active one.
      '';
      prefix = nullableString "app-" ''
        The name prefix under which a report lists secrets no mapping declares,
        or null to list nothing. Its case is ignored.
      '';
    };
    # Lower-cased, so two names Key Vault reads as one are two mappings onto one
    # address.
    addressOf = side: lib.toLower side.name;
    sideProblem =
      side:
      if builtins.match "[A-Za-z0-9][A-Za-z0-9-]{0,109}" side.name == null then
        "is not a letter or digit followed by up to 109 letters, digits and hyphens, the names Key Vault admits with room for the '${stateSuffix}' companion"
      else
        null;
  };

  scalewaySecretManager = make {
    word = "scaleway-secret-manager";
    key = "scalewaySecretManager";
    title = "Scaleway Secret Manager";
    required = {
      project = "the same path and name are another secret in every project";
      region = "the same path and name are another secret in every region";
    };
    sideOptions = {
      name = lib.mkOption {
        type = lib.types.str;
        example = "db";
        description = "The secret's name.";
      };
      path = lib.mkOption {
        type = lib.types.str;
        default = "/";
        example = "/app";
        description = "The path the secret is under.";
      };
    };
    sideDescription = "The secret in Scaleway Secret Manager: a path and a name.";
    settingsOptions = {
      project = nullableString "00000000-0000-0000-0000-000000000000" "The project's ID, passed as `project-id`. Required once a mapping is declared.";
      region = nullableString "fr-par" "The region, passed as `region`. Required once a mapping is declared.";
      profile = nullableString "production" "The CLI profile, passed as `--profile`, or null for the CLI's active one.";
      prefix = nullableString "/app/" ''
        The beginning of a path under which a report lists secrets no mapping
        declares, or null to list nothing.
      '';
    };
    addressOf = side: "${lib.optionalString (side.path != "/") side.path}/${side.name}";
    sideProblem =
      side:
      if builtins.match "/|(/[A-Za-z0-9._-]+)+" side.path == null then
        "has the path '${side.path}', which is not '/' or segments of letters, digits, dots, underscores and hyphens that each follow a '/'"
      else if builtins.match "[A-Za-z0-9._-]{1,238}" side.name == null then
        "is not 1 to 238 letters, digits, dots, underscores and hyphens after its path, the names Secret Manager admits with room for the '${stateSuffix}' companion"
      else
        null;
  };
}
