# The secret servers and cloud secret stores, each a target built by
# ./store-target.nix's `make`.
#
# These stores hold a value under a name and nothing beside it, so every field
# is unsupported (./fields.nix's `channels.secretStore`), and each keeps a
# two-way agreement in a companion secret beside the mapped one, under a suffix
# a declared name may not carry. What differs per store is where it is (the
# settings), how a secret is named, and whether a secret is a map of keys.
# `crates/safix-core/src/secret_store/` is the runtime half.
{ lib }:
let
  storeTarget = import ./store-target.nix { inherit lib; };
  fields = import ./fields.nix { inherit lib; };

  # The companion secret's suffix where the store's names allow a dot.
  stateSuffix = ".safix-sync-state";

  nullableString =
    example: description:
    lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      inherit example description;
    };

  # OpenBao and HashiCorp Vault: a path inside a KV version 2 mount, and a key
  # in the secret at that path.
  kv =
    {
      word,
      key,
      title,
      client,
    }:
    storeTarget.make {
      inherit word key title;
      capabilities = fields.channels.secretStore;
      sideOptions = {
        name = lib.mkOption {
          type = lib.types.str;
          example = "apps/db";
          description = "The secret's path inside the mount.";
        };
        key = lib.mkOption {
          type = lib.types.str;
          default = "value";
          description = ''
            The key inside the secret that holds the value. A secret is a map
            of keys, and a write changes this key and keeps the others.
          '';
        };
      };
      sideDescription = "The secret in ${title}: a path inside the mount, and a key in it.";
      settingsOptions = {
        address = nullableString "https://bao.example.com:8200" ''
          The server's address, passed to `${client}` as `-address`. Null leaves
          it to the client's own environment and configuration.
        '';
        namespace = nullableString "team-a" "The namespace on the server, passed as `-namespace`, or null for none.";
        mount = lib.mkOption {
          type = lib.types.str;
          default = "secret";
          description = "The KV version 2 engine's mount point.";
        };
        prefix = nullableString "apps/" ''
          The path under which a report lists secrets no mapping declares, or
          null to list nothing.
        '';
      };
      addressOf = side: "${side.name}#${side.key}";
      reservedSide = {
        test = side: lib.hasSuffix stateSuffix side.name;
        why = "a path ending in '${stateSuffix}' is where safix keeps a two-way mapping's last agreement";
      };
      sideProblem =
        side:
        let
          name = side.name;
        in
        if name == "" then
          "has an empty path"
        else if lib.hasPrefix "/" name || lib.hasSuffix "/" name then
          "begins or ends with '/', so it names a folder rather than a secret"
        else if lib.hasInfix "//" name then
          "holds an empty path segment, which the server folds into another path"
        else if lib.hasPrefix "-" name then
          "begins with '-', which the client reads as an option"
        else if lib.hasInfix "#" name then
          "holds '#' in its path, which an address uses to separate the key"
        else if side.key == "" then
          "has an empty key"
        else if lib.hasInfix "#" side.key then
          "has '#' in its key, which an address uses to separate the path from the key"
        else if lib.hasInfix "=" side.key then
          "has '=' in its key, which the client reads as the end of the key"
        else if lib.hasPrefix "-" side.key then
          "has a key beginning with '-', which the client reads as an option"
        else
          null;
    };

  # AWS Secrets Manager and Parameter Store: a name in one account and region.
  aws =
    {
      word,
      key,
      title,
      example,
      nameProblem,
      prefixExample,
    }:
    storeTarget.make {
      inherit word key title;
      capabilities = fields.channels.secretStore;
      sideOptions.name = lib.mkOption {
        type = lib.types.str;
        inherit example;
        description = "The name in ${title}.";
      };
      sideDescription = "The secret in ${title}, by name.";
      settingsOptions = {
        region = nullableString "eu-west-1" "The region, passed as `--region`, or null for the CLI's own configuration.";
        profile = nullableString "production" "The CLI profile, passed as `--profile`, or null for the CLI's own credential chain.";
        endpoint = nullableString "http://127.0.0.1:5000" ''
          An endpoint replacing the service's own, passed as `--endpoint-url`,
          such as a local emulator; null for the service itself.
        '';
        prefix = nullableString prefixExample ''
          The name prefix under which a report lists secrets no mapping
          declares, or null to list nothing.
        '';
      };
      addressOf = side: side.name;
      reservedSide = {
        test = side: lib.hasSuffix stateSuffix side.name;
        why = "a name ending in '${stateSuffix}' is where safix keeps a two-way mapping's last agreement";
      };
      sideProblem = side: nameProblem side.name;
    };
in
{
  openbao = kv {
    word = "openbao";
    key = "openbao";
    title = "OpenBao";
    client = "bao";
  };

  hashicorpVault = kv {
    word = "hashicorp-vault";
    key = "hashicorpVault";
    title = "HashiCorp Vault";
    client = "vault";
  };

  awsSecretsManager = aws {
    word = "aws-secrets-manager";
    key = "awsSecretsManager";
    title = "AWS Secrets Manager";
    example = "app/db";
    prefixExample = "app/";
    nameProblem =
      name:
      if builtins.match "[A-Za-z0-9/_+=.@-]{1,512}" name == null then
        "is not 1 to 512 of the characters Secrets Manager admits (letters, digits and /_+=.@-)"
      else if lib.hasPrefix "-" name then
        "begins with '-', which the CLI reads as an option"
      else if lib.hasPrefix "arn:" name then
        "is an ARN, and a mapping names a secret by its name"
      else if builtins.match ".*-[A-Za-z0-9]{6}" name != null then
        "ends in a hyphen and six characters, which Secrets Manager reads as the random suffix of a full ARN and may resolve to another secret"
      else
        null;
  };

  awsParameterStore = aws {
    word = "aws-parameter-store";
    key = "awsParameterStore";
    title = "AWS Systems Manager Parameter Store";
    example = "/app/db";
    prefixExample = "/app";
    nameProblem =
      name:
      if builtins.match "[A-Za-z0-9/_.-]{1,1011}" name == null then
        "is not 1 to 1011 of the characters Parameter Store admits (letters, digits and /_.-)"
      else if lib.hasPrefix "-" name then
        "begins with '-', which the CLI reads as an option"
      else if lib.hasInfix "/" name && !(lib.hasPrefix "/" name) then
        "holds '/' without beginning with one, which Parameter Store refuses for a hierarchical name"
      else if builtins.match "/?(aws|ssm).*" (lib.toLower name) != null then
        "begins with 'aws' or 'ssm', which Parameter Store reserves"
      else
        null;
  };
}
