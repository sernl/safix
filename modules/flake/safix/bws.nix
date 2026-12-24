# The declared relationship between a safix entry and a secret in a Bitwarden
# Secrets Manager project, read through `bws`.
#
# A secret is named by its project's id and its key. Whether it is there,
# whether a machine account's token is set and whether the key names one
# secret or several are run-time questions `crates/safix-core/src/bws.rs`
# answers with `bws` itself.
#
# bws writes a secret only with its value in an argument vector, so the only
# mode is `bws-to-safix`; every mode that writes is refused here.
{ lib }:
let
  fields = import ./fields.nix { inherit lib; };
  storeTarget = import ./store-target.nix { inherit lib; };
  readOnly = "bws writes a secret only with its value in an argument vector (`bws secret create <key> <value>`, `bws secret edit --value`), which every process on the host can read";
in
storeTarget.make {
  word = "bws";
  key = "bws";
  title = "Bitwarden Secrets Manager";
  capabilities = fields.channels.bws;
  addressOf = side: "${side.project}/${side.key}";

  sideOptions = {
    project = lib.mkOption {
      type = lib.types.str;
      example = "e325ea69-a3ab-4dff-836f-b02e013fe530";
      description = "The id of the project holding the secret, as `bws project list` prints it.";
    };

    key = lib.mkOption {
      type = lib.types.str;
      example = "DATABASE_PASSWORD";
      description = ''
        The secret's key. A project may hold several secrets with one key; a
        run that finds more than one refuses the mapping.
      '';
    };
  };

  sideDescription = ''
    The Bitwarden Secrets Manager half: a project id and a key in it.
    Evaluation verifies neither; `bws` answers at run time, with the machine
    account token the operator exported as `BWS_ACCESS_TOKEN`.
  '';

  refusedModes = {
    safix-to-bws = readOnly;
    two-way = readOnly;
    backup = readOnly;
  };

  sideProblem =
    side:
    if builtins.match "[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}" side.project == null then
      "does not begin with a project id, which bws takes as a UUID"
    else if side.key == "" then
      "leaves the key empty"
    else
      null;
}
