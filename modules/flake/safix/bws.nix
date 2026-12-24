# The declared relationship between a safix entry and a secret in one of the
# operator's Bitwarden Secrets Manager projects, read through `bws`.
#
# A secret is named by its project's UUID and its key. Whether it is there,
# whether the access token reaches the project and whether the key names one
# secret or several are run-time questions `crates/safix-core/src/bws.rs`
# answers with `bws` itself.
#
# bws takes a secret's value only as an argument, so the only mode is
# `bws-to-safix`; every mode that writes the store is refused here.
{ lib }:
let
  fields = import ./fields.nix { inherit lib; };
  storeTarget = import ./store-target.nix { inherit lib; };
  readOnly = "bws writes a secret only with its value in an argument vector, which every process on the host can read";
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
      description = "The UUID of the project holding the secret, as `bws project list` prints it.";
    };

    key = lib.mkOption {
      type = lib.types.str;
      example = "GRAFANA_PASSWORD";
      description = ''
        The secret's key, matched exactly. A project may hold several secrets
        with one key; a run that finds more than one refuses the mapping.
      '';
    };
  };

  sideDescription = ''
    The Bitwarden Secrets Manager half: a project and the key of one secret in
    it. Evaluation verifies neither; `bws` answers at run time, with the
    machine account token the operator exported as `BWS_ACCESS_TOKEN`.
  '';

  refusedModes = {
    safix-to-bws = readOnly;
    two-way = readOnly;
    backup = readOnly;
  };

  sideProblem =
    side:
    if builtins.match "[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}" side.project == null then
      "does not name its project by UUID"
    else if side.key == "" then
      "leaves the key empty"
    else
      null;
}
