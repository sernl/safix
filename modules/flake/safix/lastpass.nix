# The declared relationship between a safix entry and a site account in the
# operator's LastPass vault, reached through `lpass`.
#
# An account is named by its full name, `<folder>/<name>`, as `lpass show`
# and `lpass edit` take it. Whether the account is there, whether the agent
# holds a key and whether the name matches one account or several are
# run-time questions `crates/safix-core/src/lastpass.rs` answers with `lpass`
# itself.
{ lib }:
let
  fields = import ./fields.nix { inherit lib; };
  storeTarget = import ./store-target.nix { inherit lib; };

  # The suffix of the companion account a two-way mapping records its last
  # agreement in, the same string `lastpass::STATE_SUFFIX` names.
  stateSuffix = ".safix-sync-state";
in
storeTarget.make {
  word = "lastpass";
  key = "lastpass";
  title = "LastPass";
  capabilities = fields.channels.lastpass;
  addressOf = side: side.name;

  sideOptions = {
    name = lib.mkOption {
      type = lib.types.str;
      example = "Infrastructure/grafana";
      description = ''
        The account's full name, `<folder>/<name>`, or a bare name for an
        account outside every folder. `lpass` matches an account by its id,
        its name or its full name, so a run that finds more than one account
        here, or one whose full name is not this one, refuses the mapping.
      '';
    };
  };

  sideDescription = ''
    The LastPass half: the full name of one site account. Evaluation verifies
    nothing about it; `lpass` answers at run time, and only once the operator
    has logged in with `lpass login`.
  '';

  reservedSide = {
    test = side: lib.hasSuffix stateSuffix side.name;
    why = "'${stateSuffix}' is the suffix safix reserves for the account a two-way mapping records its last agreement in";
  };

  sideProblem =
    side:
    if side.name == "" then
      "is empty, so it names no account"
    else if lib.hasSuffix "/" side.name then
      "ends with '/', so it names a folder"
    else if builtins.match "[0-9]+" side.name != null then
      "is all digits, so lpass reads it as an account id rather than a name"
    else
      null;
}
