# The declared relationship between a safix entry and a login item in one of
# the operator's Proton Pass vaults, reached through `pass-cli`.
#
# An item is named by its vault and its title. Whether it is there, whether a
# session is open and whether the title names one active item or several are
# run-time questions `crates/safix-core/src/protonpass.rs` answers with
# `pass-cli` itself.
#
# pass-cli changes an existing item only with the value in an argument
# vector, so safix creates items and never changes one; a two-way mapping,
# whose agreement would be rewritten on the item after every convergence, is
# refused here.
{ lib }:
let
  fields = import ./fields.nix { inherit lib; };
  storeTarget = import ./store-target.nix { inherit lib; };
in
storeTarget.make {
  word = "protonpass";
  key = "protonpass";
  title = "Proton Pass";
  capabilities = fields.channels.protonpass;
  addressOf = side: "${side.vault}/${side.title}";

  sideOptions = {
    vault = lib.mkOption {
      type = lib.types.str;
      example = "Infrastructure";
      description = "The name of the vault holding the item, as `pass-cli vault list` prints it.";
    };

    title = lib.mkOption {
      type = lib.types.str;
      example = "grafana";
      description = ''
        The item's title. A vault may hold several active items with one
        title; a run that finds more than one refuses the mapping.
      '';
    };
  };

  sideDescription = ''
    The Proton Pass half: a vault and the title of one login item in it.
    Evaluation verifies neither; `pass-cli` answers at run time, and only once
    the operator has signed in with `pass-cli login`.
  '';

  refusedModes = {
    two-way = "a two-way mapping rewrites its recorded agreement on the item after every convergence, and pass-cli changes an existing item only through `item update --field name=value`, which puts the value in an argument vector";
  };

  sideProblem =
    side:
    if side.vault == "" || side.title == "" then
      "leaves the vault or the title empty"
    else if lib.hasInfix "/" side.vault then
      "names a vault containing '/', which the address cannot tell apart from the title"
    else
      null;
}
