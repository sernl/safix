# The declared relationship between a safix entry and a record in the
# operator's Keeper vault, read through Keeper Commander, `keeper`.
#
# A record is named by its UID. Whether it is there, whether Commander holds a
# persistent login and whether the vault lets this account view the password
# are run-time questions `crates/safix-core/src/keeper.rs` answers with
# `keeper` itself.
#
# Commander has no way to write a password that keeps it private, so the only
# mode is `keeper-to-safix`; every mode that writes the vault is refused here.
{ lib }:
let
  fields = import ./fields.nix { inherit lib; };
  storeTarget = import ./store-target.nix { inherit lib; };
  readOnly = "Keeper Commander writes a password only in an argument vector, in a file of commands, or on the standard input its own login prompts read";
in
storeTarget.make {
  word = "keeper";
  key = "keeper";
  title = "Keeper";
  capabilities = fields.channels.keeper;
  addressOf = side: side.uid;

  sideOptions = {
    uid = lib.mkOption {
      type = lib.types.str;
      example = "AAAAAAAAAAAAAAAAAAAAAA";
      description = ''
        The record's UID, 22 characters, as `keeper search <title>` prints it.
        A title is refused, because Commander matches titles by part.
      '';
    };
  };

  sideDescription = ''
    The Keeper half: the UID of one record. Evaluation verifies its shape and
    nothing else; `keeper` answers at run time, and only once the operator has
    set up a persistent login in its shell.
  '';

  refusedModes = {
    safix-to-keeper = readOnly;
    two-way = readOnly;
    backup = readOnly;
  };

  sideProblem =
    side:
    if builtins.match "[A-Za-z0-9_-]{22}" side.uid == null then
      "is not a record UID: 22 letters, digits, '-' and '_'"
    else
      null;
}
