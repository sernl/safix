# The declared relationship between a safix entry and an entry in the operator's
# gopass stores.
#
# No setting: which stores there are, and where they are mounted, is gopass's own
# configuration, and a path may begin with a mount's name. Whether a store was
# initialised and whether an entry decrypts are run-time questions
# `crates/safix-core/src/pass_tree.rs` answers with gopass.
{ lib }:
let
  fields = import ./fields.nix { inherit lib; };
  storeTarget = import ./store-target.nix { inherit lib; };

  # What ends the name a two-way mapping's last agreement is kept under:
  # `pass::companion_of`.
  stateSuffix = ".safix-sync-state";
in
storeTarget.make {
  word = "gopass";
  key = "gopass";
  title = "gopass";
  capabilities = fields.channels.gopass;
  addressOf = side: side.path;

  sideOptions.path = lib.mkOption {
    type = lib.types.str;
    example = "team/grafana";
    description = ''
      The entry's path, as `gopass show` takes it.

      The store keeps paths as file names, readable without a key, so a path is
      a name and never a secret.
    '';
  };

  sideDescription = ''
    The gopass half: the path of one entry, and the fields kept under its first
    line in the layout `pass` readers know.
  '';

  reservedSide = {
    test = side: lib.hasSuffix stateSuffix side.path;
    why = "an entry whose path ends in '${stateSuffix}' is where safix records a two-way mapping's last agreement";
  };

  sideProblem =
    side:
    if side.path == "" then
      "is no path at all"
    else if lib.hasPrefix "-" side.path then
      "begins with '-', which gopass reads as an option"
    else if lib.hasPrefix "/" side.path || lib.hasSuffix "/" side.path then
      "begins or ends with '/', so it names no entry"
    else if
      lib.any (part: part == "" || part == "." || part == "..") (lib.splitString "/" side.path)
    then
      "has a part that names no folder of the store"
    else
      null;
}
