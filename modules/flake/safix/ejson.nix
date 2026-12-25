# The declared relationship between a safix entry and one value in an EJSON file.
#
# Reading is the only direction: ejson encrypts what a file already holds in the
# clear, so there is no way in that keeps a value off the disk. Whether the file
# is there and whether the key directory opens it are run-time questions
# `crates/safix-core/src/ejson.rs` answers with ejson.
{ lib }:
let
  fields = import ./fields.nix { inherit lib; };
  storeTarget = import ./store-target.nix { inherit lib; };

  noWrite = "ejson encrypts only what a file already holds in the clear, so there is no way in that keeps the value off the disk";
in
storeTarget.make {
  word = "ejson";
  key = "ejson";
  title = "an EJSON file";
  capabilities = fields.channels.ejson;
  addressOf = side: "${side.file}#${side.key}";

  refusedModes = {
    safix-to-ejson = noWrite;
    two-way = noWrite;
    backup = noWrite;
  };

  settingsOptions.keydir = lib.mkOption {
    type = lib.types.nullOr lib.types.str;
    default = null;
    example = "~/.ejson/keys";
    description = ''
      The directory ejson finds private keys in: an absolute path, a path under
      `~/`, or one relative to the repository root. Null leaves it to ejson,
      which reads `EJSON_KEYDIR` and then `/opt/ejson/keys`.
    '';
  };

  sideOptions = {
    file = lib.mkOption {
      type = lib.types.str;
      example = "/srv/app/secrets.production.ejson";
      description = ''
        The EJSON file: an absolute path, a path under `~/`, or one relative to
        the repository root. A string, never a nix path, which would name a copy
        in the store.
      '';
    };

    key = lib.mkOption {
      type = lib.types.str;
      example = "database/password";
      description = ''
        The path to one value inside the file, its parts separated by `/` and a
        list item named by its number. A part that itself holds a `/` cannot be
        named.
      '';
    };
  };

  sideDescription = ''
    The EJSON half: a file, and the path to one value in it. ejson decrypts every
    value of the file to reach one; safix keeps the one and wipes the rest.
  '';

  sideProblem =
    side:
    let
      path = lib.splitString "/" side.key;
    in
    if side.file == "" then
      "names no file"
    else if lib.any (part: part == "") path then
      "has an empty part in its key path"
    else if lib.hasPrefix "_" (lib.last path) then
      "is a key ejson leaves readable, because its name begins with '_'"
    else
      null;
}
