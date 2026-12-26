# The declared relationship between a safix entry and one value in a SOPS file
# safix does not govern: another project's `secrets.yaml`, or a file another
# tool owns.
#
# The file's recipients and data key are its owner's, so nothing here declares
# them. Whether the file is there, whether the operator's identity opens it and
# whether its own rules encrypt the key are run-time questions
# `crates/safix-core/src/sops_file.rs` answers with sops.
{ lib }:
let
  fields = import ./fields.nix { inherit lib; };
  storeTarget = import ./store-target.nix { inherit lib; };
  resolve = import ./resolve.nix { inherit lib; };

  # The key a two-way mapping's agreement is kept under, and what opens its name
  # in a dotenv file: `sops_file::STATE_KEY` and `sops_file::STATE_PREFIX`.
  stateKey = "safix-sync-state";
  statePrefix = "SAFIX_SYNC_STATE_";

  components = side: lib.splitString "/" side.key;
in
storeTarget.make {
  word = "sops-file";
  key = "sopsFile";
  title = "a SOPS file safix does not govern";
  capabilities = fields.channels.sops-file;
  addressOf = side: "${side.file}#${side.key}";

  sideOptions = {
    file = lib.mkOption {
      type = lib.types.str;
      example = "/srv/billing/secrets.yaml";
      description = ''
        The SOPS file: an absolute path, a path under `~/`, or one relative to
        the repository root. A string, never a nix path, which would name a copy
        in the store.

        A file inside safix's own storage is refused: an entry there has a write
        path of its own.
      '';
    };

    key = lib.mkOption {
      type = lib.types.str;
      example = "billing/token";
      description = ''
        The path to one value inside the file, its parts separated by `/` and a
        list item named by its number. A part that itself holds a `/` cannot be
        named.
      '';
    };

    format = lib.mkOption {
      type = lib.types.nullOr (
        lib.types.enum [
          "yaml"
          "json"
          "dotenv"
          "ini"
        ]
      );
      default = null;
      example = "yaml";
      description = "The file's SOPS format, or null to read it off the file's extension.";
    };
  };

  sideDescription = ''
    The SOPS half: a file, and the path to one value in it. safix keeps the
    file's recipients, its data key and every other value as they are, and
    refuses a key the file's own rules would leave unencrypted.
  '';

  reservedSide = {
    test =
      side:
      let
        path = components side;
      in
      builtins.head path == stateKey
      || lib.hasPrefix statePrefix (lib.last path)
      || lib.hasSuffix ".${stateKey}" (lib.last path);
    why = "that key is the one safix keeps a two-way mapping's last agreement under";
  };

  sideProblem =
    side:
    if side.file == "" then
      "names no file"
    else if lib.hasPrefix builtins.storeDir side.file then
      "is in the nix store, which nothing can write"
    else if lib.any (part: part == "") (components side) then
      "has an empty part in its key path"
    else if builtins.head (components side) == "sops" then
      "is the file's own SOPS metadata"
    else
      null;

  mappingProblem =
    registry: _: m:
    let
      roots = lib.attrValues (registry.storage or resolve.defaultStorage);
    in
    if lib.any (root: lib.hasPrefix "${root}/" m.sopsFile.file) roots then
      "is a file safix governs itself"
    else
      null;
}
