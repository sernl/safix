# The declared relationship between a safix entry and one line of a dotenv file
# encrypted whole with age.
#
# Changing a line encrypts the whole file again, and age encrypts to exactly the
# recipients it is given. An age file does not say who its recipients are, so the
# list a write encrypts to is declared here, once per file, and every mode that
# writes is refused without it.
{ lib }:
let
  fields = import ./fields.nix { inherit lib; };
  storeTarget = import ./store-target.nix { inherit lib; };

  file = lib.types.submodule {
    options = {
      path = lib.mkOption {
        type = lib.types.str;
        example = "deploy/team.env.age";
        description = ''
          The encrypted file: an absolute path, a path under `~/`, or one
          relative to the repository root. A string, never a nix path, which
          would name a copy in the store.
        '';
      };

      allRecipientsAfterWrite = lib.mkOption {
        type = lib.types.listOf lib.types.str;
        default = [ ];
        example = [
          "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p"
          "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJ1bNYNDYAXeRcQd2ZQPiHRPAjZ0nQwqUVcCZPjSb5fl"
        ];
        description = ''
          Every recipient the file has after safix writes it: age recipients and
          SSH public keys, the operator's own among them.

          The list is complete, not an addition. A write encrypts the whole file
          again to exactly these, and anyone who could open it before and is not
          listed loses access at that write. safix cannot check the list against
          the file's present recipients, because an age file does not name them.

          Empty means the file is only read: a mapping that writes it is refused.
        '';
      };
    };
  };
in
storeTarget.make {
  word = "age-dotenv";
  key = "ageDotenv";
  title = "an age-encrypted dotenv file";
  capabilities = fields.channels.age-dotenv;
  addressOf = side: "${side.file}#${side.key}";

  settingsOptions.files = lib.mkOption {
    type = lib.types.attrsOf file;
    default = { };
    example = {
      team = {
        path = "deploy/team.env.age";
        allRecipientsAfterWrite = [ "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p" ];
      };
    };
    description = "Each encrypted dotenv file mappings name, by a name of your own.";
  };

  sideOptions = {
    file = lib.mkOption {
      type = lib.types.str;
      example = "team";
      description = "The file, by the name `flake.safix.ageDotenv.files` declares it under.";
    };

    key = lib.mkOption {
      type = lib.types.str;
      example = "API_TOKEN";
      description = "The key the file assigns the value to.";
    };
  };

  sideDescription = ''
    The dotenv half: a declared file and one key in it. A write changes that
    key's value and leaves every other line as it was.
  '';

  sideProblem =
    side:
    if builtins.match "[A-Za-z_][A-Za-z0-9_]*" side.key == null then
      "is not a name every dotenv reader accepts"
    else
      null;

  mappingProblem =
    _: record: m:
    let
      declared = record.files.${m.ageDotenv.file} or null;
    in
    if declared == null then
      "names a file flake.safix.ageDotenv.files does not declare"
    else if m.mode != "age-dotenv-to-safix" && declared.allRecipientsAfterWrite == [ ] then
      "writes the file, and flake.safix.ageDotenv.files.${m.ageDotenv.file}.allRecipientsAfterWrite does not say who it is encrypted to afterwards"
    else
      null;

  settingsProblems =
    record:
    let
      hybrid = r: lib.hasPrefix "age1pq1" r || lib.hasPrefix "age1tagpq1" r;
      mixed = lib.filterAttrs (
        _: f: lib.any hybrid f.allRecipientsAfterWrite && !(lib.all hybrid f.allRecipientsAfterWrite)
      ) record.files;
      byPath = lib.groupBy (name: record.files.${name}.path) (lib.attrNames record.files);
    in
    lib.mapAttrsToList (
      name: _:
      ".files.${name}.allRecipientsAfterWrite mixes post-quantum (age1pq1, age1tagpq1) and classic recipients, which age refuses to encrypt one file to"
    ) mixed
    ++ lib.mapAttrsToList (
      path: names: ".files ${lib.concatStringsSep " and " names} both name ${path}"
    ) (lib.filterAttrs (_: names: builtins.length names > 1) byPath);
}
