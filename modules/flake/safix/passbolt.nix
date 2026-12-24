# The declared relationship between a safix entry and a resource on the
# operator's Passbolt server, read through `passbolt`, the go-passbolt-cli
# client.
#
# A resource is named by its UUID, the one thing the client reads a resource
# by. Whether it is there and whether the client can log in are run-time
# questions `crates/safix-core/src/passbolt.rs` answers with `passbolt` itself.
#
# The client takes a password only as an argument, so the only mode is
# `passbolt-to-safix`; every mode that writes the server is refused here.
{ lib }:
let
  fields = import ./fields.nix { inherit lib; };
  storeTarget = import ./store-target.nix { inherit lib; };
  readOnly = "go-passbolt-cli writes a password only as `--password <value>`, an argument vector every process on the host can read";
in
storeTarget.make {
  word = "passbolt";
  key = "passbolt";
  title = "Passbolt";
  capabilities = fields.channels.passbolt;
  addressOf = side: side.id;

  sideOptions = {
    id = lib.mkOption {
      type = lib.types.str;
      example = "11111111-1111-4111-8111-111111111111";
      description = ''
        The resource's UUID, as `passbolt list resource --column ID --column Name`
        prints it and as the last part of the resource's address in the web
        application.
      '';
    };
  };

  sideDescription = ''
    The Passbolt half: the UUID of one resource. Evaluation verifies its shape
    and nothing else; `passbolt` answers at run time, with the server, the key
    and the passphrase in its own configuration.
  '';

  refusedModes = {
    safix-to-passbolt = readOnly;
    two-way = readOnly;
    backup = readOnly;
  };

  sideProblem =
    side:
    if builtins.match "[0-9a-fA-F]{8}(-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}" side.id == null then
      "is not a UUID, the one thing the client reads a resource by"
    else
      null;
}
