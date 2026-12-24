# The declared relationship between a safix entry and an item in the
# operator's Secret Service, the freedesktop.org keyring GNOME Keyring,
# KeePassXC and oo7 serve on a Linux desktop's session bus.
#
# An item is named by its attributes, so the store half declares the attribute
# set naming one item and the label a written item carries. Whether the item
# is there, whether the keyring is unlocked and whether the attributes name one
# item or several are run-time questions `crates/safix-core/src/secret_service.rs`
# answers with the service itself.
{ lib }:
let
  fields = import ./fields.nix { inherit lib; };
  storeTarget = import ./store-target.nix { inherit lib; };

  # The attribute a companion item remembering a two-way agreement carries,
  # the same string `secret_service::STATE_ATTRIBUTE` names.
  stateAttribute = "safix-sync-state";

  addressOf =
    side:
    lib.concatStringsSep " " (lib.mapAttrsToList (name: value: "${name}=${value}") side.attributes);
in
storeTarget.make {
  word = "secret-service";
  key = "secretService";
  title = "the Secret Service";
  capabilities = fields.channels.secret-service;
  inherit addressOf;

  sideOptions = {
    attributes = lib.mkOption {
      type = lib.types.attrsOf lib.types.str;
      example = {
        service = "grafana";
        account = "alice";
      };
      description = ''
        The attributes naming the item, as `secret-tool store` and
        `secret-tool lookup` take them. The Secret Service matches every item
        whose attributes include these, so they must tell the item apart from
        every other: a run that finds more than one item here refuses the
        mapping.

        Attributes are readable by any program on the session bus without
        unlocking the keyring, so they are names and never secrets.
      '';
    };

    label = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      example = "Grafana (alice)";
      description = ''
        The label an item written by safix carries, as the keyring's own user
        interface shows it, or null for the address. Like the attributes it is
        readable without unlocking.
      '';
    };
  };

  sideDescription = ''
    The Secret Service half: the attributes naming one item, and the label a
    written item carries. Evaluation verifies neither; the service answers at
    run time, and only once the operator has unlocked it.
  '';

  reservedSide = {
    test = side: side.attributes ? ${stateAttribute};
    why = "'${stateAttribute}' is the attribute safix reserves for the item a two-way mapping records its last agreement in";
  };

  sideProblem =
    side: if side.attributes == { } then "is no attribute at all, so it names every item" else null;
}
