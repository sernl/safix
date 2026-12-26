# The declared relationship between a safix entry and a generic password item in
# one macOS keychain.
#
# An item is named by its service and its account inside one keychain file, where
# the pair is unique. Whether the keychain is there, whether it is unlocked and
# whether macOS lets the item be read are run-time questions
# `crates/safix-core/src/macos_keychain.rs` answers with `security`.
{ lib }:
let
  fields = import ./fields.nix { inherit lib; };
  storeTarget = import ./store-target.nix { inherit lib; };

  # What ends the name a two-way mapping's last agreement is kept under:
  # `macos_keychain::STATE_SUFFIX`.
  stateSuffix = ".safix-sync-state";
in
storeTarget.make {
  word = "macos-keychain";
  key = "macosKeychain";
  title = "the macOS keychain";
  capabilities = fields.channels.macos-keychain;
  addressOf = side: "service=${side.service} account=${side.account}";

  settingsOptions.keychain = lib.mkOption {
    type = lib.types.str;
    default = "~/Library/Keychains/login.keychain-db";
    description = ''
      The keychain file: an absolute path or one under `~/`. One file and not
      `security`'s search list, which would answer with the first item found in
      any keychain of the session.
    '';
  };

  sideOptions = {
    service = lib.mkOption {
      type = lib.types.str;
      example = "grafana";
      description = "The item's service, which Keychain Access calls Where.";
    };

    account = lib.mkOption {
      type = lib.types.str;
      example = "alice";
      description = "The item's account.";
    };

    label = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      example = "Grafana (alice)";
      description = ''
        The item's label, which Keychain Access calls Name, or null for the
        service. An item that is already there under another label has to be
        declared with it: `security` finds the item to update by its label too.
      '';
    };
  };

  sideDescription = ''
    The keychain half: the service and account naming one generic password item,
    and its label. All three are readable without unlocking the keychain, so they
    are names and never secrets.
  '';

  reservedSide = {
    test = side: lib.hasSuffix stateSuffix side.service;
    why = "an item whose service ends in '${stateSuffix}' is where safix records a two-way mapping's last agreement";
  };

  sideProblem =
    side:
    let
      named = [
        side.service
        side.account
      ]
      ++ lib.optional (side.label != null) side.label;
    in
    if lib.elem "" named then
      "has an empty name in it"
    else if lib.any (lib.hasInfix "\n") named then
      "holds a line break, which ends the command security reads"
    else
      null;
}
