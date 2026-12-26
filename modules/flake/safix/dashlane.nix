# The declared relationship between a safix entry and a credential in the
# operator's Dashlane vault, read through `dcli`.
#
# A credential is named by its title. Whether it is there, whether the vault
# is logged in and unlocked, and whether the title names one credential or
# several are run-time questions `crates/safix-core/src/dashlane.rs` answers
# with `dcli` itself.
#
# dcli has no command that creates or changes a credential, so the only mode
# is `dashlane-to-safix`; every mode that writes Dashlane is refused here.
{ lib }:
let
  fields = import ./fields.nix { inherit lib; };
  storeTarget = import ./store-target.nix { inherit lib; };
  readOnly = "dcli has no command that creates or changes a credential, so safix only ever reads Dashlane";
in
storeTarget.make {
  word = "dashlane";
  key = "dashlane";
  title = "Dashlane";
  capabilities = fields.channels.dashlane;
  addressOf = side: side.title;

  sideOptions = {
    title = lib.mkOption {
      type = lib.types.str;
      example = "grafana";
      description = ''
        The credential's title, matched exactly. A vault may hold several
        credentials with one title; a run that finds more than one refuses
        the mapping.
      '';
    };
  };

  sideDescription = ''
    The Dashlane half: the title of one credential. Evaluation verifies
    nothing about it; `dcli` answers at run time, and only once the operator
    has logged in with `dcli sync` and saved the master password with
    `dcli configure save-master-password true`.
  '';

  refusedModes = {
    safix-to-dashlane = readOnly;
    two-way = readOnly;
    backup = readOnly;
  };

  sideProblem = side: if side.title == "" then "is empty, so it names no credential" else null;
}
