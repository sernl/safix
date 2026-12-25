# The declared relationship between a safix entry and a secret on a setec server,
# Tailscale's secrets service.
#
# Whether the server answers and what this machine is granted there are run-time
# questions `crates/safix-core/src/setec.rs` answers with the `setec` command.
{ lib }:
let
  fields = import ./fields.nix { inherit lib; };
  storeTarget = import ./store-target.nix { inherit lib; };

  # What ends the name a two-way mapping's last agreement is kept under:
  # `setec::STATE_SUFFIX`.
  stateSuffix = ".safix-sync-state";
in
storeTarget.make {
  word = "setec";
  key = "setec";
  title = "a setec server";
  capabilities = fields.channels.setec;
  addressOf = side: side.name;

  settingsOptions.server = lib.mkOption {
    type = lib.types.nullOr lib.types.str;
    default = null;
    example = "https://secrets.example.ts.net";
    description = ''
      The server's URL. Required once a mapping is declared; `SETEC_SERVER` is
      not read, so one declaration always reaches one server.
    '';
  };

  settingsProblems =
    record:
    lib.optional (
      record.mappings != { } && !(lib.hasPrefix "https://" (toString record.server))
    ) ".server is not an https:// URL, and a value would cross to it in the clear or not at all";

  sideOptions.name = lib.mkOption {
    type = lib.types.str;
    example = "prod/grafana/admin-password";
    description = "The secret's name on the server.";
  };

  sideDescription = ''
    The setec half: a secret's name. Its active version is the value; a write adds
    a version and activates it, and older versions stay.
  '';

  reservedSide = {
    test = side: lib.hasSuffix stateSuffix side.name;
    why = "a secret whose name ends in '${stateSuffix}' is where safix records a two-way mapping's last agreement";
  };

  sideProblem =
    side:
    if side.name == "" then
      "is no name at all"
    else if lib.hasPrefix "-" side.name then
      "begins with '-', which setec reads as a flag"
    else
      null;
}
