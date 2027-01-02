{
  lib,
  registry,
  resolve,
  violations,
}:
{
  machine,
  user ? null,
}:
let
  common = import ./deployment.nix { inherit lib; };
  personal = user != null;
  host =
    if machine == user then
      { }
    else
      registry.machines.${machine} or (throw "safix: unknown machine '${machine}'");
  settings = if personal then { } else host;
  identity = settings.identity or { };
  installer = lib.filterAttrs (_: value: value != null) (settings.installer or { });
  logs = installer.log or [ ];
  args = registry // {
    root = "";
    hostname = machine;
    tags = host.tags or [ ];
    inherit user;
    machine = if personal then null else machine;
    scope = if personal then "user" else "system";
  };
  sources = resolve.materializeFor args { };
  entries =
    sources
    // common.convertedEntries {
      cfg.convertedSecrets = settings.convertedSecrets or { };
      inherit sources;
    };
  secret =
    name: entry:
    common.entryManifest (
      {
        inherit name;
        key = name;
        mode = "0400";
        path = "";
        owner = null;
        group = null;
        uid = 0;
        gid = 0;
        conversion = null;
      }
      // entry
      // {
        sopsFile = lib.removePrefix "/" entry.sopsFile;
      }
    );
  template =
    name: t:
    t
    // {
      inherit name;
      path = if t.path == null then "" else t.path;
    };
in
if violations != [ ] then
  throw (builtins.head violations)
else if personal && !(registry.users ? ${user}) then
  throw "safix: unknown user '${user}'"
else if personal && lib.any (entry: entry.neededFor != "services") (lib.attrValues entries) then
  throw "safix: a user installation cannot request a phase before services"
else
  builtins.seq host {
    secrets = lib.mapAttrsToList secret entries;
    templates = lib.mapAttrsToList template (settings.templates or { });
    pending = settings.pending or false;
    recipient = if personal then registry.users.${user}.recipient else host.recipient;
    initrdRecipient =
      if installer ? initrdIdentity then
        (registry.users // registry.machines).${installer.initrdIdentity}.recipient
      else
        null;
    acceptUnencryptedBoot = lib.all (
      entry: entry.neededFor != "bootloader" || entry.acceptUnencryptedBoot or false
    ) (lib.attrValues entries);
    acceptUnencryptedIdentity = installer.acceptUnencryptedIdentity or false;
    acceptHibernation = installer.acceptHibernation or false;
    ageKeyFile = identity.keyFile or null;
    ageSshKeyPaths = identity.sshKeyPaths or null;
    ageSshKeyCommand = identity.sshKeyCommand or null;
    gnupgHome = identity.gnupgHome or null;
    keepGenerations = installer.keepGenerations or 1;
    useTmpfs = installer.useTmpfs or false;
    logging = {
      keyImport = builtins.elem "keyImport" logs;
      secretChanges = builtins.elem "secretChanges" logs;
    };
  }
