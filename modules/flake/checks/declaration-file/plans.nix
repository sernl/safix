{
  lib,
  pkgs,
  dump,
  moduleForm,
  fixtures,
  fleet,
}:
let
  rejectedFleet =
    name: native: declaration:
    let
      fleetPlan =
        (moduleForm {
          flake.safix = lib.recursiveUpdate {
            users.alice.recipient = "age1fixturedeclaaa0000000000000000000000000000000000000000000000";
            machines.web.recipient = "age1web";
          } native;
        }).config.flake.safix.lib.installation
          { machine = "web"; };
      project = pkgs.writeTextDir "safix.toml" ''
        [project]
        name = "refused"
        revision = "1.0"
        [users.alice]
        recipient = "age1fixturedeclaaa0000000000000000000000000000000000000000000000"
        [machines.web]
        recipient = "age1web"
        ${declaration}
      '';
    in
    if (builtins.tryEval (builtins.deepSeq fleetPlan true)).success then
      throw "Nix accepted ${name}"
    else
      ''
        if ${dump} plan ${project} web ""; then
          echo 'Rust accepted ${name}' >&2
          exit 1
        fi
      '';
  rejected = name: native: rejectedFleet name { machines.web = native; };

  compare =
    name: root: projection: machine: user:
    let
      expected = projection.installation { inherit machine user; };
    in
    ''
      ${dump} plan ${root} ${machine} "${if user == null then "" else user}" > rust/${name}.json
      ${dump} canonicalize ${pkgs.writeText name (builtins.toJSON expected)} nix/${name}.json
      diff <(tr ',' '\n' < nix/${name}.json) <(tr ',' '\n' < rust/${name}.json)
    '';
  make =
    { delivery, phase }:
    let
      name = "${phase}-${delivery}";
      boot = phase == "bootloader";
      person = "age1fixturedeclaaa0000000000000000000000000000000000000000000000";
      host = "age1web";
      project = pkgs.writeTextDir "safix.toml" ''
        [project]
        name = "plan"
        revision = "1.0"
        [users.alice]
        recipient = "${person}"
        per_host.web.omit.key = {}
        per_tag.edge.force.extra = {mode = "0600", path = "/srv/one"}
        [users.early]
        recipient = "age1early"
        [machines.web]
        recipient = "${host}"
        tags = ["edge"]
        identity = {key_file = "/etc/key", ssh_key_paths = [], ssh_key_command = ["/bin/key", "read"], gnupg_home = "/var/keys"}
        installer = {keep_generations = 0, log = ["key_import"], accept_hibernation = true, accept_unencrypted_identity = true, initrd_identity = "early"}
        templates.env = {content = "EXTRA=<safix:extra>", uid = 42, gid = 81, reload_units = ["api.service"], delivery = "${delivery}"}
        converted_secrets.cert = {from = "extra", type = "x509_certificate", format = "der", path = "/srv/cert", mode = "0440", owner = "api", group = "keys"}
        [profiles.default]
        KEY = {held_by = "alice", shared_with = ["web"], needed_for = "${phase}", accept_unencrypted_boot = ${lib.boolToString boot}}
        EXTRA = {held_by = "alice", shared_with = ["web"], delivery = "${delivery}", restart_units = ["api.service"]}
      '';
      native =
        (moduleForm {
          flake.safix = {
            users.alice = {
              recipient = person;
              perHost.web.omit.key = { };
              perTag.edge.force.extra = {
                mode = "0600";
                path = _: "/srv/one";
              };
              private.key = {
                neededFor = phase;
                acceptUnencryptedBoot = boot;
              };
              private.extra = {
                inherit delivery;
                restartUnits = [ "api.service" ];
              };
              sharedWith.web = {
                key = { };
                extra = { };
              };
            };
            users.early.recipient = "age1early";
            machines.web = {
              recipient = host;
              tags = [ "edge" ];
              identity = {
                keyFile = "/etc/key";
                sshKeyPaths = [ ];
                sshKeyCommand = [
                  "/bin/key"
                  "read"
                ];
                gnupgHome = "/var/keys";
              };
              installer = {
                keepGenerations = 0;
                log = [ "keyImport" ];
                acceptHibernation = true;
                acceptUnencryptedIdentity = true;
                initrdIdentity = "early";
              };
              templates.env = {
                content = "EXTRA=<safix:extra>";
                uid = 42;
                gid = 81;
                reloadUnits = [ "api.service" ];
                inherit delivery;
              };
              convertedSecrets.cert = {
                from = "extra";
                type = "x509_certificate";
                format = "der";
                path = "/srv/cert";
                mode = "0440";
                owner = "api";
                group = "keys";
              };
            };
          };
        }).config.flake.safix.lib;
    in
    compare name project native "web" null + compare "${name}-user" project native "web" "alice";
in
compare "fleet-system" (fixtures + "/fleet") fleet "web" null
+ compare "fleet-person" (fixtures + "/fleet") fleet "web" "alice"
+ compare "fleet-alone" (fixtures + "/fleet") fleet "alice" "alice"
+ compare "fleet-pending" (fixtures + "/fleet") fleet "spare" null
+ rejected "undeclared initrd subject" {
  installer.initrdIdentity = "unknown";
} ''installer.initrd_identity = "unknown"''
+ rejected "ordinary identity for early boot" {
  installer.initrdIdentity = "web";
} ''installer.initrd_identity = "web"''
+
  rejectedFleet "alias for ordinary identity"
    {
      machines.web.installer.initrdIdentity = "early";
      users.early.recipient = "age1web";
    }
    ''
      installer.initrd_identity = "early"
      [users.early]
      recipient = "age1web"
    ''
+
  rejectedFleet "one early identity for two machines"
    {
      machines.web.installer.initrdIdentity = "early";
      machines.db = {
        recipient = "age1db";
        installer.initrdIdentity = "early";
      };
      users.early.recipient = "age1early";
    }
    ''
      installer.initrd_identity = "early"
      [machines.db]
      recipient = "age1db"
      installer.initrd_identity = "early"
      [users.early]
      recipient = "age1early"
    ''
+ rejected "identity in the store" {
  identity.keyFile = "/nix/store/key";
} ''identity.key_file = "/nix/store/key"''
+ rejected "relative destination" {
  templates.env = {
    path = "etc/token";
    content = "data";
  };
} ''templates.env = {path = "etc/token", content = "data"}''
+ rejected "malformed permissions" {
  templates.env = {
    mode = "0800";
    content = "data";
  };
} ''templates.env = {mode = "0800", content = "data"}''
+ rejected "conversion missing its source" {
  convertedSecrets.cert = {
    from = "absent";
    type = "x509_certificate";
  };
} ''converted_secrets.cert = {from = "absent", type = "x509_certificate"}''
+ rejected "negative retention" {
  installer.keepGenerations = -1;
} "installer.keep_generations = -1"
+
  lib.concatMapStrings
    (
      phase:
      lib.concatMapStrings (delivery: make { inherit phase delivery; }) [
        "copy"
        "link"
      ]
    )
    [
      "services"
      "users"
      "activation"
      "initrd"
      "bootloader"
    ]
