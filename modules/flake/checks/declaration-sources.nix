# Editing needs to distinguish a native definition of the same record from
# one contributed by the declaration file, without forcing either's fields.
{ lib, inputs, ... }:
let
  root = inputs.self;
  file = ./declaration-file/fixtures/minimal/safix.toml;
  parts =
    modules:
    (inputs.flake-parts.lib.mkFlake { inherit inputs; } {
      systems = [ ];
      imports = [ ../safix ] ++ modules;
    }).safix.lib;
  plain = modules: (import ../../../lib { inherit lib; }).mkVault { inherit modules root; };
  exercise =
    project:
    let
      mixed = project [
        { flake.safix.declarationFile = file; }
        {
          _file = "another/safix.toml";
          flake.safix.users = {
            alice = lib.mkIf true { carries = throw "forced carries"; };
            disabled = lib.mkIf false (throw "forced disabled user");
            bob = lib.mkMerge [
              { recipient = throw "forced recipient"; }
              { private = throw "forced private entries"; }
            ];
            carol = _: { recipient = throw "called a function"; };
          };
          flake.safix.groups.ops.members = throw "forced group members";
        }
        { flake.safix.groups.ops = lib.mkForce { members = throw "forced members"; }; }
      ];
      inherit (mixed.declarationSources) users groups path;
    in
    {
      absent = !(project [ ] ? declarationSources);
      location = path == toString file;
      names = builtins.attrNames users;
      imported = builtins.length (builtins.filter (def: def.fromFile) users.alice);
      other = map (def: def.file) (builtins.filter (def: !def.fromFile) users.alice);
      fields = lib.sort builtins.lessThan (lib.concatMap (def: def.fields) users.bob);
      function = (builtins.head users.carol).fields;
      forced = map (def: def.fields) groups.ops;
    };
  expected = {
    absent = true;
    location = true;
    names = [
      "alice"
      "bob"
      "carol"
    ];
    imported = 1;
    other = [ "another/safix.toml" ];
    fields = [
      "private"
      "recipient"
    ];
    function = null;
    forced = [ [ "members" ] ];
  };
in
{
  perSystem = { pkgs, ... }: {
    checks.safix-declaration-sources = import ./mk-structural-check.nix pkgs {
      name = "safix-declaration-sources";
      actual = {
        parts = exercise parts;
        plain = exercise plain;
      };
      expected = {
        parts = expected;
        plain = expected;
      };
    };
  };
}
