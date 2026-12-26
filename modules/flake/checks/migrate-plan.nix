# Evaluates the declarations `safix migrate plan` generates from each of the
# three tools' documented examples, under ./migrate-plan/<tool>/, through
# `mkVault`, and compares every entry's declared recipients with the keys the
# source tool encrypts that entry to, read from the tool's own configuration.
#
# Each declarations.nix is the command's output for the fixture beside it; the
# integration test `the_committed_declarations_are_what_the_generator_writes`
# in crates/safix/tests/migrate_plan.rs regenerates each one and fails when the
# committed file differs, so this check holds the generator's output and not a
# hand-written copy of it.
{ lib, ... }:
let
  mkVault = (import ../../../lib { inherit lib; }).mkVault;
  fixtures = ./migrate-plan;
  sorted = lib.sort (a: b: a < b);

  # Every entry any person holds or is granted, with its file's recipients.
  declared =
    tool:
    let
      projection = mkVault {
        modules = [ (fixtures + "/${tool}/declarations.nix") ];
        root = "";
      };
    in
    lib.foldl' (held: placements: held // placements) { } (
      lib.mapAttrsToList (
        _: lib.mapAttrs (_: placement: sorted projection.audiences.${placement.file}.recipients)
      ) projection.placements
    );

  # How the entries a source tool installs other than by a link into its own
  # store after users exist are declared to arrive.
  arrival =
    tool:
    let
      projection = mkVault {
        modules = [ (fixtures + "/${tool}/declarations.nix") ];
        root = "";
      };
      held = lib.foldl' (held: placements: held // placements) { } (
        builtins.attrValues projection.placements
      );
    in
    lib.filterAttrs (
      _: a:
      a != {
        delivery = "link";
        neededFor = "services";
      }
    ) (lib.mapAttrs (_: placement: { inherit (placement) delivery neededFor; }) held);

  # What agenix-rekey's generator tags and intermediary marks become.
  selection =
    tool:
    let
      projection = mkVault {
        modules = [ (fixtures + "/${tool}/declarations.nix") ];
        root = "";
      };
    in
    lib.mapAttrs
      (_: placement: {
        inherit (placement) intermediary;
        tags = if placement.generator == null then [ ] else placement.generator.tags;
      })
      (lib.foldl' (held: placements: held // placements) { } (builtins.attrValues projection.placements));

  subjects = tool: builtins.fromTOML (builtins.readFile (fixtures + "/${tool}/subjects.toml"));

  # agenix: the rules file's publicKeys, by the entry each file becomes.
  agenixRules = import (fixtures + "/agenix/secrets.nix");
  agenixExpected = lib.mapAttrs (_: file: sorted agenixRules.${file}.publicKeys) {
    passwordfile-user1 = "passwordfile-user1.age";
    leading-hyphen = "-leading-hyphen-filename.age";
    named-owner = "secret1.age";
    secret2 = "secret2.age";
    armored-secret = "armored-secret.age";
  };

  # agenix-rekey: the master identity's person, with every key the subjects
  # file names for them, and the host declaring the secret.
  rekeyHost = (import (fixtures + "/agenix-rekey/hosts.nix")).host1.config.age.rekey.hostPubkey;
  rekeyAudience = sorted ((subjects "agenix-rekey").users.alice.keys ++ [ rekeyHost ]);
  rekeyExpected = {
    root-pw-hash = rekeyAudience;
    wifi = rekeyAudience;
    # An intermediary is not rekeyed for its host, so the host is no recipient.
    signing-key = sorted (subjects "agenix-rekey").users.alice.keys;
  };

  # sops-nix: the recipients the SOPS file's own metadata names.
  sopsRecipients = sorted (
    map (stanza: stanza.recipient)
      (lib.importJSON (fixtures + "/sops-nix/secrets/example.json")).sops.age
  );
  sopsExpected = {
    example-key = sopsRecipients;
    my-secret = sopsRecipients;
  };
in
{
  perSystem =
    { pkgs, self', ... }:
    {
      checks.safix-migrate-plan-declarations = import ./mk-structural-check.nix pkgs {
        name = "migrate-plan-declarations";
        actual = {
          agenix = declared "agenix";
          agenix-rekey = declared "agenix-rekey";
          sops-nix = declared "sops-nix";
          selection = selection "agenix-rekey";
          arrival = lib.genAttrs [ "agenix" "agenix-rekey" "sops-nix" ] arrival;
        };
        expected = {
          agenix = agenixExpected;
          agenix-rekey = rekeyExpected;
          sops-nix = sopsExpected;
          selection = {
            root-pw-hash = {
              intermediary = false;
              tags = [ ];
            };
            signing-key = {
              intermediary = true;
              tags = [ ];
            };
            wifi = {
              intermediary = false;
              tags = [ "network" ];
            };
          };
          arrival = {
            agenix.named-owner = {
              delivery = "copy";
              neededFor = "services";
            };
            agenix-rekey = { };
            sops-nix.example-key = {
              delivery = "link";
              neededFor = "users";
            };
          };
        };
      };

      # The agenix walk of docs/guides/migrating-from-sops-nix-and-agenix.md,
      # whose blocks `./docs-snippets.nix` holds against the file run here.
      checks.safix-example-walk-migrating-from-agenix =
        pkgs.runCommand "safix-example-walk-migrating-from-agenix"
          {
            nativeBuildInputs = [
              self'.packages.safix
              pkgs.age
              pkgs.bash
              pkgs.git
              pkgs.jq
              pkgs.nix
              pkgs.openssh
            ];
            walk = ../../../examples/migrating-from-agenix;
            harness = ./walk-harness.sh;
            env = {
              WALK_PYTHON = "${pkgs.python3}/bin/python3";
              # The rules file is evaluated, and nothing is built or copied, so
              # the build needs no store of its own.
              NIX_CONFIG = "store = dummy://";
            };
            meta.description = "the commands of examples/migrating-from-agenix/walk.sh, run against the built command";
          }
          ''
            set -x
            work="$(cd "$TMPDIR" && pwd -P)"
            export HOME="$work/home"
            mkdir -p "$HOME" "$work/walk"
            git config --global user.name alice
            git config --global user.email alice@example.com
            git config --global init.defaultBranch main
            cd "$work/walk"
            bash "$harness" "$walk/walk.sh"
            touch "$out"
          '';
    };
}
