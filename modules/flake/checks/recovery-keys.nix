# Holds `flake.safix.recoveryKeys` against fleets a `safix.toml` cannot
# declare: machines, groups, organizations, silos and a vault. What both forms
# can declare is ./declaration-file.nix's `recovery-keys` fixture and the
# refused fixtures beside it, which hold the two resolvers to one projection.
#
# Every fleet goes through the real submodules, as ./subjects.nix does and for
# its reason. A refusal is asserted twice: its message, and that resolving the
# fleet throws.
{
  perSystem =
    { pkgs, lib, ... }:
    let
      resolve = import ../safix/resolve.nix { inherit lib; };
      policy = import ../safix/policy.nix { inherit lib; };
      types = import ../safix/types.nix { inherit lib; };
      mkStructuralCheck = import ./mk-structural-check.nix pkgs;

      typed =
        type: definition:
        (lib.evalModules {
          modules = [
            { options.value = lib.mkOption { type = lib.types.attrsOf type; }; }
            { value = definition; }
          ];
        }).config.value;

      keyOf = name: "age1fixture-${name}-0000000000000000000000000000000000";

      offsite = {
        recipient = keyOf "offsite";
        note = "the safe deposit box";
      };

      fleetOf =
        records:
        lib.mapAttrs (field: type: typed type (records.${field} or { })) {
          users = types.profile;
          catalogue = types.entry;
          machines = types.machine;
          groups = types.group;
          organizations = types.organization;
          silos = types.silo;
          recoveryKeys = types.recoveryKey;
        };

      person = name: fields: { recipient = keyOf name; } // fields;
      recoverable.recoverableBy = [ "offsite" ];

      fires = value: !(builtins.tryEval (builtins.deepSeq value value)).success;
      refusal = fleet: {
        messages = resolve.violations fleet;
        throws = fires (resolve.placementsOf fleet);
      };

      # Everything a run reads off a fleet, for comparing two of them whole.
      projectionOf =
        fleet:
        builtins.toJSON [
          (resolve.placementsOf fleet)
          (resolve.audiencesOf fleet)
          (resolve.delegationOf fleet)
          (resolve.generatorPlanOf fleet)
          (policy.render fleet)
        ];

      people = {
        users.alice = person "alice" {
          private.token = { };
          private.other = { };
        };
      };

      granted = fleetOf {
        users.alice = person "alice" {
          private.token = recoverable;
          sharedWith.server.token = { };
          sharedWith.crew.token = { };
          escrowedTo = [ "acme" ];
        };
        users.bob = person "bob" { };
        machines.server.recipient = keyOf "server";
        groups.crew.members = [ "bob" ];
        organizations.acme.custody.acme-escrow.key = keyOf "acme-escrow";
        recoveryKeys = { inherit offsite; };
      };
      grantedToken = (resolve.placementsOf granted).alice.token;

      vaulted = fleetOf {
        users.alice = person "alice" { private.token = recoverable; };
        recoveryKeys = { inherit offsite; };
      }
      // {
        namingKey = lib.concatStrings (lib.replicate 64 "a");
      };
      vaultedToken = (resolve.placementsOf vaulted).alice.token;

      # Two groups one silo set holds apart, one member each.
      siloed =
        recoveryKeys: aliceKey: bobKey:
        fleetOf {
          users.alice = person "alice" { private.payroll.recoverableBy = [ aliceKey ]; };
          users.bob = person "bob" { private.tender.recoverableBy = [ bobKey ]; };
          groups.staff.members = [ "alice" ];
          groups.contractors.members = [ "bob" ];
          silos.corp.groups = [
            "contractors"
            "staff"
          ];
          inherit recoveryKeys;
        };

      misplaced =
        fields:
        refusal (
          fleetOf (
            {
              users.alice = person "alice" { private.token = { }; };
              recoveryKeys = { inherit offsite; };
            }
            // fields
          )
        );
    in
    {
      checks.safix-recovery-keys = mkStructuralCheck {
        name = "safix-recovery-keys";
        actual = {
          # Declared and named by nothing, against not declared at all.
          unnamedIsInert =
            projectionOf (fleetOf people)
            == projectionOf (fleetOf (people // { recoveryKeys = { inherit offsite; }; }));

          granted = {
            inherit (grantedToken) file recoverableBy;
            inherit ((resolve.audiencesOf granted).${grantedToken.file}) audience recipients;
          };
          namesNoSubject = builtins.elem "offsite" (resolve.delegationOf granted).subjects;

          vaulted = {
            opaque = vaultedToken.file != vaultedToken.logicalFile;
            inherit (vaultedToken) logicalFile;
            inherit ((resolve.audiencesOf vaulted).${vaultedToken.logicalFile}) recipients;
          };

          oneKeyAcrossASilo = refusal (siloed { inherit offsite; } "offsite" "offsite");
          oneKeyPerSide =
            resolve.violations (
              siloed {
                inherit offsite;
                vault = {
                  recipient = keyOf "vault";
                  note = "the bank";
                };
              } "offsite" "vault"
            );

          grantedTo = misplaced {
            users.alice = person "alice" {
              private.token = { };
              sharedWith.offsite.token = { };
            };
          };
          inAGroup = misplaced { groups.crew.members = [ "offsite" ]; };
          calledLikeAMachine = misplaced { machines.offsite.recipient = keyOf "server"; };
          calledLikeAGroup = misplaced { groups.offsite.members = [ "alice" ]; };
          isAMachinesRecipient = misplaced { machines.server.recipient = keyOf "offsite"; };
          isACustodyKey = misplaced {
            organizations.acme.custody.acme-escrow.key = keyOf "offsite";
          };
        };

        expected = {
          unnamedIsInert = true;

          granted = {
            file = "secrets/safix/shared/@crew,alice,offsite,server/secrets.yaml";
            recoverableBy = [ "offsite" ];
            audience = [
              "@crew"
              "alice"
              "offsite"
              "server"
            ];
            recipients = [
              (keyOf "bob")
              (keyOf "alice")
              (keyOf "acme-escrow")
              (keyOf "offsite")
              (keyOf "server")
            ];
          };
          namesNoSubject = false;

          vaulted = {
            opaque = true;
            logicalFile = "secrets/safix/shared/alice,offsite/secrets.yaml";
            recipients = [
              (keyOf "alice")
              (keyOf "offsite")
            ];
          };

          oneKeyAcrossASilo = {
            messages = [
              "flake.safix.recoveryKeys.offsite is named across silo set flake.safix.silos.corp: by flake.safix.users.bob's 'tender' on the flake.safix.groups.contractors side and by flake.safix.users.alice's 'payroll' on the flake.safix.groups.staff side. Whoever holds that key would read both sides; declare one recovery key per side and name each only in its own side's entries."
            ];
            throws = true;
          };
          oneKeyPerSide = [ ];

          grantedTo = {
            messages = [
              "flake.safix.users.alice.sharedWith names flake.safix.recoveryKeys.offsite, which holds nothing and cannot be granted to; name it in the entry's recoverableBy"
            ];
            throws = true;
          };
          inAGroup = {
            messages = [
              "flake.safix.groups.crew.members names flake.safix.recoveryKeys.offsite, which is a key rather than a member; an entry it is to open names it in recoverableBy"
            ];
            throws = true;
          };
          calledLikeAMachine = {
            messages = [
              "'offsite' is declared as more than one kind of subject, by flake.safix.machines and flake.safix.recoveryKeys; people, machines, services, groups, organizations and recovery keys share one name space"
            ];
            throws = true;
          };
          calledLikeAGroup = {
            messages = [
              "'offsite' is declared as more than one kind of subject, by flake.safix.groups and flake.safix.recoveryKeys; people, machines, services, groups, organizations and recovery keys share one name space"
            ];
            throws = true;
          };
          isAMachinesRecipient = {
            messages = [
              "flake.safix.recoveryKeys.offsite declares a recipient that flake.safix.machines.server also declares; a recovery key opens only the entries that name it, so mint a key of its own"
            ];
            throws = true;
          };
          isACustodyKey = {
            messages = [
              "flake.safix.recoveryKeys.offsite declares a recipient that flake.safix.organizations.acme also declares; a recovery key opens only the entries that name it, so mint a key of its own"
            ];
            throws = true;
          };
        };
      };
    };
}
