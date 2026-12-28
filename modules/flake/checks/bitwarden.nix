# Holds the mirror refusals of ../safix/bitwarden.nix against fleets built to
# break each one, and holds the boundary of what evaluation is allowed to claim.
#
# Every fixture is synthetic and no vault exists. That is deliberate rather than
# incidental: the vault half of a mapping is content of a remote service, and
# nothing here may reach it. A fixture whose vault were real would make this
# file's passing depend on a session being present, which is precisely the
# property the surface is designed not to have — and would point a build at
# somebody's own vault.
#
# Each refusal is asserted as the message it produces, against a literal, and
# the well-formed declaration is asserted to produce none. The pair is what binds
# them: a refusal that stopped firing empties its own field, and a refusal that
# fired naming the wrong party fails the literal.
#
# The drill runs `refuseScript` — the same bytes `mkMessageCheck` runs — over a
# perturbed declaration, so the severity claim is executed rather than described.
#
# ── what this cannot check ──
# That the item exists, that the folder does, that either side holds a value, or
# that the client is unlocked — or even logged in. All four need a reachable
# vault and a session, and a build that asserted any of them would be asserting
# something about whichever vault happened to be in reach.
#
# Nor whether a declared `server` is the one the client reports reaching. That
# comparison needs the client's own answer, so it is `Error::BitwardenServerMismatch`
# at run time and `crates/safix/tests/bitwarden.rs`'s
# `a_declared_server_that_is_not_reached_refuses_before_any_read` is where it
# lives. Evaluation refuses nothing about the server, because there is no server
# safix could name that would be right.
#
# ── severity: proven by perturbation, one drill per claim ──
# Dropping `unresolvableSafixSide` from the list `violationsOf` returns empties
# `unknownUserMessages` and `unknownNameMessages` and moves no other field.
# Dropping `twoProducers` empties `pullOntoGeneratedMessages` and
# `twoWayOntoGeneratedMessages`, and leaves `pushOntoGeneratedMessages` empty as
# it already is: a push onto a generated entry is not a second producer, because
# safix's side is the one being read.
# Dropping `twoMappingsOneItem` empties `oneItemMessages`.
# Dropping `reservedId` from the list empties `reservedIdMessages`' three fields,
# one per reserved word a mapping id may collide with; replacing `reserved.ids`
# with an inline literal `[ "clan" "keepassxc" "all" ]` empties its `bitwarden`
# field alone while the other two stay populated, which is the evidence the list
# is read from one place rather than restated per module.
# Dropping `unsupportedField` empties `tagsMessages` and the field half of
# `bothFaultsMessages` and moves no other field, which is the
# evidence a declared `tags` is refused rather than dropped; and changing
# ../safix/fields.nix's `channels.bitwarden.tags` from `"unsupported"` to
# `"stdin"` empties `tagsMessages` alone — which is the evidence the refusal is
# driven by the shared table rather than by a hard-coded field name.
# Judging `unsupportedField` or `reservedId` over the sound mappings rather than
# over every declared one empties the second half of `bothFaultsMessages`, which
# is the claim that a mapping with two faults hears about both.
# Dropping the `resolve.violations` short-circuit fills `brokenCustody` with
# mirror sentences about a fleet whose custody has not resolved, which is one
# fault producing two unrelated messages.
# Removing the mode enum lets `badMode` evaluate rather than throw.
# Forking `capabilities` in ../safix/bitwarden.nix from ../safix/fields.nix's own
# row turns `capabilitiesAreTheSharedTable` false.
# Declaring `folder` as a `str` rather than a `nullOr str` turns
# `rootFolderTypechecks` false, which is how "null means the vault's root" is
# evaluated against the option tree rather than asserted in prose.
#
# ── where the real client is driven ──
# Not here. This file is evaluation alone, and the runtime checks beside it
# drive the stand-in `crates/safix/tests/support/bw-stub.rs`, because `bw`
# reaches a session only through a server and a `nix build` has no network. What
# a stand-in cannot establish, that the argument vector means to the real client
# what safix thinks it means, is what ./bitwarden-vaultwarden.nix asks: its
# `safix-bitwarden-vaultwarden` runs the pinned `bitwarden-cli` against a
# Vaultwarden server on virtual machines of its own. The claims it makes are in
# its header, and passing this file says nothing about them.
{
  perSystem =
    {
      pkgs,
      lib,
      ...
    }:
    let
      bitwarden = import ../safix/bitwarden.nix { inherit lib; };
      resolve = import ../safix/resolve.nix { inherit lib; };
      types = import ../safix/types.nix { inherit lib; };
      safixChecks = import ../safix/checks.nix { inherit lib; };
      mkStructuralCheck = import ./mk-structural-check.nix pkgs;

      # Typed through the real option types, so a fixture cannot pass by omitting
      # a field the option system would have supplied, and an option rename
      # breaks this file along with the rest.
      typed =
        optionType: definition:
        (lib.evalModules {
          modules = [
            { options.value = lib.mkOption { type = optionType; }; }
            { value = definition; }
          ];
        }).config.value;

      fleetOf = users: typed (lib.types.attrsOf types.profile) users;

      # Local rather than exported from ../safix/options.nix: that file is not
      # standalone-evaluable outside the full flake-parts module, the way
      # ./keepassxc.nix's own `recordOf` already is not either.
      recordOf =
        record:
        typed (lib.types.submodule {
          options = {
            server = lib.mkOption {
              type = lib.types.nullOr lib.types.str;
              default = null;
            };
            mappings = lib.mkOption {
              type = lib.types.attrsOf bitwarden.mapping;
              default = { };
            };
          };
        }) record;

      # One fleet for every fixture, so a message that names the wrong person is
      # a failure rather than a coincidence. alice holds a hand-set entry and a
      # generated one; bob holds a hand-set entry alone.
      fleet = fleetOf {
        alice = {
          recipient = "age1fixtureaaa00000000000000000000000000000000000000000000000";
          private.tok = { };
          private.minted.generator.script = ''printf '%s' x > "$out/minted"'';
          private.minted.generator.files.minted-pub.secret = false;
          private.minted-pub = { };
        };
        bob = {
          recipient = "age1fixturebbb00000000000000000000000000000000000000000000000";
          private.tok = { };
        };
      };

      # A fleet whose custody does not resolve: a grant to nobody. Used to hold
      # the short-circuit — while custody is broken the mirror says nothing.
      brokenFleet = fleetOf {
        alice = {
          recipient = "age1fixtureaaa00000000000000000000000000000000000000000000000";
          private.tok = { };
          sharedWith.nobody.tok = { };
        };
      };

      # `fields` and `folder` are curried ahead of the positional endpoints for
      # the reason ./keepassxc.nix's `mappingWith` curries its own: a nix
      # function cannot take an optional positional argument, so `mapping` is
      # the folderless, fieldless form and every fixture that needs neither
      # reads as it would have before either existed.
      mappingWith = folder: fields: mode: user: name: item: {
        inherit mode;
        safix = { inherit user name; };
        bitwarden = { inherit folder item fields; };
      };

      mapping = mappingWith null { };

      violations = fleet': record: bitwarden.violationsOf { users = fleet'; } (recordOf record);

      sound = {
        server = null;
        mappings = {
          push = mapping "safix-to-bitwarden" "alice" "tok" "pushed";
          pull = mapping "bitwarden-to-safix" "bob" "tok" "pulled";
          both = mappingWith "fleet" { } "two-way" "alice" "tok" "both";
          copy = mapping "backup" "alice" "minted" "copied";
        };
      };

      # `tryEval` catches the enum's refusal, which is a throw rather than a
      # message: a mode outside the four is refused by the type before any rule
      # in `violationsOf` could look at it.
      badMode =
        (builtins.tryEval (
          builtins.deepSeq (recordOf {
            mappings.a = mapping "push" "alice" "tok" "pushed";
          }) "resolved"
        )).success;

      # A folderless mapping typechecks, which is how "null means the vault's
      # root" is held against the option tree. Declaring `folder` as a `str`
      # turns this false.
      rootFolderTypechecks =
        (builtins.tryEval (
          builtins.deepSeq (recordOf {
            mappings.a = mapping "safix-to-bitwarden" "alice" "tok" "pushed";
          }) "resolved"
        )).success;

      drill =
        pkgs.runCommand "safix-bitwarden-drill"
          { meta.description = "severity drill: safix-bitwarden-refusals"; }
          ''
            messages=$(mktemp)
            printf '%s\n' ${
              lib.escapeShellArg (
                builtins.head (violations fleet { mappings.a = mapping "two-way" "carol" "tok" "x"; })
              )
            } > "$messages"

            if ${safixChecks.refuseScript pkgs} "$messages" "subject" 2> refused; then
              echo "the refusal script accepted a non-empty message list" >&2
              exit 1
            fi
            grep -q "which flake.safix.users does not declare" refused
            grep -q "subject" refused

            : > "$messages"
            ${safixChecks.refuseScript pkgs} "$messages" "subject"
            touch "$out"
          '';
    in
    {
      checks.safix-bitwarden = mkStructuralCheck {
        name = "safix-bitwarden";
        actual = {
          modes = bitwarden.modes;

          # Which modes make safix's side a destination, read off the same
          # predicate the refusal reads. A mode added to the list above without a
          # decision about this fails here rather than at somebody's terminal.
          pullCapable = map bitwarden.pullCapable bitwarden.modes;

          # The address every report and every refusal names, in both its
          # branches. Asserted here as well as in `Bitwarden::address_of`'s own
          # unit test, because the two sides have to agree and neither is the
          # other's oracle.
          rootAddress = bitwarden.itemPathOf (mapping "backup" "alice" "tok" "router");
          folderAddress = bitwarden.itemPathOf (mappingWith "fleet" { } "backup" "alice" "tok" "router");

          carriedFields = bitwarden.carriedFields;

          soundMessages = violations fleet sound;

          unknownUserMessages = violations fleet {
            mappings.a = mapping "safix-to-bitwarden" "carol" "tok" "x";
          };

          unknownNameMessages = violations fleet {
            mappings.a = mapping "safix-to-bitwarden" "alice" "absent" "x";
          };

          pullOntoGeneratedMessages = violations fleet {
            mappings.a = mapping "bitwarden-to-safix" "alice" "minted" "minted";
          };

          # Dropping `publicPulled` empties this. The modes that only read safix's
          # side are declared beside the two refused and are not named.
          ontoPublicMessages = violations fleet {
            mappings = {
              a = mapping "bitwarden-to-safix" "alice" "minted-pub" "a";
              b = mapping "two-way" "alice" "minted-pub" "b";
              c = mapping "safix-to-bitwarden" "alice" "minted-pub" "c";
              d = mapping "backup" "alice" "minted-pub" "d";
            };
          };

          twoWayOntoGeneratedMessages = violations fleet {
            mappings.a = mapping "two-way" "alice" "minted" "minted";
          };

          # A push onto a generated entry is the ordinary case: the generator is
          # the value's only producer and the vault receives a copy of what it
          # produced. `backup` is the same shape and is asserted by `sound`.
          pushOntoGeneratedMessages = violations fleet {
            mappings.a = mapping "safix-to-bitwarden" "alice" "minted" "minted";
          };

          # One item reached by two mappings that differ on the safix side, so
          # the duplicate is the vault half and nothing else.
          oneItemMessages = violations fleet {
            mappings = {
              a = mapping "safix-to-bitwarden" "alice" "tok" "pushed";
              b = mapping "safix-to-bitwarden" "bob" "tok" "pushed";
            };
          };

          # And the same two items under different folders are two addresses
          # rather than one. Without this the field above is satisfied by a rule
          # that grouped on the item name alone, which would refuse a fleet that
          # legitimately holds one name in two folders.
          oneItemAcrossFoldersMessages = violations fleet {
            mappings = {
              a = mappingWith "fleet" { } "safix-to-bitwarden" "alice" "tok" "pushed";
              b = mappingWith "people" { } "safix-to-bitwarden" "bob" "tok" "pushed";
            };
          };

          reservedIdMessages = {
            clan = violations fleet {
              mappings.clan = mapping "safix-to-bitwarden" "alice" "tok" "pushed";
            };
            bitwarden = violations fleet {
              mappings.bitwarden = mapping "safix-to-bitwarden" "alice" "tok" "pushed";
            };
            all = violations fleet {
              mappings.all = mapping "safix-to-bitwarden" "alice" "tok" "pushed";
            };
          };

          # Two faults in one mapping, both reported. `a`'s safix side does not
          # resolve and its id is reserved; `b`'s safix side does not resolve and
          # it declares a field this transport cannot carry. Both second faults
          # are judged over every declared mapping, so the first does not
          # suppress them.
          bothFaultsMessages = violations fleet {
            mappings = {
              all = mapping "two-way" "carol" "tok" "x";
              b = mappingWith null { tags = [ "work" ]; } "two-way" "carol" "tok" "y";
            };
          };

          # The one field this transport cannot carry at all, declared. Asserted
          # against the sentence rather than against a count, so a refusal that
          # fired naming the wrong field fails the literal.
          tagsMessages = violations fleet {
            mappings.a = mappingWith null { tags = [ "work" ]; } "safix-to-bitwarden" "alice" "tok" "pushed";
          };

          # The three fields this transport does carry, declared as literals and
          # sourced from another entry. Without this the field above is vacuous:
          # a rule that refused every declaration would satisfy it. `{ entry = …
          # }` is permitted here where the keepassxc target refuses it, because
          # this transport's fields travel standard input and never an argument
          # vector, and this field is what holds that.
          soundFieldsMessages = violations fleet {
            mappings.a = mappingWith null {
              username = "alice@example.com";
              url = "https://grafana.example.invalid";
              notes = {
                entry = "grafana-note";
              };
            } "safix-to-bitwarden" "alice" "tok" "pushed";
          };

          # The table this module refuses on is the shared one rather than a
          # copy of it, which is what stops the two from being forked.
          capabilities = bitwarden.capabilities;
          capabilitiesAreTheSharedTable =
            bitwarden.capabilities == (import ../safix/fields.nix { inherit lib; }).channels.bitwarden;

          # A declaration with no mapping is what a consumer who does not use
          # this evaluates, and it must be silent — including with no server
          # named, because that is the same consumer.
          emptyMirrorMessages = violations fleet { };

          # A mapping with no server named produces no message either, and this
          # is the whole of the optional server at evaluation: an undeclared
          # server is a working configuration rather than a missing declaration.
          noServerMessages = violations fleet {
            mappings.a = mapping "safix-to-bitwarden" "alice" "tok" "pushed";
          };

          brokenCustody = violations brokenFleet {
            mappings.a = mapping "safix-to-bitwarden" "carol" "tok" "x";
          };

          # Without this the field above is vacuous: an empty message list proves
          # the short-circuit only if the fleet it was computed over is one
          # custody actually refuses.
          brokenCustodyIsBroken = resolve.violations { users = brokenFleet; } != [ ];

          badMode = badMode;
          rootFolderTypechecks = rootFolderTypechecks;
        };
        expected = {
          modes = [
            "safix-to-bitwarden"
            "bitwarden-to-safix"
            "two-way"
            "backup"
          ];

          pullCapable = [
            false
            true
            true
            false
          ];

          rootAddress = "router";
          folderAddress = "fleet/router";

          carriedFields = [
            "username"
            "url"
            "notes"
          ];

          soundMessages = [ ];

          unknownUserMessages = [
            "flake.safix.bitwarden.mappings.a names the user 'carol', which flake.safix.users does not declare"
          ];

          unknownNameMessages = [
            "flake.safix.bitwarden.mappings.a names the secret 'absent', which flake.safix.users.alice does not hold"
          ];

          pullOntoGeneratedMessages = [
            "flake.safix.bitwarden.mappings.a is bitwarden-to-safix into flake.safix.users.alice.minted, which a generator also produces — two producers for one value, and the winner is whichever ran last"
          ];

          ontoPublicMessages = [
            "flake.safix.bitwarden.mappings.a is bitwarden-to-safix into flake.safix.users.alice.minted-pub, which is a public output: only its generator writes it, and a value from another place would not belong to what it minted"
            "flake.safix.bitwarden.mappings.b is two-way into flake.safix.users.alice.minted-pub, which is a public output: only its generator writes it, and a value from another place would not belong to what it minted"
          ];

          twoWayOntoGeneratedMessages = [
            "flake.safix.bitwarden.mappings.a is two-way into flake.safix.users.alice.minted, which a generator also produces — two producers for one value, and the winner is whichever ran last"
          ];

          pushOntoGeneratedMessages = [ ];

          oneItemMessages = [
            "flake.safix.bitwarden.mappings a and b both name the item pushed"
          ];

          oneItemAcrossFoldersMessages = [ ];

          reservedIdMessages = {
            clan = [
              "flake.safix.bitwarden.mappings.clan is named 'clan', which sync and audit read as a target keyword rather than a mapping name"
            ];
            bitwarden = [
              "flake.safix.bitwarden.mappings.bitwarden is named 'bitwarden', which sync and audit read as a target keyword rather than a mapping name"
            ];
            all = [
              "flake.safix.bitwarden.mappings.all is named 'all', which sync and audit read as a target keyword rather than a mapping name"
            ];
          };

          bothFaultsMessages = [
            "flake.safix.bitwarden.mappings.all names the user 'carol', which flake.safix.users does not declare"
            "flake.safix.bitwarden.mappings.b names the user 'carol', which flake.safix.users does not declare"
            "flake.safix.bitwarden.mappings.all is named 'all', which sync and audit read as a target keyword rather than a mapping name"
            "flake.safix.bitwarden.mappings.b declares the field 'tags', which the bitwarden target cannot carry: this vault has no tag concept, only folders and collections, so a declared tag would either be silently dropped or mean something the declaration did not say"
          ];

          tagsMessages = [
            "flake.safix.bitwarden.mappings.a declares the field 'tags', which the bitwarden target cannot carry: this vault has no tag concept, only folders and collections, so a declared tag would either be silently dropped or mean something the declaration did not say"
          ];

          soundFieldsMessages = [ ];

          capabilities = {
            username = "stdin";
            url = "stdin";
            notes = "stdin";
            tags = "unsupported";
          };
          capabilitiesAreTheSharedTable = true;

          emptyMirrorMessages = [ ];
          noServerMessages = [ ];
          brokenCustody = [ ];
          brokenCustodyIsBroken = true;
          badMode = false;
          rootFolderTypechecks = true;
        };
      };

      checks.safix-bitwarden-drill = drill;
    };
}
