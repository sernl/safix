# Holds the generator rules of ../safix/resolve.nix, and the one thing about a
# declared generator that a build can settle: that the packages its script asks
# for exist.
#
# `runtimeInputs` names nixpkgs attributes as strings rather than holding
# packages, because the whole generator travels to the command as JSON through
# one `nix eval` and a derivation cannot cross that boundary. Strings are
# unchecked by construction, so `openssl` and `opensll` are equally well-typed
# and the second is discovered when an operator runs `safix generate` — at a
# rotation, which is the worst moment to learn that a declaration was never
# right. Resolving each name moves that discovery to a build.
#
# Resolution is by path rather than by attribute name, so a dotted
# `python3Packages.pyyaml` resolves the way it is written; `hasAttrByPath` forces
# the attribute's existence and never its value, so this costs nixpkgs'
# attribute set and not a single package's evaluation.
#
# ── what this cannot check ──
# That the script runs, or that what it prints is a usable value. Running a
# generator mints a secret, which is not something a build may do: it would need
# an identity, and its output would be a value in the store. `safix generate`
# refuses an empty value and runs the entry's `validation` fragment over a
# candidate, and those two are where a script's behaviour is judged.
#
# Every fixture is synthetic, and the resolver-facing half asserts against fleets
# written here rather than against whatever a consumer declares. The name
# resolver is asserted against a name nixpkgs has, a dotted path it has, a name
# it does not, and a dotted path whose first component exists and whose second
# does not. A predicate weakened to `pkgs ? name` passes the first three and
# fails the fourth; one weakened to a non-empty check passes all four.
#
# Each refusal is asserted twice — the message `generatorViolations` produces,
# against a literal, and that `generatorPlanOf` over that fleet actually throws
# rather than returning a plan. The pair is what binds them: `guardGenerators`
# throws exactly this list, so a refusal that stopped firing fails the second
# half, and one that fired naming the wrong generator fails the first.
#
# Severity: proven by perturbation, one drill per claim. Dropping any single name
# from the `structural` list in resolve.nix empties that rule's Messages field
# and turns its Fires field false, and moves no other field. Two are worth
# stating separately because they are not independent:
#   - Dropping `selfDependency` does not turn `selfDependencyFires` false by way
#     of the cycle refusal. `generatorEdges` drops the self-edge, so `topoSplit`
#     finds nothing stuck and the plan is returned; that is the defect the rule
#     was added for, and this is the fixture that holds it.
#   - `cycleMessages` covers the length-two case and must not move under that
#     drill: it is what says refusing self-dependency by name has not also
#     stopped the graph-level refusal from seeing a cycle an operator did write.
#
# Persisted prompts: dropping `persistShape` from `structural` empties
# `persistedNowhereMessages` and `persistedIntoPublicMessages` and turns both
# Fires fields false; dropping `allPersisted` from `scriptShape` puts the
# neither-script-nor-type refusal into `persistedMessages` and
# `guidePromptedMessages` and turns both Plans fields false. The prompted
# section of `docs/guides/generators.md` is held here as its nix block, which
# is `./generators/guide-prompted.nix` byte for byte and resolves with no
# violation; one changed character in either moves `guidePromptedBlock`.
#
# Two intermediary claims sit outside `structural`, because the refusal is a
# custody violation and the omission is a selection rule:
#   - Dropping `intermediaryReachesMachine` from `baseErrors` empties
#     `intermediaryToMachineMessages` and turns `intermediaryToMachineFires`
#     false, since nothing else stops a machine selecting the grant.
#   - Dropping `intermediaries` from `forUser`'s `selected` puts `s` back into
#     both `intermediarySelected` lists, which is the set an install manifest
#     is built from; `t` stays in both, so neither list passes by being empty.
{
  perSystem =
    {
      pkgs,
      lib,
      ...
    }:
    let
      resolve = import ../safix/resolve.nix { inherit lib; };
      types = import ../safix/types.nix { inherit lib; };
      checks = import ../safix/checks.nix { inherit lib; };
      mkStructuralCheck = import ./mk-structural-check.nix pkgs;

      resolves = spec: lib.hasAttrByPath (lib.splitString "." spec) pkgs;

      # ── oracle fixtures: the shapes the resolver must tell apart ──
      oracle = {
        plainPresent = resolves "coreutils";
        dottedPresent = resolves "python3Packages.pyyaml";
        plainAbsent = resolves "safix-oracle-no-such-package";
        dottedAbsent = resolves "python3Packages.safix-oracle-no-such-package";
      };

      # Typed through the real option types, so a fixture cannot pass by omitting
      # a field the option system would have supplied and an option rename breaks
      # this file with the rest. Every generator fixture is built from `private`
      # entries alone: a generator hangs off an entry, and a private entry is one
      # this file can declare without a catalogue to carry it.
      typed =
        optionType: definition:
        (lib.evalModules {
          modules = [
            { options.value = lib.mkOption { type = optionType; }; }
            { value = definition; }
          ];
        }).config.value;

      # These fixtures assert on the shape of a generator declaration and never
      # on a key, so the recipient only has to be non-null: an owner declaring a
      # secret with no recipient is a custody violation, and `generatorViolations`
      # returns nothing at all while any custody rule is broken.
      fixtureRecipient = "age1fixture000000000000000000000000000000000000000000000000000";

      # One user named `alice`, holding exactly the private entries given.
      fleetOf = private: {
        alice = typed types.profile {
          inherit private;
          recipient = fixtureRecipient;
          recoveryRecipients = { };
        };
      };

      # A generator record with everything defaulted but what a fixture states.
      # The default script references `$out`, because a script that never does is
      # itself a refusal under the 0.2 contract and every fixture below would
      # otherwise report that instead of the rule it is about.
      gen = attrs: {
        generator = {
          script = ''printf x > "$out/value"'';
          runtimeInputs = [ "coreutils" ];
        }
        // attrs;
      };

      # `files` is an attrset now, and every fixture that only cares which names
      # a generator claims spells them through this.
      encrypted = names: lib.genAttrs names (_: { });

      plain = { };

      violationsOf = private: resolve.generatorViolations { users = fleetOf private; };

      # alice and bob, each with the profile given: the fleets the claims
      # about reading across people are made over.
      fleetOfTwo = alice: bob: {
        alice = typed types.profile (
          {
            recipient = fixtureRecipient;
            recoveryRecipients = { };
          }
          // alice
        );
        bob = typed types.profile (
          {
            recipient = "age1fixture000000000000000000000000000000000000000000000000001";
            recoveryRecipients = { };
          }
          // bob
        );
      };

      # bob's generator naming alice's secret, which no grant puts in bob's
      # audience: refused, with the grant that would.
      crossSecretFleet = fleetOfTwo { private.secret = gen { }; } {
        private.a = gen { dependencies = [ "alice/secret" ]; };
      };

      # bob's generator naming alice's public output: accepted, and planned as
      # an input of bob's alone.
      crossPublicFleet =
        fleetOfTwo
          {
            private.key = gen {
              files.key-pub.secret = false;
              script = ''printf x > "$out/key"; printf y > "$out/key-pub"'';
            };
            private.key-pub = plain;
          }
          {
            private.a = gen { dependencies = [ "alice/key-pub" ]; };
          };

      # alice's generated `db` granted to bob, and bob's `hash` reading it by
      # its bare name. Drill: counting a granted placement's generator in
      # `generatorsIn` puts `db` into bob's order, the plan under which
      # `safix generate bob` minted alice's value.
      grantedFleet = fleetOfTwo {
        private.db = gen { };
        sharedWith.bob.db = { };
      } { private.hash = gen { dependencies = [ "db" ]; }; };

      # Declared out of name order and out of dependency order, so the order
      # that comes back is the resolver's choice and nothing the attribute set
      # happened to hand it. Drill: `topoSplit` over unsorted names would still
      # return this on today's evaluator, because `attrNames` sorts; the claim
      # is that the order is a function of the declarations alone.
      orderFleet = fleetOf {
        zeta = gen { };
        alpha = gen { dependencies = [ "zeta" ]; };
        mid = gen { };
        beta = gen { dependencies = [ "alpha" ]; };
      };

      # A privately held intermediary is placed and marked, which is what the
      # runtime's delivery paths read to leave it out.
      intermediaryFleet = fleetOf {
        s = gen { } // {
          intermediary = true;
        };
      };

      # alice's intermediary `s` granted to her machine. The fleet is otherwise
      # well-formed, so the one violation is the one about the machine.
      intermediaryToMachine = {
        users = fleetOfTwo {
          private.s = gen { } // {
            intermediary = true;
          };
          sharedWith.deck.s = { };
        } { };
        machines = typed (lib.types.attrsOf types.machine) {
          deck = {
            recipient = "age1fixture000000000000000000000000000000000000000000000000002";
            owner = "alice";
          };
        };
      };

      # The same intermediary and a plain sibling `t`, both granted to bob: what
      # each person's selection keeps is what their install manifest names.
      intermediaryGranted = {
        users = fleetOfTwo {
          private = {
            s = gen { } // {
              intermediary = true;
            };
            t = { };
          };
          sharedWith.bob = {
            s = { };
            t = { };
          };
        } { };
      };

      selectedBy =
        fleet: subject:
        builtins.attrNames (
          resolve.selectFor (
            fleet
            // {
              root = "";
              hostname = "somewhere";
              tags = [ ];
            }
            // subject
          )
        );

      # The one fleet the public-output claims are all made over, named once
      # because they are made about the same declarations from several angles.
      publicFleet = {
        users = fleetOf fixtures.publicOutput;
      };

      fires = e: !(builtins.tryEval (builtins.deepSeq e e)).success;

      # `generatorPlanOf` is the surface `guardGenerators` wraps, so this is the
      # throw an operator running `safix generate` would meet.
      planFires = private: fires (resolve.generatorPlanOf { users = fleetOf private; });
      placementsOf = private: (resolve.placementsOf { users = fleetOf private; }).alice;

      # The runtime-tool claim, restated over a fleet written here rather than
      # over whatever a consumer declares. The declaration is well-formed in
      # every other respect, so the unresolved name is the only thing this
      # reports.
      declaredIn =
        private:
        lib.concatLists (
          lib.mapAttrsToList (
            user: names:
            lib.concatLists (
              lib.mapAttrsToList (
                name: record:
                lib.optional (record.generator != null) {
                  inherit user name;
                  inherit (record) generator;
                }
              ) names
            )
          ) (resolve.placementsOf { users = fleetOf private; })
        );

      unresolvedIn =
        private:
        lib.concatMap (
          g:
          map (
            spec:
            "flake.safix.users.${g.user}'s generator on '${g.name}' names runtimeInputs '${spec}', which is not an attribute of nixpkgs"
          ) (lib.filter (spec: !(resolves spec)) g.generator.runtimeInputs)
        ) (declaredIn private);

      fixtures = {
        # Well-formed, so nothing below is passing vacuously: this same shape
        # resolves to a plan.
        valid = {
          root = gen { };
          leaf = gen {
            dependencies = [ "root" ];
            files = encrypted [ "leaf-pub" ];
          };
          leaf-pub = plain;
        };

        misspelledTool.a = gen {
          runtimeInputs = [
            "coreutils"
            "opensll"
          ];
        };

        crossUser.a = gen { dependencies = [ "bob/their-token" ]; };

        unknownDependency.a = gen { dependencies = [ "absent" ]; };

        # The cycle of length one, in both spellings that reach it: a generator
        # naming itself, and one naming a further output of its own run.
        selfDependency = {
          a = gen { dependencies = [ "a" ]; };
          b = gen {
            dependencies = [ "b-pub" ];
            files = encrypted [ "b-pub" ];
          };
          b-pub = plain;
        };

        unknownFile.a = gen { files = encrypted [ "absent" ]; };

        selfFile.a = gen { files = encrypted [ "a" ]; };

        fileHasGenerator = {
          a = gen { files = encrypted [ "b" ]; };
          b = gen { };
        };

        fileClaimedTwice = {
          a = gen { files = encrypted [ "shared-out" ]; };
          b = gen { files = encrypted [ "shared-out" ]; };
          shared-out = plain;
        };

        unsafePromptName.a = gen { prompts."Pass Phrase" = { }; };

        # ── persisted prompts ──
        # Every output a persisted prompt, with no script at all, which is
        # clan's `persist` and the shape the evaluation must accept; and one
        # with a public file persisted from a visible prompt beside a script
        # that still writes the rest.
        persisted = {
          token = {
            generator = {
              script = "";
              prompts.token.persist = true;
            };
          };
          host = gen {
            script = ''printf x > "$out/host"'';
            prompts.host-name = {
              type = "line";
              persist = true;
            };
            files.host-name.secret = false;
          };
          host-name = plain;
        };

        # A persisted prompt whose name is no output of its generator.
        persistedNowhere.a = gen { prompts.seed.persist = true; };

        # A hidden answer persisted into the plaintext tree.
        persistedIntoPublic = {
          a = gen {
            prompts.a-pub = {
              type = "multiline-hidden";
              persist = true;
            };
            files.a-pub.secret = false;
          };
          a-pub = plain;
        };

        # A script generator with no script whose outputs are not all
        # persisted still mints nothing for the rest.
        persistedPartly = {
          a = {
            generator = {
              script = "";
              prompts.a.persist = true;
              files = encrypted [ "a-two" ];
            };
          };
          a-two = plain;
        };

        # ── the 0.2 contract ──
        # `share` is derived, so authoring it is refused by name rather than
        # accepted and then contradicted by the entries.
        authoredShare.a = gen { share = true; };

        # The retired descriptor interface, in the three spellings evaluation
        # can see before anything runs.
        retiredInput.a = gen { script = ''cat "$in_seed" > "$out/a"''; };

        retiredOutputName.a = gen {
          script = ''printf '%s' "$out_name" > "$out/a"'';
        };

        noOutputReference.a = gen { script = "printf x"; };

        # A public half beside an encrypted one, which is the keypair shape this
        # contract exists for: one generator, two outputs, one of them readable
        # at evaluation.
        publicOutput = {
          keys = gen {
            script = ''
              printf priv > "$out/keys"
              printf pub > "$out/keys-pub"
            '';
            files.keys-pub.secret = false;
          };
          keys-pub = plain;
        };

        # The network grant beside a generator that declares nothing, which is
        # the audit surface: which generators may reach the network is a question
        # the declarations answer, and both answers have to be readable for the
        # question to be one.
        networkGrant = {
          reaching = gen { network = true; };
          confined = gen { };
        };

        # Length two, which is what `cyclic` sees and `selfDependency` must not
        # take over.
        cycle = {
          a = gen { dependencies = [ "b" ]; };
          b = gen { dependencies = [ "a" ]; };
        };
      };

      # The prompted-secrets section of the generators guide, as its one nix
      # block, which is `./generators/guide-prompted.nix` byte for byte.
      guidePromptedBlock =
        let
          after = lib.last (
            lib.splitString "\n## Prompted secrets\n" (builtins.readFile ../../../docs/guides/generators.md)
          );
          section = lib.head (lib.splitString "\n## Answering prompts without a terminal\n" after);
          fenced = lib.elemAt (lib.splitString "```" section) 1;
          lines = lib.splitString "\n" fenced;
        in
        {
          language = lib.head lines;
          body = lib.concatStringsSep "\n" (lib.tail lines);
        };
      guidePrompted = (import ./generators/guide-prompted.nix).flake.safix.users.alice.private;

      # A tree holding one generated public value, and one holding none, so the
      # accessor's two throws and its one read are each reached over a root this
      # file wrote rather than over the repository.
      publicLeaf = "public/safix/users/alice/keys-pub";

      generatedRoot = pkgs.runCommand "safix-public-fixture" { } ''
        mkdir -p "$out/${publicLeaf}"
        printf 'a public key, in the clear\n' > "$out/${publicLeaf}/value"
      '';

      emptyRoot = pkgs.runCommand "safix-public-fixture-empty" { } ''
        mkdir -p "$out"
      '';

      # A creation rule pointed at the public store, which is the perturbation
      # both non-interaction checks exist to catch. Written as a plan rather than
      # produced by the renderer, because the renderer is what is being held to
      # never producing one.
      reachingPlan = {
        rules = [
          {
            audience = [ "alice" ];
            pathRegex = "^public/safix/.*";
          }
        ];
      };

      # A generator whose two outputs land in two audiences, which needs a shared
      # catalogue entry and so a second user to carry it — a fleet rather than a
      # bare `private` record.
      disagreeing =
        let
          bob = "age1fixturebbb00000000000000000000000000000000000000000000000";
        in
        {
          catalogue.split-shared = typed types.entry { shared = true; };
          private = {
            split = gen {
              script = ''
                printf a > "$out/split"
                printf b > "$out/split-shared"
              '';
              files = encrypted [ "split-shared" ];
            };
          };
          users = {
            alice = typed types.profile {
              private = disagreeing.private;
              carries.split-shared = { };
              recipient = fixtureRecipient;
            };
            bob = typed types.profile {
              carries.split-shared = { };
              recipient = bob;
            };
          };
        };

      # The two records the resolver reads, out of a fixture that also carries the
      # `private` block its two users share.
      disagreeingFleet = {
        inherit (disagreeing) users catalogue;
      };
    in
    {
      checks.safix-generators = mkStructuralCheck {
        name = "safix-generators";
        actual = {
          inherit oracle;

          validTools = unresolvedIn fixtures.valid;
          misspelledTool = unresolvedIn fixtures.misspelledTool;

          validMessages = violationsOf fixtures.valid;
          validPlans = !(planFires fixtures.valid);
          # The order the well-formed fixture resolves to, so the claim above is
          # that a plan comes back and not merely that nothing threw.
          validOrder = (resolve.generatorPlanOf { users = fleetOf fixtures.valid; }).alice.order;

          crossUserMessages = violationsOf fixtures.crossUser;
          crossUserFires = planFires fixtures.crossUser;

          crossUserSecretMessages = resolve.generatorViolations { users = crossSecretFleet; };
          crossUserSecretFires = fires (resolve.generatorPlanOf { users = crossSecretFleet; });
          crossUserPublicMessages = resolve.generatorViolations { users = crossPublicFleet; };
          crossUserPublicOrder = (resolve.generatorPlanOf { users = crossPublicFleet; }).bob.order;
          crossUserPublicInputs = (resolve.generatorPlanOf { users = crossPublicFleet; }).bob.inputs;

          grantedOrders = lib.mapAttrs (_: plan: plan.order) (
            resolve.generatorPlanOf { users = grantedFleet; }
          );

          deterministicOrder = (resolve.generatorPlanOf { users = orderFleet; }).alice.order;

          unsafeTagMessages = violationsOf { a = gen { tags = [ "Bad Tag" ]; }; };
          unsafeTagFires = planFires { a = gen { tags = [ "Bad Tag" ]; }; };

          intermediaryPlaced =
            lib.mapAttrs (_: p: p.intermediary)
              (resolve.placementsOf { users = intermediaryFleet; }).alice;

          intermediaryToMachineMessages = resolve.violations intermediaryToMachine;
          intermediaryToMachineFires = fires (selectedBy intermediaryToMachine { machine = "deck"; });

          intermediarySelected = {
            alice = selectedBy intermediaryGranted { user = "alice"; };
            bob = selectedBy intermediaryGranted { user = "bob"; };
          };

          unknownDependencyMessages = violationsOf fixtures.unknownDependency;
          unknownDependencyFires = planFires fixtures.unknownDependency;

          selfDependencyMessages = violationsOf fixtures.selfDependency;
          selfDependencyFires = planFires fixtures.selfDependency;

          unknownFileMessages = violationsOf fixtures.unknownFile;
          unknownFileFires = planFires fixtures.unknownFile;

          selfFileMessages = violationsOf fixtures.selfFile;
          selfFileFires = planFires fixtures.selfFile;

          fileHasGeneratorMessages = violationsOf fixtures.fileHasGenerator;
          fileHasGeneratorFires = planFires fixtures.fileHasGenerator;

          fileClaimedTwiceMessages = violationsOf fixtures.fileClaimedTwice;
          fileClaimedTwiceFires = planFires fixtures.fileClaimedTwice;

          authoredShareMessages = violationsOf fixtures.authoredShare;
          authoredShareFires = planFires fixtures.authoredShare;

          retiredInputMessages = violationsOf fixtures.retiredInput;
          retiredInputFires = planFires fixtures.retiredInput;

          retiredOutputNameMessages = violationsOf fixtures.retiredOutputName;
          retiredOutputNameFires = planFires fixtures.retiredOutputName;

          noOutputReferenceMessages = violationsOf fixtures.noOutputReference;
          noOutputReferenceFires = planFires fixtures.noOutputReference;

          shareDisagreementMessages = resolve.generatorViolations disagreeingFleet;
          shareDisagreementFires = fires (resolve.generatorPlanOf disagreeingFleet);

          # A public output resolves to a path in the plaintext store, an
          # encrypted one to null, and the two prefixes do not overlap.
          # ── the accessors, over a fixture tree ──
          # A root holding one generated public value, so `publicValueOf` has a
          # file to read and the "not generated yet" answer has a name it does
          # not hold. Reading it at evaluation is the whole point of declaring an
          # output public, and this is that read.
          publicValueReadsTheFile = resolve.publicValueOf publicFleet generatedRoot "alice" "keys-pub";
          publicValueOnAnUngeneratedOutput = fires (
            resolve.publicValueOf publicFleet emptyRoot "alice" "keys-pub"
          );
          publicValueOnASecretOutput = fires (resolve.publicValueOf publicFleet generatedRoot "alice" "keys");
          # `path` answers for both, and answers with a path rather than a value.
          pathOfThePublicHalf = resolve.outputPathOf publicFleet "alice" "keys-pub";
          pathOfTheSecretHalf = resolve.outputPathOf publicFleet "alice" "keys";

          # ── severity: a rule that would reach the public store ──
          # Both checks have to fail, and which one fails is recorded rather than
          # summarised: one asks whether a rule reaches the public store, the
          # other whether a rule reaches anywhere nothing is placed. A refactor
          # weakening one is unlikely to weaken both.
          reachingRuleFailsPublicCheck =
            checks.publicRuleMessagesOf {
              plan = reachingPlan;
              publicPaths = resolve.publicPathsOf publicFleet;
            } != [ ];
          reachingRuleFailsCatchAll = checks.catchAllMessagesOf resolve.defaultStorage reachingPlan != [ ];

          publicMessages = violationsOf fixtures.publicOutput;
          publicPaths = resolve.publicPathsOf publicFleet;
          publicOnTheEncryptedHalf = (resolve.placementsOf publicFleet).alice.keys.public;
          publicShare = (resolve.placementsOf publicFleet).alice.keys.generator.share;
          publicRuleReaches = checks.publicRuleMessages publicFleet;

          unsafePromptNameMessages = violationsOf fixtures.unsafePromptName;
          unsafePromptNameFires = planFires fixtures.unsafePromptName;

          inherit guidePromptedBlock;
          guidePromptedMessages = violationsOf guidePrompted;
          guidePromptedPlans = !(planFires guidePrompted);
          guidePromptedFragment = (placementsOf guidePrompted).tls-key.generator.script;

          persistedMessages = violationsOf fixtures.persisted;
          persistedPlans = !(planFires fixtures.persisted);
          persistedRecord = (placementsOf fixtures.persisted).token.generator.prompts;
          persistedNowhereMessages = violationsOf fixtures.persistedNowhere;
          persistedNowhereFires = planFires fixtures.persistedNowhere;
          persistedIntoPublicMessages = violationsOf fixtures.persistedIntoPublic;
          persistedIntoPublicFires = planFires fixtures.persistedIntoPublic;
          persistedPartlyMessages = violationsOf fixtures.persistedPartly;
          persistedPartlyFires = planFires fixtures.persistedPartly;

          # ── the network grant, read where an operator reads it ──
          # A declaration is well-formed with or without the grant, and the grant
          # itself is readable per generator out of the same record the runtime
          # gets. That read is the audit the envelope's spec promises: no runtime
          # is consulted and nothing has to run for the tree to say which
          # generators may reach the network.
          networkGrantMessages = violationsOf fixtures.networkGrant;
          networkGrants = lib.mapAttrs (_: placement: placement.generator.network) (
            lib.filterAttrs (_: placement: placement.generator != null) (
              (resolve.placementsOf { users = fleetOf fixtures.networkGrant; }).alice
            )
          );

          cycleMessages = violationsOf fixtures.cycle;
          cycleFires = planFires fixtures.cycle;
        };
        expected = {
          oracle = {
            plainPresent = true;
            dottedPresent = true;
            plainAbsent = false;
            dottedAbsent = false;
          };

          validTools = [ ];
          misspelledTool = [
            "flake.safix.users.alice's generator on 'a' names runtimeInputs 'opensll', which is not an attribute of nixpkgs"
          ];

          validMessages = [ ];
          validPlans = true;
          validOrder = [
            "root"
            "leaf"
          ];

          crossUserMessages = [
            "flake.safix.users.alice's generator on 'a' depends on 'bob/their-token', but 'bob' is not a declared person of flake.safix.users"
          ];
          crossUserFires = true;

          crossUserSecretMessages = [
            "flake.safix.users.bob's generator on 'a' depends on 'alice/secret', which is a secret of alice's. Another person's secret is read only when its audience includes this user, and the dependency does not decide that: flake.safix.users.alice.sharedWith.bob.secret = { }; would put it in bob's audience, after which the generator depends on 'secret'."
          ];
          crossUserSecretFires = true;
          crossUserPublicMessages = [ ];
          crossUserPublicOrder = [ "a" ];
          crossUserPublicInputs = {
            a."alice/key-pub" = {
              kind = "dependency";
              name = "alice/key-pub";
            };
          };

          grantedOrders = {
            alice = [ "db" ];
            bob = [ "hash" ];
          };

          deterministicOrder = [
            "mid"
            "zeta"
            "alpha"
            "beta"
          ];

          unsafeTagMessages = [
            "flake.safix.users.alice's generator on 'a' carries the tag 'Bad Tag', which is not [a-z0-9][a-z0-9_-]* and so cannot be named on the command line"
          ];
          unsafeTagFires = true;

          intermediaryPlaced = {
            s = true;
          };

          intermediaryToMachineMessages = [
            "flake.safix.users.alice's 's' is intermediary, but its audience reaches the machine 'deck'. An intermediary is never installed, and a machine in its audience could still decrypt it with its host key; drop the grant, or drop `intermediary` if the machine is meant to receive it."
          ];
          intermediaryToMachineFires = true;

          intermediarySelected = {
            alice = [ "t" ];
            bob = [ "t" ];
          };

          unknownDependencyMessages = [
            "flake.safix.users.alice's generator on 'a' depends on 'absent', which flake.safix.users.alice does not hold"
          ];
          unknownDependencyFires = true;

          selfDependencyMessages = [
            "flake.safix.users.alice's generator on 'a' depends on 'a', which this same generator produces; a generator cannot read an output of its own run"
            "flake.safix.users.alice's generator on 'b' depends on 'b-pub', which this same generator produces; a generator cannot read an output of its own run"
          ];
          selfDependencyFires = true;

          unknownFileMessages = [
            "flake.safix.users.alice's generator on 'a' names 'absent' in its files, which flake.safix.users.alice does not hold"
          ];
          unknownFileFires = true;

          selfFileMessages = [
            "flake.safix.users.alice's generator on 'a' names 'a' in its own files; the entry a generator is declared on is already one of its outputs"
          ];
          selfFileFires = true;

          fileHasGeneratorMessages = [
            "flake.safix.users.alice's generator on 'a' names 'b' in its files, and 'b' carries a generator of its own. One value cannot have two producers: whichever ran last would win, and which ran last is not a declaration."
          ];
          fileHasGeneratorFires = true;

          fileClaimedTwiceMessages = [
            "flake.safix.users.alice has 'shared-out' named in the files of more than one generator: 'a' and 'b'"
          ];
          fileClaimedTwiceFires = true;

          authoredShareMessages = [
            "flake.safix.users.alice's generator on 'a' sets `share` directly, which is derived and not authored. It is true exactly when every entry the generator writes is `shared`; set `shared` on those entries instead."
          ];
          authoredShareFires = true;

          retiredInputMessages = [
            "flake.safix.users.alice's generator on 'a' references an input as $in_<name>, which was the read-once descriptor interface safix 0.1 used and 0.2 removed (openspec change 'clan-generator-contract'). A prompt is now the file $prompts/<name>; a dependency is now the file $in/<generator>/<name>, where <generator> is the entry the generator producing it is declared on. Both are re-readable, which a descriptor was not."
          ];
          retiredInputFires = true;

          retiredOutputNameMessages = [
            "flake.safix.users.alice's generator on 'a' references $out_name in its script, where it names nothing. $out_name belongs to `validation`, which is unchanged: it names the output under judgement, and the candidate still arrives on standard input. A script addresses its outputs as $out/<name>."
          ];
          retiredOutputNameFires = true;

          noOutputReferenceMessages = [
            "flake.safix.users.alice's generator on 'a' never references $out, so it would write no output file and be refused at run time with \"did not write a file for 'a'\" — a message naming the symptom rather than the cause. Under the 0.2 contract (openspec change 'clan-generator-contract') a script writes each declared output to $out/<name>; standard output is no longer the value."
          ];
          noOutputReferenceFires = true;

          shareDisagreementMessages = [
            "flake.safix.users.alice's generator on 'split' writes outputs that disagree about sharing: 'split-shared' is shared and 'split' is not. A generator's outputs must agree on shared custody. Make them agree, or split this into two generators and have the second depend on the first."
          ];
          shareDisagreementFires = true;

          publicValueReadsTheFile = "a public key, in the clear\n";
          publicValueOnAnUngeneratedOutput = true;
          publicValueOnASecretOutput = true;
          pathOfThePublicHalf = "public/safix/users/alice/keys-pub/value";
          pathOfTheSecretHalf = "secrets/safix/users/alice/secrets.yaml";

          reachingRuleFailsPublicCheck = true;
          reachingRuleFailsCatchAll = true;

          publicMessages = [ ];
          publicPaths = [ "public/safix/users/alice/keys-pub/value" ];
          publicOnTheEncryptedHalf = null;
          publicShare = false;
          publicRuleReaches = [ ];

          unsafePromptNameMessages = [
            "flake.safix.users.alice's generator on 'a' declares a prompt named 'Pass Phrase', which is not [a-z0-9][a-z0-9_-]* and so cannot be addressed from the script"
          ];
          unsafePromptNameFires = true;

          guidePromptedBlock = {
            language = "nix";
            body = builtins.readFile ./generators/guide-prompted.nix;
          };
          guidePromptedMessages = [ ];
          guidePromptedPlans = true;
          guidePromptedFragment = "";

          persistedMessages = [ ];
          persistedPlans = true;
          persistedRecord.token = {
            type = "hidden";
            description = "token";
            persist = true;
          };
          persistedNowhereMessages = [
            "flake.safix.users.alice's generator on 'a' persists the prompt 'seed', which names no output of this generator; a persisted prompt is stored as the output of the same name, so name it after the entry or one of its files"
          ];
          persistedNowhereFires = true;
          persistedIntoPublicMessages = [
            "flake.safix.users.alice's generator on 'a' persists the multiline-hidden prompt 'a-pub' into 'a-pub', whose secret is false; an answer read without echo is not published in the plaintext tree"
          ];
          persistedIntoPublicFires = true;
          persistedPartlyMessages = [
            "flake.safix.users.alice's generator on 'a' declares neither a script nor a type, so it would mint nothing"
          ];
          persistedPartlyFires = true;

          networkGrantMessages = [ ];
          networkGrants = {
            confined = false;
            reaching = true;
          };

          cycleMessages = [
            "flake.safix.users.alice declares a cycle of generators: 'a' -> 'b' -> 'a'. Nothing can run first, so nothing runs."
          ];
          cycleFires = true;
        };
      };
    };
}
