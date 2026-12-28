# One store target added since the first four, from its own description.
#
# ./pass.nix, ./keepassxc.nix, ./bitwarden.nix and ./onepassword.nix each spell
# out the same declaration: four modes named after the target, a safix half, a
# store half, and the refusals evaluation can reach without the store. A target
# added since is a call to `make` here with what differs — its word, the option
# it is declared under, the shape of its store half, the channel each field
# travels on, how a store half names one address — and gets the same
# declaration and the same refusals, worded with its own names.
#
# The result has the interface ./mirrors.nix reads from a target's library
# (`modes`, `mapping`, `mappingsOf`, `violationsOf`), the option
# ./options.nix declares the target under, and the projection
# ./default.nix publishes under `flake.safix.lib.stores.<word>`, which is the
# uniform shape `crates/safix-core/src/target_report.rs` reads:
# `{ settings; mappings = [ { id; mode; safix; fields; store; } ]; }`.
{ lib }:
let
  resolve = import ./resolve.nix { inherit lib; };
  unstored = import ./unstored.nix { };
  bridge = import ./bridge.nix { inherit lib; };
  fields = import ./fields.nix { inherit lib; };
  reserved = import ./reserved.nix;

  make =
    {
      # The word the command line, the modes and every report name the target
      # by, such as `secret-service`.
      word,
      # The attribute the target is declared under, `flake.safix.<key>`, and
      # the attribute a mapping's store half is declared under.
      key,
      # What one line of documentation calls the store, such as
      # "the Secret Service".
      title,
      # The options of a mapping's store half, without `fields`.
      sideOptions,
      # A one-paragraph description of the store half.
      sideDescription,
      # The options of the target's own settings, beside `mappings`.
      settingsOptions ? { },
      # The channel each field travels on: one row of ./fields.nix's
      # `channels`, so the runtime's `Capabilities` and these rules agree.
      capabilities,
      # The address a mapping's store half names, as a string two mappings may
      # not share.
      addressOf,
      # A store half safix reserves for its own bookkeeping, or null: an
      # attribute set of `test` (store half -> bool) and `why`, the sentence
      # completing "and ...".
      reservedSide ? null,
      # Modes this target cannot honour, each with the reason, completing
      # "because ...".
      refusedModes ? { },
      # A store half the store would not accept, or null: a function from the
      # store half to a phrase completing "which ...", such as "begins with
      # '/', so it names a folder".
      sideProblem ? (_: null),
      # A whole mapping the target would refuse for a reason its store half
      # alone does not show, or null: a function from the registry, the target's
      # record and the mapping to a phrase completing "which ...".
      mappingProblem ? (
        _: _: _:
        null
      ),
      # Faults in the target's own settings: a function from the record to
      # sentences, each completing "${option}".
      settingsProblems ? (_: [ ]),
      # Whether `flake.safix.lib.stores` leaves the target out while it has no
      # mapping, so a repository that does not use it projects what it did
      # before the target existed.
      omittedWhenEmpty ? false,
    }:
    let
      option = "flake.safix.${key}";

      modes = [
        "safix-to-${word}"
        "${word}-to-safix"
        "two-way"
        "backup"
      ];

      pullCapable = mode: mode == "${word}-to-safix" || mode == "two-way";

      side = lib.types.submodule {
        options = sideOptions // {
          fields = lib.mkOption {
            type = fields.fields;
            default = { };
            description = ''
              What the store half carries beside its value, as ./fields.nix
              declares it for every target. A field ${title} cannot carry, or
              carries only in an argument vector while sourced from another
              entry, is refused at evaluation.
            '';
          };
        };
      };

      mapping = lib.types.submodule {
        options = {
          mode = lib.mkOption {
            type = lib.types.enum modes;
            example = "safix-to-${word}";
            description = ''
              Which way this mapping converges.

              `safix-to-${word}` makes the store follow safix; `${word}-to-safix`
              makes safix follow the store, through the write path a hand-set
              value takes; `two-way` converges toward whichever side changed
              since the last agreement, and both sides changed is a conflict
              that writes nothing; `backup` writes safix's value where the store
              holds none and never overwrites one.

              No mode deletes anything on either side.
            '';
          };

          safix = lib.mkOption {
            type = bridge.safixSide;
            description = "The safix half: a user, and a name that user holds.";
          };

          ${key} = lib.mkOption {
            type = side;
            description = sideDescription;
          };
        };
      };

      mappingsOf = record: lib.mapAttrsToList (id: m: m // { inherit id; }) record.mappings;

      declaresField =
        m: name:
        let
          value = m.${key}.fields.${name};
        in
        if name == "tags" then value != [ ] else value != null;

      violationsOf =
        registry: record:
        let
          inherit (registry) users;
          declared = mappingsOf record;
          placements = resolve.placementsOf registry;
          resolves = m: (placements.${m.safix.user} or { }) ? ${m.safix.name};

          unresolvableSafixSide = lib.concatMap (
            m:
            if !(users ? ${m.safix.user}) then
              [
                "${option}.mappings.${m.id} names the user '${m.safix.user}', which flake.safix.users does not declare"
              ]
            else if !(resolves m) then
              [
                (unstored.notHeld registry "${option}.mappings.${m.id}" m.safix.user m.safix.name)
              ]
            else
              [ ]
          ) declared;

          sound = lib.filter resolves (lib.filter (m: users ? ${m.safix.user}) declared);

          intermediaryOffered = (import ./intermediary.nix { inherit lib; }).offered {
            inherit option placements;
          } sound;

          publicPulled = (import ./public-output.nix { inherit lib; }).pulledOnto {
            inherit option placements;
          } sound;

          twoProducers = lib.concatMap (
            m:
            lib.optional (pullCapable m.mode && placements.${m.safix.user}.${m.safix.name}.generator != null)
              "${option}.mappings.${m.id} is ${m.mode} into flake.safix.users.${m.safix.user}.${m.safix.name}, which a generator also produces — two producers for one value, and the winner is whichever ran last"
          ) sound;

          byAddress = lib.groupBy (m: addressOf m.${key}) sound;

          twoMappingsOneAddress = lib.concatLists (
            lib.mapAttrsToList (
              address: group:
              lib.optional (builtins.length group > 1)
                "${option}.mappings ${lib.concatMapStringsSep " and " (m: m.id) group} both name ${address}"
            ) byAddress
          );

          reservedName = lib.optionals (reservedSide != null) (
            lib.concatMap (
              m:
              lib.optional (reservedSide.test
                m.${key}
              ) "${option}.mappings.${m.id} names ${addressOf m.${key}}, and ${reservedSide.why}"
            ) declared
          );

          reservedId = lib.concatMap (
            m:
            lib.optional (builtins.elem m.id reserved.ids) "${option}.mappings.${m.id} is named '${m.id}', which sync and audit read as a target keyword rather than a mapping name"
          ) declared;

          sideRefused = lib.concatMap (
            m:
            let
              problem = sideProblem m.${key};
            in
            lib.optional (
              problem != null
            ) "${option}.mappings.${m.id} names '${addressOf m.${key}}', which ${problem}"
          ) declared;

          mappingRefused = lib.concatMap (
            m:
            let
              problem = mappingProblem registry record m;
            in
            lib.optional (
              problem != null
            ) "${option}.mappings.${m.id} is ${m.mode} for '${addressOf m.${key}}', which ${problem}"
          ) declared;

          settingsRefused = map (problem: "${option}${problem}") (settingsProblems record);

          modeRefused = lib.concatMap (
            m:
            lib.optional (refusedModes ? ${m.mode})
              "${option}.mappings.${m.id} is ${m.mode}, which ${title} cannot honour, because ${refusedModes.${m.mode}}"
          ) declared;

          fieldUnsupported = lib.concatMap (
            m:
            lib.concatMap (
              name:
              lib.optional (capabilities.${name} == "unsupported" && declaresField m name)
                "${option}.mappings.${m.id} declares the field '${name}', and ${word} cannot carry it: accepting the declaration would mean writing less than it says"
            ) fields.fieldNames
          ) declared;

          fieldSourceInArgv = lib.concatMap (
            m:
            lib.concatMap (
              name:
              let
                value = m.${key}.fields.${name};
              in
              lib.optional (capabilities.${name} == "argv" && declaresField m name && lib.isAttrs value)
                "${option}.mappings.${m.id} sources the field '${name}' from the entry '${value.entry}', and ${word} carries that field in an argument vector, where a secret value may not travel"
            ) fields.fieldNames
          ) declared;
        in
        if resolve.violations registry != [ ] then
          [ ]
        else
          unresolvableSafixSide
          ++ twoProducers
          ++ publicPulled
          ++ intermediaryOffered
          ++ twoMappingsOneAddress
          ++ reservedName
          ++ reservedId
          ++ modeRefused
          ++ sideRefused
          ++ mappingRefused
          ++ settingsRefused
          ++ fieldUnsupported
          ++ fieldSourceInArgv;

      declaration = lib.mkOption {
        default = { };
        description = "The ${word} target: ${title}, and every mapping into it.";
        type = lib.types.submodule {
          options = settingsOptions // {
            mappings = lib.mkOption {
              type = lib.types.attrsOf mapping;
              default = { };
              description = ''
                Each standing relationship between a safix entry and an address
                in ${title}, converged by `safix sync ${word}` and compared by
                `safix audit ${word}`.
              '';
            };
          };
        };
      };

      # The record of a target nobody declared: every option at its default, so
      # a rule over the settings reads the same shape either way.
      undeclared = (lib.evalModules { modules = [ { options.${key} = declaration; } ]; }).config.${key};

      # What `flake.safix.lib.stores.${word}` carries: the settings, and every
      # mapping (hand-written and expanded from a mirror) in the uniform shape.
      projectionOf = record: mappings: {
        settings = removeAttrs record [ "mappings" ];
        mappings = map (m: {
          inherit (m) id mode safix;
          inherit (m.${key}) fields;
          store = removeAttrs m.${key} [ "fields" ];
        }) mappings;
      };
    in
    {
      inherit
        word
        key
        modes
        pullCapable
        capabilities
        mapping
        mappingsOf
        violationsOf
        declaration
        undeclared
        projectionOf
        omittedWhenEmpty
        ;

      # The names of the settings and of the store half's options, which
      # ./declaration-file.nix gives a `safix.toml` table of the target's word.
      settingNames = builtins.attrNames settingsOptions;
      sideNames = builtins.attrNames sideOptions;
      # For a setting that is an attribute set of records, the names of one
      # record's own options.
      recordNames = lib.mapAttrs (
        _: option:
        lib.filter (name: name != "_module") (
          builtins.attrNames (option.type.nestedTypes.elemType.getSubOptions [ ])
        )
      ) (lib.filterAttrs (_: option: option.type.name == "attrsOf") settingsOptions);
    };
in
{
  inherit make;
}
