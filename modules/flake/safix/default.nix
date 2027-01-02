# The flake-parts module a consumer imports.
#
# It declares the records in ./options.nix and binds the algebra in ./resolve.nix
# and the renderer in ./policy.nix to them, exposing the result under
# `flake.safix.lib`. Everything below is a projection of `flake.safix.catalogue`,
# `flake.safix.users` and the subject records beside them, and reads no option
# outside this namespace, which is what makes an adapter written by a consumer
# sufficient on its own.
{
  lib,
  config,
  options,
  self,
  ...
}:
let
  resolve = import ./resolve.nix { inherit lib; };
  policy = import ./policy.nix { inherit lib; };
  checks = import ./checks.nix { inherit lib; };
  bridgeLib = import ./bridge.nix { inherit lib; };
  keepassxcLib = import ./keepassxc.nix { inherit lib; };
  passLib = import ./pass.nix { inherit lib; };
  bitwardenLib = import ./bitwarden.nix { inherit lib; };
  onepasswordLib = import ./onepassword.nix { inherit lib; };
  mirrorsLib = import ./mirrors.nix { inherit lib; };
  storeTargets = import ./store-targets.nix { inherit lib; };
  fallbackLib = import ./fallback.nix { inherit lib; };

  cfg = config.flake.safix;

  declarationFileLib = import ./declaration-file.nix { inherit lib; };
  declared = cfg.declarationFile != null;
  # The records `flake.safix.declarationFile` declares, read once.
  declarationFile = declarationFileLib.translate {
    path = cfg.declarationFile;
    root = self;
  };
  signingRoots = {
    declarations = self.outPath or self;
    documents = if cfg.vault != null then cfg.vault.root else self.outPath or self;
  };
  signingKeys =
    let
      named = cfg.signing.signers;
      people =
        lib.mapAttrs
          (
            name: user:
            if named ? ${name} then
              throw "safix: signer '${name}' declared twice"
            else
              {
                key = user.signingKey;
                directories = user.signingDirectories;
              }
          )
          (
            lib.filterAttrs (
              name: user:
              if user.signingDirectories != null && user.signingKey == null then
                throw "safix: users.${name}.signingDirectories requires signingKey"
              else
                user.signingKey != null
            ) cfg.users
          );
    in
    lib.mapAttrs (
      _: signer:
      {
        inherit (signer) key;
      }
      // lib.optionalAttrs (signer.directories != null) {
        directories = sortNames (lib.unique signer.directories);
      }
    ) (named // people);
  machineSettings = lib.filterAttrs (_: m: m != { }) (
    lib.mapAttrs (
      _: machine:
      let
        defined = lib.filterAttrs (_: value: value != null);
      in
      lib.filterAttrs (_: value: value != { }) {
        identity = defined machine.identity;
        installer = defined machine.installer;
        templates = lib.mapAttrs (_: defined) machine.templates;
        convertedSecrets = lib.mapAttrs (_: defined) machine.convertedSecrets;
      }
    ) cfg.machines
  );
  withMachineSettings =
    projection:
    projection
    // lib.optionalAttrs cfg.signing.required {
      signing.signers = signingKeys;
      inherit signingRoots;
      verifyPublicOutputs =
        pkgs:
        (import ../../consume/verify.nix {
          inherit lib pkgs;
          registry = config.flake.safix.lib;
        }).publicCheck;
    }
    // lib.optionalAttrs (machineSettings != { }) {
      inherit machineSettings;
    };

  # Tag the definition, not its pathname. A consumer can declare a record in
  # any file, even one with the same name as this module.
  fromDeclaration =
    value:
    lib.mkIf declared (
      lib.mkDefinition {
        file = {
          safixDeclaration = true;
          __toString = _: toString cfg.declarationFile;
        };
        inherit value;
      }
    );

  sortNames = lib.sort (a: b: a < b);

  # One option of a store table the declaration file declares, defined only
  # when the file sets it, so the option's own default stands otherwise.
  fromFile =
    table: field:
    lib.mkIf (
      declared && (declarationFile.stores.${table} or { }) ? ${field}
    ) declarationFile.stores.${table}.${field};

  # Every store target's mappings, hand-written and expanded from
  # `flake.safix.mirrors`; a refused expansion throws here, naming the mirror.
  #
  # With a declaration file, a mapping a target's rules refuse throws here as
  # well: no flake check reads a declaration file under the Rust resolver, so
  # evaluation is the one place both resolvers can refuse it.
  storeMappings =
    let
      refused = lib.concatLists (
        lib.mapAttrsToList (
          target: t: map (message: "[${target}]: ${message}") (t.library.violationsOf registry cfg.${target})
        ) mirrorsLib.targets
      );
    in
    if declared && refused != [ ] then
      throw "safix::declaration_invalid: ${declarationFileLib.fileName}: ${builtins.head refused}"
    else
      mirrorsLib.mappingsOf registry config.flake.safix.lib.contract cfg;

  # Each entry's `fallback` with the mapping every store it names is read
  # through. Forced one entry at a time, so a repository declaring none reads
  # no mapping here.
  fallbacks = fallbackLib.make {
    placements = resolve.placementsOf registry;
    mappings = storeMappings;
    refuse =
      message:
      throw (
        if declared then
          "safix::declaration_invalid: ${declarationFileLib.fileName}: ${message}"
        else
          "safix: ${message}"
      );
  };

  # The records the resolver reads, as one value. Named once so that a record
  # added to the namespace reaches every projection below rather than whichever
  # ones were remembered.
  registry = {
    inherit (cfg)
      users
      catalogue
      machines
      services
      groups
      organizations
      silos
      ;
    # `null` when no vault is declared, which is what makes every
    # `resolve.*Of registry` call — including the ones no check here has been
    # taught about vaults — resolve exactly today's readable names. `bound`
    # below merges this in too, so `namingKey` reaches `selectFor` and
    # `materializeFor` through the one place the registry is assembled,
    # rather than a second field threaded beside `root`.
    namingKey = if cfg.vault != null then cfg.vault.namingKey else null;

    # The three declared storage roots, threaded exactly the way `namingKey`
    # is: one field on the registry, so every `resolve.*Of registry` entry
    # point reaches them without a second plumbing mechanism. `bound` merges
    # `registry` in, so `selectFor` and `materializeFor` read the same value.
    inherit (cfg) storage;

    # The named rotation policies, threaded the way the two above are. A
    # placement's deadline is a function of the declarations alone, so the
    # policies have to reach `placementsIn` through the registry rather than
    # being read anywhere else.
    inherit (cfg) rotation;

    # The entries declared `stored = false`, for the rules that would otherwise
    # say only that nobody holds one.
    unstored =
      if declared then
        declarationFileLib.unstoredOf declarationFile.contract
      else
        declarationFileLib.unstoredOfDelivery cfg.delivery;

    # The declared age plugins, threaded the same way: the recipient rules
    # read them, and nothing else does.
    inherit (cfg) agePlugins;

    # The declared recovery keys: what an entry's `recoverableBy` names.
    inherit (cfg) recoveryKeys;
  };

  # The registry the policy is rendered from, which also says whether a
  # declaration file is in play: the header then names the file's tables.
  policyRegistry = registry // {
    declarationFile = declared;
  };

  audiences = resolve.documentAudiencesOf registry;

  # Every entry's file is derived from its audience, and the result is a path
  # under the flake source rather than a repository-relative string, because
  # that is what the provisioner's `sopsFile` takes. It resolves the same
  # from a standalone user profile and from a system configuration.
  #
  # `root` flips to the vault's own root when one is declared;
  # everything else `bound` carries, including `namingKey` by way of
  # `registry` above, is unchanged by that flip.
  bound = args: args // registry // { root = if cfg.vault != null then cfg.vault.root else self; };

  resolveSet = args: resolve.selectFor (bound args);

  resolveNames = args: builtins.attrNames (resolveSet args);

  materialize = args: resolve.materializeFor (bound args);

  projection = withMachineSettings {
    documentRoot = builtins.unsafeDiscardStringContext (toString signingRoots.documents);
    # The scoped view of one user's secrets on one host, and the names alone.
    inherit resolveSet resolveNames;

    # The scoped view materialized into the shape the provisioner's option tree
    # takes, for `scope = "system"` or `scope = "user"`.
    inherit materialize;
    installation = import ./installation.nix {
      inherit lib registry resolve;
      inherit (projection) violations;
    };

    # Every custody and generator rule the declarations break, as messages. The
    # resolvers throw on this list; a check asserts it empty, which covers the
    # users no configuration builds and so never forces a resolution.
    #
    # The two halves concatenate rather than interleave, and the generator half
    # is empty while the custody half is not: a generator rule is a statement
    # about one user's resolved set, and there is no resolved set to state it
    # against until custody resolves.
    violations =
      resolve.violations registry
      ++ lib.optionals (resolve.violations registry == [ ]) fallbacks.violations
      ++ resolve.generatorViolations registry
      ++ resolve.vaultViolations cfg.vault
      ++ resolve.storageViolations cfg.storage;

    # Whether a vault is declared, cross-checked by the command-line runtime
    # against the `SAFIX_VAULT_ROOT` it was given. `true` the
    # instant `flake.safix.vault` is set, independent of whether its naming
    # key is well formed — that refusal is `vaultViolations`' own, above.
    vaultDeclared = cfg.vault != null;

    # file -> { audience; dir; recipients; }: who can open each encrypted file a
    # secret is placed in. The recipient policy and the resolved entries are both
    # derived from this, so a file, its rule and its stanzas cannot disagree by
    # construction — only by someone editing ciphertext or the policy out from
    # under it.
    #
    # `audience` holds subjects rather than only people: a group appears as
    # `@<group>`, a service as `%<service>`, an organization as
    # `=<organization>` and the owner of a machine as `@~<machine>`, which is
    # what names the directory and so what keeps a membership change a re-wrap of
    # one file. `recipients` is the expansion of that, which is what a data key is
    # wrapped for, and it carries the custody of every organization the audience's
    # people consent to the escrow of.
    inherit audiences;

    # user -> name -> { file; key; origin; owner; shared; generator; }: the
    # inverse of the map above, keyed the way an operator asks the question.
    # `audiences` answers "who can open this file"; this answers "which file
    # holds this name, under which key", which is what the command reads so that
    # setting a value names a secret and never a path. Both are the same audience
    # computation, so a value written through it lands in the file the policy
    # writes a rule for.
    #
    # Keyed by person, because a name is placed by whoever declared it. A machine
    # holds only what a person granted it, under that person's own record, so a
    # machine's entries are already here under their owner's name and appear again
    # under no second key.
    #
    # A two-way bridge mapping's companion entry is folded in here rather than
    # exposed as a separate map: it is a placement like any other by the time the
    # command reads it (`safix sync clan --direction two-way` resolves it through
    # the same `Workspace::resolve` every other write goes through), and giving it
    # a second surface would be a second way to ask "does this name exist" that
    # could disagree with this one.
    placements =
      let
        base = fallbacks.placements;
        companions = bridgeLib.companionsOf registry cfg.bridge;
      in
      lib.mapAttrs (
        user: named:
        let
          all = named // (companions.${user} or { });
        in
        if cfg.signing.required then
          lib.mapAttrs (_: p: p // { statement = ".safix/statements/${p.file}.sig"; }) all
        else
          all
      ) base;

    # subject -> [ recipient ]: every key a declared subject holds of its own — a
    # person's own and their recovery keys, a machine's host identity, an
    # organization's custody. `audiences` answers the same question per file and
    # unions the members' keys into one list, which loses which key is whose; a
    # check that has found a stanza on a file and wants to say who left it there
    # needs the direction this way round.
    #
    # A person's escrow consent is deliberately not folded into their row. The
    # keys are the organization's custody, so they answer to the organization here,
    # which is what lets a withdrawn consent be reported as the organization's
    # access rather than as the person's own.
    #
    # Groups and services are absent by construction. Neither holds a key of its
    # own — a group's recipients are its members' and a service's are its machines'
    # — so a row for one would attribute another subject's key to two subjects and
    # a report naming who can open a file would name both.
    recipients =
      lib.mapAttrs (_: resolve.recipientsOf) cfg.users
      // lib.mapAttrs (_: m: lib.optional (m.recipient != null) m.recipient) cfg.machines
      // lib.mapAttrs (_: resolve.custodyOf) cfg.organizations
      // lib.mapAttrs (_: key: [ key.recipient ]) cfg.recoveryKeys;

    # What the scaffolding verbs read to know whose act they are performing: the
    # managers each organization declares, the organization each consenting person
    # names, every group's membership with the organizations whose silo
    # declarations cover it, and the subject name space a group edit is checked
    # against.
    #
    # Read by `safix enroll` and `safix group` and by nothing else here. It is not
    # part of the resolution algebra: no value in it reaches an audience, a
    # placement or the generated policy, so a fleet that declares a delegation
    # derives the byte-identical tree.
    delegation = resolve.delegationOf registry;

    # The subject records themselves, as the consumption modules read them: a
    # machine's tags default a profile that names it, `pending` makes its
    # installer refuse, and nothing else here is read outside this namespace.
    # `pending` is present only where it is set, so a fleet declaring none
    # projects the records it always has.
    subjects = {
      machines = lib.mapAttrs (
        _: m:
        {
          inherit (m) owner tags;
        }
        // lib.optionalAttrs m.pending { inherit (m) pending; }
        // lib.optionalAttrs (m.deployTo != null) { inherit (m) deployTo; }
        // lib.optionalAttrs (m.installer.initrdIdentity != null) { inherit (m.installer) initrdIdentity; }
      ) cfg.machines;
      services = lib.mapAttrs (_: s: {
        inherit (s)
          machines
          owner
          user
          group
          ;
      }) cfg.services;
      groups = lib.mapAttrs (_: g: { inherit (g) members; }) cfg.groups;
    };

    # policy -> { everySeconds; }: every declared rotation policy, with its
    # interval reduced to the unit the runtime reads.
    #
    # Projected rather than passed through, so `every = "90d"` stays the
    # declaration's own vocabulary and no consumer of this attribute parses a
    # unit. A placement carries the policy governing it, so the only reader of
    # this is `safix rotation set`, which has to refuse a policy the
    # declarations do not define — the one question placements cannot answer,
    # because a declared policy nobody names appears in no placement.
    rotation = lib.mapAttrs (_policy: resolve.intervalOf) cfg.rotation;

    # user -> { order; outputs; inputs; }: the order `safix generate` runs that
    # user's generators in, what each one writes, and the name space its script
    # addresses its prompts and dependencies by.
    generatorPlan = resolve.generatorPlanOf registry;

    # Every repository-relative path the plaintext store holds, sorted. What the
    # generated recipient policy is checked against: no rule may match any of
    # them, because a rule reaching the public store would encrypt a value the
    # whole point of which is being readable at evaluation.
    publicPaths = resolve.publicPathsOf registry;

    # The two accessors a consuming module reads an output through, bound to
    # this flake's own source. `resolve.nix` holds both and states what each of
    # the three answers is for; binding them here is the only thing this file
    # adds, because `root` is what a check has to be able to vary.
    publicValue = resolve.publicValueOf registry (
      if cfg.signing.required then signingRoots.documents else self
    );
    outputPath = resolve.outputPathOf registry;

    # The declared bridge, flattened into what `safix import` and `safix export`
    # read: the clan flake reference, and one record per mapping carrying the
    # attribute name it was declared under.
    #
    # The id travels inside the record rather than as the key of a map, because
    # every consumer of it — a report line, a commit message, a refusal — needs
    # the id and the endpoints together, and a map would make the runtime carry
    # the key alongside the value everywhere it passes one.
    #
    # `clanFlake` is stringified here. The option is a path so that a consumer
    # writes `./.` and gets their own flake, and the runtime hands the result
    # to clan's `--flake`, which takes a reference rather than a nix value.
    bridge = {
      clanFlake = if cfg.bridge.clanFlake == null then null else toString cfg.bridge.clanFlake;
      mappings = bridgeLib.mappingsOf cfg.bridge;
    };

    # The declared mirror, flattened into what `safix sync` reads: the database,
    # the group every entry path is relative to, and one record per mapping
    # carrying the attribute name it was declared under.
    #
    # `database` is not stringified the way `clanFlake` is, because the option is
    # already a string: a nix path here would put a copy of the whole encrypted
    # database in the store on every evaluation, which ./options.nix records.
    keepassxc = {
      inherit (cfg.keepassxc)
        database
        group
        yubikey
        keyFile
        ;
      mappings = storeMappings.keepassxc;
    };

    # The declared pass store, flattened into what `safix sync` reads: the store
    # root and one record per mapping carrying the attribute name it was
    # declared under. No group here, because a `pass` path is already absolute
    # within the store.
    #
    # `store` is not stringified the way `clanFlake` is, because the option is
    # already a string: a nix path here would copy the whole encrypted tree into
    # the world-readable store on every evaluation, and it would additionally
    # make this value root-dependent, which `safix-examples` compares.
    pass = {
      inherit (cfg.pass) store;
      mappings = storeMappings.pass;
    };

    # The declared vault, flattened into what `safix sync` reads: the optional
    # server and one record per mapping carrying the attribute name it was
    # declared under. No folder here, because a folder is per mapping — an item
    # lives in one folder or in the vault's root.
    #
    # `server` is not stringified the way `clanFlake` is, because the option is
    # already a string — and unlike `clanFlake` it is a URL rather than a path,
    # so nothing is copied into the store by naming it at all.
    bitwarden = {
      inherit (cfg.bitwarden) server;
      mappings = storeMappings.bitwarden;
    };

    # The declared 1Password mirror, flattened into what `safix sync` reads: the
    # optional account shorthand and one record per mapping carrying the
    # attribute name it was declared under.
    #
    # Every member is a string, a null or a list of them, and none is a
    # function: `modules/flake/checks/examples.nix` compares this record field
    # for field between the flake-parts consumer and the standalone one, and a
    # function member is invisible to that comparison. Nothing here is derived
    # from the flake's own root either, for the same reason — a root-dependent
    # value resolves to two different strings for those two consumers.
    onepassword = {
      inherit (cfg.onepassword) account;
      mappings = storeMappings.onepassword;
    };

    # Every store target added since the first four, keyed by its word: its
    # settings and its mappings, hand-written and expanded from a mirror, in
    # the one shape `crates/safix-core/src/target_report.rs` reads.
    stores =
      lib.mapAttrs'
        (key: target: lib.nameValuePair target.word (target.projectionOf cfg.${key} storeMappings.${key}))
        (
          lib.filterAttrs (
            key: target: !(target.omittedWhenEmpty && storeMappings.${key} == [ ])
          ) storeTargets
        );

    # The alphabet a user, anchor or secret name must be drawn from, as the
    # unanchored pattern resolve.nix matches with. `safix adduser` reads it to
    # refuse a malformed name at the point it would otherwise scaffold one: a
    # name only becomes subject to the resolver's own check once it is a declared
    # user, which is one commit too late to be a refusal.
    nameRegex = resolve.nameRegex;

    # Every file the recipient policy governs, split by where it comes from.
    # `required` is computed from the audiences the declarations imply;
    # `extra` is what the consumer named through `extraGovernedFiles`.
    #
    # `safix fix` re-wraps `managed`, and the checks judge `required` for
    # existence and `extra` for its stanzas. The union is what keeps those the
    # same set: a file judged out of policy that no sanctioned command can name
    # is a file that can only drift further.
    #
    # The source this was ported from computed the second half by reading a fixed
    # directory of the consumer's tree. That is a layout assumption safix does
    # not get to make, and it also fails the other way: a registry entry exists
    # before anyone encrypts its file, so a readDir and the declarations were
    # never the same set in either direction.
    governedFiles =
      let
        declaredExtra = sortNames (lib.unique cfg.extraGovernedFiles);
        plan = policy.plan registry;
        mappedFile =
          rule:
          if cfg.vault == null then
            rule.file
          else
            resolve.vaultFile cfg.storage cfg.vault.namingKey rule.file rule.format;
        inScope =
          file:
          resolve.wellFormedStorageRoot file
          && lib.any (
            rule:
            if cfg.vault == null then builtins.match rule.pathRegex file != null else file == mappedFile rule
          ) plan.rules;
        extra =
          if lib.all inScope declaredExtra then
            declaredExtra
          else
            throw "safix extraGovernedFiles: every path must be repository-relative and covered by an existing audience rule; vault paths must name mapped opaque files";
        required = sortNames (lib.unique (map mappedFile plan.rules));
      in
      {
        inherit extra required;
        managed = sortNames (lib.unique (extra ++ required));
        # The trees `safix check` walks for encrypted files no placement names:
        # a file a changed audience left behind is in none of the lists above.
        # The vault's bucket is read off `vaultFile` rather than spelled again,
        # so the two cannot part company.
        encryptedRoot =
          if cfg.vault == null then
            cfg.storage.encrypted
          else
            builtins.dirOf (
              resolve.vaultFile cfg.storage cfg.vault.namingKey "${cfg.storage.encrypted}/root" "yaml"
            );
        readableRoot = if cfg.vault == null then null else cfg.storage.encrypted;
        # The trees `safix check` walks for generated files no placement names:
        # public outputs and generator records left by a removed declaration.
        # The vault's buckets are literal in `resolve.nix` for the reason
        # `secrets/` is.
        publicRoot = if cfg.vault == null then cfg.storage.plaintextOutputs else "public";
        recordsRoot = if cfg.vault == null then cfg.storage.generatorRecords else "state";
      }
      # name -> note, for the reports that name each key and what it opens.
      # Carried here because `safix check` reads this attribute already, and
      # absent where none is declared.
      // lib.optionalAttrs (cfg.recoveryKeys != { }) {
        recoveryKeys = lib.mapAttrs (_: key: key.note) cfg.recoveryKeys;
      };

    # The recipient policy these declarations imply, as text and as the
    # structured plan the text renders. The sops CLI reads the committed file off
    # disk, so the text is an artifact that must be regenerated and committed,
    # never something a build alone can satisfy.
    policyText = policy.render policyRegistry;
    policyPlan = policy.plan registry;

    # What each declaration promises its consumer, per profile: the
    # declaration file's when one is set, `flake.safix.delivery`'s otherwise,
    # and empty when neither declares anything.
    contract =
      if declared then
        if cfg.delivery.entries != { } || cfg.delivery.scopes != { } then
          throw "safix delivery: a declaration file declares delivery in its own [profiles] and [scopes]; declare it there rather than in flake.safix.delivery"
        else
          declarationFile.contract
      else
        declarationFileLib.moduleContract {
          inherit (cfg) delivery;
          holders = lib.zipAttrsWith (_: sortNames) (
            lib.mapAttrsToList (user: lib.mapAttrs (_: _: user)) config.flake.safix.lib.placements
          );
          generated = lib.unique (
            lib.concatMap (
              placed:
              lib.concatLists (
                lib.mapAttrsToList (
                  name: p:
                  lib.optionals (p.generator != null) (
                    lib.optional (
                      p.generator.type != null
                      || p.generator.script != ""
                      || !(p.generator.prompts.${name}.persist or false)
                    ) name
                    ++ builtins.attrNames p.generator.files
                  )
                ) placed
              )
            ) (builtins.attrValues config.flake.safix.lib.placements)
          );
        };

    # How strictly the repository asks for a reason before a value is
    # revealed; the runtime takes the stricter of this and the user's own.
    inherit (cfg) requireReason;

    # The age plugins recipients may name, with the card plugin beside the
    # declared ones; the runtime reads this to judge a recipient it is given.
    agePlugins = resolve.agePluginsOf registry;

    # A disposable rendering of the same `policyPlan` for the two sops
    # invocations that need creation rules to reach a vault-rooted document
    # (`encrypt`, `updatekeys`): no header, no `Audience:` comments, no
    # `keys:` anchors, and a literal opaque `path_regex` per rule rather than
    # a directory wildcard. `null` when no vault is declared,
    # because the committed `.sops.yaml` at the declaration root is the only
    # rules file that case ever needs.
    vaultCreationRulesText =
      if cfg.vault == null then
        null
      else
        policy.renderVaultRules cfg.storage (policy.plan registry) cfg.vault.namingKey;

    # The check a consumer instantiates over its own committed policy file. Built
    # here so that its failure and the generated header name one command.
    mkDriftCheck =
      pkgs: committed:
      policy.mkDriftCheck pkgs {
        inherit committed;
        generated = policy.render policyRegistry;
      };

    # Every check safix has to offer, over the declarations this flake carries,
    # as an attrset a consumer assigns straight into `perSystem.checks`. The two
    # optional arguments are the ones safix cannot derive: the committed policy
    # file to compare the generated one against, and the materializations that
    # only the consumer's own configurations produce.
    #
    # ../checks calls the same builders with fleets written beside them, so a
    # claim asserted there is asserted about the function a consumer runs rather
    # than about a second copy of it.
    mkChecks = pkgs: args: checks.mkChecks pkgs (policyRegistry // args);
  };

  withSources =
    safixOptions:
    let
      sources = import ./declaration-sources.nix {
        inherit lib;
        inherit (safixOptions) users groups catalogue;
        path = if declared then toString cfg.declarationFile else null;
        root = toString self;
      };
    in
    projection
    // (if declared then { declarationSources = sources; } else { nativeSources = sources; });
in
{
  imports = [
    ./options.nix
    # One definition per record rather than one conditional over
    # `flake.safix`: the condition reads `flake.safix.declarationFile`, so a
    # definition of the whole namespace guarded by it would need itself.
    {
      config.flake.safix = {
        users = fromDeclaration declarationFile.users;
        signing.required = lib.mkIf declared declarationFile.signing.required;
        signing.signers = lib.mkIf declared declarationFile.signing.signers;
        catalogue = fromDeclaration declarationFile.catalogue;
        storage = lib.mkIf declared declarationFile.storage;
        rotation = lib.mkIf declared declarationFile.rotation;
        requireReason = lib.mkIf declared declarationFile.requireReason;
        mirrors = lib.mkIf declared (declarationFile.stores.mirrors or { });
        agePlugins = lib.mkIf declared declarationFile.agePlugins;
        recoveryKeys = lib.mkIf declared declarationFile.recoveryKeys;
        groups = fromDeclaration declarationFile.fleet.groups;
        services = lib.mkIf declared declarationFile.fleet.services;
        machines = lib.mkIf declared declarationFile.fleet.machines;
        organizations = lib.mkIf declared declarationFile.fleet.organizations;
        silos = lib.mkIf declared declarationFile.fleet.silos;
        onboardingHook = lib.mkIf (
          declared && declarationFile.fleet ? onboardingHook
        ) declarationFile.fleet.onboardingHook;
        enrollHook = lib.mkIf (
          declared && declarationFile.fleet ? enrollHook
        ) declarationFile.fleet.enrollHook;
        extraGovernedFiles = lib.mkIf declared (declarationFile.fleet.extraGovernedFiles or [ ]);
        vault = lib.mkIf (declared && declarationFile.fleet ? vault) (
          let
            v = declarationFile.fleet.vault;
          in
          {
            inherit (v) namingKey;
            root = if v ? root then self.outPath + "/${v.root}" else lib.mkDefault self.outPath;
          }
        );
      }
      # Every store table a declaration file may name, per option rather than
      # per table: each is an option set, and a condition over a whole set
      # would be pushed down through the set's content, forcing the file before
      # knowing it exists.
      // lib.mapAttrs' (
        table: target:
        lib.nameValuePair target.option (
          lib.genAttrs (builtins.attrValues target.scalars ++ [ "mappings" ]) (fromFile table)
        )
      ) declarationFileLib.storeTargets;
    }
  ];

  options.flake.safix = {
    extraGovernedFiles = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      example = [ "secrets/safix/users/alice/ops-tooling.yaml" ];
      # The example uses the default `flake.safix.storage.encrypted` spelling;
      # a consumer who has renamed that root writes their own here.
      description = ''
        Encrypted files a consumer wants governed that no declaration implies,
        as repository-relative paths.

        A YAML file placed beside an ordinary keyed YAML document already rides
        that audience's directory rule. Other formats and whole documents have
        exact file rules. An adjacent YAML file is not in the set `safix fix` re-wraps,
        so a change of audience would reach every file safix placed and leave
        this one behind, encrypted to whoever it was encrypted to when it was
        written. Naming it here puts it in that set.

        Only files a rule already covers belong here. Naming a path no rule
        matches does not create a rule for it: there is no catch-all, and a new
        rule comes from a new user record with a recipient.
      '';
    };

    onboardingHook = lib.mkOption {
      type = lib.types.nullOr lib.types.lines;
      default = null;
      example = ''
        name="$1"
        recipient="$2"
        shift 2
        for host in "$@"; do
          printf 'attach %s on %s\n' "$name" "$host"
        done
      '';
      description = ''
        A shell fragment `safix adduser` runs after the person's declaration and
        the regenerated policy are committed, receiving their name as `$1`,
        their recipient as `$2`, and every `--host` given as `$3` onward. It
        runs with the repository root as its working directory.

        Everything onboarding does beyond writing a custody record is here.
        Attaching an account on a host, allocating an identifier, editing a
        host's module imports: each is a property of one consumer's module tree,
        and safix has no way to know its shape, so it passes the two facts it
        does know and makes no assumption about what happens next.

        Whatever the hook writes is left uncommitted, so safix's own commit
        names only what safix did. A non-zero exit is reported and not
        interpreted.

        Unset is a supported configuration: `adduser` succeeds without it,
        having done less. `--host` is refused while it is unset, because there
        is nothing for a hostname to reach.
      '';
    };

    enrollHook = lib.mkOption {
      type = lib.types.nullOr lib.types.lines;
      default = null;
      example = ''
        user="$1"
        serial="$2"
        recipient="$3"
        printf 'wire %s (%s) into the vars lists\n' "$recipient" "$serial"
      '';
      description = ''
        A shell fragment `safix enroll` runs after the card's identity, its
        recipient and the regenerated policy are committed, receiving the
        person's name as `$1`, the card's serial as `$2` and its age recipient
        as `$3`. It runs with the repository root as its working directory.

        Everything enrollment does beyond safix's own declarations is here.
        Where a consumer wires recipients into lists of its own — a clan's
        `vars.nix`, a host's module tree, a registry — is a property of that
        consumer's tree, and safix has no way to know its shape, so it passes
        the three facts it does know and makes no assumption about what happens
        next.

        Registration with clan is not this: when `flake.safix.bridge.clanFlake`
        is set, the recipient is registered through clan's own
        `clan secrets users` command, which is what keeps safix from writing
        into clan's store. The hook is for what that command cannot know.

        Whatever the hook writes is left uncommitted, so safix's own commit
        names only what safix did. A non-zero exit is reported and not
        interpreted.

        Unset is a supported configuration: `enroll` succeeds without it,
        having done less, and says so.
      '';
    };

    agePlugins = lib.mkOption {
      type = lib.types.attrsOf (
        lib.types.submodule {
          options = {
            interactive = lib.mkOption {
              type = lib.types.bool;
              default = true;
              description = ''
                Whether decrypting with this plugin's keys needs a person
                present: a touch, a PIN, a fingerprint. An interactive
                plugin's recipient is refused as a person's or a machine's own
                recipient, because activation decrypts with that one unattended,
                and belongs among recovery recipients.
              '';
            };
            generate = lib.mkOption {
              type = lib.types.nullOr (lib.types.listOf lib.types.str);
              default = null;
              example = [
                "--generate"
                "--tpm-recipient"
              ];
              description = ''
                The arguments `age-plugin-<name>` is run with to make a new
                identity, which it prints on standard output; what
                `safix enroll --plugin <name>` runs when it is given neither
                `--identity` nor `--recipient`. `null` when the plugin makes
                identities some other way.
              '';
            };
          };
        }
      );
      default = { };
      example = lib.literalExpression ''
        {
          tpm = { interactive = false; generate = [ "--generate" "--tpm-recipient" ]; };
          fido2-hmac = { generate = [ "-g" ]; };
        }
      '';
      description = ''
        The age plugins a recipient here may name, by the name its recipients
        carry: `age1<name>1…`, decrypted by `age-plugin-<name>` from `PATH`.
        A plugin is code that runs with your identity on every write to every
        audience naming it, so the set is declared here rather than found, and
        a recipient of a plugin not named here is refused. The card plugin,
        `yubikey`, is built in and cannot be redeclared; nor can `pq`, `tag`
        and `tagpq`, which age implements itself.
      '';
    };

    lib = lib.mkOption {
      type = lib.types.attrs;
      readOnly = true;
      description = "The resolution helpers, maps and generated policy this module derives from the two records. Read-only: every value here is a projection of what a consumer declared.";
    };
  };

  # flake-parts evaluates `flake` as a submodule; mkVault declares the same
  # options directly. Read the definitions in the scope that merges them.
  config = {
    flake =
      if lib.isOption options.flake then
        (
          { options, ... }:
          {
            config = {
              safix.lib = withSources options.safix;
            };
          }
        )
      else
        { safix.lib = withSources options.flake.safix; };
  };
}
