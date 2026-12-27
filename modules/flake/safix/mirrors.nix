# A mirror between stores for many entries at once.
#
# A mirror is a template for ordinary mappings rather than a second kind of
# mapping: evaluation expands it into one mapping per selected entry on each
# target it names, typed by that target's own mapping type, and the projection
# `safix sync` and `safix audit` read carries them beside the hand-written
# ones. So the converge engine, the hub across stores and every report treat an
# expanded mapping exactly as a hand-written one.
#
# An expansion is refused at evaluation, with the mirror named, when its id is
# already a hand-written mapping's, or when the target's own rules refuse it:
# two mappings naming one address, a pull into a generated entry, an address
# carrying the reserved suffix. The rules are the targets' own `violationsOf`,
# applied to the hand-written and expanded mappings together, so a mirror can
# neither break a rule a hand-written mapping keeps nor silently take over an
# address a hand-written mapping names.
#
# Selection is by what an entry has: the person holding it (a user, or the
# people of a declared group), its name, matched by glob, and the delivery
# scopes listing it. Entries carry no tags, so there is no tag selection. An
# `intermediary` entry is never selected, since it is delivered to nothing.
#
# `contract` below is `flake.safix.lib.contract`, read only for a mirror that
# names scopes.
{ lib }:
let
  resolve = import ./resolve.nix { inherit lib; };
  unstored = import ./unstored.nix { };

  # Each target a mirror can name: the library holding its mapping type and
  # rules, and the attribute its far side is declared under. clan is not here:
  # its mappings name a machine and a generator in another flake, which no
  # template over a safix entry derives.
  targets = {
    keepassxc = {
      library = import ./keepassxc.nix { inherit lib; };
      side = "kdbx";
    };
    pass = {
      library = import ./pass.nix { inherit lib; };
      side = "pass";
    };
    bitwarden = {
      library = import ./bitwarden.nix { inherit lib; };
      side = "bitwarden";
    };
    onepassword = {
      library = import ./onepassword.nix { inherit lib; };
      side = "onepassword";
    };
  }
  # Every store target added since the first four: its module is its library,
  # and its store half is declared under its own key.
  // lib.mapAttrs (key: library: {
    inherit library;
    side = key;
  }) (import ./store-targets.nix { inherit lib; });

  leg =
    target:
    let
      inherit (targets.${target}) library side;
    in
    lib.types.submodule {
      options = {
        mode = lib.mkOption {
          type = lib.types.enum library.modes;
          example = "two-way";
          description = "The mode every mapping this leg expands into converges under.";
        };
        ${side} = lib.mkOption {
          type = lib.types.attrsOf lib.types.anything;
          example = {
            path = "{user}/{name}";
          };
          description = ''
            The far side every expanded mapping declares, in the shape
            `flake.safix.${target}.mappings.<name>.${side}` takes, with `{user}`
            and `{name}` in every string replaced by the entry's user and name.
          '';
        };
      };
    };

  mirror = lib.types.submodule {
    options = {
      users = lib.mkOption {
        type = lib.types.listOf lib.types.str;
        default = [ ];
        example = [ "alice" ];
        description = "The users whose entries the mirror covers.";
      };
      group = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        example = "oncall";
        description = ''
          A declared group whose people the mirror covers as well, nested groups
          expanded. Machines and services in the group are not people and are
          not covered.
        '';
      };
      names = lib.mkOption {
        type = lib.types.listOf lib.types.str;
        default = [ "*" ];
        example = [
          "api-*"
          "grafana-password"
        ];
        description = ''
          Glob patterns over the names a covered user holds, owned or shared:
          `*` matches any run of characters and `?` one character. An entry
          matching any pattern is mirrored.
        '';
      };
      scopes = lib.mkOption {
        type = lib.types.nullOr (lib.types.listOf lib.types.str);
        default = null;
        example = [ "deploy" ];
        description = ''
          Delivery scopes the mirror is narrowed to, or null for no narrowing: a
          covered user's entry is mirrored when one of these scopes lists it and
          its name matches `names`. Scopes are the ones `safix run --scope`
          reads, from `flake.safix.delivery.scopes` or a declaration file's
          `[scopes]`. An entry a scope lists that no covered user holds a stored
          placement of adds no mapping, and neither does one declared
          `stored = false`, which `names` may match with a pattern and is refused
          for naming outright.
        '';
      };
    }
    // lib.mapAttrs (
      target: _:
      lib.mkOption {
        type = lib.types.nullOr (leg target);
        default = null;
        description = "The ${target} leg of the mirror, or null for none.";
      }
    ) targets;
  };

  # A glob as the whole-string pattern `builtins.match` takes.
  globRegex =
    glob:
    lib.concatMapStrings (
      c:
      if c == "*" then
        ".*"
      else if c == "?" then
        "."
      else if lib.elem c (lib.stringToCharacters "\\^$.|+()[]{}") then
        "\\${c}"
      else
        c
    ) (lib.stringToCharacters glob);

  matches = patterns: name: lib.any (p: builtins.match (globRegex p) name != null) patterns;

  peopleOf =
    registry: m:
    let
      groups = registry.groups or { };
      fromGroup =
        if m.group != null && groups ? ${m.group} then resolve.expandGroups registry [ m.group ] else [ ];
    in
    lib.sort (a: b: a < b) (lib.unique (lib.filter (n: registry.users ? ${n}) (m.users ++ fromGroup)));

  substitute =
    user: name: value:
    if builtins.isString value then
      builtins.replaceStrings [ "{user}" "{name}" ] [ user name ] value
    else if builtins.isList value then
      map (substitute user name) value
    else if builtins.isAttrs value then
      lib.mapAttrs (_: substitute user name) value
    else
      value;

  # Whether a user's placement is one the mirror's scopes list. The contract
  # names, for each declaration in each profile, the placement storing it and
  # who holds that; a composed or extracted declaration is placed nowhere, so a
  # scope listing one selects nothing for it.
  inScopesOf =
    contract: m:
    let
      listed = lib.concatMap (scope: contract.scopes.${scope}) m.scopes;
      held = lib.concatMap (
        profile:
        lib.concatMap (
          entry:
          lib.optionals (profile ? ${entry} && profile.${entry}.placement != null) (
            map (user: {
              inherit user;
              name = profile.${entry}.placement;
            }) profile.${entry}.holders
          )
        ) listed
      ) (lib.attrValues contract.profiles);
      byUser = lib.mapAttrs (_: map (e: e.name)) (lib.groupBy (e: e.user) held);
    in
    if m.scopes == null then _: _: true else user: name: lib.elem name (byUser.${user} or [ ]);

  # The declaration of each mirror itself, apart from what it expands into.
  declarationViolations =
    registry: contract: mirrors:
    lib.concatLists (
      lib.mapAttrsToList (
        mirrorName: m:
        let
          at = "flake.safix.mirrors.${mirrorName}";
        in
        map (u: "${at}.users names '${u}', which flake.safix.users does not declare") (
          lib.filter (u: !(registry.users ? ${u})) m.users
        )
        ++ lib.optional (
          m.group != null && !((registry.groups or { }) ? ${m.group})
        ) "${at}.group names '${m.group}', which flake.safix.groups does not declare"
        ++ map (
          s:
          "${at}.scopes names '${s}', which neither flake.safix.delivery.scopes nor a declaration file's [scopes] declares"
        ) (lib.filter (s: !(contract.scopes ? ${s})) (if m.scopes == null then [ ] else m.scopes))
        ++ map (
          n:
          "${at}.names names '${n}', which is declared stored = false: safix run asks for it each run, and no store holds or receives it"
        ) (lib.filter (unstored.isUnstored registry) m.names)
        ++ lib.optional (
          m.users == [ ] && m.group == null
        ) "${at} covers no user: declare users, a group, or both"
        ++
          lib.optional (lib.all (target: m.${target} == null) (lib.attrNames targets))
            "${at} names no target: declare at least one of ${lib.concatStringsSep ", " (lib.attrNames targets)}"
      ) mirrors
    );

  # target -> id -> { mirror; value; }, the raw expansion before typing.
  expansionOf =
    registry: contract: mirrors:
    let
      placements = resolve.placementsOf registry;
      entriesOf =
        m:
        let
          inScopes = inScopesOf contract m;
        in
        lib.concatMap (
          user:
          map (name: { inherit user name; }) (
            lib.filter (
              name: matches m.names name && inScopes user name && !placements.${user}.${name}.intermediary
            ) (lib.attrNames (placements.${user} or { }))
          )
        ) (peopleOf registry m);
    in
    lib.mapAttrs (
      target:
      { side, ... }:
      lib.listToAttrs (
        lib.concatLists (
          lib.mapAttrsToList (
            mirrorName: m:
            let
              l = m.${target};
            in
            if l == null then
              [ ]
            else
              map (e: {
                name = "${mirrorName}.${e.user}.${e.name}";
                value = {
                  mirror = mirrorName;
                  value = {
                    inherit (l) mode;
                    safix = { inherit (e) user name; };
                    ${side} = substitute e.user e.name l.${side};
                  };
                };
              }) (entriesOf m)
          ) mirrors
        )
      )
    ) targets;

  # The expanded mappings, typed by each target's own mapping type so their
  # defaults are the ones a hand-written mapping gets.
  typed =
    target: raw:
    let
      evaluated = lib.evalModules {
        modules = [
          {
            options.mappings = lib.mkOption {
              type = lib.types.attrsOf targets.${target}.library.mapping;
            };
          }
          { mappings = lib.mapAttrs (_: e: e.value) raw; }
        ];
      };
      inherit (evaluated.config) mappings;
    in
    mappings;

  # Every refusal the expansion meets, as messages naming the mirror.
  expansionViolations =
    registry: cfg: expansion:
    lib.concatLists (
      lib.mapAttrsToList (
        target: raw:
        let
          hand = cfg.${target}.mappings;
          collided = lib.filter (id: hand ? ${id}) (lib.attrNames raw);
          byId = id: "flake.safix.mirrors.${raw.${id}.mirror}";
          mirrored = typed target raw;
          rules = targets.${target}.library.violationsOf registry (
            cfg.${target} // { mappings = hand // mirrored; }
          );
          # What the rules say only once the expanded mappings are there is the
          # mirror's to answer for: a message naming an expanded id, or a setting
          # the target needs as soon as it has any mapping. What they say of the
          # hand-written mappings alone is reported beside those.
          ownMessages = lib.subtractLists (targets.${target}.library.violationsOf registry
            cfg.${target}
          ) rules;
        in
        map (
          id:
          "${byId id} expands to the ${target} mapping '${id}', which flake.safix.${target}.mappings already declares"
        ) collided
        ++ map (msg: "flake.safix.mirrors: an expanded mapping is refused: ${msg}") ownMessages
      ) expansion
    );

  # Every refusal of the declared mirrors, as messages naming the mirror.
  refusalsOf =
    registry: contract: cfg:
    let
      declared = declarationViolations registry contract cfg.mirrors;
    in
    if cfg.mirrors == { } then
      [ ]
    else
      declared
      ++ lib.optionals (declared == [ ]) (
        expansionViolations registry cfg (expansionOf registry contract cfg.mirrors)
      );

  # target -> list of mappings as `mappingsOf` gives them: the hand-written
  # ones, then every expanded one, or a throw naming each refusal.
  mappingsOf =
    registry: contract: cfg:
    let
      refused = refusalsOf registry contract cfg;
      expansion = expansionOf registry contract cfg.mirrors;
    in
    if cfg.mirrors == { } then
      lib.mapAttrs (target: t: t.library.mappingsOf cfg.${target}) targets
    else if refused != [ ] then
      throw "safix: flake.safix.mirrors is refused:\n  ${lib.concatStringsSep "\n  " refused}"
    else
      lib.mapAttrs (
        target: t:
        t.library.mappingsOf cfg.${target}
        ++ lib.mapAttrsToList (id: m: m // { inherit id; }) (typed target expansion.${target})
      ) targets;
in
{
  inherit
    targets
    mirror
    globRegex
    expansionOf
    refusalsOf
    mappingsOf
    ;
}
