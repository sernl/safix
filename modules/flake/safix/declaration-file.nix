# Reads a `safix.toml` into the records this module already declares: users
# with what they hold privately, carry and grant, a catalogue of carried
# entries, the storage roots and the rotation policies, plus the contract each
# declaration promises its consumer.
#
# The Rust resolver in `crates/safix-core/src/declaration_file/` reads the same
# file without nix. This translator is the reference half of that pair: what it
# produces goes through the ordinary resolver, so the placements, audiences and
# policy of a declaration file are this module's own, and the agreement check
# holds the Rust half to them. Every refusal below has a Rust counterpart, and
# every refusal names a table and a key and never repeats a value.
#
# A file that is not TOML fails builtins.fromTOML with Nix's own error.
{ lib }:
let
  typed = import ./typed.nix { inherit lib; };
  resolve = import ./resolve.nix { inherit lib; };

  namePattern = "[a-z0-9][a-z0-9_-]*";
  isName = s: builtins.match namePattern s != null;
  isEnvironmentShaped = s: builtins.match "[A-Z][A-Z0-9_]*" s != null;
  isVariable = s: builtins.match "[A-Za-z_][A-Za-z0-9_]*" s != null;

  defaultProfile = "default";
  fileName = "safix.toml";
  revision = "1.0";

  formats = [
    "yaml"
    "json"
    "dotenv"
    "ini"
    "binary"
    "age"
  ];
  phases = [
    "services"
    "users"
    "activation"
    "initrd"
    "bootloader"
  ];
  deliveries = [
    "link"
    "copy"
  ];
  types = [
    "password"
    "hex"
    "base64"
    "uuid"
    "command"
    "rsa_private_key"
    "passphrase"
    "mnemonic"
    "openpgp_private_key"
    "ssh_private_key"
    "wireguard_private_key"
    "jwk_private_key"
    "age_identity"
    "x509_identity"
    "dhparams"
    "pkcs12_keystore"
    "reencoded_private_key"
  ];
  conversionTypes = [
    "x509_certificate"
    "x509_certificate_chain"
    "x509_issuer_chain"
    "pkcs8_private_key"
  ];
  # The conversion types that are one block, which DER can carry.
  derTypes = [
    "x509_certificate"
    "pkcs8_private_key"
  ];
  # What `format` names beside a conversion type. No ciphertext format shares a
  # name with either, so one field reads as one or the other and never as both.
  keyEncodings = [
    "pem"
    "der"
  ];
  promptKinds = [
    "hidden"
    "line"
    "multiline"
    "multiline-hidden"
  ];
  encodings = [
    "base64"
    "base64url"
    "hex"
  ];

  reasons = {
    providers = "safix is the store, so a declaration names no provider; the value is set with safix set and kept encrypted in the repository, and fallback names the mapped stores a value safix does not hold is read from";
    nixCustody = "custody is declared on each secret, with held_by, shared_with and carried_by";
    noConversion = "without `extract` it is read only where `type` is x509_certificate, x509_certificate_chain, x509_issuer_chain or pkcs8_private_key and `from` names the entry converted";
    noPkcs12 = "safix imports no PKCS#12 archive, because decoding containers other tools wrote has a poor security record; extract the certificate and the key as PEM and store those";
    noCredentials = "safix opens no password-protected key or archive, so a declaration binds no password to one";
    noKeyEncoding = "pem and der are the encodings of a conversion `type`; on a stored declaration `format` is the ciphertext format";
    noScript = "use generate.script for a script generator";
    nixBridge = "the clan bridge reads a clan flake, which only a nix evaluation can open";
    neededForUsers = "0.7.0 replaced it with needed_for = \"users\"; needed_for_users = false is the default and is removed";
  };

  refusedTopLevel = {
    providers = reasons.providers;
    defaults = reasons.providers;
    bridge = reasons.nixBridge;
  };

  refusedUserFields = {
    carries = reasons.nixCustody;
    private = reasons.nixCustody;
    shared_with = reasons.nixCustody;
  };

  refusedDeclarationFields = {
    providers = reasons.providers;
    ref = reasons.providers;
    refs = reasons.providers;
    credentials = reasons.noCredentials;
    generator = reasons.noScript;
    needed_for_users = reasons.neededForUsers;
  };

  refused =
    file: table: field: reason:
    throw "safix::declaration_field_refused: ${file}: `${field}` in ${table} is not accepted: ${reason}";
  invalid =
    file: table: rule:
    throw "safix::declaration_invalid: ${file}: ${table}: ${rule}";
  collision =
    file: table: what: first: second:
    throw "safix::declaration_name_collision: ${file}: ${table}: `${first}` and `${second}` both reach one ${what}";
  unresolvable =
    file: target: reason:
    throw "safix::declaration_extends_unresolvable: ${file}: [project] extends names ${target}, which ${reason}";

  # The entry name and the variable one key yields, or null.
  ofKey =
    key:
    let
      shaped =
        if isEnvironmentShaped key then
          {
            entry = lib.toLower key;
            variable = key;
          }
        else if isName key then
          {
            entry = key;
            variable = lib.toUpper (builtins.replaceStrings [ "-" ] [ "_" ] key);
          }
        else
          null;
    in
    if shaped == null || lib.hasInfix "--" shaped.entry || lib.hasSuffix "-" shaped.entry then
      null
    else
      shaped;

  placementName = entry: profile: if profile == defaultProfile then entry else "${entry}--${profile}";

  validInterval = every: builtins.isString every && builtins.match "[1-9][0-9]*[hdw]" every != null;

  jsonPointer = p: builtins.match "(/([^~]|~[01])*)?" p != null;
  iniPointer = p: builtins.match "/[^/]+(/[^/]+)?" p != null;

  # The names a `composed` template references, or null when it is malformed.
  # `$$` is a literal `$`, a `$` before anything else is literal, and a `${`
  # that never closes or names something other than [A-Z][A-Z0-9_]* is refused.
  composedReferences =
    template:
    let
      pieces = lib.filter builtins.isList (builtins.split "(\\$\\$|\\$\\{[^}]*}|\\$\\{)" template);
      tokens = map builtins.head pieces;
      references = lib.filter (t: t != "$$") tokens;
      names = map (t: lib.removeSuffix "}" (lib.removePrefix "\${" t)) references;
      wellFormed = lib.all (
        t:
        t == "$$"
        || (lib.hasSuffix "}" t && isEnvironmentShaped (lib.removeSuffix "}" (lib.removePrefix "\${" t)))
      ) tokens;
    in
    if wellFormed then lib.unique names else null;

  # ── one file ──

  readFields =
    {
      file,
      table,
      attrs,
      known,
      refusing ? { },
    }:
    let
      keys = builtins.attrNames attrs;
      unknown = lib.filter (k: !(builtins.elem k known)) keys;
      first = builtins.head unknown;
    in
    if unknown == [ ] then
      attrs
    else if refusing ? ${first} then
      refused file table first refusing.${first}
    else
      invalid file table "`${first}` is not a field safix reads here";

  string =
    file: table: field: value:
    if builtins.isString value then value else invalid file table "`${field}` is not a string";
  # A string written into the policy as a comment.
  noteString =
    file: table: field: value:
    let
      note = string file table field value;
    in
    if resolve.leavesAComment note then
      invalid file table
        "`${field}` holds a control character or a line break other than a line feed; it is written into .sops.yaml as a comment, which such a character would end"
    else
      note;
  flag =
    file: table: field: value:
    if builtins.isBool value then value else invalid file table "`${field}` is not true or false";
  strings =
    file: table: field: value:
    if builtins.isList value && lib.all builtins.isString value then
      value
    else
      invalid file table "`${field}` is not an array of strings";
  table =
    file: at: value:
    if builtins.isAttrs value then value else invalid file at "is not a table";
  named =
    file: at: what: name:
    if isName name then
      name
    else
      invalid file at
        "${what} `${name}` is not ${namePattern} and so cannot reach a path or a recipient rule";

  optional =
    attrs: field: read:
    if attrs ? ${field} then read attrs.${field} else null;

  readProject =
    file: value:
    let
      at = "[project]";
      p = readFields {
        inherit file;
        table = at;
        attrs = table file at value;
        known = [
          "name"
          "revision"
          "extends"
          "resolver"
          "require_reason"
        ];
      };
      name = if p ? name then string file at "name" p.name else invalid file at "`name` is missing";
      rev =
        if p ? revision then
          string file at "revision" p.revision
        else
          invalid file at "`revision` is missing";
      resolver = optional p "resolver" (
        v:
        if
          builtins.elem v [
            "rust"
            "nix"
          ]
        then
          v
        else
          invalid file at "`resolver` is neither \"rust\" nor \"nix\""
      );
      # secretspec's spelling; `false` asks for nothing of the repository's own,
      # because a repository can only raise the level a user configured.
      requireReason = optional p "require_reason" (
        v:
        if v == true then
          "always"
        else if v == false then
          "never"
        else if v == "agents" then
          "agents"
        else
          invalid file at "`require_reason` is not true, false or \"agents\""
      );
    in
    if rev != revision then
      invalid file at "`revision` is not \"${revision}\", the one revision this version reads"
    else
      {
        inherit name;
        revision = rev;
        extends = if p ? extends then strings file at "extends" p.extends else [ ];
        resolver = if resolver == null then "rust" else resolver;
        requireReason = if requireReason == null then "never" else requireReason;
      };

  fleetTables = [
    "machines"
    "services"
    "groups"
    "organizations"
    "silos"
  ];
  fleetOf =
    file: top:
    let
      fail = at: field: invalid file at "invalid field or value in ${field}";
      check =
        at: fields: raw:
        let
          attrs = table file at raw;
          unknown = lib.subtractLists (builtins.attrNames fields) (builtins.attrNames attrs);
        in
        if unknown != [ ] then
          invalid file at "unknown field ${builtins.head unknown}"
        else
          lib.mapAttrs' (key: v: lib.nameValuePair (camel key) (fields.${key} at key v)) attrs;
      camel =
        key:
        let
          parts = lib.splitString "_" key;
        in
        builtins.head parts
        + lib.concatMapStrings (
          part: lib.toUpper (builtins.substring 0 1 part) + builtins.substring 1 (-1) part
        ) (builtins.tail parts);
      str = string file;
      list = strings file;
      bool = flag file;
      word =
        choices: at: key: v:
        if builtins.elem v choices then v else fail at key;
      number =
        at: key: v:
        if builtins.isInt v && v >= 0 then v else fail at key;
      path =
        at: key: v:
        if builtins.isString v && lib.hasPrefix "/" v && !(lib.hasPrefix "/nix/store/" v) then
          v
        else
          fail at key;
      nested =
        fields: at: key: v:
        check "${at}.${key}" fields v;
      many =
        fields: at: key: v:
        lib.mapAttrs (n: check "${at}.${key}.${n}" fields) (table file at v);
      deployment = {
        owner = str;
        group = str;
        uid = number;
        gid = number;
        path =
          at: key: v:
          if
            builtins.isString v
            && lib.hasPrefix "/" v
            && lib.all (
              p:
              !(builtins.elem p [
                ""
                "."
                ".."
              ])
            ) (builtins.tail (lib.splitString "/" v))
          then
            v
          else
            fail at key;
        mode =
          at: key: v:
          if builtins.isString v && builtins.match "[0-7]{3,4}" v != null then v else fail at key;
        restart_units = list;
        reload_units = list;
        delivery = word [
          "link"
          "copy"
        ];
      };
      fields = {
        groups.members = list;
        silos.groups = list;
        services = {
          machines = list;
          user = str;
          group = str;
          owner = str;
        };
        organizations = {
          managers = list;
          custody = many {
            key = str;
            note = noteString file;
          };
        };
        machines = {
          recipient = str;
          recipient_note = noteString file;
          owner = str;
          tags = list;
          pending = bool;
          deploy_to =
            at: key: v:
            if
              builtins.match
                "([a-zA-Z0-9_][a-zA-Z0-9_.-]*@)?([a-zA-Z0-9_:][a-zA-Z0-9_.:%-]*|[[][a-fA-F0-9:.%]+[]])"
                (str at key v) == null
            then
              invalid file at "deploy_to must be an SSH host or user@host"
            else
              v;
          identity = nested {
            key_file = path;
            gnupg_home = path;
            ssh_key_paths =
              at: key: v:
              map (path at key) (list at key v);
            ssh_key_command =
              at: key: v:
              let
                args = list at key v;
              in
              if args == [ ] || !(lib.hasPrefix "/" (builtins.head args)) then fail at key else args;
          };
          installer = nested {
            keep_generations = number;
            use_tmpfs = bool;
            accept_unencrypted_identity = bool;
            initrd_identity = str;
            accept_hibernation = bool;
            log =
              at: key: v:
              map (
                item:
                if item == "key_import" then
                  "keyImport"
                else if item == "secret_changes" then
                  "secretChanges"
                else
                  fail at key
              ) (list at key v);
          };
          templates = many (deployment // { content = str; });
          converted_secrets = many (
            deployment
            // {
              from = str;
              type = word conversionTypes;
              format = word keyEncodings;
              needed_for = word phases;
              accept_unencrypted_boot = bool;
            }
          );
        };
      };
      one =
        kind: name: raw:
        let
          at = "[${kind}.${name}]";
          record = check at fields.${kind} raw;
        in
        if
          kind == "machines"
          && (
            lib.any (t: !(t ? content)) (lib.attrValues (record.templates or { }))
            || lib.any (
              t: !(t ? type && t ? from) || (t.format or "pem" == "der" && lib.hasSuffix "_chain" t.type)
            ) (lib.attrValues (record.convertedSecrets or { }))
          )
        then
          fail at "templates/converted_secrets"
        else if
          kind == "organizations" && lib.any (c: !(c ? key)) (lib.attrValues (record.custody or { }))
        then
          fail at "custody"
        else
          record;
      at = "the top level";
      fleet = lib.genAttrs fleetTables (
        kind: lib.mapAttrs (one kind) (table file "[${kind}]" (top.${kind} or { }))
      );
    in
    fleet
    // lib.optionalAttrs (top ? onboarding_hook) {
      onboardingHook = str at "onboarding_hook" top.onboarding_hook;
    }
    // lib.optionalAttrs (top ? enroll_hook) { enrollHook = str at "enroll_hook" top.enroll_hook; }
    // lib.optionalAttrs (top ? extra_governed_files) {
      extraGovernedFiles = list at "extra_governed_files" top.extra_governed_files;
    }
    // lib.optionalAttrs (top ? vault) {
      vault =
        let
          v = check "[vault]" {
            root = str;
            naming_key = str;
          } top.vault;
        in
        if
          !(v ? namingKey)
          || (
            v ? root
            && lib.any (
              p:
              builtins.elem p [
                ""
                "."
                ".."
              ]
            ) (lib.splitString "/" v.root)
          )
        then
          fail "[vault]" "root/naming_key"
        else
          v;
    };

  overrideScopes =
    file: at: value:
    let
      checked =
        attrs: known:
        readFields {
          inherit file known;
          table = at;
          attrs = table file at attrs;
        };
    in
    lib.mapAttrs (
      _: scope:
      lib.mapAttrs
        (
          _: entries:
          lib.mapAttrs (
            _: v:
            let
              override = checked v [
                "mode"
                "path"
                "rotation"
              ];
            in
            lib.mapAttrs (
              k: x:
              let
                s = string file at k x;
              in
              if k == "path" then (_: s) else s
            ) override
          ) (table file at entries)
        )
        (
          checked scope [
            "add"
            "omit"
            "force"
          ]
        )
    ) (table file at value);

  signingDirectories =
    file: at: field: value:
    let
      dirs = strings file at field value;
    in
    if dirs == [ ] then invalid file at "`${field}` cannot be empty" else dirs;

  readSigning =
    file: value:
    let
      at = "[signing]";
      cfg = readFields {
        inherit file;
        table = at;
        attrs = table file at value;
        known = [
          "required"
          "signers"
        ];
      };
      readSigner =
        name: entry:
        let
          here = "[signing.signers.${name}]";
          s = readFields {
            inherit file;
            table = here;
            attrs = table file here entry;
            known = [
              "key"
              "directories"
            ];
          };
        in
        {
          key = if s ? key then string file here "key" s.key else invalid file here "`key` is missing";
          directories = optional s "directories" (signingDirectories file here "directories");
        };
    in
    {
      required =
        if cfg ? required then
          flag file at "required" cfg.required
        else
          invalid file at "`required` is missing";
      signers = lib.mapAttrs readSigner (table file "[signing.signers]" (cfg.signers or { }));
    };

  readUser =
    file: name: value:
    let
      at = "[users.${name}]";
      u = readFields {
        inherit file;
        table = at;
        attrs = table file at value;
        known = [
          "recipient"
          "signing_key"
          "signing_directories"
          "recipient_note"
          "recovery_recipients"
          "escrowed_to"
          "managed_by"
          "per_host"
          "per_tag"
        ];
        refusing = refusedUserFields;
      };
      recoveryAt = "${at} recovery_recipients";
      readRecovery =
        anchor: value:
        let
          here = "${recoveryAt}.${named file recoveryAt "the recovery anchor" anchor}";
          r = readFields {
            inherit file;
            table = here;
            attrs = table file here value;
            known = [
              "key"
              "note"
            ];
          };
        in
        {
          key = if r ? key then string file here "key" r.key else invalid file here "`key` is missing";
          note = optional r "note" (noteString file here "note");
        };
    in
    {
      recipient = optional u "recipient" (string file at "recipient");
      signingKey = optional u "signing_key" (string file at "signing_key");
      signingDirectories = optional u "signing_directories" (
        signingDirectories file at "signing_directories"
      );
      recipientNote = optional u "recipient_note" (noteString file at "recipient_note");
      escrowedTo = strings file at "escrowed_to" (u.escrowed_to or [ ]);
      managedBy = optional u "managed_by" (string file at "managed_by");
      perHost = overrideScopes file at (u.per_host or { });
      perTag = overrideScopes file at (u.per_tag or { });
      recovery = lib.mapAttrs readRecovery (
        if u ? recovery_recipients then table file recoveryAt u.recovery_recipients else { }
      );
    };

  readStorage =
    file: value:
    let
      at = "[storage]";
      s = readFields {
        inherit file;
        table = at;
        attrs = table file at value;
        known = [
          "encrypted"
          "plaintext_outputs"
          "generator_records"
        ];
      };
    in
    lib.mapAttrs (field: string file at field) s;

  # `[age_plugins.<name>]`. The name is judged by the resolver's
  # `agePluginNameErrors`, as a flake's own declaration is.
  readAgePlugin =
    file: name: value:
    let
      at = "[age_plugins.${name}]";
      p = readFields {
        inherit file;
        table = at;
        attrs = table file at value;
        known = [
          "interactive"
          "generate"
        ];
      };
    in
    {
      interactive = if p ? interactive then flag file at "interactive" p.interactive else true;
      generate = if p ? generate then strings file at "generate" p.generate else null;
    };

  # `[recovery_keys.<name>]`. The recipient is judged by the resolver's
  # `recipientErrors`, as a flake's own declaration is.
  readRecoveryKey =
    file: name: value:
    let
      at = "[recovery_keys.${named file "[recovery_keys]" "the recovery key name" name}]";
      k = readFields {
        inherit file;
        table = at;
        attrs = table file at value;
        known = [
          "recipient"
          "note"
        ];
      };
    in
    {
      recipient =
        if k ? recipient then
          string file at "recipient" k.recipient
        else
          invalid file at "`recipient` is missing";
      note =
        if k ? note then
          noteString file at "note" k.note
        else
          invalid file at "`note` is missing; it says where the key is kept";
    };

  readRotation =
    file: policy: value:
    let
      at = "[rotation.${policy}]";
      r = readFields {
        inherit file;
        table = at;
        attrs = table file at value;
        known = [
          "every"
          "warn"
        ];
      };
      every = if r ? every then string file at "every" r.every else invalid file at "`every` is missing";
    in
    if r ? warn && !validInterval r.warn then
      invalid file at "`warn` is not a positive whole number of hours, days or weeks: <n>h, <n>d or <n>w"
    else if validInterval every then
      r
    else
      invalid file at
        "`every` is not a positive whole number of hours, days or weeks: <n>h, <n>d or <n>w";

  readScope =
    file: scope: value:
    let
      at = "[scopes.${named file "[scopes]" "the scope name" scope}]";
      s = readFields {
        inherit file;
        table = at;
        attrs = table file at value;
        known = [
          "secrets"
          "redact"
        ];
      };
      written =
        if s ? secrets then strings file at "secrets" s.secrets else invalid file at "`secrets` is missing";
      entries = map (
        key:
        let
          shaped = ofKey key;
        in
        if shaped == null then
          invalid file at "`${key}` in `secrets` is not a declaration key"
        else
          shaped.entry
      ) written;
    in
    if written == [ ] then
      invalid file at "`secrets` is empty; a scope names at least one secret"
    else if builtins.length (lib.unique entries) != builtins.length entries then
      invalid file at "`secrets` names one secret twice"
    else
      {
        secrets = entries;
        redact = optional s "redact" (flag file at "redact") == true;
      };

  readDefaults =
    file: at: value:
    let
      d = readFields {
        inherit file;
        table = at;
        attrs = table file at value;
        known = [
          "inherit"
          "required"
          "default"
        ];
        refusing.providers = reasons.providers;
      };
    in
    {
      inherits = optional d "inherit" (flag file at "inherit");
      required = optional d "required" (flag file at "required");
      default = optional d "default" (string file at "default");
    };

  readRequired =
    file: at: value:
    if builtins.isBool value then
      { flag = value; }
    else if builtins.isAttrs value then
      let
        r = readFields {
          inherit file;
          table = at;
          attrs = value;
          known = [
            "at_least_one"
            "exactly_one"
          ];
        };
        groups =
          field:
          let
            v = r.${field} or [ ];
            list = if builtins.isString v then [ v ] else strings file at field v;
          in
          lib.sort (a: b: a < b) (lib.unique (map (named file at "the presence group") list));
        atLeastOne = groups "at_least_one";
        exactlyOne = groups "exactly_one";
      in
      if atLeastOne == [ ] && exactlyOne == [ ] then
        invalid file at "`required` names no presence group"
      else
        { inherit atLeastOne exactlyOne; }
    else
      invalid file at "`required` is neither true, false nor a table of presence groups";

  readExtract =
    file: at: value:
    let
      e = readFields {
        inherit file;
        table = at;
        attrs = if builtins.isAttrs value then value else invalid file at "`extract` is not a table";
        known = [
          "format"
          "pointer"
        ];
      };
      format =
        if e ? format then
          string file at "extract.format" e.format
        else
          invalid file at "`extract.format` is missing";
      pointer =
        if e ? pointer then
          string file at "extract.pointer" e.pointer
        else
          invalid file at "`extract.pointer` is missing";
    in
    if format == "json" && jsonPointer pointer || format == "ini" && iniPointer pointer then
      {
        inherit format pointer;
        from = null;
      }
    else if
      builtins.elem format [
        "json"
        "ini"
      ]
    then
      invalid file at "`extract.pointer` is not a ${format} pointer"
    else
      invalid file at "`extract.format` is neither \"json\" nor \"ini\"";

  # `prompt`: false for none, true for one hidden line, or a table saying how
  # the value is asked for.
  readPrompt =
    file: at: value:
    let
      unknown = lib.filter (
        k:
        !(builtins.elem k [
          "type"
          "description"
        ])
      ) (builtins.attrNames value);
      type = if value ? type then string file at "prompt.type" value.type else "hidden";
      description = optional value "description" (string file at "prompt.description");
    in
    if builtins.isBool value then
      {
        asks = value;
        table = false;
        type = "hidden";
        description = null;
      }
    else if !(builtins.isAttrs value) then
      invalid file at "`prompt` is neither true, false nor a table"
    else if unknown != [ ] then
      invalid file at "`prompt.${builtins.head unknown}` is not a field safix reads here"
    else if !(builtins.elem type promptKinds) then
      invalid file at "`prompt.type` is not hidden, line, multiline or multiline-hidden"
    else
      builtins.seq description {
        asks = true;
        table = true;
        inherit type description;
      };

  # `generate`: false for none, true for the type's defaults, or a table of the
  # type's options beside the keys safix reads itself.
  readGenerate =
    file: at: value:
    let
      own = [
        "files"
        "service"
        "runtime_inputs"
        "network"
        "tags"
        "script"
        "prompts"
        "dependencies"
        "validation"
      ];
      keys = builtins.attrNames value;
      input =
        v:
        if builtins.isString v && v != "" then
          v
        else if
          builtins.isAttrs v
          &&
            builtins.attrNames v == [
              "command"
              "package"
            ]
          && builtins.isString v.command
          && v.command != ""
          && builtins.isString v.package
          && v.package != ""
        then
          v.package
        else
          invalid file at "generate.runtime_inputs expects names or command/package pairs";
      prompt =
        name: p:
        if
          builtins.isAttrs p
          && lib.all (
            k:
            builtins.elem k [
              "type"
              "description"
              "persist"
            ]
          ) (builtins.attrNames p)
          && builtins.elem (p.type or "hidden") promptKinds
          && builtins.isBool (p.persist or false)
          && builtins.isString (p.description or name)
        then
          p
        else
          invalid file at "invalid generator prompt";
      dependencies = map (
        key:
        let
          shaped = ofKey key;
        in
        if shaped == null then
          invalid file at "generate.dependencies expects declaration keys"
        else
          shaped.entry
      ) (strings file at "generate.dependencies" (value.dependencies or [ ]));
      isOption =
        v:
        builtins.isBool v
        || builtins.isInt v
        || builtins.isString v
        || (builtins.isList v && lib.all builtins.isString v);
      options = lib.genAttrs (lib.filter (k: !(builtins.elem k own)) keys) (
        k:
        if isOption value.${k} then
          value.${k}
        else
          invalid file at
            "`generate.${k}` is not a string, a whole number, true or false, or an array of strings"
      );
    in
    if value == false then
      null
    else if value == true then
      {
        table = false;
        options = { };
        files = { };
        service = null;
        runtimeInputs = null;
        network = null;
        tags = null;
        script = "";
        dependencies = [ ];
        prompts = { };
        validation = null;
      }
    else if !(builtins.isAttrs value) then
      invalid file at "`generate` is neither true, false nor a table"
    else
      {
        table = true;
        options = builtins.deepSeq options options;
        files = if value ? files then readGenerateFiles file at value.files else { };
        service = optional value "service" (
          s:
          if
            !(
              builtins.isAttrs s
              && (s ? verify || s ? type)
              && (s ? type) == (s ? database)
              && (
                !(s ? type)
                || lib.all (k: !(builtins.hasAttr k s)) [
                  "verify"
                  "create"
                  "change"
                  "retire"
                  "runtime_inputs"
                  "network"
                ]
              )
              && lib.all (
                k:
                builtins.elem k [
                  "type"
                  "database"
                  "verify"
                  "uses"
                  "create"
                  "change"
                  "retire"
                  "unattended"
                  "network"
                  "runtime_inputs"
                ]
              ) (builtins.attrNames s)
            )
          then
            invalid file at "choose generate.service.type with database or generate.service.verify with scripts"
          else
            {
              verify = optional s "verify" (string file at "generate.service.verify");
              type = optional s "type" (string file at "generate.service.type");
              database = optional s "database" (
                d:
                if
                  builtins.isAttrs d
                  && d ? host
                  && d ? port
                  && builtins.isInt d.port
                  && d.port > 0
                  && d.port <= 65535
                  && d ? logins
                  && lib.all (
                    k:
                    builtins.elem k [
                      "host"
                      "port"
                      "logins"
                      "name"
                      "account"
                      "administrator"
                    ]
                  ) (builtins.attrNames d)
                then
                  {
                    host = string file at "generate.service.database.host" d.host;
                    inherit (d) port;
                    logins = strings file at "generate.service.database.logins" d.logins;
                    name = optional d "name" (string file at "generate.service.database.name");
                    account = optional d "account" (string file at "generate.service.database.account");
                    administrator = optional d "administrator" (
                      string file at "generate.service.database.administrator"
                    );
                  }
                else
                  invalid file at "invalid generate.service.database"
              );
              uses = map (
                key:
                let
                  shaped = ofKey key;
                in
                if shaped == null then
                  invalid file at "generate.service.uses expects declaration keys"
                else
                  shaped.entry
              ) (strings file at "generate.service.uses" (s.uses or [ ]));
              create = optional s "create" (string file at "generate.service.create");
              change = optional s "change" (string file at "generate.service.change");
              retire = optional s "retire" (string file at "generate.service.retire");
              unattended = flag file at "generate.service.unattended" (s.unattended or false);
              network = flag file at "generate.service.network" (s.network or false);
              runtimeInputs = strings file at "generate.service.runtime_inputs" (s.runtime_inputs or [ ]);
            }
        );
        runtimeInputs = optional value "runtime_inputs" (
          v:
          if builtins.isList v then map input v else invalid file at "generate.runtime_inputs expects a list"
        );
        script = string file at "generate.script" (value.script or "");
        inherit dependencies;
        prompts =
          if builtins.isAttrs (value.prompts or { }) then
            lib.mapAttrs prompt (value.prompts or { })
          else
            invalid file at "generate.prompts expects a table";
        validation = optional value "validation" (string file at "generate.validation");
        network = optional value "network" (flag file at "generate.network");
        tags = optional value "tags" (strings file at "generate.tags");
      };

  # `generate.files`: declaration keys to the output each receives, keyed by
  # the entry name each key reaches.
  readGenerateFiles =
    file: at: value:
    let
      files = if builtins.isAttrs value then value else invalid file at "`generate.files` is not a table";
      readOne =
        key: v:
        let
          shaped = ofKey key;
          here = "generate.files.${key}";
          f =
            if !(builtins.isAttrs v) then
              invalid file at "`${here}` is not a table"
            else
              let
                unknown = lib.filter (
                  k:
                  !(builtins.elem k [
                    "output"
                    "secret"
                  ])
                ) (builtins.attrNames v);
              in
              if unknown != [ ] then
                invalid file at "`${here}.${builtins.head unknown}` is not a field safix reads here"
              else
                v;
        in
        if shaped == null then
          invalid file at "`generate.files` names `${key}`, which is not a declaration key"
        else
          {
            inherit key;
            inherit (shaped) entry;
            output = optional f "output" (string file at "${here}.output");
            secret = optional f "secret" (flag file at "${here}.secret");
          };
      read = lib.mapAttrsToList readOne files;
      byEntry = lib.groupBy (f: f.entry) read;
      collided = lib.filter (group: builtins.length group > 1) (builtins.attrValues byEntry);
    in
    if collided != [ ] then
      invalid file at
        "`generate.files` names `${(builtins.elemAt (builtins.head collided) 0).key}` and `${(builtins.elemAt (builtins.head collided) 1).key}`, which reach one entry"
    else
      lib.mapAttrs (_: group: builtins.removeAttrs (builtins.head group) [ "entry" ]) byEntry;

  declarationFields = [
    "variable"
    "description"
    "required"
    "default"
    "type"
    "generate"
    "as_path"
    "redact"
    "prompt"
    "stored"
    "composed"
    "encoding"
    "extract"
    "from"
    "held_by"
    "shared_with"
    "carried_by"
    "recoverable_by"
    "shared"
    "format"
    "sops_key"
    "rotation"
    "expires"
    "automatic_retirement"
    "mode"
    "path"
    "owner"
    "group"
    "needed_for"
    "accept_unencrypted_boot"
    "delivery"
    "intermediary"
    "fallback"
    "restart_units"
    "reload_units"
  ];

  readDeclaration =
    file: at: key: derivedVariable: value:
    let
      d = readFields {
        inherit file;
        table = at;
        attrs = table file at value;
        known = declarationFields;
        refusing = refusedDeclarationFields;
      };
      str = field: optional d field (string file at field);
      bool = field: optional d field (flag file at field);
      list = field: optional d field (strings file at field);
      kind = optional d "type" (
        v:
        let
          t = string file at "type" v;
        in
        if t == "pkcs12" then
          refused file at "type" reasons.noPkcs12
        else if builtins.elem t (types ++ conversionTypes) then
          t
        else
          invalid file at "`type` is not a secret type safix knows"
      );
      format = optional d "format" (
        v:
        let
          f = string file at "format" v;
        in
        if builtins.elem f (formats ++ keyEncodings) then
          f
        else
          invalid file at
            "`format` is not yaml, json, dotenv, ini, binary or age, nor pem or der beside a conversion `type`"
      );
      extract = optional d "extract" (readExtract file at);
      from = optional d "from" (
        v:
        let
          source = string file at "from" v;
          shaped = ofKey source;
        in
        if shaped == null then
          invalid file at "`from` names `${source}`, which is not a declaration key"
        else
          shaped.entry
      );
      composed = optional d "composed" (
        v:
        let
          t = string file at "composed" v;
        in
        if composedReferences t == null then invalid file at "`composed` is malformed" else t
      );
    in
    builtins.seq kind (
      builtins.seq format ({
        inherit
          key
          derivedVariable
          kind
          format
          composed
          ;
        generate = optional d "generate" (readGenerate file at);
        variable = optional d "variable" (
          v:
          let
            s = string file at "variable" v;
          in
          if isVariable s then s else invalid file at "`variable` is not [A-Za-z_][A-Za-z0-9_]*"
        );
        description = str "description";
        required = optional d "required" (readRequired file at);
        default = str "default";
        asPath = bool "as_path";
        redact = bool "redact";
        prompt = optional d "prompt" (readPrompt file at);
        stored = bool "stored";
        encoding = optional d "encoding" (
          v:
          let
            e = string file at "encoding" v;
          in
          if builtins.elem e encodings then
            e
          else
            invalid file at "`encoding` is not base64, base64url or hex"
        );
        extract = if extract == null then null else extract // { inherit from; };
        # What `from` names without `extract`, which only a conversion type
        # accepts; the type may be inherited, so `judge` decides it.
        convertFrom = if extract == null then from else null;
        heldBy = str "held_by";
        sharedWith = list "shared_with";
        carriedBy = list "carried_by";
        recoverableBy = list "recoverable_by";
        shared = bool "shared";
        sopsKey = str "sops_key";
        rotation = str "rotation";
        expires =
          let
            date = str "expires";
          in
          if date == null || resolve.validDate date then
            date
          else
            invalid file at "`expires` needs a calendar date: YYYY-MM-DD";
        automaticRetirement = optional d "automatic_retirement" (
          v:
          if !builtins.isAttrs v || (v.machine_stores_only or false) != true then
            invalid file at
              "machine_stores_only = true promises no personal installation and no manual get or run depends on this credential. Otherwise use safix rotate --retire."
          else if
            (builtins.removeAttrs v [
              "after"
              "machine_stores_only"
              "readers_reopen_file"
            ]) != { }
            || !(v ? after)
            || !validInterval v.after
            || !builtins.isBool (v.readers_reopen_file or false)
          then
            invalid file at
              "automatic_retirement takes after (a positive interval such as 24h), machine_stores_only and optionally readers_reopen_file"
          else
            {
              inherit (v) after;
              machineStoresOnly = true;
              readersReopenFile = v.readers_reopen_file or false;
            }
        );
        mode = str "mode";
        path = str "path";
        owner = str "owner";
        group = str "group";
        neededFor = optional d "needed_for" (
          v:
          let
            p = string file at "needed_for" v;
          in
          if builtins.elem p phases then
            p
          else
            invalid file at "`needed_for` is not services, users, activation, initrd or bootloader"
        );
        acceptUnencryptedBoot = bool "accept_unencrypted_boot";
        delivery = optional d "delivery" (
          v:
          let
            m = string file at "delivery" v;
          in
          if builtins.elem m deliveries then m else invalid file at "`delivery` is not link or copy"
        );
        intermediary = bool "intermediary";
        fallback = list "fallback";
        restartUnits = list "restart_units";
        reloadUnits = list "reload_units";
      })
    );

  readProfile =
    file: name: value:
    let
      at = "[profiles.${named file "[profiles]" "the profile name" name}]";
      fields = table file at value;
      keys = lib.filter (k: k != "defaults") (builtins.attrNames fields);
      shapedOf =
        key:
        let
          shaped = ofKey key;
        in
        if shaped == null then
          invalid file at
            "`${key}` is neither [A-Z][A-Z0-9_]* nor ${namePattern} without `--` or a trailing `-`"
        else
          shaped // { inherit key; };
      shaped = map shapedOf keys;
      byEntry = lib.groupBy (s: s.entry) shaped;
      collided = lib.filter (group: builtins.length group > 1) (builtins.attrValues byEntry);
      firstCollision = builtins.head collided;
    in
    if collided != [ ] then
      collision file at "entry name" (builtins.elemAt firstCollision 0).key
        (builtins.elemAt firstCollision 1).key
    else
      {
        defaults =
          if fields ? defaults then
            readDefaults file "[profiles.${name}.defaults]" fields.defaults
          else
            emptyDefaults;
        declarations = lib.listToAttrs (
          map (
            s:
            lib.nameValuePair s.entry (
              readDeclaration file "[profiles.${name}.${s.key}]" s.key s.variable fields.${s.key}
            )
          ) shaped
        );
      };

  # ── the sync tables ──

  # The tables a declaration file may declare store mappings and mirrors in,
  # read into the option shape of `flake.safix.<table>`. Only the names are
  # judged here; the option types and the targets' own rules judge the rest,
  # and `default.nix` refuses what those rules report for a declaration file.
  storeTables = builtins.attrNames storeTargets ++ [ "mirrors" ];

  # An option's name as a file spells it: `keyFile` is `key_file`.
  snake = lib.stringAsChars (c: if lib.toLower c == c then c else "_${lib.toLower c}");
  spelled = names: lib.listToAttrs (map (name: lib.nameValuePair (snake name) name) names);

  # Per target, by the table a file declares it in: the option it is under in
  # `flake.safix`, the attribute a mapping's far side is declared under there
  # and in the file, and that side's address fields and the settings beside
  # `mappings`, each from the key the file spells it with to the option's name.
  # `default.nix` defines the target's options from the same entry, and
  # `crates/safix-core/src/declaration_file/stores.rs` is the runtime's half.
  storeTargets = {
    keepassxc = {
      option = "keepassxc";
      side = "kdbx";
      optionSide = "kdbx";
      address = spelled [ "path" ];
      scalars = spelled [
        "database"
        "group"
        "keyFile"
        "yubikey"
      ];
    };
    pass = {
      option = "pass";
      side = "pass";
      optionSide = "pass";
      address = spelled [ "path" ];
      scalars = spelled [ "store" ];
    };
    bitwarden = {
      option = "bitwarden";
      side = "bitwarden";
      optionSide = "bitwarden";
      address = spelled [
        "folder"
        "item"
      ];
      scalars = spelled [ "server" ];
    };
    onepassword = {
      option = "onepassword";
      side = "onepassword";
      optionSide = "onepassword";
      address =
        spelled [
          "vault"
          "item"
        ]
        // {
          replaces_passkey = "replacesPasskey";
        };
      scalars = spelled [ "account" ];
    };
  }
  # Every target ./store-targets.nix registers, under its word, which is what
  # the command line and its modes name it by.
  // lib.mapAttrs' (
    key: target:
    lib.nameValuePair target.word {
      option = key;
      side = target.word;
      optionSide = key;
      address = spelled target.sideNames;
      scalars = spelled target.settingNames;
      records = lib.mapAttrs' (
        name: fields: lib.nameValuePair (snake name) (spelled fields)
      ) target.recordNames;
    }
  ) (import ./store-targets.nix { inherit lib; });

  readSide =
    file: at: target: value:
    let
      t = storeTargets.${target};
      side = readFields {
        inherit file;
        table = at;
        attrs = table file at value;
        known = builtins.attrNames t.address ++ [ "fields" ];
      };
    in
    lib.mapAttrs' (
      key: v:
      if key == "fields" then
        lib.nameValuePair key (readFields {
          inherit file;
          table = "${at}.fields";
          attrs = table file "${at}.fields" v;
          known = [
            "username"
            "url"
            "notes"
            "tags"
          ];
        })
      else
        lib.nameValuePair t.address.${key} v
    ) side;

  readMapping =
    file: target: id: value:
    let
      at = "[${target}.mappings.${id}]";
      inherit (storeTargets.${target}) side optionSide;
      m = readFields {
        inherit file;
        table = at;
        attrs = table file at value;
        known = [
          "mode"
          "safix"
          side
        ];
      };
    in
    removeAttrs m [ side ]
    // lib.optionalAttrs (m ? safix) {
      safix = readFields {
        inherit file;
        table = "${at}.safix";
        attrs = table file "${at}.safix" m.safix;
        known = [
          "user"
          "name"
        ];
      };
    }
    // lib.optionalAttrs (m ? ${side}) {
      ${optionSide} = readSide file "${at}.${side}" target m.${side};
    };

  readTarget =
    file: target: value:
    let
      at = "[${target}]";
      t = storeTargets.${target};
      read = readFields {
        inherit file;
        table = at;
        attrs = table file at value;
        known = builtins.attrNames t.scalars ++ [ "mappings" ];
      };
    in
    lib.mapAttrs' (
      key: v:
      if key == "mappings" then
        lib.nameValuePair "mappings" (
          lib.mapAttrs (readMapping file target) (table file "${at} mappings" v)
        )
      else if key == "yubikey" then
        lib.nameValuePair "yubikey" (readFields {
          inherit file;
          table = "[keepassxc.yubikey]";
          attrs = table file "[keepassxc.yubikey]" v;
          known = [
            "slot"
            "serial"
          ];
        })
      else if (t.records or { }) ? ${key} then
        lib.nameValuePair t.scalars.${key} (
          lib.mapAttrs (
            name: record:
            let
              recordAt = "[${target}.${key}.${name}]";
              spelling = t.records.${key};
            in
            lib.mapAttrs' (field: lib.nameValuePair spelling.${field}) (readFields {
              inherit file;
              table = recordAt;
              attrs = table file recordAt record;
              known = builtins.attrNames spelling;
            })
          ) (table file "[${target}.${key}]" v)
        )
      else
        lib.nameValuePair t.scalars.${key} (string file at key v)
    ) read;

  readMirror =
    file: name: value:
    let
      at = "[mirrors.${name}]";
      m = readFields {
        inherit file;
        table = at;
        attrs = table file at value;
        known = [
          "users"
          "group"
          "names"
          "scopes"
        ]
        ++ builtins.attrNames storeTargets;
      };
    in
    lib.mapAttrs' (
      key: v:
      if key == "group" then
        lib.nameValuePair key (string file at key v)
      else if key == "users" || key == "names" || key == "scopes" then
        lib.nameValuePair key (strings file at key v)
      else
        let
          legAt = "[mirrors.${name}.${key}]";
          inherit (storeTargets.${key}) option side optionSide;
          leg = readFields {
            inherit file;
            table = legAt;
            attrs = table file legAt v;
            known = [
              "mode"
              side
            ];
          };
        in
        lib.nameValuePair option (
          removeAttrs leg [ side ]
          // lib.optionalAttrs (leg ? ${side}) {
            ${optionSide} = readSide file "${legAt}.${side}" key leg.${side};
          }
        )
    ) m;

  readStores =
    file: top:
    lib.mapAttrs (
      name: value:
      if name == "mirrors" then
        lib.mapAttrs (readMirror file) (table file "[mirrors]" value)
      else
        readTarget file name value
    ) (lib.getAttrs (lib.filter (t: top ? ${t}) storeTables) top);

  readFile =
    label: path:
    let
      doc = builtins.fromTOML (builtins.readFile path);
      top = readFields {
        file = label;
        table = "the top level";
        attrs = doc;
        known = [
          "project"
          "signing"
          "users"
          "storage"
          "rotation"
          "age_plugins"
          "recovery_keys"
          "profiles"
          "scopes"
          "vault"
          "onboarding_hook"
          "enroll_hook"
          "extra_governed_files"
        ]
        ++ fleetTables
        ++ storeTables;
        refusing = refusedTopLevel;
      };
    in
    {
      file = label;
      fleet = fleetOf label top;
      signing =
        if top ? signing then
          readSigning label top.signing
        else
          {
            required = false;
            signers = { };
          };
      project =
        if top ? project then
          readProject label top.project
        else
          invalid label "the top level" "[project] is missing; it names the project and the revision";
      users = lib.mapAttrs (name: readUser label (named label "[users]" "the user name" name)) (
        if top ? users then table label "[users]" top.users else { }
      );
      storage = if top ? storage then readStorage label top.storage else { };
      rotation = lib.mapAttrs (readRotation label) (
        if top ? rotation then table label "[rotation]" top.rotation else { }
      );
      agePlugins = lib.mapAttrs (readAgePlugin label) (
        if top ? age_plugins then table label "[age_plugins]" top.age_plugins else { }
      );
      recoveryKeys = lib.mapAttrs (readRecoveryKey label) (
        if top ? recovery_keys then table label "[recovery_keys]" top.recovery_keys else { }
      );
      profiles = lib.mapAttrs (readProfile label) (
        if top ? profiles then table label "[profiles]" top.profiles else { }
      );
      scopes = lib.mapAttrs (readScope label) (
        if top ? scopes then table label "[scopes]" top.scopes else { }
      );
      stores = readStores label top;
    };

  # ── extends ──

  # Files in merge order, ancestors first, each once.
  linearize =
    root: path:
    let
      rootText = toString root;
      labelOf = p: lib.removePrefix "${rootText}/" (toString p);
      walk =
        file: target: base: relative:
        let
          step =
            directory: part:
            if part == "" || part == "." then
              directory
            else if part == ".." then
              if directory == rootText then
                unresolvable file target "resolves outside the repository"
              else
                builtins.dirOf directory
            else
              let
                next = "${directory}/${part}";
                kind = (builtins.readDir directory).${part} or null;
                component = labelOf next;
              in
              if kind == "symlink" then
                unresolvable component component
                  "is a symbolic link; use a regular declaration file or write the real path in extends"
              else if kind == null then
                unresolvable file target "does not exist"
              else
                next;
          written = lib.foldl' step base (lib.splitString "/" relative);
          candidate = if builtins.readFileType written == "directory" then step written fileName else written;
        in
        if lib.hasPrefix "/" relative then
          unresolvable file target "resolves outside the repository"
        else
          candidate;
      visit =
        stack: order: path:
        let
          key = toString path;
        in
        if lib.any (f: f.key == key) order then
          order
        else
          let
            file = readFile (labelOf path) path;
            directory = builtins.dirOf key;
            follow =
              acc: target:
              let
                candidate = walk file.file target directory target;
                resolved = toString candidate;
              in
              if builtins.elem resolved (stack ++ [ key ]) then
                unresolvable file.file target "extends this file again, which is a cycle"
              else
                visit (stack ++ [ key ]) acc candidate;
          in
          lib.foldl' follow order file.project.extends ++ [ (file // { inherit key; }) ];
    in
    visit [ ] [ ] (walk fileName fileName rootText (labelOf path));

  overlayDefaults = own: base: {
    inherits = if own.inherits != null then own.inherits else base.inherits;
    required = if own.required != null then own.required else base.required;
    default = if own.default != null then own.default else base.default;
  };

  emptyDefaults = {
    inherits = null;
    required = null;
    default = null;
  };

  custodyFields = [
    "heldBy"
    "sharedWith"
    "carriedBy"
    "shared"
  ];

  # `recoverableBy` moves apart from the custody group: who holds a value and
  # which keys open it besides are written, inherited and cleared separately.
  placementFields = custodyFields ++ [
    "recoverableBy"
    "format"
    "sopsKey"
    "rotation"
    "expires"
    "automaticRetirement"
    "mode"
    "path"
    "owner"
    "group"
    "neededFor"
    "acceptUnencryptedBoot"
    "delivery"
    "intermediary"
    "fallback"
    "restartUnits"
    "reloadUnits"
  ];

  # Own fields over inherited ones; the custody fields move as one group.
  overlay =
    own: base:
    let
      custodyWritten = lib.any (f: own.${f} != null) custodyFields;
      pick =
        field:
        if builtins.elem field custodyFields then
          (if custodyWritten then own else base).${field}
        else if own.${field} != null then
          own.${field}
        else
          base.${field};
    in
    lib.genAttrs (builtins.attrNames own) (
      field:
      if
        builtins.elem field [
          "key"
          "derivedVariable"
        ]
      then
        own.${field}
      else
        pick field
    );

  merge =
    files:
    let
      last = lib.last files;
      users = lib.foldl' (acc: f: acc // f.users) { } files;
      fleet = lib.foldl' (
        acc: f: acc // f.fleet // lib.genAttrs fleetTables (t: (acc.${t} or { }) // f.fleet.${t})
      ) { } files;
      storage = lib.foldl' (acc: f: acc // f.storage) { } files;
      rotation = lib.foldl' (acc: f: acc // f.rotation) { } files;
      agePlugins = lib.foldl' (acc: f: acc // f.agePlugins) { } files;
      recoveryKeys = lib.foldl' (acc: f: acc // f.recoveryKeys) { } files;
      scopes = lib.foldl' (acc: f: acc // f.scopes) { } files;
      # A target's scalar and one mapping are replaced by name; a mirror is
      # replaced whole.
      stores = lib.foldl' (
        acc: f:
        acc
        // lib.mapAttrs (
          name: own:
          if name == "mirrors" then
            (acc.mirrors or { }) // own
          else
            (acc.${name} or { })
            // own
            // lib.optionalAttrs (own ? mappings) {
              mappings = (acc.${name}.mappings or { }) // own.mappings;
            }
        ) f.stores
      ) { } files;
      profiles = lib.foldl' (
        acc: f:
        acc
        // lib.mapAttrs (
          name: p:
          let
            before =
              acc.${name} or {
                defaults = emptyDefaults;
                declarations = { };
              };
          in
          {
            defaults = overlayDefaults p.defaults before.defaults;
            declarations = before.declarations // p.declarations;
          }
        ) f.profiles
      ) { } files;
    in
    {
      inherit (last) file project;
      signing = {
        required = lib.any (f: f.signing.required) files;
        signers = lib.foldl' (acc: f: acc // f.signing.signers) { } files;
      };
      inherit
        users
        fleet
        storage
        rotation
        agePlugins
        recoveryKeys
        scopes
        profiles
        stores
        ;
    };

  # ── one profile, judged ──

  judge =
    merged:
    let
      file = merged.file;
      userNames = builtins.attrNames merged.users;
      isUser = u: merged.users ? ${u};

      distinct =
        at: field: names:
        if builtins.length (lib.unique names) == builtins.length names then
          names
        else
          invalid file at "`${field}` names one user twice";

      declared =
        at: field: user:
        if isUser user then
          user
        else if merged.recoveryKeys ? ${user} then
          invalid file at
            "`${field}` names '${user}', a recovery key, which holds nothing; name it in `recoverable_by`"
        else
          invalid file at "`${field}` names '${user}', which is not a declared user of [users]";

      custodyOf =
        at: d:
        if d.heldBy != null && d.carriedBy != null then
          invalid file at "sets both `held_by` and `carried_by`; one value has one kind of custody"
        else if d.carriedBy != null then
          if d.sharedWith != null then
            invalid file at
              "sets `shared_with` beside `carried_by`; the carriers are the whole of a carried value's audience"
          else if d.carriedBy == [ ] then
            invalid file at "`carried_by` names nobody"
          else
            {
              carriers = lib.sort (a: b: a < b) (
                map (declared at "carried_by") (distinct at "carried_by" d.carriedBy)
              );
              shared = if d.shared == null then false else d.shared;
            }
        else if d.shared != null then
          invalid file at "sets `shared` without `carried_by`; `shared` says whether carriers hold one value"
        else
          let
            holder =
              if d.heldBy != null then
                d.heldBy
              else if builtins.length userNames == 1 then
                builtins.head userNames
              else
                invalid file at
                  "names no holder, and with ${toString (builtins.length userNames)} users declared none is implied; set `held_by` or `carried_by`";
            grantees = (distinct at "shared_with" (if d.sharedWith == null then [ ] else d.sharedWith));
          in
          builtins.seq (declared at "held_by" holder) (
            if builtins.elem holder grantees then
              invalid file at "`shared_with` names '${holder}', who already holds it, so the grant widens nothing"
            else
              {
                inherit holder;
                sharedWith = lib.sort (a: b: a < b) grantees;
              }
          );

      recoverableByOf =
        at: d:
        let
          names = if d.recoverableBy == null then [ ] else d.recoverableBy;
          declaredKey =
            name:
            if merged.recoveryKeys ? ${name} then
              name
            else
              invalid file at "`recoverable_by` names '${name}', which [recovery_keys] does not declare";
        in
        if builtins.length (lib.unique names) != builtins.length names then
          invalid file at "`recoverable_by` names one recovery key twice"
        else
          lib.sort (a: b: a < b) (map declaredKey names);

      # The conversion a declaration's `type` asks for, or null.
      conversionOf =
        at: d:
        let
          format = if d.format == null then "pem" else d.format;
        in
        if !(builtins.elem d.kind conversionTypes) then
          if d.convertFrom != null then
            refused file at "from" reasons.noConversion
          else if builtins.elem d.format keyEncodings then
            refused file at "format" reasons.noKeyEncoding
          else
            null
        else if d.composed != null || d.extract != null || d.encoding != null then
          invalid file at
            "converts another declaration's value, so it sets no composed, extract or encoding; those belong on the declaration `from` names"
        else if d.convertFrom == null then
          invalid file at
            "sets the conversion type ${d.kind} without `from`, which names the declaration converted"
        else if !(builtins.elem format keyEncodings) then
          invalid file at
            "beside a conversion `type`, `format` is pem or der; the ciphertext format belongs on the declaration `from` names"
        else if format == "der" && !(builtins.elem d.kind derTypes) then
          invalid file at "asks for ${d.kind} as der; a chain is several certificates, which only pem carries"
        else if format == "der" && d.asPath != true then
          invalid file at
            "asks for der, whose bytes no environment variable carries; set as_path = true to deliver a file"
        else
          {
            type = d.kind;
            inherit format;
            from = d.convertFrom;
          };

      effectiveOf =
        at: defaults: written:
        let
          conversion = conversionOf at written;
          # A conversion's `format` is its own and places nothing.
          d = if conversion == null then written else written // { format = null; };
          derived = conversion != null || d.composed != null || (d.extract != null && d.extract.from != null);
          unstored = d.stored == false;
          # How the value is asked for, or null when only a flag has safix ask.
          prompt =
            if d.prompt == null || !d.prompt.asks then
              null
            else
              {
                inherit (d.prompt) table type;
                description = if d.prompt.description != null then d.prompt.description else d.description;
              };
          explicit = d.required;
          default =
            if derived || unstored || prompt != null || explicit != null then
              d.default
            else if d.default != null then
              d.default
            else
              defaults.default;
          required =
            if explicit != null && explicit ? flag then
              {
                value = explicit.flag;
                atLeastOne = [ ];
                exactlyOne = [ ];
              }
            else if explicit != null then
              {
                value = false;
                inherit (explicit) atLeastOne exactlyOne;
              }
            else
              {
                value =
                  if default != null then
                    false
                  else if defaults.required != null then
                    defaults.required
                  else
                    true;
                atLeastOne = [ ];
                exactlyOne = [ ];
              };
        in
        if
          d.composed != null
          && (d.default != null || d.kind != null || d.encoding != null || d.extract != null)
        then
          invalid file at
            "a `composed` declaration is derived, so it sets no default, type, encoding or extract"
        else if derived && d.default != null then
          invalid file at "a declaration derived with `from` sets no default"
        else if explicit != null && (explicit.flag or false) && d.default != null then
          invalid file at "sets both `default` and `required = true`"
        else if derived && (prompt != null || d.stored != null) then
          invalid file at
            "is derived from other declarations, so safix neither asks for it nor stores it; drop `prompt` and `stored`"
        else if unstored && d.prompt != null && !d.prompt.asks then
          invalid file at
            "sets both `stored = false` and `prompt = false`; a value that is not stored is asked for each run"
        else if unstored && (d.default != null || d.generate != null) then
          invalid file at
            "sets `stored = false` beside `default` or `generate`; the value is asked for each run, and nothing stands in for it"
        else if unstored && lib.any (f: d.${f} != null) placementFields then
          invalid file at
            "sets `stored = false`, so it has no placement; drop its custody and storage fields, or declare it in a profile that does not inherit them"
        else if prompt != null && !unstored && (d.default != null || d.generate != null) then
          invalid file at "sets `prompt` beside `default` or `generate`; one value has one source"
        else if prompt != null && !unstored && !required.value then
          invalid file at
            "sets `prompt` on a value that is not required; safix asks for a stored value only when its absence would refuse the run, so set `required = true` or drop `prompt`"
        else if derived && lib.any (f: d.${f} != null) placementFields then
          invalid file at
            "is derived rather than stored, so it has no placement; drop its custody and storage fields"
        else if derived && d.generate != null then
          invalid file at "is derived rather than stored, so nothing is generated into it; drop `generate`"
        else if
          d.generate != null
          && d.kind == null
          && (d.generate.options != { } || (d.generate.script == "" && d.generate.prompts == { }))
        then
          invalid file at
            "a generator without a type needs a script or persisted prompts and takes no typed options"
        else
          {
            inherit (d)
              key
              kind
              composed
              encoding
              extract
              description
              generate
              redact
              ;
            inherit conversion;
            variable = if d.variable != null then d.variable else d.derivedVariable;
            required = required.value;
            inherit (required) atLeastOne exactlyOne;
            inherit default prompt unstored;
            asPath = if d.asPath == null then false else d.asPath;
            storing =
              if derived || unstored then
                null
              else
                {
                  custody = custodyOf at d;
                  recoverableBy = recoverableByOf at d;
                  format = if d.format == null then "yaml" else d.format;
                  inherit (d)
                    sopsKey
                    rotation
                    expires
                    automaticRetirement
                    mode
                    path
                    owner
                    group
                    ;
                  neededFor =
                    if d.neededFor == "bootloader" && d.acceptUnencryptedBoot != true then
                      invalid file at
                        "`${d.key}` has needed_for = \"bootloader\", so the boot loader writes its value to the boot partition, which on most machines is not encrypted; set accept_unencrypted_boot = true to accept that"
                    else if d.neededFor == null then
                      "services"
                    else
                      d.neededFor;
                  acceptUnencryptedBoot =
                    if d.acceptUnencryptedBoot == true && d.neededFor != "bootloader" then
                      invalid file at
                        "`${d.key}` sets accept_unencrypted_boot, which only needed_for = \"bootloader\" takes"
                    else
                      d.acceptUnencryptedBoot == true;
                  delivery = if d.delivery == null then "link" else d.delivery;
                  intermediary = if d.intermediary == null then false else d.intermediary;
                  fallback = if d.fallback == null then [ ] else d.fallback;
                  restartUnits = if d.restartUnits == null then [ ] else d.restartUnits;
                  reloadUnits = if d.reloadUnits == null then [ ] else d.reloadUnits;
                };
          };

      graphErrors =
        at: effective:
        let
          entryOfVariable = lib.listToAttrs (
            lib.mapAttrsToList (entry: e: lib.nameValuePair e.variable entry) effective
          );
          edgesOf =
            entry: e:
            (
              if e.composed == null then
                [ ]
              else
                map (
                  ref:
                  entryOfVariable.${ref}
                    or (invalid file at "`${e.key}` composes \${${ref}}, which no declaration of this profile is")
                ) (composedReferences e.composed)
            )
            ++ (
              let
                source =
                  if e.conversion != null then
                    e.conversion.from
                  else if e.extract != null then
                    e.extract.from
                  else
                    null;
                read = effective.${source};
              in
              if source == null then
                [ ]
              else if !(effective ? ${source}) then
                invalid file at "`${e.key}` reads from '${source}', which this profile does not declare"
              else if read.conversion != null then
                invalid file at
                  "`${e.key}` reads from `${read.key}`, which is converted itself; name the declaration that one reads from"
              else if e.conversion != null && read.kind == "x509_identity" then
                invalid file at
                  "`${e.key}` converts `${read.key}`, an x509_identity, which is a PKCS#12 archive and is not decoded; convert the certificate or private_key output of its generator"
              else if e.conversion != null && read.kind == "pkcs12_keystore" then
                invalid file at
                  "`${e.key}` converts `${read.key}`, a pkcs12_keystore, which is a PKCS#12 archive and is not decoded; convert the declaration its key or certificate comes from"
              else
                [ source ]
            );
          edges = lib.mapAttrs edgesOf effective;
          sorted = lib.toposort (a: b: builtins.elem a edges.${b}) (builtins.attrNames edges);
        in
        builtins.deepSeq edges (
          if sorted ? cycle then invalid file at "`composed` and `from` form a cycle" else true
        );

      presenceErrors =
        at: effective:
        let
          rows = lib.concatMap (
            e:
            map (g: {
              group = g;
              exact = false;
              inherit (e) key;
            }) e.atLeastOne
            ++ map (g: {
              group = g;
              exact = true;
              inherit (e) key;
            }) e.exactlyOne
          ) (builtins.attrValues effective);
          byGroup = lib.groupBy (r: r.group) rows;
          bad = lib.filterAttrs (
            _: members:
            builtins.length (lib.unique (map (m: m.exact) members)) > 1 || builtins.length members < 2
          ) byGroup;
        in
        if bad == { } then
          true
        else
          invalid file at
            "presence group '${builtins.head (builtins.attrNames bad)}' mixes modes or has one member";

      # Every `generate.files` entry, and every entry an option names as a
      # source, is a declaration of the same profile.
      generatedFilesErrors =
        name: effective:
        builtins.deepSeq (lib.mapAttrsToList (
          _: e:
          if e.generate == null then
            [ ]
          else
            lib.mapAttrsToList (
              entry: f:
              if effective ? ${entry} && (effective.${entry}.unstored || effective.${entry}.prompt != null) then
                invalid file "[profiles.${name}.${e.key}]"
                  "`generate.files` names `${f.key}`, which is asked for rather than generated"
              else if effective ? ${entry} then
                true
              else
                invalid file "[profiles.${name}.${e.key}]"
                  "`generate.files` names `${f.key}`, which profile '${name}' does not declare"
            ) e.generate.files
            ++ map (
              option:
              let
                key = e.generate.options.${option};
                shaped = ofKey key;
                refuse = invalid file "[profiles.${name}.${e.key}]";
              in
              if shaped == null then
                refuse "`generate.${option}` names `${key}`, which is not a declaration key"
              else if !(effective ? ${shaped.entry}) then
                refuse "`generate.${option}` names `${key}`, which profile '${name}' does not declare"
              else if effective.${shaped.entry}.unstored then
                refuse "`generate.${option}` names `${key}`, which is asked for each run rather than stored, so a generator cannot read it"
              else if effective.${shaped.entry}.storing == null then
                refuse "`generate.${option}` names `${key}`, which is derived rather than stored, so a generator cannot read it"
              else
                true
            ) (sourceOptions e)
        ) effective) true;

      profileOf =
        name: profile:
        let
          at = "[profiles.${name}]";
          inherits = name != defaultProfile && profile.defaults.inherits != false;
          base = if inherits then (merged.profiles.${defaultProfile} or null) else null;
          written =
            (if base == null then { } else base.declarations)
            // lib.mapAttrs (
              entry: d:
              if base != null && base.declarations ? ${entry} then overlay d base.declarations.${entry} else d
            ) profile.declarations;
          effective = lib.mapAttrs (
            _: d: effectiveOf "[profiles.${name}.${d.key}]" profile.defaults d
          ) written;
          variables = lib.groupBy (e: e.variable) (builtins.attrValues effective);
          clash = lib.filter (group: builtins.length group > 1) (builtins.attrValues variables);
        in
        if profile.defaults.inherits == false && profile.declarations == { } then
          invalid file at "sets inherit = false and declares no secret of its own"
        else if clash != [ ] then
          collision file at "variable" (builtins.elemAt (builtins.head clash) 0).key
            (builtins.elemAt (builtins.head clash) 1).key
        else
          builtins.seq (graphErrors at effective) (
            builtins.seq (presenceErrors at effective) (
              builtins.seq (generatedFilesErrors name effective) effective
            )
          );

      profiles = lib.mapAttrs profileOf merged.profiles;

      scopes = lib.mapAttrs (
        scope: s:
        map (
          entry:
          if lib.any (p: p ? ${entry}) (builtins.attrValues profiles) then
            entry
          else
            invalid file "[scopes.${scope}]" "`secrets` names '${entry}', which no profile declares"
        ) s.secrets
      ) merged.scopes;
      redactedScopes = builtins.attrNames (lib.filterAttrs (_: s: s.redact) merged.scopes);
    in
    merged // { inherit profiles scopes redactedScopes; };

  # ── into the records ──

  entryOf =
    storing: shared: generator:
    {
      inherit (storing)
        format
        neededFor
        delivery
        intermediary
        fallback
        restartUnits
        reloadUnits
        ;
      inherit shared;
    }
    // lib.optionalAttrs (storing.path != null) { path = _: storing.path; }
    // lib.optionalAttrs (storing.recoverableBy != [ ]) { inherit (storing) recoverableBy; }
    // lib.optionalAttrs storing.acceptUnencryptedBoot { acceptUnencryptedBoot = true; }
    // lib.filterAttrs (_: v: v != null) {
      inherit (storing)
        sopsKey
        rotation
        expires
        automaticRetirement
        mode
        owner
        group
        ;
      inherit generator;
    };

  # The options of a declaration's generator that name another declaration.
  sourceOptions =
    e:
    lib.filter (option: builtins.isString (e.generate.options.${option} or null)) (
      typed.sources.${toString e.kind} or [ ]
    );

  # A typed generator under one profile, its `files` and the entries its
  # options name as sources named as the entries they place; the module's
  # defaults fill what the declaration leaves out.
  #
  # `prompt = { … }` on a stored entry is the generator `prompts.<name>.persist`
  # declares: no script, and one prompt of the entry's own name.
  generatorOf =
    profile: name: e:
    if e.prompt != null && e.prompt.table then
      {
        prompts.${name} = {
          inherit (e.prompt) type;
          persist = true;
        }
        // lib.optionalAttrs (e.prompt.description != null) { inherit (e.prompt) description; };
      }
    else if e.generate == null then
      null
    else
      {
        type = e.kind;
        inherit (e.generate) script prompts validation;
        dependencies = map (entry: placementName entry profile) e.generate.dependencies;
        options =
          e.generate.options
          // lib.genAttrs (sourceOptions e) (
            option: placementName (ofKey e.generate.options.${option}).entry profile
          );
        files = lib.mapAttrs' (
          entry: f:
          lib.nameValuePair (placementName entry profile) (
            lib.filterAttrs (_: v: v != null) { inherit (f) secret output; }
          )
        ) e.generate.files;
      }
      // lib.filterAttrs (_: v: v != null) {
        inherit (e.generate)
          runtimeInputs
          network
          tags
          ;
        service =
          if e.generate.service == null then
            null
          else
            e.generate.service
            // {
              uses = map (entry: placementName entry profile) e.generate.service.uses;
            };
      };

  records =
    judged:
    let
      stored = lib.concatLists (
        lib.mapAttrsToList (
          profile: entries:
          lib.concatLists (
            lib.mapAttrsToList (
              entry: e:
              lib.optional (e.storing != null) {
                name = placementName entry profile;
                inherit (e) storing;
                generator = generatorOf profile (placementName entry profile) e;
              }
            ) entries
          )
        ) judged.profiles
      );
      held = lib.filter (s: s.storing.custody ? holder) stored;
      carried = lib.filter (s: s.storing.custody ? carriers) stored;
      userRecord =
        user: u:
        {
          recipient = u.recipient;
          inherit (u)
            escrowedTo
            managedBy
            perHost
            perTag
            ;
          recoveryRecipients = lib.mapAttrs (
            _: r: { inherit (r) key; } // lib.optionalAttrs (r.note != null) { inherit (r) note; }
          ) u.recovery;
          private = lib.listToAttrs (
            map (s: lib.nameValuePair s.name (entryOf s.storing false s.generator)) (
              lib.filter (s: s.storing.custody.holder == user) held
            )
          );
          carries = lib.listToAttrs (
            map (s: lib.nameValuePair s.name { }) (
              lib.filter (s: builtins.elem user s.storing.custody.carriers) carried
            )
          );
          sharedWith = lib.foldl' (
            acc: s:
            lib.foldl' (
              acc: grantee:
              acc
              // {
                ${grantee} = (acc.${grantee} or { }) // {
                  ${s.name} = { };
                };
              }
            ) acc s.storing.custody.sharedWith
          ) { } (lib.filter (s: s.storing.custody.holder == user) held);
        }
        // lib.optionalAttrs (u.signingKey != null) { inherit (u) signingKey; }
        // lib.optionalAttrs (u.signingDirectories != null) {
          signingDirectories =
            if u.signingKey == null then
              invalid judged.file "[users.${user}]" "signing_directories requires signing_key"
            else
              u.signingDirectories;
        }
        // lib.optionalAttrs (u.recipientNote != null) { inherit (u) recipientNote; };
    in
    {
      users = lib.mapAttrs userRecord judged.users;
      inherit (judged) signing;
      catalogue = lib.listToAttrs (
        map (s: lib.nameValuePair s.name (entryOf s.storing s.storing.custody.shared s.generator)) carried
      );
      storage =
        lib.optionalAttrs (judged.storage ? encrypted) { inherit (judged.storage) encrypted; }
        // lib.optionalAttrs (judged.storage ? plaintext_outputs) {
          plaintextOutputs = judged.storage.plaintext_outputs;
        }
        // lib.optionalAttrs (judged.storage ? generator_records) {
          generatorRecords = judged.storage.generator_records;
        };
      inherit (judged) rotation;
      contract = contractOf judged;
      inherit (judged.project) requireReason;
      inherit (judged) stores;
      inherit (judged) agePlugins;
      inherit (judged) recoveryKeys;
      inherit (judged) fleet;
    };

  holdersOf =
    custody:
    lib.sort (a: b: a < b) (
      lib.unique (if custody ? holder then [ custody.holder ] ++ custody.sharedWith else custody.carriers)
    );

  # `prompt` and `stored`, written only where declared, so declarations using
  # neither project what they did before the fields existed.
  askedContract =
    e:
    lib.optionalAttrs (e.prompt != null) {
      prompt = if e.prompt.table then { inherit (e.prompt) type description; } else true;
    }
    // lib.optionalAttrs e.unstored { stored = false; };

  # Present only where declared, so that every other contract stays the one a
  # reader without this field accepts.
  conversionField = e: lib.optionalAttrs (e.conversion != null) { inherit (e) conversion; };

  contractOf = judged: {
    project = {
      inherit (judged.project) name revision;
    };
    profiles = lib.mapAttrs (
      profile:
      lib.mapAttrs (
        entry: e:
        conversionField e
        // {
          placement = if e.storing == null then null else placementName entry profile;
          holders = if e.storing == null then [ ] else holdersOf e.storing.custody;
          inherit (e)
            variable
            description
            required
            default
            asPath
            redact
            composed
            encoding
            extract
            ;
          presence = {
            inherit (e) atLeastOne exactlyOne;
          };
          type = e.kind;
          generate =
            if e.generate == null then
              null
            else if e.generate.table then
              e.generate.options
            else
              true;
        }
        // askedContract e
      )
    ) judged.profiles;
    inherit (judged) scopes redactedScopes;
  };

  # The contract of no declaration and no `flake.safix.delivery`.
  emptyContract = {
    project = null;
    profiles = { };
    scopes = { };
    redactedScopes = [ ];
  };
in
{
  inherit fileName emptyContract storeTargets;

  # The contract `flake.safix.delivery` declares, read and judged as the
  # `[profiles.default]` and `[scopes]` of a declaration file are, so the two
  # forms mean one thing and refuse one thing. `holders` maps each placement
  # name to the users who hold it, in name order: in the nix form a stored
  # entry's placement is declared under `users` or `catalogue`, not here.
  # `generated` names the placements a generator writes by anything but asking.
  moduleContract =
    {
      delivery,
      holders,
      generated ? [ ],
    }:
    let
      label = "flake.safix.delivery, read as [profiles.default] and [scopes] of a declaration file";
      written = lib.filterAttrs (_: v: v != null);
      declarationOf =
        d:
        written {
          inherit (d)
            variable
            description
            composed
            encoding
            redact
            stored
            ;
          prompt =
            if d.prompt == null || builtins.isBool d.prompt then
              d.prompt
            else
              written { inherit (d.prompt) type description; };
          required =
            if d.required == null || builtins.isBool d.required then
              d.required
            else
              {
                at_least_one = d.required.atLeastOne;
                exactly_one = d.required.exactlyOne;
              };
          as_path = d.asPath;
          extract = if d.extract == null then null else { inherit (d.extract) format pointer; };
          from = if d.extract == null then d.from else d.extract.from;
          inherit (d) type format;
        };
      # What the nix form states elsewhere or in one place only, refused here
      # rather than read and dropped.
      misplaced = lib.concatLists (
        lib.mapAttrsToList (
          name: d:
          let
            at = "[profiles.${defaultProfile}.${name}]";
          in
          lib.optional (d.extract != null && d.from != null) (
            invalid label at "sets `from` beside `extract`; an extraction names its source as `extract.from`"
          )
          ++ lib.optional (builtins.elem d.type types) (
            invalid label at
              "sets a `type` that converts nothing; what is generated is declared on the entry's generator"
          )
          ++ lib.optional (builtins.elem d.format formats) (
            invalid label at
              "sets a ciphertext `format`, which is declared on the entry under `users` or `catalogue`"
          )
        ) delivery.entries
      );
      judged = judge {
        file = label;
        project = null;
        users = { };
        storage = { };
        rotation = { };
        recoveryKeys = { };
        profiles = lib.optionalAttrs (delivery.entries != { }) {
          ${defaultProfile} = readProfile label defaultProfile (
            lib.mapAttrs (_: declarationOf) delivery.entries
          );
        };
        scopes = lib.mapAttrs (
          scope: s:
          readScope label scope {
            inherit (s) secrets redact;
          }
        ) delivery.scopes;
      };
      entryOf =
        entry: e:
        let
          stored = e.storing != null;
        in
        if e.unstored && holders ? ${entry} then
          invalid label "[profiles.${defaultProfile}.${e.key}]"
            "sets `stored = false`, and ${lib.head holders.${entry}} holds a placement named '${entry}'; drop it from `users` and `catalogue`, or drop `stored`"
        else if stored && e.prompt != null && e.prompt.table then
          invalid label "[profiles.${defaultProfile}.${e.key}]"
            "sets a `prompt` table on a stored entry; declare `generator.prompts.${entry}` with `persist = true` on the entry itself, and `prompt = true` here to have `safix run` ask"
        else if stored && e.prompt != null && builtins.elem entry generated then
          invalid label "[profiles.${defaultProfile}.${e.key}]"
            "sets `prompt` on an entry a generator mints; `safix generate` writes it"
        else if stored && !(holders ? ${entry}) then
          invalid label "[profiles.${defaultProfile}.${e.key}]"
            "is stored, and no user holds a placement named '${entry}'; declare it under `users` or `catalogue`"
        else
          conversionField e
          // {
            placement = if stored then entry else null;
            holders = if stored then holders.${entry} else [ ];
            inherit (e)
              variable
              description
              required
              default
              asPath
              redact
              composed
              encoding
              extract
              ;
            presence = {
              inherit (e) atLeastOne exactlyOne;
            };
            type = e.kind;
            generate = null;
          }
          // askedContract e;
    in
    if misplaced != [ ] then
      builtins.head misplaced
    else if delivery.entries ? defaults then
      invalid label "[profiles.${defaultProfile}]" "`defaults` is not an entry name"
    else if delivery.entries == { } && delivery.scopes == { } then
      emptyContract
    else
      {
        project = null;
        profiles = lib.mapAttrs (_: lib.mapAttrs entryOf) judged.profiles;
        inherit (judged) scopes redactedScopes;
      };

  # The placement name each entry declared `stored = false` would have, in the
  # two forms. Read off the declarations alone, never off a placement.
  unstoredOf =
    contract:
    lib.concatLists (
      lib.mapAttrsToList (
        profile: entries:
        map (entry: placementName entry profile) (
          builtins.attrNames (lib.filterAttrs (_: e: !(e.stored or true)) entries)
        )
      ) contract.profiles
    );
  unstoredOfDelivery =
    delivery:
    lib.concatMap (
      key:
      let
        shaped = ofKey key;
      in
      lib.optional (delivery.entries.${key}.stored == false && shaped != null) shaped.entry
    ) (builtins.attrNames delivery.entries);

  # The records one declaration file declares, judged. `root` bounds every
  # `extends` target.
  translate =
    { path, root }:
    let
      judged = judge (merge (linearize root path));
    in
    builtins.deepSeq judged (records judged);
}
