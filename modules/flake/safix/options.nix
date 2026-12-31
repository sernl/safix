# The records safix reads, and the whole of what a consumer declares.
#
# Every one is a plain `attrsOf` option with no default derived from anything
# outside this namespace. That is the property an adapter rests on: a module that
# sets `flake.safix.users` from a `mapAttrs` over a consumer's own registry and a
# module that sets it by hand are indistinguishable to the resolver, so bridging
# an existing user vocabulary is a projection the consumer writes rather than an
# integration point safix has to offer. The same holds of a consumer's host
# inventory projected into `flake.safix.machines`.
#
# Attrsets merge, so declarations may be scattered one per file anywhere in a
# consumer's tree and the resolver still sees one record. safix reads no path, no
# filename and no directory structure to find them; the only requirement is that
# the consumer's flake imports the modules.
{ lib, ... }:
let
  types = import ./types.nix { inherit lib; };
  # Reason levels from least to most strict.
  levels = [
    "never"
    "agents"
    "always"
  ];
  bridge = import ./bridge.nix { inherit lib; };
  keepassxc = import ./keepassxc.nix { inherit lib; };
  pass = import ./pass.nix { inherit lib; };
  bitwarden = import ./bitwarden.nix { inherit lib; };
  onepassword = import ./onepassword.nix { inherit lib; };
  mirrors = import ./mirrors.nix { inherit lib; };
  storeTargets = import ./store-targets.nix { inherit lib; };

  # The declared factors that unlock a database whose own composite key needs
  # more than a password. Local to this file rather than exported from
  # ./keepassxc.nix: nothing else in this option surface declares one, so there
  # is no second documentation of the same pair to keep in sync with this one.
  yubikeySide = lib.types.submodule {
    options = {
      slot = lib.mkOption {
        type = lib.types.str;
        example = "1";
        description = ''
          The YubiKey challenge-response slot the database's own composite key
          reads, as keepassxc-cli's `-y` flag takes it.
        '';
      };

      serial = lib.mkOption {
        default = null;
        type = lib.types.nullOr lib.types.str;
        example = "12345678";
        description = ''
          The card's serial number, disambiguating which connected YubiKey
          answers the challenge, or null to accept whichever one does.
        '';
      };
    };
  };

  # One consumer bridges one clan. Two definitions of a scalar cannot both
  # survive into a list for `violationsOf` to count, so this refusal is a merge
  # that throws rather than a message in that family — it is the one bridge rule
  # whose evidence is gone by the time the resolver could look at it.
  oneClanFlake = lib.types.path // {
    merge =
      loc: defs:
      if builtins.length defs > 1 then
        throw "safix bridge: flake.safix.bridge.clanFlake is declared ${toString (builtins.length defs)} times, in ${
          lib.concatMapStringsSep " and " (d: toString d.file) defs
        }. One consumer bridges one clan."
      else
        lib.types.path.merge loc defs;
  };
in
{
  options.flake.safix = {
    catalogue = lib.mkOption {
      default = { };
      type = lib.types.attrsOf types.entry;
      description = ''
        The secret catalogue: one definition per secret more than one person may
        hold, selected by name in `flake.safix.users.<u>.carries`.

        A secret only one person will ever hold does not have to be published
        here to be resolvable — `flake.safix.users.<u>.private` takes the same
        entry submodule with the same defaults, and declaring one there is itself
        selecting it.
      '';
    };

    signing.required = lib.mkEnableOption "mandatory SSH signatures on secret files";
    signing.signers = lib.mkOption {
      default = { };
      description = "Named signers independent of people, for example a rotation service.";
      type = lib.types.attrsOf (
        lib.types.submodule {
          options.key = lib.mkOption {
            type = lib.types.str;
            description = "OpenSSH public key.";
          };
          options.directories = lib.mkOption {
            type = lib.types.nullOr (lib.types.nonEmptyListOf lib.types.str);
            default = null;
            description = "Logical directories the key may sign under. Omit to authorize repository-wide changes.";
          };
        }
      );
    };

    users = lib.mkOption {
      default = { };
      type = lib.types.attrsOf types.profile;
      description = ''
        Who holds what. This is safix's own user record and carries only custody:
        a recipient, further recipients of the same person's custody, the
        catalogue entries they carry, the secrets they declare alone, the secrets
        they grant outward, the organizations they consent to the escrow and the
        management of, and their per-host and per-tag adjustments.

        It is deliberately not a consumer's user registry and never reads one. A
        consumer with its own users writes a projection from theirs into this one;
        the two are different objects that happen to share a name.
      '';
    };

    machines = lib.mkOption {
      default = { };
      type = lib.types.attrsOf types.machine;
      example = lib.literalExpression ''
        {
          deck = {
            recipient = "age1...";
            owner = "alice";
            tags = [ "laptop" ];
          };
        }
      '';
      description = ''
        The machines an audience may name: each one's recipient — the age form of
        the host identity its system scope already decrypts with — the person who
        owns it, and its tags.

        Declaring a machine is inert until something names it. A tree with
        machines declared and no audience reaching one generates the same policy,
        the same rules and the same files as a tree without them, byte for byte:
        a machine earns an anchor when a rule needs its key and not before.

        A machine holds nothing of its own. There is no `carries`, no `private`
        and no `sharedWith` here, because everything a machine holds arrives
        through a grant aimed at it from
        `flake.safix.users.<u>.sharedWith.<machine>`.
      '';
    };

    services = lib.mkOption {
      default = { };
      type = lib.types.attrsOf types.service;
      example = lib.literalExpression ''
        {
          nginx = {
            machines = [ "deck" ];
            owner = "alice";
            user = "nginx";
            group = "nginx";
          };
        }
      '';
      description = ''
        The services an audience may name: the machines each one runs on, the
        person who owns it, and the unix user and group its landed entries belong
        to.

        A service resolves to its machines' recipients and mints nothing, and the
        boundary that leaves is stated rather than implied away. A service grant
        narrows what is declared and what is placed — the audience names the
        service, so review reads who a secret is for, and the landed file belongs
        to the service's unix user and group, which the host enforces. It does not
        narrow what decrypts: the host identity remains what opens the file, so
        the machine is the trust boundary for everything running on it. Nothing in
        safix calls a service grant an isolation mechanism.

        A per-service identity would be a second key the same host must read at
        activation to place the service's files, so it would leave that boundary
        where it is while adding minting, custody, enrollment into every audience
        file, and rotation on every service move.

        Declaring a service is inert until something names it, on the same terms
        as `machines` and `groups`. A service holds nothing of its own: there is
        no `carries`, no `private` and no `sharedWith` here, because everything a
        service holds arrives through a grant aimed at it from
        `flake.safix.users.<u>.sharedWith.<service>`.
      '';
    };

    groups = lib.mkOption {
      default = { };
      type = lib.types.attrsOf types.group;
      example = lib.literalExpression ''{ oncall.members = [ "alice" "bob" ]; }'';
      description = ''
        The groups an audience may name, each a set of subjects — people,
        machines, services, or other groups.

        A group audience is encrypted to the expanded membership's keys, and the
        file it lands in is named for the group rather than for its members, so
        membership change is a re-wrap of one file rather than a migration to
        another. A hundred-member guest list in a directory name is not a name.

        Declaring a group is inert until an audience names it, on the same terms
        as `machines`.
      '';
    };

    organizations = lib.mkOption {
      default = { };
      type = lib.types.attrsOf types.organization;
      example = lib.literalExpression ''
        {
          acme = {
            custody.acme-escrow = {
              key = "age1...";
              note = "acme's escrow — held offline by the operator";
            };
            managers = [ "alice" ];
          };
        }
      '';
      description = ''
        The organizations an audience may name: each one's recovery custody, and
        the people who scaffold for it.

        An organization is a principal rather than a people-set. It holds escrow
        identities, it names managers, it may own machines and services, and a
        grant may name it — and it has no membership, because a person relates to
        an organization here in exactly two ways, both declared in that person's
        own record: `flake.safix.users.<u>.escrowedTo` consents to its escrow and
        `flake.safix.users.<u>.managedBy` consents to its management. Nothing an
        organization declares widens anyone's audience, and naming a manager
        widens nothing at all — a manager scaffolds and never reads by virtue of
        managing.

        The keys live here so that rotation does. An organization rotates a
        custody key in this declaration and every consenting person's files
        re-wrap in one `safix fix`, which is the property the raw-key
        arrangement this replaces never had.

        Declaring an organization is inert until something references it, on the
        same terms as `machines`, `services` and `groups`: a tree with
        organizations declared that no escrow, grant or ownership record names
        generates the same policy, the same rules and the same files, byte for
        byte. A delegation is inert in the stronger sense that it stays inert
        once it is referenced — `managers` and `managedBy` decide which acting
        identity a verb accepts and place no key anywhere, so a fleet that
        declares both generates the byte-identical tree.
      '';
    };

    recoveryKeys = lib.mkOption {
      default = { };
      type = lib.types.attrsOf types.recoveryKey;
      example = lib.literalExpression ''
        {
          offsite = {
            recipient = "age1...";
            note = "in the safe deposit box, on two USB sticks";
          };
        }
      '';
      description = ''
        Keys that open the entries naming them and nothing else, kept for the day
        nobody else can open a value.

        `recoverableBy` on an entry of the catalogue or of a person's `private`
        names the keys it is also encrypted to. A key holds no entry of its own,
        cannot be granted to or put in a group, installs nowhere, and is never an
        entry's only recipient. A person's own spare key belongs in
        `flake.safix.users.<u>.recoveryRecipients` instead, which opens
        everything they hold.

        Names share one name space with people, machines, services, groups and
        organizations. Naming one key from entries on two sides of a silo set is
        refused, because whoever holds it would read both.

        Declaring a key is inert until an entry names it.
      '';
    };

    silos = lib.mkOption {
      default = { };
      type = lib.types.attrsOf types.silo;
      example = lib.literalExpression ''{ corp.groups = [ "contractors" "staff" ]; }'';
      description = ''
        Named sets of `flake.safix.groups` that no one file's audience may span.

        Evaluation refuses any audience reaching subjects of two groups in one
        set, naming the file, the subjects and the set. That is the only place a
        silo can be strong: computed where audiences are, it is a file that cannot
        exist rather than a policy hoping nobody misconfigured one.

        Inert until a group it names appears in an audience.
      '';
    };

    declarationFile = lib.mkOption {
      default = null;
      type = lib.types.nullOr lib.types.path;
      example = lib.literalExpression "./safix.toml";
      description = ''
        A `safix.toml` whose declarations this flake reads, or null for none.

        The file declares users under `[users]` and secrets under
        `[profiles]`, in the vocabulary `docs/reference/declaration-file.md`
        describes, and is translated into `users`, `catalogue`, `storage` and
        `rotation` here, beside whatever this flake declares in nix. The same
        file serves a project with no nix through the resolver built into
        `safix`, and a flake check holds that resolver to this one.

        Every `extends` target must lie inside the flake's own source.
      '';
    };

    requireReason = lib.mkOption {
      default = "never";
      # Several definitions merge to the strictest, so no definition, including
      # the one a declaration file contributes, can lower another.
      type = lib.mkOptionType {
        name = "safixReasonLevel";
        description = ''one of "never", "agents", "always"'';
        check = level: builtins.elem level levels;
        merge =
          _loc: definitions:
          lib.foldl' (
            strictest: definition:
            if
              lib.lists.findFirstIndex (l: l == definition.value) 0 levels
              > lib.lists.findFirstIndex (l: l == strictest) 0 levels
            then
              definition.value
            else
              strictest
          ) "never" definitions;
      };
      example = "always";
      description = ''
        How strictly this repository asks for a reason before `get`, `view`,
        `edit`, `run`, `env`, the provider endpoint or `identity backup`
        reveals a value: `"agents"` when a coding agent is detected, `"always"`
        from every caller, `"never"` for no requirement of its own.

        It can only strengthen what the person running safix configured for
        themselves: the level in force is the stricter of the two, so
        `"never"` here lowers nothing. A `safix.toml` sets it with
        `[project] require_reason`.
      '';
    };

    delivery = lib.mkOption {
      default = { };
      type = lib.types.submodule {
        options = {
          entries = lib.mkOption {
            default = { };
            type = lib.types.attrsOf (
              lib.types.submodule {
                options = {
                  variable = lib.mkOption {
                    type = lib.types.nullOr lib.types.str;
                    default = null;
                    description = "The environment variable the value is delivered as; null for the one the entry name yields.";
                  };
                  description = lib.mkOption {
                    type = lib.types.nullOr lib.types.str;
                    default = null;
                    description = "What the value is, for a reader of `safix list` and `safix check`.";
                  };
                  required = lib.mkOption {
                    type = lib.types.nullOr (
                      lib.types.either lib.types.bool (
                        lib.types.submodule {
                          options = {
                            atLeastOne = lib.mkOption {
                              type = lib.types.listOf lib.types.str;
                              default = [ ];
                              description = "Presence groups at least one member of which must hold a value.";
                            };
                            exactlyOne = lib.mkOption {
                              type = lib.types.listOf lib.types.str;
                              default = [ ];
                              description = "Presence groups exactly one member of which must hold a value.";
                            };
                          };
                        }
                      )
                    );
                    default = null;
                    description = "Whether a delivery selecting the entry is refused when it holds no value, or the presence groups it belongs to; null for required.";
                  };
                  asPath = lib.mkOption {
                    type = lib.types.nullOr lib.types.bool;
                    default = null;
                    description = "Whether the value is delivered as the path of a file holding it rather than as itself.";
                  };
                  redact = lib.mkOption {
                    type = lib.types.nullOr lib.types.bool;
                    default = null;
                    description = "Whether `safix run` masks the value in its command's standard output and standard error: true always, false never, null as the run and its scope ask.";
                  };
                  prompt = lib.mkOption {
                    type = lib.types.nullOr (
                      lib.types.either lib.types.bool (
                        lib.types.submodule {
                          options = {
                            type = lib.mkOption {
                              type = lib.types.enum [
                                "hidden"
                                "line"
                                "multiline"
                                "multiline-hidden"
                              ];
                              default = "hidden";
                              description = "How the answer is read, as a generator's `prompts.<name>.type` says.";
                            };
                            description = lib.mkOption {
                              type = lib.types.nullOr lib.types.str;
                              default = null;
                              description = "What is asked for, shown at the prompt; null for the entry's own description.";
                            };
                          };
                        }
                      )
                    );
                    default = null;
                    description = "Whether `safix run` asks at the terminal for the entry when it holds no value, storing and committing the answer; a set, accepted only beside `stored = false`, says how it is asked for.";
                  };
                  stored = lib.mkOption {
                    type = lib.types.nullOr lib.types.bool;
                    default = null;
                    description = "false for a value `safix run` asks for each time and nothing keeps, such as a one-time code; such an entry names no placement. null for stored.";
                  };
                  composed = lib.mkOption {
                    type = lib.types.nullOr lib.types.str;
                    default = null;
                    description = "A template of `\${VARIABLE}` references the value is composed from, which makes the entry derived rather than stored.";
                  };
                  encoding = lib.mkOption {
                    type = lib.types.nullOr lib.types.str;
                    default = null;
                    description = ''How the stored value is decoded before delivery: "base64", "base64url" or "hex".'';
                  };
                  extract = lib.mkOption {
                    type = lib.types.nullOr (
                      lib.types.submodule {
                        options = {
                          format = lib.mkOption {
                            type = lib.types.str;
                            description = ''"json" or "ini".'';
                          };
                          pointer = lib.mkOption {
                            type = lib.types.str;
                            description = "The JSON pointer or `section.key` naming the field.";
                          };
                          from = lib.mkOption {
                            type = lib.types.nullOr lib.types.str;
                            default = null;
                            description = "The entry whose value the field is read from, which makes this entry derived; null for its own value.";
                          };
                        };
                      }
                    );
                    default = null;
                    description = "The field of a structured value that is delivered instead of the whole value.";
                  };
                  type = lib.mkOption {
                    type = lib.types.nullOr lib.types.str;
                    default = null;
                    description = ''The certificate or key another entry's value is converted to: "x509_certificate", "x509_certificate_chain", "x509_issuer_chain" or "pkcs8_private_key", which makes this entry derived; it needs `from`.'';
                  };
                  from = lib.mkOption {
                    type = lib.types.nullOr lib.types.str;
                    default = null;
                    description = "The entry a conversion `type` reads; an extraction names its source as `extract.from`.";
                  };
                  format = lib.mkOption {
                    type = lib.types.nullOr lib.types.str;
                    default = null;
                    description = ''The encoding a conversion `type` is delivered in: "pem", as null is, or "der" for one certificate or key, which needs `asPath`.'';
                  };
                };
              }
            );
            example = lib.literalExpression ''
              {
                api-token = {
                  description = "Token for the deploy API";
                  redact = true;
                };
                DATABASE_URL.composed = "postgres://app:''${DB_PASSWORD}@db/app";
              }
            '';
            description = ''
              How each entry of the default profile is delivered to a process,
              keyed by its entry name or its variable, as `[profiles.default]`
              of a `safix.toml` declares it. An entry stored here names a
              placement some user holds; a `composed` entry, one that extracts
              `from` another and one converted `from` another are derived and
              are stored nowhere.
            '';
          };
          scopes = lib.mkOption {
            default = { };
            type = lib.types.attrsOf (
              lib.types.submodule {
                options = {
                  secrets = lib.mkOption {
                    type = lib.types.listOf lib.types.str;
                    description = "The entries the scope delivers, by entry name or variable.";
                  };
                  redact = lib.mkOption {
                    type = lib.types.bool;
                    default = false;
                    description = "Whether `safix run --scope` with this scope masks the values it delivers.";
                  };
                };
              }
            );
            example = lib.literalExpression ''{ deploy.secrets = [ "api-token" ]; }'';
            description = "Named sets of entries `safix run --scope`, `env --scope` and the credential helpers deliver, as `[scopes]` of a `safix.toml` declares them.";
          };
        };
      };
      description = ''
        What this flake's declarations promise the process they are delivered
        to: the delivery fields of the default profile and the scopes, with
        the meaning and the refusals of the same tables in a `safix.toml`.

        Declaring nothing here leaves `flake.safix.lib.contract` empty, so
        every entry is required, has no description and no scope, and takes
        the variable its name yields. Refused beside `declarationFile`, whose
        file declares these itself.
      '';
    };

    rotation = lib.mkOption {
      default = { };
      type = lib.types.attrsOf types.rotationPolicy;
      example = lib.literalExpression ''
        {
          quarterly.every = "90d";
          weekly.every = "7d";
        }
      '';
      description = ''
        Named rotation policies: how long a class of values may live. An entry
        opts in by naming one in its own `rotation` field, and its deadline is
        its last recorded write plus that policy's interval.

        Named rather than written inline on each entry, so that shortening an
        interval is one edit and every value governed by it moves together. An
        entry naming a policy declared nowhere here is refused at evaluation.

        Inert until an entry names one. A fleet declaring policies nobody names
        resolves the same placements, the same audiences and the same policy
        text as one declaring none.
      '';
    };

    storage = lib.mkOption {
      default = { };
      type = lib.types.submodule {
        options = {
          encrypted = lib.mkOption {
            type = lib.types.str;
            default = "secrets/safix";
            example = ".safix/encrypted";
            description = ''
              The repository-relative directory holding every ciphertext
              document safix places: one file per distinct audience, in a
              directory named for that audience.

              Everything under it is ciphertext, without qualification. That is
              the sentence a backup policy, an `rsync --exclude` and a reviewer
              are written against, and it is the only reason a tree of
              unreadable bytes is safe to commit. The name is yours, so the
              promise is yours too: call this something that does not say
              "encrypted" and you have moved that promise onto whatever name
              you picked, with nothing in safix restating it for you.

              A consumer who wants one parent for all three trees writes three
              strings sharing it — `.safix/encrypted`,
              `.safix/plaintext-outputs`, `.safix/generator-records` — and gets
              one ignore entry, one backup rule and one directory to move. Note
              that `rg` and `fd` skip dot-directories by default, so auditing a
              hidden root needs `--hidden`.

              Evaluation refuses a root that is empty, absolute, ends in `/` or
              carries a `..` component, and refuses any two of the three roots
              that are equal or nested.
            '';
          };

          plaintextOutputs = lib.mkOption {
            type = lib.types.str;
            default = "public/safix";
            example = ".safix/plaintext-outputs";
            description = ''
              The repository-relative directory holding generator outputs
              declared `secret = false`: written in the clear so a nix module
              can read one at evaluation, never handed to sops, and never given
              a creation rule.

              It is a separate tree from the encrypted one so that a rule, an
              exclusion or a search scoped to one cannot reach the other. Note
              that a creation rule in a `.sops.yaml` you wrote yourself is
              yours: safix refuses only its own generated rules reaching these
              paths, and `safix check` reports a file it cannot govern.

              A consumer who wants one parent for all three trees writes three
              strings sharing it — `.safix/encrypted`,
              `.safix/plaintext-outputs`, `.safix/generator-records` — and gets
              one ignore entry, one backup rule and one directory to move. Note
              that `rg` and `fd` skip dot-directories by default, so auditing a
              hidden root needs `--hidden`.

              Evaluation refuses a root that is empty, absolute, ends in `/` or
              carries a `..` component, and refuses any two of the three roots
              that are equal or nested.
            '';
          };

          generatorRecords = lib.mkOption {
            type = lib.types.str;
            default = "state/safix/definitions";
            example = ".safix/generator-records";
            description = ''
              The repository-relative directory holding every per-value
              plaintext record: a digest of the generator definition that
              minted the value, and the unix seconds it was created and last
              updated. Neither carries a value or a derivative of one — which
              is what licenses committing them in the clear — so that `safix
              check` can answer definition drift, and `safix view` can show a
              value's dates, without decrypting anything.

              It is a separate tree from the plaintext-output one because that
              tree means "declared public outputs a nix module reads", and
              bookkeeping placed there would dilute it into "plaintext things
              safix wrote".

              A consumer who wants one parent for all three trees writes three
              strings sharing it — `.safix/encrypted`,
              `.safix/plaintext-outputs`, `.safix/generator-records` — and gets
              one ignore entry, one backup rule and one directory to move. Note
              that `rg` and `fd` skip dot-directories by default, so auditing a
              hidden root needs `--hidden`.

              Evaluation refuses a root that is empty, absolute, ends in `/` or
              carries a `..` component, and refuses any two of the three roots
              that are equal or nested.
            '';
          };
        };
      };
      example = lib.literalExpression ''
        {
          encrypted        = ".safix/encrypted";
          plaintextOutputs = ".safix/plaintext-outputs";
          generatorRecords = ".safix/generator-records";
        }
      '';
      description = ''
        Where safix keeps the three trees it places files in, each a
        repository-relative directory with today's spelling as its default, so
        that leaving this unset changes nothing.

        Three independent roots rather than one parent: a consumer who wants one
        parent expresses it by sharing one, while no single-parent option could
        express "the public tree lives where a static-site build can read it".

        The vault's own flat buckets are not these and are not configurable: a
        vault is a dedicated repository whose root is the vault root, and a
        vault-rooted name is a hash of an entry's identity rather than of any
        tree's spelling.
      '';
    };

    vault = lib.mkOption {
      default = null;
      type = lib.types.nullOr (
        lib.types.submodule {
          options = {
            root = lib.mkOption {
              type = lib.types.path;
              example = lib.literalExpression "inputs.vault";
              description = ''
                The repository every audience file's `sopsFile`, every
                generated public value and every generator definition record
                resolves rooted at, in place of this flake's own source.

                Typically a `flake = false` input's own path (`inputs.vault`),
                fetched by nix and evaluated as a plain, read-only tree —
                never itself evaluated as a flake, so nothing in this option
                requires the vault to declare one. The command-line runtime
                writes here too, at the operator-supplied working tree named
                by `SAFIX_VAULT_ROOT`, a different, mutable path from the
                locked, store-copied one this option resolves at evaluation.
              '';
            };

            namingKey = lib.mkOption {
              type = lib.types.str;
              default = "";
              example = "<64 or more lowercase hexadecimal characters>";
              description = ''
                A string of at least 64 lowercase hexadecimal characters — 32
                bytes of entropy, hex-encoded — that every vault-rooted name
                is a keyed hash of. Mint one with `openssl rand -hex 32`, or,
                without openssl, `head -c 32 /dev/urandom | od -An -tx1 | tr
                -d ' \n'`.

                A `path`-typed option would be store-copied at evaluation
                exactly like every other path in this flake, carrying the
                identical exposure a string does while adding a second file
                to keep in sync with this one — which is why this is typed
                `str` rather than `path`, and never should be one.

                The key is visible to anyone who can evaluate the declaring
                flake: every local user of a machine that has it in the nix
                store, because nix has no keyed hash and this key must
                itself be an evaluation-time value. It hides a vault-rooted
                name only from the vault's own host and from a reader
                holding only the vault, never from the store or from this
                repository.

                Evaluation refuses a declared vault whose naming key is
                unset, shorter than 64 characters, or contains a character
                outside `[0-9a-f]`, naming this option and the failing
                condition.
              '';
            };
          };
        }
      );
      example = lib.literalExpression ''
        {
          root = inputs.vault;
          namingKey = "<64 or more lowercase hexadecimal characters>";
        }
      '';
      description = ''
        A separate repository every ciphertext document, generated public
        value and generator definition record moves to, in place of this
        flake's own source. `null` — the default — leaves every one of them
        exactly where they sit today; setting a value moves them under
        `root`, each renamed to an opaque hash of `namingKey`, a
        use-specific tag and today's readable name, so that a vault host or
        a reader holding only the vault learns none of the audience, key or
        secret names the declaring flake's own tree carries.

        The recipient policy, `.sops.yaml`, never moves: it stays committed
        at this flake's own source in every case, because the encryption
        tool reads the committed file from there and because a vault host's
        own copy of it would be the richest document this scheme could
        hide.

        Naming a vault is not itself a nix evaluation of its tree: it is
        fetched as a plain, `flake = false` tree and read as paths and file
        contents, the same as this flake's own source is when no vault is
        declared.

        Accepting `root` costs a lock-bump discipline this repository does
        not otherwise have: a commit the command-line runtime makes at the
        vault's own working tree is invisible to every consuming build
        until the declaring flake's lock entry for that input is updated
        with `nix flake update <name>`, and the runtime
        discloses that requirement, naming the input when it can, after
        every such commit.
      '';
    };

    bridge = {
      clanFlake = lib.mkOption {
        default = null;
        type = lib.types.nullOr oneClanFlake;
        example = lib.literalExpression "./.";
        description = ''
          The clan this consumer bridges to, as the flake reference clan's own
          command takes for `--flake`.

          Declared once for the consumer rather than once per mapping. A
          consumer with two clans is not a case this supports, and declaring a
          second one is refused rather than resolved by taking the first.
        '';
      };

      mappings = lib.mkOption {
        default = { };
        type = lib.types.attrsOf bridge.mapping;
        example = lib.literalExpression ''
          {
            ntfy-token = {
              direction = "clan-to-safix";
              clan = {
                machine = "meridian";
                generator = "ntfy";
                file = "token";
              };
              safix = {
                user = "alice";
                name = "ntfy-token";
              };
            };
          }
        '';
        description = ''
          Every standing relationship between a clan var and a safix entry.

          The attribute name is the mapping's own identifier. It appears in
          reports, in commit messages and in refusals, and it is not derived
          from either endpoint — a name taken from one side reads wrongly in a
          sentence about the other.

          Evaluation refuses a mapping whose safix side does not resolve, whose
          import target a generator also produces, which writes a target another
          mapping also writes, or which pairs one set of endpoints in both
          directions. It refuses nothing about the clan side: that half lives in
          another flake, and a clan side that does not resolve is refused when a
          transfer reaches the mapping, naming the machine, the generator and
          the file.
        '';
      };
    };

    keepassxc = {
      database = lib.mkOption {
        default = null;
        type = lib.types.nullOr lib.types.str;
        example = "/home/alice/.keys/master.kdbx";
        description = ''
          The password database `safix sync` converges against, as an absolute
          path on the machine the verb runs on.

          A string rather than a nix path, and that is not a style choice: a nix
          path is copied into the store when it is interpolated, so declaring
          the database as one would put a copy of the whole encrypted file — 292
          MB on the fleet this was written for — in a world-readable store, on
          every evaluation.

          There is no default, because there is no database safix could name
          that would be the right one. Unset with no mapping declared is the
          configuration of a consumer who does not use this at all; unset with
          mappings declared is refused when `safix sync` runs, naming this
          option.
        '';
      };

      yubikey = lib.mkOption {
        default = null;
        type = lib.types.nullOr yubikeySide;
        example = {
          slot = "1";
          serial = "12345678";
        };
        description = ''
          A YubiKey challenge-response slot the database's own composite key
          requires to open, or null when the database opens on its password
          alone.

          `safix sync`'s read, write, group-creation and listing commands, and
          `safix enroll --store-database`'s write, all carry the declared slot
          alongside the single password prompt those commands already ask for.
          Nothing here programs, reprograms or deletes the slot: reading it to
          answer the database's own unlock challenge is the only operation any
          command this declaration reaches performs.
        '';
      };

      keyFile = lib.mkOption {
        default = null;
        type = lib.types.nullOr lib.types.str;
        example = "/home/alice/.keys/master.keyx";
        description = ''
          A key file the database's own composite key requires to open, as an
          absolute path on the machine the verb runs on, or null when the
          database opens on its password alone.

          A string for a different reason than `database` is one above: a key
          file is typically a few kilobytes, so copying it into the store would
          not be expensive, but it would be wrong, because a key file is not the
          encrypted thing but one of the secrets the encryption depends on. A
          nix path interpolated into this declaration is copied into the
          world-readable store on every evaluation, and here that copy would be
          the very secret this option exists to keep out of it.
        '';
      };

      group = lib.mkOption {
        default = "safix";
        type = lib.types.str;
        example = "credentials/fleet";
        description = ''
          The group every mapped entry's path is relative to.

          A group has to exist for a path to be under, so this carries a default
          where `database` cannot: the default names safix rather than inventing
          a taxonomy for somebody's database, and a consumer with an existing
          layout names their own group here.

          `safix sync` creates the group, and the groups a mapping's path names
          under it, where they are absent. It removes none of them, ever.
        '';
      };

      mappings = lib.mkOption {
        default = { };
        type = lib.types.attrsOf keepassxc.mapping;
        example = lib.literalExpression ''
          {
            grafana = {
              mode = "safix-to-keepassxc";
              safix = {
                user = "alice";
                name = "grafana-password";
              };
              kdbx = {
                path = "alice/grafana";
                fields = {
                  username = "alice@example.com";
                  url = "https://grafana.example.com";
                };
              };
            };
          }
        '';
        description = ''
          Every standing relationship between a safix entry and an entry in the
          database.

          The attribute name is the mapping's own identifier, for the reason
          `flake.safix.bridge.mappings` gives: it appears in reports and in
          refusals, and a name taken from one side reads wrongly in a sentence
          about the other.

          Evaluation refuses a mapping whose safix side does not resolve, a
          pull-capable mapping onto an entry a generator also produces, two
          mappings naming one entry, and an entry path carrying the suffix safix
          reserves for a two-way mapping's recorded agreement. It refuses
          nothing about the database: the group and the entry are content of an
          encrypted file, and answering whether they are there needs a key.
        '';
      };
    };

    pass = {
      store = lib.mkOption {
        default = "~/.password-store";
        type = lib.types.str;
        example = "/home/alice/.local/share/password-store";
        description = ''
          The `pass` store `safix sync` converges against, as a location on the
          machine the verb runs on.

          A string rather than a nix path, and that is not a style choice: a nix
          path is copied into the store when it is interpolated, so declaring
          the store as one would put a copy of the whole encrypted tree in a
          world-readable store, on every evaluation — the reason
          `flake.safix.keepassxc.database` is a string too. A path-typed option
          additionally stringifies to a root-dependent absolute path, which
          reddens `safix-examples`: that check compares the flattened
          `flake.safix.lib.*` records field-for-field between two examples
          evaluated under different roots.

          A leading `~` is expanded by the runtime rather than by nix, because
          evaluation has no home to expand against.

          This carries a default where `database` cannot, because the tool
          itself has one — `$PASSWORD_STORE_DIR`, else `$HOME/.password-store` —
          and a declaration that had to restate the tool's own default would be
          a declaration of nothing.
        '';
      };

      mappings = lib.mkOption {
        default = { };
        type = lib.types.attrsOf pass.mapping;
        example = lib.literalExpression ''
          {
            grafana = {
              mode = "safix-to-pass";
              safix = {
                user = "alice";
                name = "grafana-password";
              };
              pass = {
                path = "alice/grafana";
                fields.username = "alice@example.com";
              };
            };

            deck = {
              mode = "two-way";
              safix = {
                user = "alice";
                name = "deck-password";
              };
              pass.path = "alice/deck";
            };
          }
        '';
        description = ''
          Every standing relationship between a safix entry and an entry in the
          `pass` store.

          The attribute name is the mapping's own identifier, for the reason
          `flake.safix.bridge.mappings` gives: it appears in reports and in
          refusals, and a name taken from one side reads wrongly in a sentence
          about the other.

          Evaluation refuses five things: a mapping whose safix side does not
          resolve — an undeclared user, or a secret that user does not hold — a
          pull-capable mapping onto an entry a generator also produces, two
          mappings naming one entry path, an entry path carrying the suffix
          safix reserves for a two-way mapping's recorded agreement, and a
          mapping whose id is one of the words `sync` and `audit` read as a
          target keyword. It refuses nothing about the store:
          whether the store exists, whether it declares recipients and whether
          an entry is there are answered at run time, with a key.
        '';
      };
    };

    bitwarden = {
      server = lib.mkOption {
        default = null;
        type = lib.types.nullOr lib.types.str;
        example = "https://vault.example.org";
        description = ''
          The vault server every mapping here is converged against, as a URL, or
          null for whichever server the operator's own client is configured
          against.

          Null is not a gap. A client an operator has logged into already holds
          that configuration, so requiring this declaration to restate it would
          add a second place for one fact to be wrong and would refuse a
          correctly working setup for saying nothing. A declared URL is checked
          against the one the unlocked client reports reaching, and a difference
          is refused before any side is read — a write against the wrong vault
          is not correctable by a later run.

          safix never configures the client. Pinning a client's server is the
          operator's own act, like creating the vault, and doing it here would
          silently repoint a client they use for other vaults.

          There is no default, because there is no server safix could name that
          would be the right one.
        '';
      };

      mappings = lib.mkOption {
        default = { };
        type = lib.types.attrsOf bitwarden.mapping;
        example = lib.literalExpression ''
          {
            grafana = {
              mode = "safix-to-bitwarden";
              safix = {
                user = "alice";
                name = "grafana-password";
              };
              bitwarden = {
                folder = "fleet";
                item = "grafana";
                fields = {
                  username = "alice@example.com";
                  url = "https://grafana.example.com";
                };
              };
            };
          }
        '';
        description = ''
          Every standing relationship between a safix entry and an item in the
          vault.

          The attribute name is the mapping's own identifier, for the reason
          `flake.safix.bridge.mappings` gives: it appears in reports and in
          refusals, and a name taken from one side reads wrongly in a sentence
          about the other.

          Evaluation refuses a mapping whose safix side does not resolve, a
          pull-capable mapping onto an entry a generator also produces, two
          mappings naming one folder-and-item pair, a mapping whose id is one of
          the words `sync` and `audit` read as a target keyword, and a declared
          `tags` field this target cannot carry. It refuses nothing about the
          vault: whether the folder and the item are there needs an unlocked
          client, and that is a run-time question.
        '';
      };
    };

    onepassword = {
      account = lib.mkOption {
        default = null;
        type = lib.types.nullOr lib.types.str;
        example = "fixture.example.com";
        description = ''
          The 1Password account shorthand, sign-in address or user id every
          invocation names, or null to let the program resolve its own.

          There is deliberately no refusal for an undeclared account. `op`
          resolves a default account of its own, and a service-account token
          names one implicitly, so an undeclared account is a working
          configuration rather than a missing declaration. Where the account is
          the defect, the refusal carries `op`'s own sentence rather than a
          safix-invented one.

          safix signs nothing in and holds no session: whatever authentication
          material the operator's environment already carries — a service
          account token, or a session established by their own `op signin` — is
          what the child process inherits.
        '';
      };

      mappings = lib.mkOption {
        default = { };
        type = lib.types.attrsOf onepassword.mapping;
        example = lib.literalExpression ''
          {
            grafana = {
              mode = "safix-to-1password";
              safix = {
                user = "alice";
                name = "grafana-password";
              };
              onepassword = {
                vault = "fixture-vault";
                item = "grafana";
                fields = {
                  username = "alice@example.com";
                  url = "https://grafana.example.com";
                  notes = {
                    entry = "grafana-provenance";
                  };
                  tags = [ "safix" ];
                };
              };
            };
          }
        '';
        description = ''
          Every standing relationship between a safix entry and an item in a
          1Password vault.

          The attribute name is the mapping's own identifier, for the reason
          `flake.safix.bridge.mappings` gives: it appears in reports and in
          refusals, and a name taken from one side reads wrongly in a sentence
          about the other.

          Evaluation refuses four things: a mapping whose safix side does not
          resolve, a pull-capable mapping onto an entry a generator also
          produces, two mappings naming one item in one vault, and a mapping
          whose id is a word `sync` and `audit` read as a target keyword. It
          refuses nothing about the far side — whether the vault exists, whether
          the item does, and whether either side holds a value are content of a
          remote service, and answering needs a session.
        '';
      };
    };

    mirrors = lib.mkOption {
      default = { };
      type = lib.types.attrsOf mirrors.mirror;
      example = lib.literalExpression ''
        {
          work = {
            users = [ "alice" ];
            names = [ "api-*" ];
            keepassxc = {
              mode = "two-way";
              kdbx.path = "{user}/{name}";
            };
            bitwarden = {
              mode = "two-way";
              bitwarden = {
                folder = "safix";
                item = "{name}";
              };
            };
          };
        }
      '';
      description = ''
        Mirrors between stores for many entries at once, each expanded at
        evaluation into one ordinary mapping per selected entry on every target
        it names, named `<mirror>.<user>.<name>`.

        A mirror selects the entries its users, and the people of its group,
        hold whose names match one of its glob patterns and, when it names
        delivery scopes, that one of those scopes lists. Each leg names a mode
        and the far side in the target's own shape, with `{user}` and `{name}`
        replaced in every string.

        Evaluation refuses a mirror naming an undeclared user, group or scope, one
        covering nobody or naming no target, an expanded id a hand-written
        mapping already has, and an expanded mapping any rule of its target
        refuses, such as two mappings naming one address.
      '';
    };
  }
  # One option per store target added since the first four, each declared by
  # its own module through ./store-target.nix.
  // lib.mapAttrs (_: target: target.declaration) storeTargets;
}
