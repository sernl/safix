# The vocabulary of the safix registry, held apart from the flake module so that
# the resolver, the policy renderer and the checks can all type a value without
# taking a dependency on the option declarations.
#
# `entry` is what a secret consists of: the record `flake.safix.catalogue` holds
# one of per catalogue name, and the record a user's `private` holds one of per
# name they declare alone. `override` is a partial entry: every field nullOr with
# a null default, applied by taking only the non-null ones. `scope` is the
# add/omit/force triple over overrides. `grant` is one subject's statement that a
# name they hold reaches another. `profile` is the whole of what one person's
# custody is.
#
# `machine`, `service`, `group`, `silo` and `organization` are the rest of the
# subject vocabulary. A subject is what can hold a key and appear in an audience:
# a person, a machine, a service running on machines, a group of subjects, or an
# organization holding recovery custody of its own. They are five records rather
# than five grant surfaces, because one audience algebra over subjects is what
# keeps a second audience computation, a second policy renderer and a second
# revocation report from existing at all.
#
# `entry` is one type rather than a function of registry-wide defaults, so
# `flake.safix.catalogue.<n>` and `flake.safix.users.<u>.private.<n>` are the
# same submodule with the same defaults rather than two records that agree by
# inspection. Declaring an entry under `private` is therefore indistinguishable
# from declaring one in the catalogue, except in who can see it.
#
# An override is partial by construction. A scope able only to replace the whole
# record would force every per-host adjustment to restate the entry it is
# adjusting. Layer replacement at the name level is retained: within one
# resolution the last layer to name a secret supplies the whole override applied
# to that secret's base record.
{ lib }:
let
  typed = import ./typed.nix { inherit lib; };

  # The one sentence every delegation surface carries, in these words. The two
  # option descriptions below say it, the README section says it, and the verbs'
  # own refusals say it, because a process guard mistaken for authorization is a
  # guard somebody relies on for what it cannot do.
  delegationBoundary = "Delegation binds the cooperative path and is not authorization. The tree is the authorization: anyone who can commit can edit these declarations by hand, evaluation refuses structure rather than people, and no record here places a key in any audience. What the refusals buy is that a scaffold and the identity it is attributed to cannot disagree.";

  promptKind = lib.types.enum [
    "hidden"
    "line"
    "multiline"
    "multiline-hidden"
  ];

  # An interval, as a whole number of hours, days or weeks. The type is where
  # the refusal lives, so a malformed interval names the option and the three
  # accepted forms rather than failing later as arithmetic on a string.
  #
  # No minutes, and no fractions. A deadline shorter than the calendar
  # granularity a timer fires on cannot be met by the mechanism meant to meet
  # it, and `1.5d` is a deadline whose reader has to decide what half a day is.
  # Hours exist because a drill and a short-lived token need one.
  rotationInterval = lib.types.strMatching "[1-9][0-9]*[hdw]" // {
    description = "interval as a positive whole number of hours, days or weeks: <n>h, <n>d or <n>w";
  };

  # One named rotation policy: how long a value governed by it may live.
  #
  # A record rather than a bare string, because the interval is the first field
  # of a policy and not the whole of one: a later axis lands here without every
  # entry that names the policy moving.
  rotationPolicy = lib.types.submodule {
    options.warn = lib.mkOption {
      type = lib.types.nullOr rotationInterval;
      default = null;
      description = "Warn this long before a rotation is due, for example `7d`.";
    };
    options.every = lib.mkOption {
      type = rotationInterval;
      example = "90d";
      description = ''
        How long a value this policy governs may live after its last write.

        One declaration decides the deadline of every entry naming this policy,
        so shortening an interval moves all of them at the next evaluation and
        no entry is edited.
      '';
    };
  };

  prompt = lib.types.submodule (
    { name, ... }:
    {
      options = {
        type = lib.mkOption {
          type = promptKind;
          default = "hidden";
          description = ''
            How the operator's input is read. `hidden` takes one line without
            echoing it, `line` takes one line and echoes it, `multiline` takes
            every line until end of input. `multiline-hidden` takes every line
            without echoing them, twice, each entry ended with Ctrl-D, and the
            answer is the lines joined by newlines, which is clan's type of the
            same name: a pasted PEM key is read without being shown.

            The default is `hidden`, because every prompt reachable from here
            feeds a secret's value: a prompt whose answer is not sensitive has no
            reason to be inside a generator when it could be a nix literal in the
            script.
          '';
        };
        description = lib.mkOption {
          type = lib.types.str;
          default = name;
          defaultText = lib.literalExpression "the prompt's own attribute name";
          description = "What the operator is being asked for, shown at the prompt.";
        };
        persist = lib.mkOption {
          type = lib.types.bool;
          default = false;
          example = true;
          description = ''
            Whether the answer is also stored as this generator's output of the
            same name, byte for byte, before the script runs.

            The prompt's name must then name an output of the generator: the
            entry it is declared on, or one of its `files`. This is clan's
            `persist`, which stands for `cat "$prompts/<name>" > "$out/<name>"`
            at the head of the script; a generator whose every output is a
            persisted prompt needs no script at all, and one that has a script
            runs it afterwards with the output already in place.

            A hidden answer is refused into an output with `secret = false`,
            because a value read without echo and then published in the
            repository's plaintext tree is a value its operator did not mean to
            show anybody.
          '';
        };
      };
    }
  );

  # What `safix generate` runs to mint an entry's value. Every field is data
  # rather than a derivation, because the whole generator travels to the command
  # inside the placement map, which the command reads as JSON from a single `nix
  # eval`. A derivation cannot cross that boundary, so `runtimeInputs` names
  # nixpkgs attributes instead of holding packages; the generator check resolves
  # every one of those names against `pkgs`, so a misspelling fails a build
  # rather than an operator's rotation.
  #
  # `validation` is a check on the value rather than an invalidation hash whose
  # change re-runs the generator. The failure this registry has to prevent is a
  # bad value reaching a committed file rather than a stale one persisting:
  # `safix generate` writes into git, and a value committed is a value
  # distributed.
  #
  # `shared` lives on the entry rather than here, and it decides whether one
  # value serves many people. `share` below is that fact read back, derived.
  generatorFile = lib.types.submodule {
    options = {
      secret = lib.mkOption {
        type = lib.types.bool;
        default = true;
        description = ''
          Whether this output is encrypted, or stored in the repository in the
          clear as a public value.

          true, the default, writes the value through sops into the file the
          entry's audience picks, exactly as the entry a generator is declared
          on is written.

          false writes it in plaintext under
          `flake.safix.storage.plaintextOutputs`, at a path naming the entry's
          audience and then the output — a directory per output holding a file
          called `value` — gives it no creation rule, and makes it readable at
          evaluation. That is what
          a public key, a fingerprint or a derived identifier is for: a nix
          module reads it directly rather than through a deployment-time
          indirection, which is how the keypair samples this contract was taken
          from are written.

          The default is true rather than clan's false, and the asymmetry is
          deliberate. A mistyped field that leaves a value encrypted is
          recoverable by fixing the typo; a mistyped field that publishes one is
          not — the value is in the repository's history, and only minting a new
          one revokes it.

          The plaintext-output tree is its own root, disjoint from the
          encrypted one, because a tree named for encryption has to mean that
          everything under it is encrypted without qualification. That is the
          proposition every backup rule, every sync exclusion and every
          reviewer applies to it, and evaluation refuses any configuration
          whose roots overlap rather than leaving it to two literals happening
          not to.
        '';
      };
      output = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        example = "public";
        description = ''
          The role of a typed generator this output receives, such as `public`
          for a key's public half or `fingerprint` for an OpenPGP key's
          fingerprint; null on a script generator, which writes `$out/<name>`
          itself.

          The roles each type has are listed in the declarations reference. A
          role the type does not have, one role named by two outputs, and an
          `output` on a script generator's file are refused at evaluation, and
          so is `secret = false` on `private_key`, the one role that is private
          material.
        '';
      };
    };
  };

  generator = lib.types.submodule {
    options = {
      type = lib.mkOption {
        type = lib.types.nullOr (lib.types.enum typed.kinds);
        default = null;
        example = "wireguard_private_key";
        description = ''
          The kind of value to mint, or null for a script generator.

          A typed generator mints from its type and `options` instead of a
          script: random values in process, keys through the pinned tools on
          the command's own `PATH`, and `command` and `x509_identity` inside
          the same sandbox a script runs in. Its further outputs are named in
          `files`, each with the `output` role it receives. The types, their
          options and their roles are those of secretspec, listed in the
          declarations reference with every bound and every difference.

          A typed generator other than `command` takes no `script`, `prompts`,
          `dependencies`, `network` or `runtimeInputs`; `command` takes no
          `script`, `prompts` or `dependencies`.

          `pkcs12_keystore` and `reencoded_private_key` read other entries,
          which their `options` name; those are their dependencies.
        '';
      };

      options = lib.mkOption {
        type = lib.types.attrsOf (
          lib.types.oneOf [
            lib.types.str
            lib.types.int
            lib.types.bool
            (lib.types.listOf lib.types.str)
          ]
        );
        default = { };
        example = lib.literalExpression ''{ algorithm = "ed25519"; comment = "deploy@example.org"; }'';
        description = ''
          The options of a typed generator, checked against its type at
          evaluation: an option the type does not take, or a value outside its
          bound, is refused naming both. An option left out takes its default,
          and the placement carries every default written out, so writing a
          default and leaving it out are the same declaration.
        '';
      };

      script = lib.mkOption {
        type = lib.types.lines;
        default = "";
        example = lib.literalExpression ''"openssl rand -base64 32 > \"$out/api-token\""'';
        description = ''
          Shell fragment that produces this generator's output values.

          It runs under `bash -euo pipefail` with `runtimeInputs` prepended to
          PATH, with its working directory at a private staging root, and it
          writes one file per declared output:

          - `$out/<name>` is where each output's value goes. Every declared
            output must be present when the fragment exits, and a missing one
            refuses the whole run naming what `$out` did contain.
          - `$prompts/<name>` holds one answered prompt each, and exists only
            when this generator declares prompts.
          - `$in/<generator>/<name>` holds a dependency's plaintext, keyed by
            the generator that produces it.

          This is the interface clan's own executor implements, so a fragment
          written for either system runs under the other. What differs is that
          only the dependencies this generator declares appear under `$in`,
          where clan places every file of the dependency generator.

          An output's bytes are stored exactly as the fragment wrote them.
          Nothing is appended and nothing is stripped, so `echo` stores a
          trailing newline and `printf` does not — a convention that removed one
          would corrupt every key whose last byte is a newline. An output that
          is empty is refused and nothing is written, because an empty value is
          the state a truncated write leaves behind.

          Anything the fragment prints reaches the operator rather than a value,
          so diagnostics are free.

          The fragment runs inside a sandbox. The staging root — a mode-0700
          directory on a filesystem verified to be memory-backed, shredded
          however the run ends — is the only writable path, nixpkgs is readable
          because that is where `runtimeInputs` resolve to, and there is no
          network. A write outside `$out` fails rather than putting plaintext
          somewhere safix does not look and cannot shred. The envelope is
          bubblewrap on linux and `sandbox-exec` on darwin, which is clan's own,
          so a fragment meets the same confinement under either system's default
          executor; generation refuses rather than running unsandboxed where
          neither is available, and no flag suspends it.

          `network = true` re-shares the network and nothing else: the
          filesystem confinement stays in force. What remains the fragment
          author's to get right is what a granted connection carries — a value
          moved over it is outside what safix shreds or observes, and no
          declaration reopens the filesystem.
        '';
      };
      service = lib.mkOption {
        default = null;
        description = "How to change and verify a credential, and optionally retire it after deployment.";
        type = lib.types.nullOr (
          lib.types.submodule {
            options = {
              uses = lib.mkOption {
                type = lib.types.listOf lib.types.nonEmptyStr;
                default = [ ];
                description = "Authorities read only by service calls, not by the generator.";
              };
              type = lib.mkOption {
                type = lib.types.nullOr (
                  lib.types.enum [
                    "postgresql"
                    "mariadb"
                  ]
                );
                default = null;
              };
              verify = lib.mkOption {
                type = lib.types.nullOr lib.types.nonEmptyStr;
                default = null;
              };
              database = lib.mkOption {
                default = null;
                type = lib.types.nullOr (
                  lib.types.submodule {
                    options = {
                      host = lib.mkOption { type = lib.types.nonEmptyStr; };
                      port = lib.mkOption { type = lib.types.port; };
                      logins = lib.mkOption { type = lib.types.listOf lib.types.nonEmptyStr; };
                      name = lib.mkOption {
                        type = lib.types.nullOr lib.types.nonEmptyStr;
                        default = null;
                      };
                      account = lib.mkOption {
                        type = lib.types.nullOr lib.types.nonEmptyStr;
                        default = null;
                      };
                      administrator = lib.mkOption {
                        type = lib.types.nullOr lib.types.nonEmptyStr;
                        default = null;
                      };
                    };
                  }
                );
              };
              create = lib.mkOption {
                type = lib.types.nullOr lib.types.nonEmptyStr;
                default = null;
              };
              change = lib.mkOption {
                type = lib.types.nullOr lib.types.nonEmptyStr;
                default = null;
              };
              retire = lib.mkOption {
                type = lib.types.nullOr lib.types.nonEmptyStr;
                default = null;
              };
              unattended = lib.mkOption {
                type = lib.types.bool;
                default = false;
                description = "Allow rotate --due --yes to change the only password before clients are deployed.";
              };
              network = lib.mkOption {
                type = lib.types.bool;
                default = false;
              };
              runtimeInputs = lib.mkOption {
                type = lib.types.listOf lib.types.nonEmptyStr;
                default = [ ];
              };
            };
          }
        );
      };
      runtimeInputs = lib.mkOption {
        type = lib.types.listOf lib.types.str;
        default = [ "coreutils" ];
        example = [
          "coreutils"
          "openssl"
        ];
        description = ''
          nixpkgs attribute names put on PATH while `script` runs, as strings
          rather than packages because the generator reaches the command as JSON.
          Dotted paths resolve as written, so `python3Packages.pyyaml` is one
          name. Each is resolved against nixpkgs by the generator check.
        '';
      };
      network = lib.mkOption {
        type = lib.types.bool;
        default = false;
        example = true;
        description = ''
          Whether this generator's fragments reach the network.

          false, the default, is a sandbox with no network at all: on linux the
          fragment gets a network namespace holding nothing but its own
          loopback, and on darwin the profile allows localhost alone.

          true re-shares the network and nothing else. The filesystem
          confinement is unchanged — the staging root stays the only writable
          path — so this grants an ACME client or a token generator the one
          capability it cannot work without and no others. It governs `script`
          and `validation` alike, because a validation that verifies a minted
          token against the API that issued it has the same need the script had.

          Declaring it here rather than passing it at the invocation is what
          makes it auditable: which generators may reach the network is a
          question the declarations answer at evaluation, with no runtime
          consulted and no record to keep of who passed which flag when.

          Flipping it is a change to the definition, so `safix check` reports
          every value minted before the flip until it is regenerated or the flip
          is reverted. A grant changes what a mint may do, and the ciphertext of
          a value minted without one is indistinguishable from the ciphertext of
          a value minted with it.

          What travels over a granted connection is outside what safix shreds or
          observes. That is the one part of a value's journey the runtime cannot
          contain, and it is why this is a declaration a reviewer sees rather
          than a default.
        '';
      };
      prompts = lib.mkOption {
        type = lib.types.attrsOf prompt;
        default = { };
        example = lib.literalExpression ''{ passphrase.description = "the account's login password"; }'';
        description = ''
          Values the operator supplies when this generator runs, each readable
          from the script at `$prompts/<name>`, holding exactly what the
          operator typed with nothing added and nothing removed. Nothing about a
          prompt reaches argv or the environment; the file is inside the staging
          root, and is shredded with it.

          `$prompts` exists only when a generator declares prompts, and is unset
          otherwise, so a script cannot distinguish "none declared" from "the
          directory is missing". That is clan's behaviour and is matched so no
          script comes to rely on the difference.

          A generator may have prompts, a script, and dependencies at once. That
          is the difference between this and `safix set`, which stays the
          hand-typed special case: `set` stores what the operator typed, and a
          prompt is an input to something the script computes from it.
        '';
      };
      dependencies = lib.mkOption {
        type = lib.types.listOf lib.types.str;
        default = [ ];
        example = [ "root-ca-key" ];
        description = ''
          Other secrets whose plaintext this script reads, each readable at
          `$in/<generator>/<name>`, where `<generator>` is the entry the
          generator producing it is declared on. That keying is clan's, so a
          fragment written against `$in/openssh-ca/id_ed25519` means the same
          thing here.

          Only the dependencies named here are placed under `$in`. clan
          materializes every file of the dependency generator, which hands a
          script depending on a keypair's public half the private half as well;
          that is the one place this contract is deliberately narrower than the
          one it copies.

          A bare name is resolved against this user's own resolved set, which
          holds their own entries and every entry another person's `sharedWith`
          grants them. Reading another person's secret is therefore an audience
          decision that owner declares with a grant, never a consequence of the
          dependency: without the grant the name is not in this user's set and is
          refused at evaluation. The generator of a granted entry stays its
          owner's, so this user's run reads it and never mints it.

          `<owner>/<name>` names another person's public output, a file of one of
          their generators declared `secret = false`. It needs no grant, because
          it is in the repository in the clear, and it is readable at
          `$in/<owner>/<generator>/<name>`. Naming another person's secret this
          way is refused, naming the grant that would make it readable.

          A cycle is refused at evaluation, with the cycle printed, because the
          only alternative is a command that walks an unrunnable graph and fails
          part-way through with values already committed. A generator depending
          on an output of its own run is the cycle of length one and is refused
          by name rather than as a cycle.

          Declaring a dependency also enrols this generator in the rotation of
          what it reads. `safix generate --regenerate` of a named generator
          re-runs everything of the same person downstream of it, transitively,
          in the same order; it lists the set and confirms before anything runs,
          and `--yes` answers that in advance. A dependent of another person is
          listed and not run, because their run needs their identity, and
          `safix check` reports it as stale until it is regenerated. The
          alternative is a rotation that replaces an input and leaves every
          value derived from the retired one standing unremarked: a hash of a
          rotated password is indistinguishable from a hash of the current one.
        '';
      };
      files = lib.mkOption {
        type = lib.types.attrsOf generatorFile;
        default = { };
        example = lib.literalExpression "{ ssh-personal-pub.secret = false; }";
        description = ''
          Further outputs of the same user this one generator also writes,
          beside the entry it is declared on. A keypair is the case this exists
          for: one run mints a private half and a public half, and neither is
          meaningful without the other.

          Each name is a registry entry in its own right, so each carries its own
          `mode`, `path` and `sopsKey`; this record says which generator produces
          it and whether it is encrypted. An entry named here may not carry a
          generator of its own and may not be named by a second generator, both
          refused at evaluation, because two producers for one value is a race
          whose winner is whichever ran last.

          The entry a generator is declared on is an output too, and it is always
          encrypted. It has no `secret` slot of its own because its placement — a
          file, a key inside it, an audience — is the whole of how custody is
          expressed here, and a public value has none of the three. A generator
          that mints a public value declares it here.
        '';
      };

      tags = lib.mkOption {
        type = lib.types.listOf lib.types.str;
        default = [ ];
        example = [ "wireguard" ];
        description = ''
          Labels that select this generator for `safix generate --tag <tag>`,
          which runs every generator of the person carrying any tag named.

          A tag is a selection, not part of what the generator mints, so
          adding or removing one is not a change to the definition and
          `safix check` reports nothing for it. Each tag is
          `[a-z0-9][a-z0-9_-]*`; anything else is refused at evaluation.
        '';
      };

      share = lib.mkOption {
        type = lib.types.nullOr lib.types.bool;
        default = null;
        visible = false;
        defaultText = lib.literalMD "derived: true exactly when every entry this generator writes is `shared`";
        description = ''
          Read-only. Derived from the entries this generator writes rather than
          authored: it is true exactly when every one of them is `shared`, and a
          generator whose outputs disagree is refused at evaluation.

          Setting it is refused by name. `shared` lives on the entry, where it
          decides whether two carriers hold one value or two, and where the
          resolver, the policy renderer and the audience directory all read it.
          A second place to state the same fact is a second place for it to be
          wrong.

          It exists because a bridge to clan compares a generator's `share`
          against clan's own, and it has a second effect worth having on its own:
          a generator's outputs then agree on shared custody. Ordinary keyed
          YAML can share a document; other formats use separate files.
        '';
      };
      validation = lib.mkOption {
        type = lib.types.nullOr lib.types.lines;
        default = null;
        example = lib.literalExpression ''"grep -q '^ssh-ed25519 '"'';
        description = ''
          Shell fragment that judges a candidate value before anything is
          written, or null to accept whatever the script produced.

          The candidate arrives on standard input and `$out_name` names which
          output is being judged, so one fragment covers a generator that writes
          several. It runs in the same shell with the same `runtimeInputs` as the
          script, because a validation unable to run the tool that produced the
          value could check almost nothing about it. A non-zero exit refuses the
          whole run: at that point the values are still only in the command's
          memory, so nothing has to be undone.

          It runs inside the same envelope as the script, under the same
          `network` grant. The one difference is not a choice: the staging root
          has already been shredded by the time a candidate is judged, so this
          fragment has no writable path outside the envelope's own temporary
          filesystem. The candidate is a pipe either way.
        '';
      };
      description = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = "What this generator mints, shown by `safix list` and `safix check`.";
      };
    };
  };

  entry = lib.types.submodule (_: {

    options = {
      neededForUsers = lib.mkOption {
        type = lib.types.nullOr lib.types.bool;
        default = null;
        visible = false;
        description = "Replaced by neededFor; setting it fails evaluation naming the replacement.";
      };
      format = lib.mkOption {
        type = lib.types.enum [
          "yaml"
          "json"
          "dotenv"
          "ini"
          "binary"
          "age"
        ];
        default = "yaml";
        description = "Ciphertext format. Raw age is handled by safix, not SOPS. Binary and age always store a whole document.";
      };
      neededFor = lib.mkOption {
        type = lib.types.enum [
          "services"
          "users"
          "activation"
          "initrd"
          "bootloader"
        ];
        default = "services";
        description = "When a system scope installs the value: after users exist, before services start (services); before user creation (users); during activation, for another activation step (activation); in the initrd (initrd); or immediately before the boot loader is installed, for what its installation reads (bootloader). A home-manager scope installs only at services.";
      };
      acceptUnencryptedBoot = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = "Declare that this value may lie on the boot partition, which on most machines is not encrypted: the boot loader's installation copies what it reads there. An entry with neededFor = \"bootloader\" is refused without it, and any other entry with it.";
      };
      delivery = lib.mkOption {
        type = lib.types.enum [
          "link"
          "copy"
        ];
        default = "link";
        description = "Whether the installed path is a link into the current generation or a copy, a regular file for a program that refuses links.";
      };
      restartUnits = lib.mkOption {
        type = lib.types.listOf lib.types.str;
        default = [ ];
        description = "Units to restart when the installed value changes.";
      };
      reloadUnits = lib.mkOption {
        type = lib.types.listOf lib.types.str;
        default = [ ];
        description = "Units to reload when the installed value changes.";
      };
      mode = lib.mkOption {
        type = lib.types.str;
        default = "0400";
        description = "On-disk mode of the decrypted value. Matches the secret provisioner's own default, so an entry that names no mode reproduces what it would have done unaided.";
      };
      path = lib.mkOption {
        type = lib.types.nullOr (lib.types.functionTo lib.types.str);
        default = null;
        description = "Where the decrypted value is written, as a function of the configuration materializing it. null takes the provisioner's own default, which is a function of the name and so cannot collide.";
        example = lib.literalExpression ''cfg: "''${cfg.xdg.configHome}/example-app/credentials.toml"'';
      };
      owner = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = ''
          Owning account of the decrypted file, or null to leave it to the
          provisioner. Only system scope has an ownership axis; the user-scope
          materialization refuses an entry that sets this rather than dropping
          it, because a dropped ownership field reads afterwards as an ownership
          claim that was honoured.
        '';
      };
      group = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = "Owning group of the decrypted file, or null to leave it to the provisioner. Refused by the user-scope materialization on the same ground as `owner`.";
      };
      shared = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = ''
          Whether the carriers of this entry hold one value between them or each
          hold their own.

          false, the default, resolves an entry two users carry to two audiences,
          so to two files and two ciphertexts, and the values in them are
          independent — minting one leaves the other standing.

          true makes the entry one value: one ciphertext, wrapped once per
          recipient, whose audience is every user whose `carries` names this
          entry.

          The value lives in the file that audience already picks, and `shared`
          adds no placement scheme of its own. An audience of one keeps that
          person's own directory; an audience of several lands in the directory
          named for its members, under one recipient rule, exactly as a
          `sharedWith` grant does.

          `carries` is the whole of the audience, because carrying is the
          declaration of custody and the file serves every host. A carrier who
          drops the entry on one host through perHost/perTag stays in the
          audience: they hold the value, they simply do not resolve it there.
          Reaching the entry only through a perHost or perTag `add` or `force` is
          refused, because a host-scoped selection puts nobody in the audience and
          would leave that person resolving a file they are not encrypted to.

          A carrier with no `recipient` is an evaluation error naming them, on the
          same ground `sharedWith` refuses a keyless recipient: there is no key to
          wrap the data key for, so no copy can be encrypted to them.

          Two mechanisms for one name is refused. An entry that is `shared` and
          also named in some owner's `flake.safix.users.<u>.sharedWith` has two
          statements of who its audience is, and they can disagree; drop the grant
          and let the recipient's `carries` say it.

          `private` cannot be shared. An entry under
          `flake.safix.users.<u>.private` has no carriers but its holder, so
          `shared = true` there is refused rather than quietly meaning nothing. A
          private entry whose name collides with a shared catalogue entry stays
          that person's own value in their own file.
        '';
      };
      sopsKey = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = "Key to read inside the encrypted file. null uses the entry's own name for structured formats; an empty string selects the whole document. Binary and age require an empty key and derive it automatically.";
      };
      generator = lib.mkOption {
        type = lib.types.nullOr generator;
        default = null;
        description = ''
          How `safix generate` mints this secret's value, or null when the value
          comes from somewhere this repository cannot compute — a service that
          issues it, a person who chooses it, a key file that already exists. Only
          a value the holder is free to choose can have one: a generator that
          minted a fresh random string for a credential some server already knows
          would produce a value that opens nothing.
        '';
      };
      automaticRetirement = lib.mkOption {
        type = lib.types.nullOr (
          lib.types.submodule {
            options.after = lib.mkOption { type = rotationInterval; };
            options.machineStoresOnly = lib.mkOption {
              type = lib.types.addCheck lib.types.bool (
                v:
                lib.assertMsg v "machineStoresOnly = true promises no personal installation and no manual get or run depends on this credential. Otherwise use safix rotate --retire."
              );
              description = "Promise that no personal installation and no manual get or run depends on this credential. Otherwise use safix rotate --retire.";
            };
            options.readersReopenFile = lib.mkOption {
              type = lib.types.bool;
              default = false;
              description = "Promise that every reader reopens the current file on use. Only for entries without unit actions.";
            };
          }
        );
        default = null;
        description = "Wait this long after confirming all copies and machines before retiring. Readers using get or run cannot be observed.";
      };
      expires = lib.mkOption {
        type = lib.types.nullOr (
          lib.types.addCheck lib.types.str (import ./resolve.nix { inherit lib; }).validDate
        );
        default = null;
        description = "Date an externally issued value expires, YYYY-MM-DD at midnight UTC.";
      };
      rotation = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        example = "quarterly";
        description = ''
          The `flake.safix.rotation` policy deciding how long this value may
          live, or null for a value with no deadline.

          A policy name rather than an interval, so an interval change is one
          edit to the policy rather than one per entry that shares it. Naming a
          policy the declarations do not define is refused at evaluation,
          naming the entry and the policy.

          The deadline is the entry's last recorded write plus the policy's
          interval. An entry with a policy and no timestamp record is due at
          once: a deadline that had not started yet would let a policy applied
          to an old value extend that value's life by a whole interval.
        '';
      };
      fallback = lib.mkOption {
        type = lib.types.listOf lib.types.str;
        default = [ ];
        example = [
          "openbao"
          "1password"
        ];
        description = ''
          The store targets `safix run`, `safix env` and `safix get` read this
          value from, in order, while safix holds none of its own.

          Each word names a target as `safix sync` does, and the address is the
          one a mapping of that target already declares for this entry, written
          by hand or expanded from a mirror, in a mode that reads the store:
          `<target>-to-safix` or `two-way`. A stored value always wins, the next
          store is asked only when the one before it says the item does not
          exist, and any other answer ends the run with that store's refusal.
          What a store answers is delivered and never stored: `safix sync` is
          what stores it.

          No machine and no user profile installs a value this way, because an
          activation has no signed-in session. A generated entry and an
          intermediary declare none, and neither may a store that cannot tell a
          missing item from one it withholds be named.
        '';
      };
      intermediary = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = ''
          Whether this value exists only as an input to other generators and
          is never delivered.

          An intermediary is minted, encrypted to its audience and read by
          `safix generate` for the generators that depend on it, and `safix get`
          reads it like any other entry. No profile installs it, `safix run`
          sets no variable for it, though a `composed` value may still be built
          from it, and a grant reaching a machine or a service is refused at
          evaluation, because a machine in the audience could decrypt it with
          its host key and installing nothing does not take that away.
        '';
      };
      recoverableBy = lib.mkOption {
        type = lib.types.listOf lib.types.str;
        default = [ ];
        example = [ "offsite" ];
        description = ''
          The recovery keys, by name in `flake.safix.recoveryKeys`, that can
          open this value besides the people and subjects who hold it.

          Each named key joins the entry's audience, so the entry moves to a
          file of its own that no unnamed entry shares. Naming one is a
          widening: whoever holds the key can read this value, and
          `safix check` names every entry each key opens. Removing the name
          stops new values reaching the key and takes nothing back, so set a
          new value as well. On a `shared` entry it applies to every carrier.
        '';
      };
      sopsFile = lib.mkOption {
        type = lib.types.nullOr lib.types.path;
        default = null;
        description = ''
          Refused if set, and declared here so that the refusal has a name to
          attach to.

          safix derives every entry's file from its audience, because an
          encrypted file has one data key wrapped once per recipient and so is
          readable in full by everyone it names. A file chosen by hand would carry
          recipients neither the audience computes nor the generated recipient
          policy writes a rule for, so the value would be encrypted to people no
          declaration names and no check can see. Widen the audience with
          `flake.safix.users.<u>.sharedWith` instead.

          Kept in the vocabulary rather than deleted: a field the resolver refuses
          by name tells the author where placement comes from, whereas an
          unknown-option error tells them only that they were wrong.
        '';
      };
    };
  });

  override = lib.types.submodule {
    options = {
      mode = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = "Override the on-disk mode in this scope. null leaves the entry's mode standing.";
      };
      path = lib.mkOption {
        type = lib.types.nullOr (lib.types.functionTo lib.types.str);
        default = null;
        description = "Override the on-disk path in this scope, as a function of the configuration materializing it. null leaves the entry's path standing.";
      };
      rotation = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = "Override the rotation policy in this scope. null leaves the entry's policy standing.";
      };
    };
  };

  scope = lib.types.submodule {
    options = {
      add = lib.mkOption {
        type = lib.types.attrsOf override;
        default = { };
        description = "Secrets carried in this scope.";
      };
      omit = lib.mkOption {
        type = lib.types.attrsOf override;
        default = { };
        description = "Secrets dropped in this scope (only the keys are used).";
      };
      force = lib.mkOption {
        type = lib.types.attrsOf override;
        default = { };
        description = "Secrets re-added after omit; beats omit within the same resolution.";
      };
    };
  };

  # A grant carries no fields. It is the owner's statement that a name they hold
  # is to reach one other person, and the recipient's copy is the owner's record
  # unchanged; the recipient's own perHost/perTag is where a recipient-side
  # adjustment belongs. Kept as a submodule rather than a bare attrset so a
  # mistyped field fails at evaluation instead of being carried silently, and so
  # that a later field lands here without changing the shape of the option.
  grant = lib.types.submodule { options = { }; };

  recoveryRecipient = lib.types.submodule {
    options = {
      key = lib.mkOption {
        type = lib.types.str;
        description = "The age public key, as it appears in the generated recipient policy.";
      };
      note = lib.mkOption {
        type = lib.types.nullOr lib.types.lines;
        default = null;
        description = "Prose emitted above this key in the generated policy's keys block.";
      };
    };
  };

  # A key of nobody's: it holds no entry, runs no generator, opens no session and
  # is reached only through the entries that name it.
  recoveryKey = lib.types.submodule {
    options = {
      recipient = lib.mkOption {
        type = lib.types.str;
        example = "age1exampleoffsite0000000000000000000000000000000000000000000";
        description = ''
          The public half of the key, in any form a person's recovery recipient
          takes: an age recipient, an SSH public key, or a recipient of a
          declared plugin or a card. It may be nobody else's recipient, because
          that subject would then open every entry naming this key.
        '';
      };
      note = lib.mkOption {
        type = lib.types.lines;
        example = "in the safe deposit box, on two USB sticks";
        description = ''
          Where the private half is kept and who can reach it. Required, and
          emitted above the key in the generated policy, because the note is
          what finds the key when it is needed.
        '';
      };
    };
  };

  # A machine, as a subject. It carries no `carries`, no `private` and no
  # `sharedWith`: everything a machine holds arrives through a grant aimed at it,
  # so `flake.safix.users` stays the only place a secret is declared and a
  # machine is something an audience can name rather than a second authoring
  # surface for custody.
  machine = lib.types.submodule {
    options = import ./machine-options.nix { inherit lib; } // {
      recipient = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        example = "age1examplemachine00000000000000000000000000000000000000000000";
        description = ''
          The age public key this machine's system scope already decrypts with:
          `ssh-to-age` of the host's ed25519 key, which is the derivation clan
          uses for its own machine recipients and the key safix's own NixOS
          module reaches by deriving `safix.identity.sshKeyPaths` from the
          ed25519 host keys of a host running sshd. Declaring a machine
          therefore mints no second identity and adds no enrollment step; it
          names a key the host already holds.

          A recipient, never an identity. Nothing here can decrypt anything, and
          no private half is named, escrowed or deployed by this field.

          The hardware-recipient refusal `safix adduser` applies to a person does
          not transfer to a machine, and the reason is the sentence that refusal
          rests on: a card needs a PIN and a touch once per file, while an
          activation decrypts non-interactively, so a person whose only recipient
          is a card cannot activate at all. A host identity decrypts
          non-interactively by nature — that is what it is — so the sentence is
          not true of one and the refusal has nothing to say about it.

          Null is inert rather than an error: a machine that records no recipient
          and that no audience names changes nothing. A grant naming one is
          refused, because there is no key to wrap a data key for, unless
          `pending` says that the host has yet to mint its key.
        '';
      };

      deployTo = lib.mkOption {
        type = lib.types.nullOr (
          lib.types.strMatching "([a-zA-Z0-9_][a-zA-Z0-9_.-]*@)?([a-zA-Z0-9_:][a-zA-Z0-9_.:%-]*|[[][a-fA-F0-9:.%]+[]])"
        );
        default = null;
        description = "SSH host or user@host for safix deploy, using the operator's known hosts.";
      };
      pending = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = ''
          Whether this machine is declared before its identity exists, so that
          a host which mints its own identity at its first boot can be granted
          secrets, evaluated and deployed first.

          Accepted only while `recipient` is null; declaring both is refused.
          Nothing is encrypted to a pending machine and nothing stands in for
          its recipient: a file it shares with others is encrypted to the
          others. Its configuration evaluates and builds with every installed
          path known, and its installer refuses with `safix::machine_pending`,
          before it touches the secret store, printing the recipient to declare
          here. An entry with `neededFor = "users"`, `"initrd"` or
          `"bootloader"` is refused at evaluation on it, because a missing
          password or disk key can lock its owner out, and no boot loader is
          installed without the value it reads.

          `safix check` reports a pending machine and exits non-zero. Declare
          `recipient`, remove `pending`, run `safix fix` and deploy again to
          enrol it.
        '';
      };

      recipientNote = lib.mkOption {
        type = lib.types.nullOr lib.types.lines;
        default = null;
        description = ''
          Prose emitted above this machine's key in the generated policy's keys
          block, where the key earns an anchor at all. What converts to it and
          which host holds the private half belongs here rather than in the
          generated file, which no one may edit by hand.
        '';
      };

      owner = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        example = "alice";
        description = ''
          The `flake.safix.users` or `flake.safix.organizations` entry this
          machine belongs to, or null.

          A record, and in this model nothing more. It confers no powers: an
          owner does not thereby read the machine's entries or manage its users,
          because a record that silently granted either would be escrowed custody
          arrived at by accident rather than declared, which is what
          `flake.safix.users.<u>.escrowedTo` is the declared form of.

          What it does is give a grant somewhere to resolve through. An owner
          named here is what makes `sharedWith."ownerOf.<machine>"` mean
          something, and a change of owner then re-wraps the grant toward the new
          one rather than leaving it pointed at whoever held the host when it was
          written. What that grant resolves to is what the name denotes: a
          person's own custody, or an organization's custody keys.
        '';
      };

      tags = lib.mkOption {
        type = lib.types.listOf lib.types.str;
        default = [ ];
        example = [ "laptop" ];
        description = ''
          The tags this machine carries, against which
          `flake.safix.users.<u>.perTag` adds, omits and forces entries.

          The one tag vocabulary safix holds. A profile still hands its own over
          through `safix.tags` and nothing here overrides that; a profile or
          system naming `safix.machine` takes these instead, which is what makes
          a hundred hosts declarable as tags on machines rather than as a hundred
          `perHost` blocks.
        '';
      };
    };
  };

  # A service, as a subject whose recipients are its machines'. It carries no
  # `carries`, no `private` and no `sharedWith` for the reason a machine carries
  # none: everything a service holds arrives through a grant aimed at it.
  #
  # `user` and `group` are the whole of what a service adds beyond a machine set.
  # They live here rather than on the grant because they are properties of what
  # the service is on its machines rather than of any one secret it reads, and a
  # per-grant override was considered and left out: every axis added to a grant is
  # an axis the refusals and the revocation report have to speak about.
  service = lib.types.submodule {
    options = {
      machines = lib.mkOption {
        type = lib.types.listOf lib.types.str;
        default = [ ];
        example = [ "deck" ];
        description = ''
          The `flake.safix.machines` this service runs on.

          An audience naming this service is encrypted to these machines'
          recipients, so adding a machine is a re-wrap of every file the
          service's audience names and removing one is the revocation it is —
          reported as such, with rotation named as the remedy.

          A machine no declaration covers is refused at evaluation, and so is a
          grant to a service whose set is empty: a file encrypted to nobody
          cannot be written and no key opens it.

          safix records where a service runs because audiences need it, and
          derives it from nothing. Whether the unit is actually configured on
          these machines is the consumer's own configuration discipline: what is
          guaranteed here is that the declared set and the audience agree.
        '';
      };

      owner = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        example = "alice";
        description = ''
          The `flake.safix.users` or `flake.safix.organizations` entry this
          service belongs to, or null.

          A record, on the same terms as a machine's: it confers no powers, and
          an owner does not thereby read what the service reads.
        '';
      };

      user = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        example = "nginx";
        description = ''
          The unix account this service's landed entries belong to, or null to
          leave them to the provisioner.

          This is what a service grant narrows that the declaration alone cannot:
          the host's own access control over the landed file. Only system scope
          has an ownership axis, so a service declaring this and granted an entry
          that would resolve on a machine served by a user-scope profile is
          refused at evaluation rather than having the claim dropped — a dropped
          ownership field reads afterwards as an ownership claim that was
          honoured. A service declaring neither this nor `group` resolves there
          with the scope's ordinary placement.
        '';
      };

      group = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        example = "nginx";
        description = "The unix group this service's landed entries belong to, or null to leave them to the provisioner. Refused at user scope on the same ground as `user`.";
      };

    };
  };

  # A group, as a subject whose recipients are its members'. Membership lives in
  # one place and every audience naming the group follows it, which is the whole
  # difference between a group audience and an enumerated one.
  group = lib.types.submodule {
    options.members = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      example = [
        "alice"
        "deck"
        "oncall"
      ];
      description = ''
        The subjects this group consists of: people, machines, services, or other
        groups.

        An audience naming this group is encrypted to the expanded membership's
        keys, so adding a member is a re-wrap of every file the group's audience
        names and removing one is the revocation it is — reported as such, with
        rotation named as the remedy, because a member who has held a file's data
        key has read what it holds and no re-wrap unreads it.

        An organization is refused here, naming the group and the organization. A
        principal is not a member: what an organization holds is custody of its
        own, so a group containing one would be a people-set with a key in it,
        and an audience wanting that key names the organization.

        A group naming itself, directly or through other groups, is refused at
        evaluation with the participants named: a membership that cannot be
        expanded is not a membership.
      '';
    };
  };

  # A silo set: named groups that no one file's audience may span.
  silo = lib.types.submodule {
    options.groups = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      example = [
        "contractors"
        "staff"
      ];
      description = ''
        The `flake.safix.groups` this set holds mutually exclusive.

        Evaluation refuses any file whose audience would reach subjects of two of
        them, naming the file, the subjects and this declaration. A silo enforced
        where audiences are computed is a file that cannot exist; one enforced at
        read time is a policy hoping nobody misconfigured a file.

        Sets rather than pairs, so a declaration over n groups is one line rather
        than n² of them, and a group named in two sets is itself refused — which
        is what keeps the constraint linear instead of transitively closing over
        every set a group appears in.

        Deliberately not transitive over ownership. A person may own machines in
        two silos, because the operator administering both sides is the normal
        case; what is refused is one file readable from both, never a person's
        existence in both worlds.
      '';
    };
  };

  # An organization, as a principal holding recovery custody of its own and
  # naming the people who scaffold for it. It carries those two and nothing else:
  # people relate to it by consenting to its escrow and to its management from
  # their own record, groups already express every people-set an audience needs,
  # and a `members` list here would be a second groups mechanism.
  organization = lib.types.submodule {
    options.custody = lib.mkOption {
      type = lib.types.attrsOf recoveryRecipient;
      default = { };
      example = lib.literalExpression ''{ acme-escrow = { key = "age1..."; }; }'';
      description = ''
        The escrow identities this organization holds, keyed by the anchor the
        generated recipient policy defines each as.

        Recipients, never identities. Nothing here decrypts anything, and no
        private half is named, escrowed or deployed by this field. What these
        keys open is every file whose audience reaches this organization: the
        files of each person whose `escrowedTo` names it, the files a grant
        aims at it, and the files a grant aims at the owner of a machine or
        service it owns.

        This is the one place those keys are written, and that is the property
        the declaration exists for. Rotating one here re-wraps every consenting
        person's files at the next `safix fix` with no person's declaration
        changing, where the raw-key arrangement it replaces — an operator-held
        identity listed in each person's `recoveryRecipients` — has to be edited
        once per person and leaves nothing to say whose custody the key is.

        Empty is inert and is refused where it acts. An organization with no
        custody that nothing references changes nothing; an escrow declaration,
        a grant or an ownership resolution reaching one is refused at
        evaluation, because the file would be encrypted to nobody.
      '';
    };

    options.managers = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      example = [ "alice" ];
      description = ''
        The `flake.safix.users` who scaffold for this organization: `safix
        enroll` and the record edits onboarding makes for a person whose
        `managedBy` names it, and `safix group` over the groups this
        organization's silo declarations cover.

        Managers scaffold, never mint, and never read by virtue of managing.
        This list places no key in any audience and adds no recipient to any
        file: a person's key is theirs to generate, which is the custody
        principle no phase of this model bends, and what the list decides is
        which acting identity the verbs accept.

        It is one half of a delegation, and the other half is the person's own
        `flake.safix.users.<u>.managedBy`. Nothing declared here subjects
        anyone to management, so a review of one person's record shows
        everything that binds them.

        ${delegationBoundary}

        A person no declaration covers is refused by name. Declaring no
        managers is not an error and is not refused at evaluation: it manages
        nobody, every derived artifact is correct, and the verb that reaches
        such an organization is what says so.
      '';
    };
  };

  profile = lib.types.submodule {
    options = {
      signingKey = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        description = "SSH public key that may sign secret files for this person.";
      };
      signingDirectories = lib.mkOption {
        type = lib.types.nullOr (lib.types.nonEmptyListOf lib.types.str);
        default = null;
        description = "Logical audience directories this person may sign under. Omit for unrestricted access.";
      };
      recipient = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        example = "age1examplerecpent00000000000000000000000000000000000000000000";
        description = ''
          The age public key this person's secrets are encrypted to. A recipient,
          never an identity: nothing here can decrypt anything, and no private key
          is named, escrowed or deployed by this field. Setting it is what gives
          the person an anchor and a creation rule in the generated recipient
          policy; there is no second place to register them, and no catch-all rule
          to fall through to if this is left null.

          An X25519 recipient (`age1…`) or a hybrid post-quantum one (`age1pq1…`,
          from `safix keygen --kind age --hybrid`) is accepted.

          Owner-declared sharing needs it. A secret shared to this person is
          encrypted to this recipient in its audience's own file, so a grant aimed
          at a user who records none is refused by name rather than resolving into
          a provisioner entry no key on the machine can open. Owning a secret
          needs it for the same reason.

          Revocation is not retroactive. Clearing this field, or dropping the
          grant that reached this person, narrows the audience of every affected
          file and stops future encryptions reaching them. It takes nothing back:
          they have already read the values they could open, and a value once read
          stays read. Only minting a new value revokes, and that is an operator
          ceremony, never something a rebuild performs.

          Nor can rotation be automatic on revoke. An evaluation sees only the
          audience that is declared, never the audience that used to be, so
          nothing here can detect that someone was removed. `safix fix` re-wraps
          each governed file's data key to the audience this registry now
          declares, which aligns the ciphertext with the policy and is explicitly
          not revocation.
        '';
      };
      recipientNote = lib.mkOption {
        type = lib.types.nullOr lib.types.lines;
        default = null;
        description = ''
          Prose emitted above this person's key in the generated policy's keys
          block. What the key is — which file or device holds the private half,
          what converts to it, what decrypts with it — belongs here rather than in
          the generated file, which no one may edit by hand.
        '';
      };
      recoveryRecipients = lib.mkOption {
        type = lib.types.attrsOf recoveryRecipient;
        default = { };
        example = lib.literalExpression ''{ master = { key = "age1..."; }; }'';
        description = ''
          Further recipients belonging to this same person's custody, keyed by the
          anchor the generated policy defines them as. Every file whose audience
          includes this person is encrypted to these as well as to `recipient`.
          A hybrid post-quantum recipient (`age1pq1…`) is accepted here as it is
          for `recipient`.

          This is where escrowed custody and independent custody differ, and the
          difference is a property of the person rather than of a hand-written
          rule. Someone who holds an offline master identity lists it here and can
          therefore open their own files after losing the activation key. Listing
          an operator-held identity in a second person's entry is escrowed custody
          instead, and buys recoverability at the price of that operator reading
          everything that person holds.

          Leaving it empty for a second person is what keeps their custody
          independent, and it has a cost that no later edit undoes: with only their
          own recipient, losing that key makes their files unopenable by every
          party including the operator, because adding a recipient to an existing
          file requires decrypting it first. The mitigation that keeps
          independence is a second recipient the person themselves holds.
        '';
      };
      escrowedTo = lib.mkOption {
        type = lib.types.listOf lib.types.str;
        default = [ ];
        example = [ "acme" ];
        description = ''
          The `flake.safix.organizations` this person consents to the escrow of.
          Every file this person's audience covers gains those organizations'
          custody keys at the next re-wrap.

          Read in this person's own view: acme's custody can open everything
          this person holds — every value in every file their audience reaches,
          whether they chose it, carry it or were granted it, and every value
          written into one of those files afterwards. Withdrawing the
          declaration narrows those files and revokes nothing already readable:
          the organization has held the data keys, and only minting new values
          takes that back.

          The keys arrive beside `recoveryRecipients` rather than through it,
          and this declaration names the organization rather than the keys. That
          is what keeps rotation in one place: the organization rotates a
          custody key in its own declaration and every consenting person's files
          re-wrap in one `safix fix`, with no person's declaration changing.

          The consent is here rather than on the organization because nothing an
          organization declares may widen anyone's audience. Who can open this
          person's files is therefore answered by records this person holds.

          An organization no declaration covers is refused by name, and so is one
          whose custody is empty.
        '';
      };
      managedBy = lib.mkOption {
        type = lib.types.nullOr lib.types.str;
        default = null;
        example = "acme";
        description = ''
          The `flake.safix.organizations` whose managers scaffold for this
          person, or null.

          Read in this person's own view, because it is this person's
          declaration: the people that organization names as managers may enroll
          a card into this record, edit the entries onboarding writes into it,
          and add or remove this person from the groups the organization's silo
          declarations cover. They gain no read of anything by doing so — this
          record places no key in any audience, adds no recipient to any file,
          and the key a person holds stays theirs to generate.

          Withdrawing it takes nothing back, and needs to take nothing back:
          unlike `escrowedTo`, which hands out data keys, this hands out no
          access at all, so there is no not-retroactive caveat to carry here.
          What withdrawing does is stop the verbs accepting those managers.

          The consent is here rather than on the organization for the reason
          `escrowedTo` is: nothing an organization declares may subject anyone
          to it, so what binds this person is answered by records this person
          holds. Both halves must name each other for a scaffold to be judged at
          all.

          ${delegationBoundary}

          An organization no declaration covers is refused by name. An
          organization whose custody is empty is not: managing is not reading,
          so an organization that holds no key can still name managers.
        '';
      };
      carries = lib.mkOption {
        type = lib.types.attrsOf override;
        default = { };
        description = "The `flake.safix.catalogue` entries this user carries on every host (name -> override).";
      };
      private = lib.mkOption {
        type = lib.types.attrsOf entry;
        default = { };
        description = "Secrets belonging to this user alone, declared here rather than in the catalogue. Declaring an entry is itself selecting it: there is no second selection step.";
      };
      sharedWith = lib.mkOption {
        type = lib.types.attrsOf (lib.types.attrsOf grant);
        default = { };
        example = lib.literalExpression ''
          {
            bob.wifi-psk = { };
            oncall.deploy-key = { };
            "ownerOf.deck".wifi-psk = { };
          }
        '';
        description = ''
          Outbound sharing, declared by the owner: <subject>.<name> makes this
          user's <name> resolve into that subject's secret set as well, at that
          subject's own path and with this user's declared mode unless a
          recipient adjusts it through their own perHost/perTag.

          A subject is a person, a machine, a service, a group of subjects, an
          organization, or the owner of a machine written `ownerOf.<machine>` —
          one grant surface over all six, because a second one would be a second
          audience computation to keep in step with this one. A group grant
          reaches every expanded member's set and follows the membership; a
          service grant reaches its machines and follows the declared set; an
          organization grant reaches its custody keys and follows that
          declaration; an `ownerOf` grant reaches whoever the machine's `owner`
          names and follows that record. `.` is outside the name alphabet, so
          `ownerOf.<machine>` can never collide with a declared subject's name.

          A grant widens the secret's audience, and the audience picks the file.
          An encrypted file has one data key wrapped once per recipient, so
          everyone a file names reads every value in it; sharing therefore moves
          the secret into a file shared by exactly that audience rather than
          adding a recipient to either person's own file, which would hand them
          everything that person holds.

          Revocation is not retroactive. Removing a grant narrows the audience and
          stops future encryptions reaching that person. It does not take back
          what they read: the value is theirs already, and only minting a new one
          revokes it.

          Rotation cannot be automatic on revoke, and nothing here pretends
          otherwise. Nix evaluation is stateless — it sees only the audience that
          is declared, and can never know that the audience used to include
          someone — so no rebuild can detect a removal, let alone rotate on it.
          Rotation is an explicit operator ceremony: mint a new value with `sops`
          against the narrowed audience's file, or `safix generate --regenerate
          <user> <name>` where the value has a generator. `safix fix` re-wraps
          existing files to the audiences now declared, which aligns ciphertext
          with policy and is not revocation.
        '';
      };
      perHost = lib.mkOption {
        type = lib.types.attrsOf scope;
        default = { };
        description = "Per-hostname add/omit/force adjustments to the union of carries, private and secrets shared to this user.";
      };
      perTag = lib.mkOption {
        type = lib.types.attrsOf scope;
        default = { };
        description = "Per-tag add/omit/force adjustments to the union of carries, private and secrets shared to this user.";
      };
    };
  };
in
{
  inherit
    entry
    generator
    override
    scope
    rotationPolicy
    grant
    profile
    machine
    service
    group
    silo
    organization
    recoveryKey
    ;
}
