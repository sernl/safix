# Shared consumer types and deployment helpers. Recipient policy stays in the registry.
{
  lib,
  scope,
  # Whether this platform installs the bootloader phase. Where it does not, the
  # platform's own refusal of the phase says all there is to do.
  bootLoader ? false,
}:
let
  inherit (lib) mkOption types;
  scopeNoun = if scope == "system" then "system configuration" else "home-manager profile";
  absolutePath = types.addCheck (types.either types.str types.path) (
    p: lib.hasPrefix "/" (toString p)
  );
  privatePath = p: lib.hasPrefix "/" (toString p) && !(lib.hasPrefix builtins.storeDir (toString p));
  missingLibMessage = "safix: safix.flake was set to a value carrying no safix.lib. Import the safix flake module or set safix.lib directly.";
  flakelessMessage = "safix: this ${scopeNoun} explicitly requests a registry binding but safix.lib is null. Set safix.flake or safix.lib.";
  violationMessage =
    cfg:
    "safix: the declarations this ${scopeNoun} is bound to do not resolve:\n"
    + lib.concatMapStrings (v: "  - ${v}\n") cfg.lib.violations;
  noIdentityMessage =
    { cfg, resolved }:
    "safix: this home-manager profile has ${toString (builtins.length (builtins.attrNames resolved))} secrets but no decryption identity. Set safix.identity.keyFile, safix.identity.sshKeyPaths, safix.identity.sshKeyCommand or safix.identity.gnupgHome.";
  noSystemIdentityMessage =
    { cfg, resolved }:
    "safix: this system has ${toString (builtins.length (builtins.attrNames resolved))} secrets but no configured or derivable decryption identity. Set safix.identity.keyFile, safix.identity.sshKeyPaths, safix.identity.sshKeyCommand or safix.identity.gnupgHome, or enable host key derivation.";
  installerPackageMessage = "safix: safix.installer.package is unset and pkgs.safix does not exist. Set the package explicitly; under cross compilation also set validationPackage.";
  # launchd has no reload verb, so on darwin a reload hook is refused by name
  # at either scope rather than accepted and dropped.
  darwinReloadRefusals =
    cfg:
    map
      (
        name:
        "safix: '${name}' names reloadUnits, which launchd has no verb for. Name the job's label in restartUnits instead, or deliver the signal the program expects from a script of your own."
      )
      (
        map (e: e.name) (
          lib.filter (e: e.reloadUnits != [ ]) (builtins.attrValues cfg.secrets ++ templateManifests cfg)
        )
      );
  sopsFileMissingMessage =
    { name, file }:
    "safix: cannot find '${toString file}', the ciphertext file of resolved entry '${name}'";
  sopsFileOutsideStoreMessage =
    { name, file }:
    "safix: '${toString file}', the ciphertext file of resolved entry '${name}', is not in the Nix store. Add it to the Nix store or set safix.installer.validate to false";
  wasSet = option: option.highestPrio < (lib.mkOptionDefault null).priority;

  # Whether the machine this profile is bound to has yet to be enrolled. Read
  # with a default because the projection carries the field only where it is set.
  isPending =
    cfg:
    cfg.machine != null
    && cfg.lib != null
    && (cfg.lib.subjects.machines.${cfg.machine} or { }).pending or false;

  deploymentOptions = {
    mode = mkOption {
      type = types.str;
      default = "0400";
      description = "Installed permission bits, as an octal string.";
    };
    owner = mkOption {
      type = types.nullOr types.str;
      default = null;
      description = "Owner name, or null to use uid. User installs reject ownership overrides.";
    };
    group = mkOption {
      type = types.nullOr types.str;
      default = null;
      description = "Group name, or null to use gid. User installs reject ownership overrides.";
    };
    uid = mkOption {
      type = types.int;
      default = 0;
      description = "Numeric owner when owner is null.";
    };
    gid = mkOption {
      type = types.int;
      default = 0;
      description = "Numeric group when group is null.";
    };
    restartUnits = mkOption {
      type = types.listOf types.str;
      default = [ ];
      description = "Units restarted when the installed value changes. On linux these are systemd units, through systemctl --user at home scope; on darwin they are launchd labels, restarted with launchctl kickstart -k in the system domain, or the user's gui domain at home scope.";
    };
    reloadUnits = mkOption {
      type = types.listOf types.str;
      default = [ ];
      description = "Units reloaded when the installed value changes; user installations use systemctl --user. Refused at evaluation on darwin, where launchd has no reload verb.";
    };
    delivery = mkOption {
      type = types.enum [
        "link"
        "copy"
      ];
      default = "link";
      description = "How the value reaches its path: a symbolic link into the current generation, or a copy, a regular file for a program that refuses links. A copy is replaced by a rename on every installation and removed by the first one that no longer names it; outside the store it must be on a filesystem that keeps it as the store does.";
    };
  };

  # Each phase but services installs into a store of its own, named by
  # suffixing both roots.
  phaseSuffix = {
    services = "";
    users = "-for-users";
    activation = "-for-activation";
    initrd = "-for-initrd";
    bootloader = "-for-bootloader";
  };
  defaultPath =
    {
      cfg,
      name,
      delivery,
      neededFor ? "services",
    }:
    if delivery == "copy" then
      "${cfg.installer.secretsMountPoint}${phaseSuffix.${neededFor}}/copy/${name}"
    else
      "${cfg.installer.symlinkPath}${phaseSuffix.${neededFor}}/${name}";
  # sops-nix's name, and safix's up to 0.6.x: declared so that a
  # configuration still setting it is told the replacement rather than
  # refused as an unknown option.
  retiredNeededForUsers = mkOption {
    type = types.nullOr types.bool;
    default = null;
    visible = false;
    description = "Replaced by neededFor; setting it fails evaluation naming the replacement.";
  };
  retiredNeededForUsersMessage =
    at:
    "safix: ${at} sets neededForUsers, which safix 0.7.0 replaced: write neededFor = \"users\" for an entry installed before user creation, and remove neededForUsers = false, which is the default.";

  secretEntryType =
    { cfg }:
    types.submodule (
      { config, name, ... }: {
        options = deploymentOptions // {
          name = mkOption {
            type = types.str;
            default = name;
            description = "Entry name inside the generation.";
          };
          key = mkOption {
            type = types.str;
            default = config.name;
            description = "Slash-separated document key; an empty string selects the whole document.";
          };
          path = mkOption {
            type = types.str;
            default = defaultPath {
              inherit cfg;
              inherit (config) name delivery neededFor;
            };
            defaultText = lib.literalMD "the entry name below symlinkPath, suffixed by the phase for an entry installed before services; for a copy, below `copy` under secretsMountPoint instead";
            description = "Installed path. Explicit paths are preserved.";
          };
          sopsFile = mkOption {
            type = types.path;
            description = "Encrypted source document. Ciphertext, unlike private identities, may be stored in the Nix store.";
          };
          format = mkOption {
            type = types.enum [
              "yaml"
              "json"
              "dotenv"
              "ini"
              "binary"
              "age"
            ];
            default = "yaml";
            description = "Explicit ciphertext format; age selects a raw age document.";
          };
          neededFor = mkOption {
            type = types.enum [
              "services"
              "users"
              "activation"
              "initrd"
              "bootloader"
            ];
            default = "services";
            description = "When the value is installed. services: after users exist, before services start. users: before user creation, for a password file. activation: during activation, for another activation step that names safixInstallActivationSecrets among its deps. initrd: in a systemd initrd, removed before it hands over to the root filesystem. bootloader: immediately before the boot loader is installed, for a boot.initrd.secrets source or a GRUB password file, and removed once that installation has run; it needs acceptUnencryptedBoot. Every phase but services installs into a root-only store of its own, so its entries are root-owned with owner-only permission bits. Every phase but services is refused at home scope and on nix-darwin, and initrd and bootloader on Finix.";
          };
          acceptUnencryptedBoot = mkOption {
            type = types.bool;
            default = false;
            description = "Declare that this value may lie on the boot partition, which on most machines is not encrypted: the boot loader's installation copies what it reads there, and whoever can read that partition, or the disk while the machine is off, reads the value, as does every local user where the partition is mounted readable to them. An entry with neededFor = \"bootloader\" is refused without it, and any other entry with it.";
          };
          neededForUsers = retiredNeededForUsers;
          conversion = mkOption {
            type = types.nullOr (
              types.submodule {
                options = {
                  type = mkOption {
                    type = types.enum conversionTypes;
                    description = "The certificate or key installed.";
                  };
                  format = mkOption {
                    type = types.enum keyEncodings;
                    description = "The encoding it is written in.";
                  };
                };
              }
            );
            default = null;
            internal = true;
            description = "What the decrypted value is converted to before it is written, set through safix.convertedSecrets.";
          };
        };
      }
    );
  conversionTypes = [
    "x509_certificate"
    "x509_certificate_chain"
    "x509_issuer_chain"
    "pkcs8_private_key"
  ];
  keyEncodings = [
    "pem"
    "der"
  ];
  # An entry that names its value as part of another's. It has no ciphertext
  # `format`, so `format` here is the encoding alone.
  convertedSecretType = types.submodule {
    options = deploymentOptions // {
      from = mkOption {
        type = types.str;
        description = "The resolved secret whose value is converted, by its name in safix.secrets.";
      };
      type = mkOption {
        type = types.enum conversionTypes;
        description = "What is installed: x509_certificate, the first certificate stored; x509_issuer_chain, every certificate after it; x509_certificate_chain, all of them in the order stored; or pkcs8_private_key, the one private key, which must be stored as unencrypted PKCS#8.";
      };
      format = mkOption {
        type = types.enum keyEncodings;
        default = "pem";
        description = "The encoding written: pem, or der for one certificate or key.";
      };
      path = mkOption {
        type = types.nullOr types.str;
        default = null;
        description = "Installed path; null for the entry name below symlinkPath, as for any other secret.";
      };
      neededFor = mkOption {
        type = types.enum (builtins.attrNames phaseSuffix);
        default = "services";
        description = "When it is installed, as for any other secret.";
      };
      acceptUnencryptedBoot = mkOption {
        type = types.bool;
        default = false;
        description = "Declare that the converted value may lie on the boot partition, as for any other secret; the source's own acceptance does not carry over.";
      };
    };
  };
  # The converted entries as entries of the resolved set: each reads the
  # document, key and ciphertext format of the entry `from` names, so what a
  # host decrypts and with which identity is unchanged.
  convertedEntries =
    { cfg, sources }:
    lib.mapAttrs (
      name: one:
      let
        at = "safix: safix.convertedSecrets.\"${name}\"";
        source = sources.${one.from};
      in
      if sources ? ${name} then
        throw "${at} has the name of a resolved secret. Give the converted one a name of its own."
      else if cfg.convertedSecrets ? ${one.from} then
        throw "${at} converts '${one.from}', which is converted itself. Name the secret that one reads."
      else if !(sources ? ${one.from}) then
        throw "${at} converts '${one.from}', which this configuration does not resolve."
      else if one.format == "der" && lib.hasSuffix "_chain" one.type then
        throw "${at} asks for ${one.type} as der. A chain is several certificates, which only pem carries."
      else
        builtins.removeAttrs one [
          "from"
          "type"
          "format"
          "path"
        ]
        // {
          inherit (source) sopsFile;
          key = source.key or (source.name or one.from);
          format = source.format or "yaml";
          conversion = { inherit (one) type format; };
        }
        // lib.optionalAttrs (one.path != null) { inherit (one) path; }
    ) cfg.convertedSecrets;
  templateType =
    { cfg }:
    types.submodule (
      { config, name, ... }: {
        options = deploymentOptions // {
          name = mkOption {
            type = types.str;
            default = name;
            description = "The rendered output's name inside the generation.";
          };
          file = mkOption {
            type = types.nullOr types.path;
            default = null;
            description = "A file holding the public template text, read at evaluation, instead of content. Like content, it enters the Nix store.";
          };
          content = mkOption {
            type = types.lines;
            default = if config.file == null then "" else builtins.readFile config.file;
            defaultText = lib.literalMD "the text of `file`";
            description = "Public template text containing safix.placeholder tokens. Never put plaintext secrets here: this text enters the Nix store. Substitution happens only at runtime.";
          };
          path = mkOption {
            type = types.str;
            default = defaultPath {
              inherit cfg;
              inherit (config) name delivery;
            };
            defaultText = lib.literalMD "the template name below symlinkPath; for a copy, below `copy` under secretsMountPoint instead";
            description = "Installed rendered-template path.";
          };
        };
      }
    );
  entryManifest =
    entry:
    {
      inherit (entry)
        name
        key
        path
        mode
        owner
        group
        uid
        gid
        sopsFile
        format
        restartUnits
        reloadUnits
        neededFor
        delivery
        ;
    }
    // lib.optionalAttrs (entry.conversion != null) { inherit (entry) conversion; };
  templateManifests =
    cfg:
    map (t: {
      inherit (t)
        name
        content
        path
        mode
        owner
        group
        uid
        gid
        restartUnits
        reloadUnits
        delivery
        ;
    }) (builtins.attrValues cfg.templates);
  templateSourceErrors =
    cfg:
    lib.mapAttrsToList (
      name: _:
      "safix: template '${name}' sets both file and content. Keep the text in one of them; file is read into content."
    ) (lib.filterAttrs (_: t: t.file != null && t.content != builtins.readFile t.file) cfg.templates)
    ++ lib.mapAttrsToList (
      name: _:
      "safix: template '${name}' sets neither file nor content, so it would render an empty file."
    ) (lib.filterAttrs (_: t: t.file == null && t.content == "") cfg.templates);
  noOwnership = e: e.owner == null && e.group == null && e.uid == 0 && e.gid == 0;
  rootOnly =
    e:
    (e.owner == null || e.owner == "root")
    && (e.group == null || e.group == "root")
    && e.uid == 0
    && e.gid == 0
    && builtins.match "0?[0-7]00" e.mode != null;

  bootAcceptanceErrors =
    entries:
    map (
      e:
      "safix: '${e.name}' is installed in the bootloader phase, so the boot loader writes its value to the boot partition, which on most machines is not encrypted: whoever can read that partition, or the disk while the machine is off, reads the value. Set acceptUnencryptedBoot = true on the entry to declare that you accept the exposure."
    ) (lib.filter (e: bootLoader && e.neededFor == "bootloader" && !e.acceptUnencryptedBoot) entries)
    ++ map (
      e:
      "safix: '${e.name}' sets acceptUnencryptedBoot, which only an entry with neededFor = \"bootloader\" takes; its phase is ${e.neededFor}. ${lib.optionalString bootLoader "Set neededFor = \"bootloader\", or remove acceptUnencryptedBoot."}${
        lib.optionalString (!bootLoader) "Remove acceptUnencryptedBoot."
      }"
    ) (lib.filter (e: e.acceptUnencryptedBoot && e.neededFor != "bootloader") entries);

  # Validate public deployment metadata without rendering any template.
  deploymentErrors =
    cfg:
    let
      entries = builtins.attrValues cfg.secrets;
      templates = templateManifests cfg;
      early = lib.filter (e: e.neededFor != "services") entries;
      earlyReferences = lib.concatMap (
        t:
        lib.map (
          e:
          "safix: template '${t.name}' references '${e.name}', which is installed in the ${e.neededFor} phase. Templates are rendered with the services phase and may reference only its secrets; stores of different phases cannot be mixed."
        ) (lib.filter (e: lib.hasInfix "<safix:${e.name}>" t.content) early)
      ) templates;
      names = map (e: e.name) entries;
      templateNames = map (t: t.name) templates;
      copiesIntoTheLink = lib.filter (
        e:
        e.delivery == "copy"
        && lib.hasPrefix "${cfg.installer.symlinkPath}${phaseSuffix.${e.neededFor or "services"}}/" e.path
      ) (entries ++ templates);
    in
    lib.optional (
      builtins.length names != builtins.length (lib.unique names)
    ) "safix: resolved secret names must be unique."
    ++ lib.optional (
      builtins.length templateNames != builtins.length (lib.unique templateNames)
    ) "safix: template names must be unique."
    ++ lib.optional (lib.any (
      t: builtins.elem t.name names
    ) templates) "safix: secret and template names must not collide."
    ++ earlyReferences
    ++ templateSourceErrors cfg
    ++ map (e: retiredNeededForUsersMessage "safix.secrets.${e.name}") (
      lib.filter (e: e.neededForUsers != null) entries
    )
    ++ bootAcceptanceErrors entries
    ++ map (
      e:
      "safix: '${e.name}' is delivered as a copy to ${e.path}, inside the current-generation link, which would write it into the generation. Leave path at its default, below copy under the mount point, or name a path outside the store."
    ) copiesIntoTheLink
    ++
      map
        (
          e:
          "safix: '${e.name}' is installed in the ${e.neededFor} phase, and flake.safix.machines.${cfg.machine} is pending, so nothing would be there to read: a missing password or disk key can lock you out of the host, and without a bootloader entry's value no boot loader is installed. Withhold this entry until the host is enrolled; or make the host's key yourself, declare its recipient, remove pending, and place the key with `safix upload ${cfg.machine} --directory` before the first boot."
        )
        (
          lib.filter (
            e:
            builtins.elem e.neededFor [
              "users"
              "initrd"
              "bootloader"
            ]
          ) (lib.optionals (isPending cfg) entries)
        )
    ++ (
      if scope == "system" then
        lib.map (
          e:
          "safix: secret '${e.name}' is installed in the ${e.neededFor} phase, before services, so it must be root-owned with no group or other permission bits."
        ) (lib.filter (e: !rootOnly e) early)
      else
        lib.map (
          e: "safix: home secret '${e.name}' cannot request a phase before services (neededFor) or ownership."
        ) (lib.filter (e: e.neededFor != "services" || !noOwnership e) entries)
        ++ lib.map (t: "safix: home template '${t.name}' cannot request ownership.") (
          lib.filter (t: !noOwnership t) templates
        )
    );

  machineDefaults =
    { cfg, platform }:
    let
      declared =
        if cfg.machine == null || cfg.lib == null then
          { }
        else
          cfg.lib.machineSettings.${cfg.machine} or { };
      id = declared.identity or { };
      installer = declared.installer or { };
      value = source: key: lib.mkIf (source ? ${key}) (lib.mkDefault source.${key});
      defaults = source: keys: lib.genAttrs keys (value source);
      unsupported = field: key: {
        assertion = !(installer ? ${key});
        message = "safix: machine '${toString cfg.machine}' installer setting '${field}' has no counterpart on ${platform}.";
      };
      linux = platform != "nix-darwin";
      nixos = platform == "NixOS";
      hibernation = nixos || platform == "System Manager";
    in
    {
      safix = {
        identity = defaults id [
          "keyFile"
          "sshKeyPaths"
          "sshKeyCommand"
          "gnupgHome"
        ];
        installer = defaults installer (
          [
            "keepGenerations"
            "log"
          ]
          ++ lib.optional linux "useTmpfs"
          ++ lib.optional hibernation "acceptHibernation"
        );
        templates = lib.mapAttrs (_: lib.mkDefault) (declared.templates or { });
        convertedSecrets = lib.mapAttrs (_: lib.mkDefault) (declared.convertedSecrets or { });
      }
      // lib.optionalAttrs nixos {
        initrd.acceptUnencryptedIdentity = value installer "acceptUnencryptedIdentity";
      };
      assertions =
        lib.optional (!linux) (unsupported "use_tmpfs" "useTmpfs")
        ++ lib.optional (!hibernation) (unsupported "accept_hibernation" "acceptHibernation")
        ++ lib.optional (!nixos) (unsupported "accept_unencrypted_identity" "acceptUnencryptedIdentity");
    };

  sharedOptions =
    {
      cfg,
      userDefault,
      userDefaultText,
      hostnameDefault,
      hostnameDefaultText,
      secretsType,
    }:
    {
      enable = mkOption {
        type = types.bool;
        default = cfg.secrets != { } || cfg.templates != { };
        defaultText = lib.literalExpression "config.safix.secrets != { } || config.safix.templates != { }";
        description = "Whether to install the resolved secrets and public templates.";
      };
      flake = mkOption {
        type = types.nullOr types.raw;
        default = null;
        description = "Consumer flake publishing safix.lib. Leave null for imported-only deployments or supply lib directly.";
      };
      lib = mkOption {
        type = types.nullOr types.raw;
        default = if cfg.flake == null then null else cfg.flake.safix.lib or (throw missingLibMessage);
        defaultText = lib.literalExpression "config.safix.flake.safix.lib";
        description = "Registry resolver projection.";
      };
      user = mkOption {
        type = types.nullOr types.str;
        default = if cfg.machine == null then userDefault else null;
        defaultText = userDefaultText;
        description = "Registry user selected by this profile, mutually exclusive with machine.";
      };
      machine = mkOption {
        type = types.nullOr types.str;
        default = null;
        description = "Registry machine selected instead of a user. A machine needs no hostname.";
      };
      hostname = mkOption {
        type = types.nullOr types.str;
        default = hostnameDefault;
        defaultText = hostnameDefaultText;
        description = "Hostname used for a registry user's host-scoped resolution.";
      };
      tags = mkOption {
        type = types.listOf types.str;
        default =
          if cfg.machine == null || cfg.lib == null then
            [ ]
          else
            cfg.lib.subjects.machines.${cfg.machine}.tags;
        defaultText = lib.literalMD "the selected machine's declared tags, or an empty list";
        description = "Tags used by registry per-tag selection.";
      };
      importedSecrets = mkOption {
        type = types.attrsOf (secretEntryType {
          inherit cfg;
        });
        default = { };
        description = "Explicit encrypted sources, including migration-produced declarations. Merged with the registry resolution; colliding entries are refused. This does not declare recipient policy.";
      };
      convertedSecrets = mkOption {
        type = types.attrsOf convertedSecretType;
        default = { };
        example = lib.literalExpression ''
          {
            "tls.der" = {
              from = "tls";
              type = "x509_certificate";
              format = "der";
            };
          }
        '';
        description = "Certificates and keys installed as part of another resolved secret, in the encoding a program reads. Each is converted in memory at installation, from a value that stays as it is stored, and joins safix.secrets under its own name.";
      };
      secrets = mkOption {
        type = secretsType;
        readOnly = true;
        description = "Resolved registry entries merged once with importedSecrets and convertedSecrets, with deployment defaults applied.";
      };
      templates = mkOption {
        type = types.attrsOf (templateType {
          inherit cfg;
        });
        default = { };
        description = "Public templates rendered with secrets only in private runtime state.";
      };
      placeholder = mkOption {
        type = types.attrsOf types.str;
        readOnly = true;
        default = lib.listToAttrs (
          map (e: {
            name = e.name;
            value = "<safix:${e.name}>";
          }) (builtins.attrValues cfg.secrets)
        );
        defaultText = lib.literalMD "a runtime placeholder for every resolved secret name";
        description = "Literal runtime placeholder tokens. Nix never substitutes secret plaintext.";
      };
      identity = {
        keyFile = mkOption {
          type = types.nullOr absolutePath;
          default = null;
          description = "Absolute private age identity path, outside the Nix store.";
        };
        sshKeyPaths = mkOption {
          type = types.listOf types.str;
          default = [ ];
          description = "Absolute private SSH identity paths, outside the Nix store. Unreadable individual SSH keys are skipped.";
        };
        gnupgHome = mkOption {
          type = types.nullOr absolutePath;
          default = null;
          description = "Private GnuPG home directory, outside the Nix store. If set, it must be a readable directory at activation.";
        };
        sshKeyCommand = mkOption {
          type = types.nullOr (types.nonEmptyListOf types.str);
          default = null;
          example = lib.literalExpression ''[ "''${pkgs.tpm2-ssh-key}/bin/print-host-key" ]'';
          description = "A program, named by absolute path, and its arguments, run without a shell at every installation; whatever it prints on standard output is an ed25519 SSH private key, converted to its age form in memory and never written to a file or placed in an argument vector. For a host whose key is held by a TPM or an agent rather than in a file. A failure of the command refuses the installation. The arguments are in the Nix store, so they must name no secret.";
        };
        generateKey = mkOption {
          type = types.bool;
          default = false;
          description = "Generate the configured age keyFile at activation where it is absent, of the kind `safix.identity.generateKeyKind` names, asked of age-keygen by name whichever version it is; an age-keygen that mints another kind fails the step, naming itself and the kind, and installs nothing. Its public recipient is printed and written beside it as keyFile.pub, and must be declared before anything can be encrypted to it. Existing private identities are not overwritten. At system scope it runs whether or not any secret is installed, so a host can be brought up with no secrets and enrolled afterwards.";
        };

        generateKeyKind = mkOption {
          type = types.enum [
            "hybrid"
            "classic"
          ];
          default = "hybrid";
          description = ''
            The kind of identity `safix.identity.generateKey` mints, at user and
            at system scope: `hybrid`, X25519 combined with ML-KEM-768, whose
            recipient begins `age1pq1`, or `classic`, X25519 alone, whose
            recipient begins `age1`.

            A machine that generates its key is declared with that recipient, so
            its kind is this one; a machine declared by its SSH host key has a
            classic recipient whatever this says.

            A raw age file (`format = "age"`) cannot be encrypted to both kinds
            at once, and safix refuses to write one whose audience mixes them.
            Whoever shares such a file with a machine declared by its SSH host
            key, or holds a hardware recovery key, needs `classic`.
          '';
        };
      };
    };

  resolvedFor =
    { cfg, target }:
    let
      unbound = cfg.lib == null || (cfg.user == null && cfg.machine == null);
      unaddressed = cfg.machine == null && cfg.hostname == null;
      registry =
        if cfg.lib != null && cfg.lib.violations != [ ] then
          throw (violationMessage cfg)
        else if unbound || unaddressed || (cfg.user != null && cfg.machine != null) then
          { }
        else
          cfg.lib.materialize {
            inherit (cfg)
              user
              machine
              hostname
              tags
              ;
            inherit scope;
          } target;
      collisions = builtins.attrNames (builtins.intersectAttrs registry cfg.importedSecrets);
      sources = registry // cfg.importedSecrets;
    in
    if collisions != [ ] then
      throw "safix: importedSecrets collide with registry entries: ${lib.concatStringsSep ", " collisions}"
    else
      sources // convertedEntries { inherit cfg sources; };

  signed = cfg: cfg.lib != null && cfg.lib ? signing;
  signingErrors =
    cfg:
    lib.optional (signed cfg && !cfg.installer.validate)
      "safix: signatures are required. Remove safix.installer.validate = false so the build can verify each file.";
  verifier =
    { cfg, pkgs }:
    import ./verify.nix {
      inherit lib pkgs;
      registry = cfg.lib;
      validator = cfg.installer.validationPackage;
    };
  publicDependency =
    args:
    let
      errors = signingErrors args.cfg;
    in
    if errors != [ ] then
      throw (lib.concatStringsSep "\n" errors)
    else
      "test -f ${(verifier args).publicCheck}";

  assertionsFor =
    { cfg, configured }:
    [
      {
        assertion = cfg.lib != null || !configured;
        message = flakelessMessage;
      }
      {
        assertion = cfg.flake == null || cfg.flake ? safix.lib;
        message = missingLibMessage;
      }
      {
        assertion = cfg.lib == null || cfg.user != null || cfg.machine != null;
        message = "safix: the registry binding needs safix.user or safix.machine.";
      }
      {
        assertion = cfg.user == null || cfg.machine == null;
        message = "safix: select only one of safix.user and safix.machine.";
      }
      {
        assertion = cfg.lib == null || cfg.machine != null || cfg.hostname != null;
        message = "safix: a registry user binding requires safix.hostname.";
      }
      {
        assertion = lib.all privatePath (
          cfg.identity.sshKeyPaths
          ++ lib.optional (cfg.identity.keyFile != null) cfg.identity.keyFile
          ++ lib.optional (cfg.identity.gnupgHome != null) cfg.identity.gnupgHome
        );
        message = "safix: private identity paths must be absolute and must never be in the Nix store.";
      }
      {
        assertion =
          cfg.identity.sshKeyCommand == null || lib.hasPrefix "/" (lib.head cfg.identity.sshKeyCommand);
        message = "safix: safix.identity.sshKeyCommand must name its program by an absolute path, such as a store path; a bare name would be looked up on whatever PATH the installer runs under.";
      }
      {
        assertion = !cfg.identity.generateKey || cfg.identity.keyFile != null;
        message = "safix: safix.identity.generateKey is set, but safix.identity.keyFile names no file to generate.";
      }
    ]
    ++ map (message: {
      assertion = false;
      inherit message;
    }) (signingErrors cfg);

  # The identity is the kind `safix.identity.generateKeyKind` names, asked of
  # age-keygen by name wherever its help names `-pq` (age 1.3.0 and later),
  # because the unflagged default differs between versions: age 1.3 mints a
  # classic one and age 1.4 a hybrid one. It is minted into a private directory
  # beside the key file, its recipient read back, and linked into place only
  # when that recipient is of the kind asked for, so an age-keygen that cannot
  # honour the request fails the step and installs nothing. The link fails
  # rather than replaces when a key file has appeared meanwhile. The
  # recipient of whatever the key file holds is then written beside it as
  # `<keyFile>.pub`, by a rename, so the operator can read it without the key.
  keyGeneration =
    { cfg, pkgs }:
    let
      hybrid = cfg.identity.generateKeyKind == "hybrid";
    in
    lib.optionalString (cfg.identity.generateKey && cfg.identity.keyFile != null) ''
      export SAFIX_AGE_KEYGEN="''${SAFIX_AGE_KEYGEN:-${pkgs.age}/bin/age-keygen}"
      key_file=${lib.escapeShellArg (toString cfg.identity.keyFile)}
      if [ -L "$key_file" ]; then
        echo 'safix: refusing to generate an identity through a symlink' >&2
        exit 1
      fi
      if [ ! -e "$key_file" ]; then
        (
          umask 077
          key_directory=${lib.escapeShellArg (builtins.dirOf (toString cfg.identity.keyFile))}
          ${pkgs.coreutils}/bin/mkdir -p "$key_directory"
          minting="$(${pkgs.coreutils}/bin/mktemp -d "$key_directory/.safix-keygen.XXXXXX")"
          trap '${pkgs.coreutils}/bin/rm -rf "$minting"' EXIT
          help="$("$SAFIX_AGE_KEYGEN" --help 2>&1 || true)"
          kind=()
          case "$help" in
            *-pq*) kind=(${if hybrid then "-pq=true" else "-pq=false"}) ;;
          esac
          "$SAFIX_AGE_KEYGEN" "''${kind[@]}" -o "$minting/key" 2>/dev/null
          recipient="$("$SAFIX_AGE_KEYGEN" -y "$minting/key")"
          case "$recipient" in
            age1pq1*) minted=hybrid ;;
            age1*) minted=classic ;;
            *)
              echo "safix: $SAFIX_AGE_KEYGEN minted an identity whose recipient is not a native age one; nothing was installed at $key_file" >&2
              exit 1
              ;;
          esac
          if [ "$minted" != ${cfg.identity.generateKeyKind} ]; then
            echo "safix: $SAFIX_AGE_KEYGEN minted a ${
              if hybrid then "classic X25519" else "hybrid post-quantum"
            } identity where a ${
              if hybrid then "hybrid post-quantum" else "classic X25519"
            } one was asked for; nothing was installed at $key_file" >&2
            exit 1
          fi
          ${pkgs.coreutils}/bin/ln "$minting/key" "$key_file"
          echo "safix: minted an identity at $key_file; declare its recipient $recipient to enrol it" >&2
        )
      fi
      (
        recipients="$("$SAFIX_AGE_KEYGEN" -y "$key_file")"
        published="$key_file.pub"
        if [ ! -f "$published" ] || [ -L "$published" ] || [ "$(${pkgs.coreutils}/bin/cat "$published")" != "$recipients" ]; then
          umask 022
          staged="$(${pkgs.coreutils}/bin/mktemp "$published.XXXXXX")"
          printf '%s\n' "$recipients" > "$staged"
          ${pkgs.coreutils}/bin/chmod 0444 "$staged"
          ${pkgs.coreutils}/bin/mv -f "$staged" "$published"
        fi
      )
    '';

  # What the refusal says is fixed by both scopes' own requirements: every
  # path it looked at and how that path failed, then — at system scope, where
  # the identity usually arrives from a store of someone else's — the two
  # options that order safix behind that store, and last the limit of the
  # check itself. A message stopping at "no readable identity" leaves a reader
  # to conclude that a readable one would have opened the files.
  preflightOrderingRemedy = ''

    On a host where another secret store places the identity, the usual cause is
    ordering: that store's activation step or unit has not run yet. Name what
    safix must wait for:

      safix.installer.afterActivation = [ "<that store's activation step>" ];
      safix.installer.afterUnits = [ "<that store's unit>" ];
  '';
  preflightLimit = ''

    Presence and readability were checked; decryption was not. A key that exists
    and is readable but is not a recipient of these files still fails afterwards,
    inside safix's own installer, when it decrypts.
  '';

  # Presence/readability only: this deliberately does not decrypt during preflight.
  # Absent for a pending machine, whose installer refuses in one voice whether or
  # not its identity is there yet.
  identityPreflight =
    {
      cfg,
      sshKeyPaths,
      generateKey ? false,
      identity ? cfg.identity,
      remedy ? lib.optionalString (scope == "system") preflightOrderingRemedy,
    }:
    let
      key = identity.keyFile;
      gpg = identity.gnupgHome or null;
      command = identity.sshKeyCommand or null;
      q = lib.escapeShellArg;
    in
    lib.optionalString (!isPending cfg) ''
      safixIdentityFailed=0
      ${lib.optionalString (key != null && !generateKey) ''
        if [ ! -f ${q (toString key)} ] || [ ! -r ${q (toString key)} ]; then
          printf '%s\n' ${q "safix: safix.identity.keyFile is not a readable file: ${toString key}"} >&2
          safixIdentityFailed=1
        fi
      ''}
      ${lib.optionalString (gpg != null) ''
        if [ ! -d ${q (toString gpg)} ] || [ ! -r ${q (toString gpg)} ]; then
          printf '%s\n' ${q "safix: safix.identity.gnupgHome is not a readable directory: ${toString gpg}"} >&2
          safixIdentityFailed=1
        fi
      ''}
      ${lib.optionalString (command != null) ''
        if [ ! -x ${q (lib.head command)} ]; then
          printf '%s\n' ${q "safix: safix.identity.sshKeyCommand names a program that is not executable: ${lib.head command}"} >&2
          safixIdentityFailed=1
        fi
      ''}
      ${lib.optionalString (key == null && gpg == null && command == null) ''
        safixIdentityUsable=0
        ${lib.concatMapStrings (p: ''
          if [ -f ${q p} ] && [ -r ${q p} ]; then safixIdentityUsable=1; fi
        '') sshKeyPaths}
        if [ "$safixIdentityUsable" = 0 ]; then
          echo 'safix: no readable SSH identity; check provisioning and installer ordering' >&2
          safixIdentityFailed=1
        fi
        unset safixIdentityUsable
      ''}
      if [ "$safixIdentityFailed" != 0 ]; then
        echo 'safix: secret installation refused.' >&2
        ${lib.optionalString (remedy != "") "printf '%s\\n' ${q remedy} >&2"}
        printf '%s\n' ${q preflightLimit} >&2
        exit 1
      fi
      unset safixIdentityFailed
    '';

  # The claim secretspec discovers the provider endpoint through, written by
  # the binary itself so the variable list it names is the one the endpoint
  # reads. `exec -a` sets the path the claim names: the stable profile path a
  # switch keeps, not the store path it replaces.
  secretspecClaim =
    {
      pkgs,
      package,
      executable,
    }:
    pkgs.runCommand "safix-secretspec-claim.json" { } ''
      export HOME="$TMPDIR" XDG_CONFIG_HOME="$TMPDIR/config"
      (exec -a ${lib.escapeShellArg executable} ${package}/bin/safix provider register)
      claim=$(find "$TMPDIR" -name safix.secretspec.json -print -quit)
      cp "$claim" "$out"
    '';

  installerOptions = { cfg, pkgs }: {
    package = mkOption {
      type = types.package;
      default = pkgs.safix or (throw installerPackageMessage);
      defaultText = lib.literalExpression "pkgs.safix";
      description = "Safix package used at activation.";
    };
    validationPackage = mkOption {
      type = types.package;
      default =
        if pkgs.stdenv.buildPlatform == pkgs.stdenv.hostPlatform then
          cfg.installer.package
        else
          pkgs.pkgsBuildBuild.safix or (throw installerPackageMessage);
      defaultText = lib.literalMD "the installer package, or the build-platform safix package for cross builds";
      description = "Build-platform package used to validate manifests.";
    };
    validate = mkOption {
      type = types.bool;
      default = true;
      description = "Validate ciphertext documents and include their input hash. If false, validate only manifest metadata.";
    };
    keepGenerations = mkOption {
      type = types.int;
      default = 1;
      description = "Number of generations retained; zero retains all.";
    };
    timeout = mkOption {
      type = types.nullOr types.ints.positive;
      default = 300;
      description = "Seconds an installation may run before it is stopped, with SIGTERM and then SIGKILL ten seconds later; null runs it without a bound. Decryption itself takes about a second, so the default leaves room for a slow age plugin or key agent, while a prompt nobody can answer, at boot or under a unit, holds boot or a switch for at most five minutes. A stopped installation fails: the store keeps its previous generation, or the new one whole if it was published before the stop.";
    };
    log = mkOption {
      type = types.listOf (
        types.enum [
          "keyImport"
          "secretChanges"
        ]
      );
      default = [ ];
      description = "Optional installer logging classes; neither logs secret values.";
    };
    secretsMountPoint = mkOption {
      type = types.str;
      default = if scope == "system" then "/run/safix.d" else "%r/safix.d";
      description = "Generation root. At home scope the installer expands %r to the session runtime directory.";
    };
    symlinkPath = mkOption {
      type = types.str;
      default = if scope == "system" then "/run/safix" else "%r/safix";
      description = "Current-generation symlink and default parent of installed paths.";
    };
    environment = mkOption {
      type = types.attrsOf types.str;
      default = { };
      description = "Installer environment. Safix supplies HOME, tool paths and a PATH including age plugins.";
    };
    agePlugins = mkOption {
      type = types.listOf types.package;
      default = [ ];
      description = "Age plugin packages available to the installer and crypto subprocesses.";
    };
  };

  toolEnvironment =
    { cfg, pkgs }:
    let
      # Stable nixpkgs still takes the platform-specific pinentry argument.
      pinentryArg =
        if lib.functionArgs pkgs.gnupg.override ? pinentry then
          "pinentry"
        else if pkgs.stdenv.hostPlatform.isDarwin then
          "pinentry_mac"
        else
          "pinentry-gnome3";
      gnupg = pkgs.gnupg.override {
        guiSupport = true;
        ${pinentryArg} = pkgs.pinentry-curses;
      };
    in
    {
      HOME = if scope == "system" then "/var/empty" else (cfg.installer.environment.HOME or "/var/empty");
      PATH = lib.makeBinPath (
        cfg.installer.agePlugins
        ++ [
          pkgs.age
          gnupg
          pkgs.sops
          pkgs.ssh-to-age
          pkgs.coreutils
        ]
        ++ lib.optional pkgs.stdenv.hostPlatform.isLinux pkgs.systemd
      );
      SAFIX_SOPS = "${pkgs.sops}/bin/sops";
      SAFIX_SSH_TO_AGE = "${pkgs.ssh-to-age}/bin/ssh-to-age";
      SAFIX_AGE = "${pkgs.age}/bin/age";
      SAFIX_AGE_KEYGEN = "${pkgs.age}/bin/age-keygen";
      SAFIX_GPG = "${gnupg}/bin/gpg";
      SAFIX_GPGCONF = "${gnupg}/bin/gpgconf";
    }
    // cfg.installer.environment;
  exportEnvironment =
    environment:
    lib.concatStringsSep "\n" (
      lib.mapAttrsToList (
        n: v:
        if builtins.match "[A-Za-z_][A-Za-z0-9_]*" n == null then
          throw "safix: invalid installer environment variable name '${n}'"
        else if lib.hasPrefix "SAFIX_" n || n == "SOPS_GPG_EXEC" then
          "if [ -z \"\${${n}:-}\" ]; then export ${n}=${lib.escapeShellArg v}; fi"
        else
          "export ${n}=${lib.escapeShellArg v}"
      ) environment
    );

  # The final step of an install script: `safix install` under the bound of
  # safix.installer.timeout, so every path that runs it — unit, activation
  # script, launchd job — stops a hung installation the same way.
  boundedInstall =
    { cfg, pkgs }:
    command:
    if cfg.installer.timeout == null then
      "exec ${command}"
    else
      let
        seconds = toString cfg.installer.timeout;
      in
      ''
        status=0
        ${pkgs.coreutils}/bin/timeout --kill-after=10 ${seconds} ${command} || status=$?
        if [ "$status" = 124 ] || [ "$status" = 137 ]; then
          echo 'safix: the installation was stopped after safix.installer.timeout (${seconds} s); the store holds its previous generation, or the new one whole if it was published before the stop' >&2
        fi
        exit "$status"
      '';

  makeManifest =
    {
      cfg,
      pkgs,
      name,
      entries,
      templates,
      sshKeyPaths,
      phase ? "services",
      # The identity the manifest names. The initrd store decrypts with an
      # identity of its own, inside the initrd.
      identity ? cfg.identity,
      # The store type the manifest declares. The NixOS installer reads its
      # own option; the nix-darwin module, whose store is always a tmpfs and
      # which declares no such option, states it.
      useTmpfs ? (scope == "system" && cfg.installer.useTmpfs),
    }:
    let
      errors = signingErrors cfg ++ deploymentErrors cfg;
      pending = isPending cfg;
      # Nothing opens a pending machine's documents, which may not have been
      # written yet, so its manifest names them as text and is held to its schema.
      validate = cfg.installer.validate && !pending;
      files = lib.unique (map (e: e.sopsFile) entries);
      fileErrors = lib.concatMap (
        e:
        lib.optional (!builtins.pathExists e.sopsFile) (sopsFileMissingMessage {
          inherit (e) name;
          file = e.sopsFile;
        })
        ++
          lib.optional
            (!(builtins.isPath e.sopsFile || lib.hasPrefix "${builtins.storeDir}/" (toString e.sopsFile)))
            (sopsFileOutsideStoreMessage {
              inherit (e) name;
              file = e.sopsFile;
            })
      ) entries;
      failures = errors ++ lib.optionals validate fileErrors;
      suffix = phaseSuffix.${phase};
    in
    if failures != [ ] then
      throw "safix deployment refused:\n${lib.concatStringsSep "\n" failures}"
    else
      pkgs.writeTextFile {
        inherit name;
        text = builtins.toJSON (
          {
            version = 1;
            secrets = map (
              e: entryManifest e // lib.optionalAttrs pending { sopsFile = toString e.sopsFile; }
            ) entries;
            inherit templates;
            secretsMountPoint = "${cfg.installer.secretsMountPoint}${suffix}";
            symlinkPath = "${cfg.installer.symlinkPath}${suffix}";
            keepGenerations = cfg.installer.keepGenerations;
            ageKeyFile = if identity.keyFile == null then null else toString identity.keyFile;
            ageSshKeyPaths = sshKeyPaths;
            ageSshKeyCommand = identity.sshKeyCommand or null;
            inherit useTmpfs;
            userMode = scope != "system";
            logging = {
              keyImport = builtins.elem "keyImport" cfg.installer.log;
              secretChanges = builtins.elem "secretChanges" cfg.installer.log;
            };
            manifestInputHash =
              if validate then
                builtins.hashString "sha256" (lib.concatMapStrings (file: builtins.hashFile "sha256" file) files)
              else
                null;
          }
          // lib.optionalAttrs ((identity.gnupgHome or null) != null) {
            gnupgHome = toString identity.gnupgHome;
          }
          // lib.optionalAttrs pending { pendingMachine = cfg.machine; }
        );
        checkPhase =
          if signed cfg then
            (verifier { inherit cfg pkgs; }).manifestCheck (if pending then [ ] else files)
          else
            ''
              ${cfg.installer.validationPackage}/bin/safix install --check-mode=${
                if validate then "document" else "manifest"
              } --ignore-passwd "$out"
            '';
      };
in
{
  inherit
    missingLibMessage
    flakelessMessage
    violationMessage
    noIdentityMessage
    noSystemIdentityMessage
    installerPackageMessage
    sopsFileMissingMessage
    sopsFileOutsideStoreMessage
    wasSet
    secretEntryType
    deploymentOptions
    convertedSecretType
    convertedEntries
    sharedOptions
    machineDefaults
    resolvedFor
    assertionsFor
    entryManifest
    templateManifests
    deploymentErrors
    identityPreflight
    installerOptions
    secretspecClaim
    toolEnvironment
    exportEnvironment
    boundedInstall
    makeManifest
    signed
    publicDependency
    privatePath
    darwinReloadRefusals
    phaseSuffix
    keyGeneration
    templateSourceErrors
    retiredNeededForUsers
    retiredNeededForUsersMessage
    ;
}
