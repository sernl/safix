# System installer: normal and early-user manifests never share a generation.
{
  config,
  options,
  lib,
  pkgs,
  ...
}@args:
let
  systemManager = args.safixSystemManager or false;
  common = import ./common.nix {
    inherit lib;
    scope = "system";
    bootLoader = true;
  };
  cfg = config.safix;
  updates = import ./updates.nix { inherit lib pkgs cfg; };
  entries = builtins.attrValues cfg.secrets;
  inPhase = phase: lib.filter (e: e.neededFor == phase) entries;
  earlyEntries = inPhase "users";
  normalEntries = inPhase "services";
  activationEntries = inPhase "activation";
  initrdEntries = inPhase "initrd";
  hasEarly = earlyEntries != [ ];
  hasActivation = activationEntries != [ ];
  hasInitrd = initrdEntries != [ ];
  bootloaderEntries = inPhase "bootloader";
  hasBootloader = cfg.enable && bootloaderEntries != [ ];
  generateKey = cfg.identity.generateKey;
  identitySshKeyPaths =
    if cfg.identity.sshKeyPaths != [ ] then cfg.identity.sshKeyPaths else cfg.identity.derivedHostKeys;
  manifest = common.makeManifest {
    inherit cfg pkgs;
    name = "safix-manifest.json";
    entries = normalEntries;
    templates = common.templateManifests cfg;
    sshKeyPaths = identitySshKeyPaths;
  };
  phaseManifest =
    phase: phaseEntries:
    common.makeManifest {
      inherit cfg pkgs phase;
      name = "safix-${phase}-manifest.json";
      entries = phaseEntries;
      templates = [ ];
      sshKeyPaths = identitySshKeyPaths;
    };
  usersManifest = phaseManifest "users" earlyEntries;
  activationManifest = phaseManifest "activation" activationEntries;
  bootloaderManifest = phaseManifest "bootloader" bootloaderEntries;
  environment = common.toolEnvironment { inherit cfg pkgs; };
  makeScript =
    phase:
    let
      phaseEntries = inPhase phase;
      selected =
        {
          services = manifest;
          users = usersManifest;
          activation = activationManifest;
          bootloader = bootloaderManifest;
        }
        .${phase};
    in
    pkgs.writeShellScript "safix-install-${lib.optionalString (phase != "services") "${phase}-"}secrets" ''
      set -euo pipefail
      ${common.exportEnvironment environment}
      ${lib.optionalString (phaseEntries != [ ]) (
        common.identityPreflight (
          {
            inherit cfg;
            sshKeyPaths = identitySshKeyPaths;
          }
          // lib.optionalAttrs (phase == "bootloader") { remedy = bootloaderOrderingRemedy; }
        )
      )}
      ${common.boundedInstall { inherit cfg pkgs; }
        "${cfg.installer.package}/bin/safix install ${
          lib.optionalString (phase != "services") "--ignore-passwd "
        }${lib.optionalString (!systemManager && phase != "bootloader") "--managed "}${selected}"
      }
    '';
  installerScript = makeScript "services";
  usersInstallerScript = makeScript "users";
  activationInstallerScript = makeScript "activation";
  bootloaderInstallerScript = makeScript "bootloader";
  bootloaderOrderingRemedy = ''

    The boot loader is installed before the new configuration is activated, so an
    identity that activation places is not there on the first switch. Place it
    first, or run nixos-rebuild test once before nixos-rebuild switch.
  '';

  # A script of its own, so that a refusal inside it ends it and not the
  # activation that calls it.
  identityGenerator = pkgs.writeShellScript "safix-generate-identity" ''
    set -euo pipefail
    ${common.exportEnvironment environment}
    ${common.keyGeneration { inherit cfg pkgs; }}
  '';

  # ── the initrd ──
  # The binary alone, without the wrapper whose closure carries nix, git and
  # gnupg into an initrd that needs none of them.
  initrdPackage = pkgs.runCommand "safix-initrd" { } ''
    mkdir -p "$out/bin"
    if [ -e ${cfg.installer.package}/bin/.safix-wrapped ]; then
      cp ${cfg.installer.package}/bin/.safix-wrapped "$out/bin/safix"
    else
      cp ${cfg.installer.package}/bin/safix "$out/bin/safix"
    fi
  '';
  sealed = cfg.initrd.identity.sealedFrom != null;
  sealedPath = "/etc/safix-initrd/identity.cred";
  declaredBootKey =
    if
      cfg.machine != null
      && cfg.lib != null
      && cfg.lib ? machineSettings.${cfg.machine}.installer.initrdIdentity
    then
      (cfg.lib.installation { machine = cfg.machine; }).initrdRecipient
    else
      null;
  checkCredential = pkgs.writeShellScript "safix-verify-initrd" ''
    set -euo pipefail
    export PATH=${
      lib.makeBinPath [
        pkgs.age
        pkgs.sops
        pkgs.systemd
      ]
    }
    recipient=$(${initrdPackage}/bin/safix host verify-initrd ${lib.escapeShellArg (toString cfg.initrd.identity.sealedFrom)} --from ${initrdManifest})
    ${lib.optionalString (declaredBootKey != null) ''
      if [ "$recipient" != ${lib.escapeShellArg declaredBootKey} ]; then
        echo 'safix: the boot identity does not match the declared initrd recipient.' >&2
        exit 1
      fi
    ''}
  '';
  checkBeforeBoot =
    loader:
    pkgs.writeShellScript "safix-check-before-boot" ''
      set -euo pipefail
      ${checkCredential}
      exec ${loader} "$@"
    '';
  initrdIdentity = {
    inherit (cfg.initrd.identity) keyFile;
    sshKeyCommand = null;
    gnupgHome = null;
  };
  mountOf = phase: "${cfg.installer.secretsMountPoint}${common.phaseSuffix.${phase}}";
  linkOf = phase: "${cfg.installer.symlinkPath}${common.phaseSuffix.${phase}}";
  initrdMount = mountOf "initrd";
  initrdManifest = common.makeManifest {
    inherit cfg pkgs;
    phase = "initrd";
    name = "safix-initrd-manifest.json";
    entries = initrdEntries;
    templates = [ ];
    sshKeyPaths = [ ];
    identity = initrdIdentity;
  };
  initrdScript = pkgs.writeShellScript "safix-install-initrd-secrets" ''
    set -euo pipefail
    ${common.exportEnvironment (
      {
        HOME = "/var/empty";
        PATH = lib.makeBinPath (
          cfg.installer.agePlugins
          ++ [
            pkgs.age
            pkgs.sops
            pkgs.coreutils
          ]
          ++ lib.optional sealed pkgs.systemd
        );
        SAFIX_SOPS = "${pkgs.sops}/bin/sops";
        SAFIX_AGE = "${pkgs.age}/bin/age";
      }
      // cfg.installer.environment
    )}
    ${
      if sealed then
        ''
          for attempt in {1..50}; do
            [ ! -e /dev/tpmrm0 ] || break
            ${pkgs.coreutils}/bin/sleep 0.1
          done
          if ! ${initrdPackage}/bin/safix host early --from ${initrdManifest}; then
            echo 'safix: cannot open the TPM boot identity or its entries; use the disk recovery passphrase.' >/dev/console
            exit 1
          fi
        ''
      else
        ''
          ${common.identityPreflight {
            inherit cfg;
            sshKeyPaths = [ ];
            identity = initrdIdentity;
            remedy = initrdOrderingRemedy;
          }}
          ${common.boundedInstall {
            inherit cfg pkgs;
          } "${initrdPackage}/bin/safix install --ignore-passwd ${initrdManifest}"}
        ''
    }
  '';
  initrdOrderingRemedy = ''

    The initrd identity is read at ${toString cfg.initrd.identity.keyFile}. Either the
    bootloader installation embedded it through safix.initrd.identity.embedFrom,
    or a unit placed it before this one, named in safix.initrd.afterUnits.
  '';
  # Every value is deleted, then the store unmounted.
  removalOf =
    phase:
    let
      mount = lib.escapeShellArg (mountOf phase);
    in
    pkgs.writeShellScript "safix-remove-${phase}-secrets" ''
      ${pkgs.coreutils}/bin/rm -f ${lib.escapeShellArg (linkOf phase)}
      if [ -d ${mount} ]; then
        ${pkgs.findutils}/bin/find ${mount} -mindepth 1 -delete
        ${pkgs.util-linux}/bin/umount ${mount} \
          || ${pkgs.util-linux}/bin/umount -l ${mount}
        ${pkgs.coreutils}/bin/rmdir ${mount}
      fi
    '';
  # Run when the unit stops, which the switch to the root filesystem does, so
  # nothing of the store is carried into the system's /run.
  initrdRemoval = removalOf "initrd";

  # ── the boot loader ──
  # switch-to-configuration splits the command on whitespace, so the loader
  # may be a program and arguments and is left unquoted.
  withBootloaderSecrets =
    loader:
    pkgs.writeShellScript "safix-install-boot-loader" ''
      set -euo pipefail
      # With a handler set, bash waits for the program it is running before it
      # acts on a signal, so the store is not removed under a boot loader that
      # is still reading it.
      interrupted=0
      trap 'interrupted=129' HUP
      trap 'interrupted=130' INT
      trap 'interrupted=143' TERM
      finish() {
        status=$?
        [ "$interrupted" = 0 ] || status=$interrupted
        ${removalOf "bootloader"} || true
        if [ -e ${lib.escapeShellArg (linkOf "bootloader")} ] || [ -e ${lib.escapeShellArg (mountOf "bootloader")} ]; then
          [ "$status" != 0 ] || status=1
          printf '%s\n' ${lib.escapeShellArg "safix: the store the boot loader installation read could not be removed, so its values may still be at ${mountOf "bootloader"} or ${linkOf "bootloader"}. Delete both by hand."} >&2
        fi
        exit "$status"
      }
      trap finish EXIT
      if ! ${bootloaderInstallerScript}; then
        echo 'safix: the secrets the boot loader installation reads were not installed, so the boot loader was not touched' >&2
        exit 1
      fi
      [ "$interrupted" = 0 ] || exit "$interrupted"
      ${loader} "$@"
    '';
  # boot.initrd.secrets copies with `cp -a`, which copies a link as a link, so
  # a link outside the store would put a dangling one in the initrd.
  bootloaderPathRefused =
    e:
    if e.delivery == "copy" then
      !(lib.hasPrefix "${mountOf "bootloader"}/" e.path)
    else
      e.path != "${linkOf "bootloader"}/${e.name}";

  # The initrd's /run becomes the booted system's, so what the initrd copies
  # there outlives it. Under a store's link it is a directory where the
  # installer expects its own link, which every later installation refuses.
  under = directory: path: path == directory || lib.hasPrefix "${directory}/" path;
  carriedOver = lib.concatLists (
    lib.mapAttrsToList (
      destination: source:
      let
        read = toString (if source == null then destination else source);
        ofBootloader = lib.any (e: e.path == read) bootloaderEntries;
        inAStore =
          lib.any (phase: under (linkOf phase) destination) (builtins.attrNames common.phaseSuffix)
          || under (mountOf "bootloader") destination;
      in
      lib.optional inAStore "safix: boot.initrd.secrets copies to ${destination} in the initrd, which is a path of safix's own stores. The initrd's /run becomes the booted system's, so the value would stay there after the boot and the next installation would refuse to replace it. Give it a destination of its own outside /run, such as /etc/<name>; for boot.initrd.network.ssh.hostKeys, name that destination there and set boot.initrd.secrets.<destination> to the entry's path with lib.mkForce."
      ++
        lib.optional (!inAStore && ofBootloader && under "/run" destination)
          "safix: boot.initrd.secrets copies ${read}, installed in the bootloader phase, to ${destination} in the initrd. The initrd's /run becomes the booted system's, so the value would stay there after the boot. Give it a destination outside /run, such as /etc/<name>."
    ) (config.boot.initrd.secrets or { })
  );

  # One store serves the boot entries of this configuration and of its
  # specialisations, which each name a value by the same path.
  bootloaderValues =
    system:
    let
      safix = system.safix or { };
    in
    if safix.enable or false then
      map (e: common.entryManifest e // { sopsFile = toString e.sopsFile; }) (
        lib.filter (e: e.neededFor == "bootloader") (builtins.attrValues safix.secrets)
      )
    else
      [ ];
  differingSpecialisations = builtins.attrNames (
    lib.filterAttrs (_: child: bootloaderValues child.configuration != bootloaderValues config) (
      config.specialisation or { }
    )
  );

  # What the boot loader's installation reads, by the option that names it.
  bootloaderReads =
    lib.mapAttrsToList (destination: source: {
      option = "boot.initrd.secrets";
      path = toString (if source == null then destination else source);
    }) (config.boot.initrd.secrets or { })
    ++ lib.optionals (config.boot.loader.grub.enable or false) (
      lib.concatMap (
        user:
        map
          (path: {
            option = "boot.loader.grub.users";
            inherit path;
          })
          (
            lib.filter (path: path != null) [
              user.passwordFile
              user.hashedPasswordFile
            ]
          )
      ) (builtins.attrValues config.boot.loader.grub.users)
    );
  readTooEarly = lib.concatMap (
    read:
    map (e: {
      inherit (read) option path;
      inherit (e) name neededFor;
    }) (lib.filter (e: e.path == read.path && e.neededFor != "bootloader") entries)
  ) bootloaderReads;

  hibernation = import ./hibernation.nix { inherit config lib; };
  # The initrd and bootloader stores are gone before a host could hibernate.
  installsForTheSession =
    normalEntries != [ ] || earlyEntries != [ ] || activationEntries != [ ] || cfg.templates != { };
  # nixpkgs 26.11 removed the scripted initrd, and with it the option that
  # chose between the two, which now throws when read; an older nixpkgs still
  # has the choice.
  systemdInitrd =
    let
      chosen = builtins.tryEval config.boot.initrd.systemd.enable;
    in
    !chosen.success || chosen.value;
  initrdEmbedded =
    cfg.initrd.identity.embedFrom != null
    || (
      cfg.initrd.identity.keyFile != null
      && config.boot.initrd.secrets ? ${toString cfg.initrd.identity.keyFile}
    );
  identityMounts =
    identitySshKeyPaths
    ++ lib.optional (cfg.identity.keyFile != null) (toString cfg.identity.keyFile)
    ++ lib.optional (cfg.identity.gnupgHome != null) (toString cfg.identity.gnupgHome);
  defaultDependenciesOff =
    unit:
    lib.elem (unit.unitConfig.DefaultDependencies or true) [
      false
      "no"
      "false"
      "0"
    ];
  lateAfterUnits = lib.filter (
    name:
    let
      unit = config.systemd.services.${lib.removeSuffix ".service" name} or null;
    in
    lib.hasSuffix ".service" name && unit != null && !defaultDependenciesOff unit
  ) cfg.installer.afterUnits;
  unitBase =
    { script, before }:
    {
      environment = cfg.installer.environment // {
        SOPS_RESTART_UNITS_VIA_SYSTEMCTL = "1";
      };
      path = cfg.installer.agePlugins ++ [
        pkgs.age
        pkgs.gnupg
        pkgs.sops
        pkgs.ssh-to-age
        pkgs.systemd
      ];
      serviceConfig = {
        Type = "oneshot";
        ExecStart = [ "${script}" ];
        RemainAfterExit = true;
      };
      # Being wanted by sysinit.target pulls a unit in without ordering it, so
      # services with default dependencies would race the installer without the
      # explicit edge. The mounts are wanted, not required: a key mount stopped
      # at shutdown must not pull these units, or the user-creation units they
      # precede, into a dependency loop.
      before = [ "sysinit.target" ] ++ before;
      unitConfig = {
        DefaultDependencies = "no";
        WantsMountsFor = identityMounts;
      };
    };
  declarations.safix.updates = updates.options;
  declarations.safix.installer = common.installerOptions { inherit cfg pkgs; } // {
    useTmpfs = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = "Use tmpfs instead of ramfs for both secret stores. The installer mounts tmpfs with noswap; a kernel that refuses noswap gets ramfs instead, never a swappable tmpfs. Neither keeps a value out of a hibernation image; see acceptHibernation. An existing store is reused only when the mount point is itself a mount: a ramfs, or with this option on a tmpfs with noswap; anything else gets a store mounted over it. Turning this on for a running host keeps the existing ramfs until reboot; turning it off mounts ramfs over the existing tmpfs, and a running tmpfs store without noswap gets a noswap store over it, the earlier generations staying in memory until reboot in both cases.";
    };
    acceptHibernation = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = "Declare that installed values may be written to this host's hibernation image, and silence the warning that says they would be. Hibernation writes memory to the resume device, the secret stores included, whatever filesystem they are on. Set it where the device is encrypted with a key that is not on the disk and safix could not see that, where the host is never hibernated, or where you accept the exposure.";
    };
    useSystemdActivation = lib.mkOption {
      type = lib.types.bool;
      default =
        systemManager
        || (options.systemd ? sysusers && config.systemd.sysusers.enable)
        || (options.services ? userborn && config.services.userborn.enable);
      defaultText = lib.literalExpression "(options.systemd ? sysusers && config.systemd.sysusers.enable) || (options.services ? userborn && config.services.userborn.enable)";
      description = "Install with units instead of legacy activation scripts. Defaults from the host's user-management mechanism.";
    };
    afterActivation = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      description = "Additional legacy activation steps the normal installer waits for, and the activation-phase installer waits for whichever activation mechanism installs the rest. Early identities must be available before user creation.";
    };
    afterUnits = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      description = "Additional units the normal installer waits for. These are not added to the pre-user unit, to avoid a user-creation ordering cycle. The installer runs before sysinit.target, so each named unit must itself run before sysinit.target, which for a service means default dependencies off. Evaluation refuses a named service defined through systemd.services with default dependencies on; units defined elsewhere are not checked.";
    };
  };

  # Declared by NixOS without `apply`, which is what lets this one reach every
  # boot loader's definition. Check a sealed identity before writing boot files.
  declarations.system.build.installBootLoader = lib.mkOption {
    apply =
      loader:
      let
        install = if hasBootloader then withBootloaderSecrets loader else loader;
      in
      if cfg.enable && sealed && hasInitrd then checkBeforeBoot install else install;
  };

  declarations.safix.initrd = {
    identity.keyFile = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      example = "/etc/safix/initrd-identity";
      description = "The age identity the initrd installer decrypts with, by its path inside the initrd. Its recipient should be one that is granted only the values the initrd needs, because whoever reads the initrd reads this identity.";
    };
    identity.embedFrom = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      example = "/var/lib/safix/initrd-identity";
      description = "A path on the host, outside the Nix store, whose file the bootloader installation copies into the initrd at identity.keyFile through boot.initrd.secrets. On most machines the initrd lies unencrypted on the boot partition, so this needs acceptUnencryptedIdentity.";
    };
    identity.sealedFrom = lib.mkOption {
      type = lib.types.nullOr lib.types.str;
      default = null;
      example = "/var/lib/safix/early.cred";
      description = "A TPM-only credential made with safix host seal-initrd. It protects a copy of the disk, not a whole machine or another OS booted on it. Keep a separate disk recovery passphrase.";
    };
    acceptUnencryptedIdentity = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = "Declare that the initrd identity may be embedded in an initrd that is not encrypted, which on most machines it is not: whoever can read the boot partition, or the disk while the machine is off, reads the identity and every value encrypted to it. Without it, evaluation refuses an embedded identity.";
    };
    afterUnits = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      default = [ ];
      description = "initrd units the initrd installer waits for, such as one that places the identity from a TPM or a device unlocked before it.";
    };
  };

  declarations.safix.identity.deriveHostKeys = lib.mkOption {
    type = lib.types.bool;
    default = true;
    description = "Derive SSH identities from OpenSSH host keys of the types `safix.identity.deriveHostKeyTypes` names when no explicit identity is configured. Keys in either safix store are excluded.";
  };
  declarations.safix.identity.deriveHostKeyTypes = lib.mkOption {
    type = lib.types.listOf (
      lib.types.enum [
        "ed25519"
        "rsa"
      ]
    );
    default = [ "ed25519" ];
    description = "The host key types a derived identity is taken from, in the order they are tried. An ed25519 key is converted to an age identity; an RSA key is not converted, because age and sops decrypt with it directly, and it decrypts only what is wrapped to its `ssh-rsa` line, which must be 2048 bits or more. The default derives from ed25519 host keys only; add `\"rsa\"` where a host's files are wrapped to its RSA host key, as on a host migrated from agenix that never had an ed25519 key.";
  };
  declarations.safix.identity.derivedHostKeys = lib.mkOption {
    type = lib.types.listOf lib.types.str;
    readOnly = true;
    internal = true;
    default =
      if
        cfg.identity.deriveHostKeys
        && cfg.identity.keyFile == null
        && cfg.identity.gnupgHome == null
        && cfg.identity.sshKeyPaths == [ ]
        && cfg.identity.sshKeyCommand == null
        && (
          systemManager
          || config.services.openssh.enable
          || (options.services.openssh ? generateHostKeys && config.services.openssh.generateHostKeys)
        )
      then
        lib.concatMap (
          type:
          map (e: e.path) (
            lib.filter (
              e:
              e.type == type
              && !(lib.any (root: lib.hasPrefix root e.path) [
                cfg.installer.symlinkPath
                cfg.installer.secretsMountPoint
              ])
            ) config.services.openssh.hostKeys
          )
        ) cfg.identity.deriveHostKeyTypes
      else
        [ ];
    defaultText = lib.literalMD "eligible host keys of the types `safix.identity.deriveHostKeyTypes` names, in that order, when no explicit identity was supplied and `services.openssh.enable` or `services.openssh.generateHostKeys` is on";
    description = "Derived host identity paths shared by the manifest, preflight and mount ordering.";
  };

  nixos = lib.mkMerge [
    { systemd = lib.mkIf updates.scheduled updates.systemd; }
    # Outside the enable gate: a specialisation may enable what this
    # configuration does not.
    {
      assertions = map (name: {
        assertion = false;
        message = "safix: specialisation '${name}' does not have the same bootloader-phase entries as the configuration it belongs to. Installing the boot loader for either writes the boot entries of both from one store, so one of them would get no value, or the other's. Declare the same entries in both, and give a value that differs a name of its own in both.";
      }) differingSpecialisations;
    }
    # Outside the enable gate: a host brought up with no secrets mints the
    # identity it will be enrolled with.
    (lib.mkIf generateKey {
      system.activationScripts.safixGenerateIdentity = lib.stringAfter [ "specialfs" ] ''
        ${identityGenerator}
      '';
    })
    (lib.mkIf cfg.enable {
      assertions =
        map (message: {
          assertion = false;
          inherit message;
        }) (common.deploymentErrors cfg)
        ++ [
          {
            assertion = lib.all common.privatePath identitySshKeyPaths;
            message = "safix: derived private identity paths must be absolute and outside the Nix store.";
          }
          {
            assertion = !hasInitrd || systemdInitrd;
            message = "safix: ${toString (builtins.length initrdEntries)} secrets are installed in the initrd phase, which needs a systemd initrd. Set boot.initrd.systemd.enable.";
          }
          {
            assertion = !hasInitrd || sealed || cfg.initrd.identity.keyFile != null;
            message = "safix: set safix.initrd.identity.sealedFrom or safix.initrd.identity.keyFile for the initrd phase.";
          }
          {
            assertion =
              !sealed
              || (
                cfg.initrd.identity.keyFile == null
                && cfg.initrd.identity.embedFrom == null
                && !cfg.initrd.acceptUnencryptedIdentity
              );
            message = "safix: with safix.initrd.identity.sealedFrom remove keyFile, embedFrom and acceptUnencryptedIdentity.";
          }
          {
            assertion = cfg.initrd.identity.embedFrom == null || cfg.initrd.identity.keyFile != null;
            message = "safix: safix.initrd.identity.embedFrom is set, but safix.initrd.identity.keyFile names no path inside the initrd to embed it at.";
          }
          {
            assertion = lib.all common.privatePath (
              lib.filter (p: p != null) [
                cfg.initrd.identity.keyFile
                cfg.initrd.identity.embedFrom
                cfg.initrd.identity.sealedFrom
              ]
            );
            message = "safix: the initrd identity's paths must be absolute and must never be in the Nix store.";
          }
          {
            assertion =
              cfg.initrd.identity.keyFile == null
              || !(config.boot.initrd.systemd.contents or { } ? ${toString cfg.initrd.identity.keyFile});
            message = "safix: boot.initrd.systemd.contents places a file at the initrd identity's path, ${toString cfg.initrd.identity.keyFile}, and everything there is built from the Nix store, where every user can read it. Embed the identity with safix.initrd.identity.embedFrom instead.";
          }
          {
            assertion = !initrdEmbedded || cfg.initrd.acceptUnencryptedIdentity;
            message = "safix: the initrd identity ${toString cfg.initrd.identity.keyFile} is embedded in the initrd, which on most machines lies unencrypted on the boot partition: whoever can read it reads the identity and every value encrypted to it. Grant that identity only what the initrd needs, then set safix.initrd.acceptUnencryptedIdentity to declare that you accept the exposure.";
          }
        ]
        ++ map (e: {
          assertion = false;
          message = "safix: '${e.name}' is installed in the initrd phase and delivered as a copy to ${e.path}, outside the initrd store. Only the store is removed before the initrd hands over to the root filesystem, so a copy there would outlive it. Leave its path at the default.";
        }) (lib.filter (e: e.delivery == "copy" && !(lib.hasPrefix "${initrdMount}/" e.path)) initrdEntries)
        ++
          map
            (e: {
              assertion = false;
              message = "safix: '${e.name}' is installed in the initrd phase from ${toString e.sopsFile}, which is outside the Nix store and so absent from the initrd. Name its ciphertext by a path the build copies into the store, such as a path literal.";
            })
            (
              lib.filter (
                e: !(builtins.isPath e.sopsFile || lib.hasPrefix "${builtins.storeDir}/" e.sopsFile)
              ) initrdEntries
            )
        ++ map (e: {
          assertion = false;
          message = "safix: '${e.name}' is installed in the bootloader phase at ${e.path}, outside the bootloader store. The store is removed once the boot loader is installed, and boot.initrd.secrets copies a link as a link, so the value would not be read from there. Leave its path at the default.";
        }) (lib.filter bootloaderPathRefused bootloaderEntries)
        ++ map (message: {
          assertion = false;
          inherit message;
        }) carriedOver
        ++ map (e: {
          assertion = false;
          message = "safix: '${e.name}' names restartUnits or reloadUnits, which never act on an entry of the bootloader phase: its store is removed once the boot loader is installed, so no installation has a previous value to compare with. Remove them.";
        }) (lib.filter (e: e.restartUnits != [ ] || e.reloadUnits != [ ]) bootloaderEntries)
        ++ lib.optional (config.boot.isContainer && bootloaderEntries != [ ]) {
          assertion = false;
          message = "safix: ${
            lib.concatMapStringsSep ", " (e: "'${e.name}'") bootloaderEntries
          } is installed in the bootloader phase, but this configuration is a container, which has no boot loader to read it. Remove neededFor and acceptUnencryptedBoot.";
        }
        ++ map (unit: {
          assertion = false;
          message = "safix: safix.installer.afterUnits names ${unit}, which has default dependencies and so runs after sysinit.target; safix-install-secrets runs before sysinit.target, so the ordering is a cycle. Set DefaultDependencies=no on ${unit} or remove it from afterUnits.";
        }) lateAfterUnits;

      warnings =
        lib.optional (installsForTheSession && !cfg.installer.acceptHibernation && hibernation != null)
          "safix: this host can hibernate, because ${toString hibernation}, and hibernation writes every installed value to that device in plaintext. Set security.protectKernelImage = true, or add \"nohibernate\" to boot.kernelParams, or put the device on a volume encrypted with a key that is not on the disk. If it is on one already, or you accept the exposure, set safix.installer.acceptHibernation = true."
        ++ map (
          read:
          "safix: ${read.option} reads ${read.path}, but '${read.name}' is installed in the ${read.neededFor} phase, and nixos-rebuild switch installs the boot loader before that: the value is missing on the first switch, and a rotated one is one switch late. Set neededFor = \"bootloader\" and acceptUnencryptedBoot = true on the entry."
        ) readTooEarly
        ++ map (
          e:
          "safix: '${e.name}' names restartUnits or reloadUnits, which never act on an entry of the initrd phase: its store is removed before the root filesystem's system starts. Remove them."
        ) (lib.filter (e: e.restartUnits != [ ] || e.reloadUnits != [ ]) initrdEntries)
        ++ lib.optional (initrdEmbedded && under "/run" (toString cfg.initrd.identity.keyFile)) (
          "safix: the initrd identity is embedded at ${toString cfg.initrd.identity.keyFile}, and the initrd's /run becomes the booted system's, so the identity stays there after the boot. Set safix.initrd.identity.keyFile to a path outside /run, such as /etc/safix/initrd-identity."
        );

      system.build.safix-manifest = manifest;
      system.build.safix-users-manifest = usersManifest;
      system.build.safix-activation-manifest = activationManifest;
      system.build.safix-initrd-manifest = initrdManifest;
      system.build.safix-bootloader-manifest = bootloaderManifest;
      system.build.safix-installer = installerScript;

      # Installed by an activation step under either mechanism, because only an
      # activation step is ordered before other activation steps: another step
      # that reads one of these values names this one among its deps.
      system.activationScripts.safixInstallActivationSecrets = lib.mkIf hasActivation (
        lib.stringAfter
          (
            [ "specialfs" ] ++ lib.optional generateKey "safixGenerateIdentity" ++ cfg.installer.afterActivation
          )
          ''
            ${activationInstallerScript}
          ''
        // lib.optionalAttrs (config.system ? dryActivationScript) {
          supportsDryActivation = true;
        }
      );

      system.activationScripts.safixVerifyInitrd = lib.mkIf (hasInitrd && sealed) (
        lib.stringAfter [ "specialfs" ] ''
          ${checkCredential}
        ''
      );
      boot.initrd = lib.mkIf hasInitrd {
        secrets = lib.mkMerge [
          (lib.mkIf (cfg.initrd.identity.embedFrom != null) {
            ${toString cfg.initrd.identity.keyFile} = cfg.initrd.identity.embedFrom;
          })
          (lib.mkIf sealed { ${sealedPath} = cfg.initrd.identity.sealedFrom; })
        ];
        kernelModules = lib.optionals sealed [
          "tpm_tis"
          "tpm_crb"
        ];
        systemd = {
          # make-initrd-ng copies what is listed here, with the libraries
          # its executables link, and nothing a script or a manifest merely
          # names, so every program and document the installer reads is
          # listed by itself.
          storePaths = [
            initrdScript
            initrdRemoval
            initrdManifest
            initrdPackage
            pkgs.age
            pkgs.sops
            pkgs.coreutils
            pkgs.findutils
            pkgs.util-linux
          ]
          ++ lib.optional sealed pkgs.systemd
          ++ cfg.installer.agePlugins
          ++ map (e: "${e.sopsFile}") initrdEntries;
          # Before sysinit.target, so before anything in the initrd that opens
          # a device or mounts a filesystem with one of these values; stopped,
          # and so removed, before the switch to the root filesystem starts.
          services.safix-install-initrd-secrets = {
            description = "Install safix secrets for the initrd";
            wantedBy = [ "sysinit.target" ];
            # This passive target orders cryptsetup only when pulled into the boot transaction.
            wants = [ "cryptsetup-pre.target" ];
            before = [
              "sysinit.target"
              "cryptsetup-pre.target"
              "local-fs-pre.target"
              "initrd-switch-root.target"
            ];
            after = [ "initrd-nixos-copy-secrets.service" ] ++ cfg.initrd.afterUnits;
            conflicts = [ "initrd-switch-root.target" ];
            unitConfig.DefaultDependencies = false;
            serviceConfig = {
              Type = "oneshot";
              RemainAfterExit = true;
              ExecStart = "${initrdScript}";
              ExecStop = "${initrdRemoval}";
            };
          };
        };
      };

      # The dependency belongs to users, not just to the normal installer:
      # passwordFile consumers must see early secrets before user creation.
      system.activationScripts.users = lib.mkIf (!cfg.installer.useSystemdActivation && hasEarly) {
        deps = [ "safixInstallUsersSecrets" ];
      };
      system.activationScripts.safixInstallUsersSecrets =
        lib.mkIf (!cfg.installer.useSystemdActivation && hasEarly)
          (
            lib.stringAfter ([ "specialfs" ] ++ lib.optional generateKey "safixGenerateIdentity") ''
              ${usersInstallerScript}
            ''
          );
      system.activationScripts.safixInstallSecrets = lib.mkIf (!cfg.installer.useSystemdActivation) (
        lib.stringAfter
          (
            [
              "specialfs"
              "users"
              "groups"
            ]
            ++ lib.optional hasEarly "safixInstallUsersSecrets"
            ++ lib.optional generateKey "safixGenerateIdentity"
            ++ cfg.installer.afterActivation
          )
          ''
            [ -e /run/current-system ] || echo installing safix secrets...
            ${installerScript}
          ''
        // lib.optionalAttrs (config.system ? dryActivationScript) {
          supportsDryActivation = true;
        }
      );

      # Removed units stop before activation. With no shutdown dependency,
      # only removal, not a reboot, retires the store.
      systemd.services.safix-cleanup = {
        description = "Retire safix stores when installation is disabled";
        wantedBy = [ "sysinit.target" ];
        before = [ "sysinit.target" ];
        restartIfChanged = false;
        stopIfChanged = false;
        unitConfig.DefaultDependencies = false;
        path = [ pkgs.util-linux ];
        serviceConfig = {
          Type = "oneshot";
          RemainAfterExit = true;
          ExecStart = "${pkgs.coreutils}/bin/true";
          ExecStop = [
            (common.waitForStops {
              inherit pkgs;
              systemctl = "${config.systemd.package}/bin/systemctl";
            })
            "${cfg.installer.package}/bin/safix install --retire"
          ];
          TimeoutStopSec = "2min";
        };
      };

      systemd.services.safix-install-users-secrets =
        lib.mkIf (cfg.installer.useSystemdActivation && hasEarly)
          (
            unitBase {
              script = usersInstallerScript;
              before = [
                "systemd-sysusers.service"
                "userborn.service"
                "sysinit-reactivation.target"
              ];
            }
            // {
              description = "Install root-only safix secrets before user creation";
              wantedBy = [
                "sysinit.target"
                "sysinit-reactivation.target"
              ];
              requiredBy = [
                "systemd-sysusers.service"
                "userborn.service"
                "sysinit-reactivation.target"
              ];
              # No local-fs.target edge and no shutdown edges. This unit is
              # ordered after its key mount, and userborn, systemd-tmpfiles-setup-dev
              # and local-fs-pre.target lie between it and that mount, so both close
              # a cycle: local-fs.target at boot, and a stop job at shutdown.
            }
          );
      # userborn restarts on a switch only when its own unit changes, and its
      # configuration names a hashedPasswordFile by path, so a new early value
      # would be read at the next boot. The users manifest changes with each
      # early entry's ciphertext, which it references by store path.
      systemd.services.userborn =
        lib.mkIf
          (
            cfg.installer.useSystemdActivation
            && hasEarly
            && options.services ? userborn
            && config.services.userborn.enable
            && !(config.services.userborn.static or false)
          )
          {
            restartTriggers = [ usersManifest ];
          };
      systemd.services.safix-install-secrets = lib.mkIf cfg.installer.useSystemdActivation (
        unitBase {
          script = installerScript;
          before = [
            "shutdown.target"
            "sysinit-reactivation.target"
          ];
        }
        // {
          # With default dependencies off nothing else stops this unit at shutdown.
          conflicts = [ "shutdown.target" ];
          description = "Install safix secrets and render public templates";
          wantedBy = [ "sysinit.target" ];
          requiredBy = [ "sysinit-reactivation.target" ];
          requires = lib.optional hasEarly "safix-install-users-secrets.service";
          after = [
            "local-fs.target"
            "systemd-sysusers.service"
            "userborn.service"
          ]
          ++ lib.optional hasEarly "safix-install-users-secrets.service"
          ++ cfg.installer.afterUnits;
        }
      );
    })
  ];
in
if systemManager then
  {
    inherit
      entries
      hasEarly
      identityGenerator
      identitySshKeyPaths
      installerScript
      lateAfterUnits
      linkOf
      mountOf
      unitBase
      usersInstallerScript
      ;
    inherit (declarations) safix;
  }
else
  {
    options = declarations;
    config = nixos;
  }
