{
  config,
  options,
  lib,
  pkgs,
  ...
}:
let
  args = {
    inherit
      config
      options
      lib
      pkgs
      ;
    safixSystemManager = true;
  };
  profile = import ./nixos.nix args;
  installer = import ./installer.nix args;
  common = import ./common.nix {
    inherit lib;
    scope = "system";
  };
  cfg = config.safix;
  updates = import ./updates.nix { inherit lib cfg pkgs; };
  userborn = config.services.userborn.enable && !(config.services.userborn.static or false);
  early = cfg.enable && installer.hasEarly;
  generate = cfg.identity.generateKey;
  target = "sysinit-reactivation.target";
  keyUnit = lib.optional generate "safix-generate-identity.service";
  earlyUnit = lib.optional early "safix-install-users-secrets.service";

  # Restarting a target does not restart its already-active dependencies.
  # PartOf propagates the switch; the engine must not restart a changed unit
  # once more after it has already installed the new generation.
  activate =
    script: before:
    installer.unitBase {
      inherit script;
      before = [ target ] ++ before;
    }
    // {
      wantedBy = [ "sysinit.target" ];
      requiredBy = [ target ];
      partOf = [ target ];
      restartIfChanged = false;
    };

  # A disabled import must not unmount a store installed by another tool.
  markStore = phase: ''
    mount=${lib.escapeShellArg (installer.mountOf phase)}
    if [[ -f $mount/copies.json ]]; then
      touch -- "$mount/.system-manager"
    fi
  '';

  # System Manager reloads the daemon after dropping obsolete unit files, so
  # an ExecStop on a removed service cannot retire its old store. Retire on
  # the switch that disables the phase, before dropping the module itself.
  retire =
    phase:
    let
      mount = installer.mountOf phase;
      link = installer.linkOf phase;
    in
    {
      description = "Retire the safix ${phase} store";
      requiredBy = [ target ];
      before = [ target ];
      unitConfig = {
        DefaultDependencies = false;
        ConditionPathIsMountPoint = mount;
        ConditionPathExists = "${mount}/.system-manager";
      };
      serviceConfig.Type = "oneshot";
      path = [ pkgs.util-linux ];
      script = ''
        set -euo pipefail
        mount=${lib.escapeShellArg mount}
        link=${lib.escapeShellArg link}
        [[ ! -L $mount && -L $link && $(readlink -- "$link") == "$mount"/* ]]
        while [[ -f $mount/.system-manager ]]; do
          [[ $(findmnt -n -o FSTYPE -M "$mount") =~ ^(ramfs|tmpfs)$ ]]
          [[ -O $mount && -O $mount/copies.json && ! -L $mount/copies.json ]]
          ${pkgs.jq}/bin/jq --raw-output0 '.[]' "$mount/copies.json" |
            while IFS= read -r -d "" copy; do
              if [[ -f $copy && ! -L $copy ]]; then rm -- "$copy"; fi
            done
          umount -- "$mount"
        done
        rm -- "$link"
        rmdir -- "$mount"
      '';
    };

  unsupported = {
    activation = "NixOS activation scripts";
    bootloader = "boot loader installation";
    initrd = "an initrd build";
  };
  errors =
    lib.optional (!cfg.installer.useSystemdActivation)
      "safix.installer.useSystemdActivation must be true: System Manager does not run NixOS activation scripts."
    ++
      lib.optional (cfg.installer.afterActivation != [ ])
        "safix.installer.afterActivation names NixOS activation scripts, which System Manager does not run. Use safix.installer.afterUnits."
    ++
      lib.optional (installer.hasEarly && !userborn)
        "safix.secrets.<name>.neededFor = \"users\" requires userborn.service: enable services.userborn.enable and disable services.userborn.static."
    ++ map (
      e:
      "safix.secrets.${e.name}.neededFor = \"${e.neededFor}\" requires ${unsupported.${e.neededFor}}, which System Manager does not provide."
    ) (lib.filter (e: unsupported ? ${e.neededFor}) installer.entries)
    ++ lib.optional (
      cfg.initrd.identity.keyFile != null
    ) "System Manager has no safix.initrd.identity.keyFile."
    ++ lib.optional (
      cfg.initrd.identity.embedFrom != null
    ) "System Manager has no safix.initrd.identity.embedFrom."
    ++ lib.optional (
      cfg.initrd.identity.sealedFrom != null
    ) "System Manager has no safix.initrd.identity.sealedFrom."
    ++ lib.optional cfg.initrd.acceptUnencryptedIdentity "System Manager has no safix.initrd.acceptUnencryptedIdentity."
    ++ lib.optional (cfg.initrd.afterUnits != [ ]) "System Manager has no safix.initrd.afterUnits."
    ++ lib.optionals cfg.enable (
      common.deploymentErrors cfg
      ++ lib.optional (
        !lib.all common.privatePath installer.identitySshKeyPaths
      ) "safix.identity.derivedHostKeys must be absolute paths outside the Nix store."
      ++ map (
        unit:
        "safix.installer.afterUnits names ${unit}, which runs after sysinit.target. Disable its default dependencies or remove it from afterUnits."
      ) installer.lateAfterUnits
    );
in
{
  options.safix = lib.recursiveUpdate profile.options.safix installer.safix;
  config = lib.mkMerge [
    profile.config
    { systemd = lib.mkIf updates.scheduled updates.systemd; }
    {
      assertions = map (message: {
        assertion = false;
        inherit message;
      }) errors;
      warnings =
        lib.optional (cfg.enable && !cfg.installer.acceptHibernation)
          "safix: System Manager cannot check the distribution's resume device. Hibernation writes installed values to the hibernation image. Disable hibernation or encrypt that device before accepting this with safix.installer.acceptHibernation.";
      systemd.services = {
        # The engine's own userborn restart follows reactivation. New owners
        # must already exist when the installer resolves names during it.
        userborn = lib.mkIf (cfg.enable && userborn) { partOf = [ target ]; };
        safix-generate-identity = lib.mkIf generate (
          activate installer.identityGenerator [ ]
          // {
            description = "Generate the safix host identity if absent";
            after = lib.optional (!early) "local-fs.target";
          }
        );
        safix-install-users-secrets = lib.mkIf early (
          activate installer.usersInstallerScript [ "userborn.service" ]
          // {
            description = "Install root-only safix secrets before user creation";
            postStart = markStore "users";
            after = keyUnit;
            requires = keyUnit;
            requiredBy = [
              target
              "userborn.service"
            ];
          }
        );
        safix-install-secrets = lib.mkIf cfg.enable (
          activate installer.installerScript [ "shutdown.target" ]
          // {
            description = "Install safix secrets and render public templates";
            postStart = markStore "services";
            conflicts = [ "shutdown.target" ];
            requires = keyUnit ++ earlyUnit;
            wants = lib.optional userborn "userborn.service";
            after = [
              "local-fs.target"
            ]
            ++ lib.optional userborn "userborn.service"
            ++ keyUnit
            ++ earlyUnit
            ++ cfg.installer.afterUnits;
          }
        );
        safix-remove-secrets = lib.mkIf (!cfg.enable) (retire "services");
        safix-remove-users-secrets = lib.mkIf (!early) (retire "users");
      };
    }
  ];
}
