{ lib }:
let
  inherit (lib) types mkOption;
  common = import ./deployment.nix { inherit lib; };
  optional =
    type: description:
    mkOption {
      type = types.nullOr type;
      default = null;
      inherit description;
    };
  privatePath = types.addCheck types.str (
    path: lib.hasPrefix "/" path && path != "/nix/store" && !(lib.hasPrefix "/nix/store/" path)
  );
  destination =
    path:
    path == null
    || (
      lib.hasPrefix "/" path
      && lib.all (
        part:
        !(builtins.elem part [
          ""
          "."
          ".."
        ])
      ) (builtins.tail (lib.splitString "/" path))
    );
  deployment =
    entries:
    lib.mapAttrs (
      name: entry:
      if
        destination entry.path
        && builtins.match "[0-7]{3,4}" entry.mode != null
        && lib.all (id: id >= 0 && id <= 4294967295) [
          entry.uid
          entry.gid
        ]
      then
        entry
      else
        throw "safix: invalid target path, mode or numeric ownership for '${name}'"
    ) entries;
in
{
  identity = {
    keyFile = optional privatePath "Absolute path of the age identity on the target, outside the Nix store. Never write key material here.";
    sshKeyPaths = optional (types.listOf privatePath) "Absolute SSH identity paths on the target. Null uses platform defaults; an empty list disables them.";
    sshKeyCommand = optional (types.addCheck (types.listOf types.str) (
      args: args != [ ] && lib.hasPrefix "/" (builtins.head args)
    )) "Absolute program and public arguments for obtaining an SSH identity on the target.";
    gnupgHome = optional privatePath "Absolute directory of the target's OpenPGP keyring.";
  };
  installer = {
    keepGenerations = optional types.ints.unsigned "Number of generations to retain. The default is one; zero keeps all.";
    log = optional (types.listOf (
      types.enum [
        "keyImport"
        "secretChanges"
      ]
    )) "Installer actions to report, without values. The default reports neither.";
    useTmpfs = optional types.bool "Use tmpfs with noswap instead of ramfs on Linux. Off by default.";
    acceptHibernation = optional types.bool "Accept that installed secrets may reach the resume device. Off by default.";
    acceptUnencryptedIdentity = optional types.bool "Accept exposure of the early boot identity on unencrypted storage. Off by default.";
    initrdIdentity = optional types.str "Subject with the dedicated early boot recipient. Does not grant access.";
  };
  templates = mkOption {
    apply = deployment;
    type = types.attrsOf (
      types.submodule {
        options = common.deploymentOptions // {
          content = mkOption {
            type = types.str;
            description = "Public text with <safix:NAME> references. Substitution happens only on the target.";
          };
          path = optional types.str "Absolute destination. Null uses the installation store for this name and delivery mode.";
        };
      }
    );
    default = { };
    description = "Templates rendered on this machine, by installed name.";
  };
  convertedSecrets = mkOption {
    apply = deployment;
    type = types.attrsOf common.convertedSecretType;
    default = { };
    description = "Certificates and keys converted from an installed secret on this machine, by output name.";
  };
}
