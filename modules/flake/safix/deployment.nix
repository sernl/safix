{ lib }:
let
  inherit (lib) types mkOption;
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
in
{
  inherit
    deploymentOptions
    phaseSuffix
    conversionTypes
    keyEncodings
    convertedSecretType
    convertedEntries
    entryManifest
    ;
}
