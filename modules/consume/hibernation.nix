# Whether a NixOS configuration can write a hibernation image in plaintext, as
# the text of what makes it likely, or null where nothing does.
#
# The kernel refuses to hibernate under `nohibernate`, `hibernate=no` or
# lockdown. systemd refuses an operation `sleep.conf` disallows, needs a swap
# device that is not zram, and without `resume=` needs EFI, where it records
# the device it wrote to. An image on a device with a random key is lost with
# the key, and one on a LUKS volume with no key file needs what opens it.
{ config, lib }:
let
  parameters = map toString config.boot.kernelParams;
  parameter =
    name: map (lib.removePrefix "${name}=") (lib.filter (lib.hasPrefix "${name}=") parameters);

  kernelRefuses =
    builtins.elem "nohibernate" parameters
    || lib.any (
      value:
      lib.hasPrefix "no" value && !(lib.hasPrefix "noresume" value) && !(lib.hasPrefix "nocompress" value)
    ) (parameter "hibernate")
    || lib.any (value: value == "integrity" || value == "confidentiality") (parameter "lockdown");

  sleep = config.systemd.sleep.settings.Sleep or { };
  denied =
    name:
    let
      value = sleep.${name} or null;
    in
    value != null
    &&
      builtins.elem
        (lib.toLower (if builtins.isBool value then lib.boolToString value else toString value))
        [
          "0"
          "no"
          "n"
          "false"
          "f"
          "off"
        ];
  masked = name: !(config.systemd.targets.${name}.enable or true);
  # The two combined operations follow the plain ones unless set themselves.
  combinedDenied =
    name:
    if (sleep.${name} or null) != null then
      denied name
    else
      denied "AllowSuspend" || denied "AllowHibernation";
  systemdRefuses =
    (masked "hibernate" || denied "AllowHibernation")
    && (masked "hybrid-sleep" || combinedDenied "AllowHybridSleep")
    && (masked "suspend-then-hibernate" || combinedDenied "AllowSuspendThenHibernate");

  passphraseVolumes = map (name: "/dev/mapper/${name}") (
    builtins.attrNames (
      lib.filterAttrs (_: device: (device.keyFile or null) == null) config.boot.initrd.luks.devices
    )
  );
  encrypted = device: builtins.elem device passphraseVolumes;

  # The device a swap file's blocks are on: that of the deepest declared
  # mount point above it.
  deviceUnder =
    path:
    let
      depth = fs: lib.stringLength fs.mountPoint;
      holding = lib.filter (fs: fs.mountPoint == "/" || lib.hasPrefix "${fs.mountPoint}/" path) (
        builtins.attrValues config.fileSystems
      );
      deepest = lib.foldl' (
        best: fs: if best == null || depth fs > depth best then fs else best
      ) null holding;
    in
    if deepest == null then null else deepest.device;
  exposedSwap = lib.filter (
    swap:
    !swap.randomEncryption.enable
    && !(encrypted (if lib.hasPrefix "/dev/" swap.device then swap.device else deviceUnder swap.device))
  ) config.swapDevices;

  resume = lib.unique (
    lib.optional (config.boot.resumeDevice != "") config.boot.resumeDevice
    ++ lib.filter (device: device != "") (parameter "resume")
  );
  exposedResume = lib.filter (device: !(encrypted device)) resume;

  loader = config.boot.loader;
  efi =
    loader.systemd-boot.enable
    || loader.efi.canTouchEfiVariables
    || (loader.grub.enable && loader.grub.efiSupport)
    || (loader.limine.enable or false && loader.limine.efiSupport or true)
    || loader.refind.enable or false
    || loader.external.enable or false;
in
if config.boot.isContainer || kernelRefuses || systemdRefuses then
  null
else if resume != [ ] then
  if exposedResume == [ ] then
    null
  else
    "it resumes from ${lib.concatStringsSep " and " exposedResume}"
else if efi && exposedSwap != [ ] then
  "it boots with EFI and swaps to ${
    lib.concatMapStringsSep " and " (swap: swap.device) exposedSwap
  }, which systemd hibernates to without being configured to"
else
  null
