# What the host `web` needs before its root filesystem is mounted: the host
# key of an SSH server in its initrd, which asks alice for the disk's
# passphrase. alice holds it and grants it to the machine.
#
# The region marked below is a block docs/guides/templates-and-services.md
# quotes, compared byte for byte.
{
  flake.safix.machines.web = {
    recipient = "age1exampleweb00000000000000000000000000000000000000000000000";
    owner = "alice";
  };

  # --8<-- [start:declare]
  flake.safix.users.alice = {
    recipient = "age1exampleaaa00000000000000000000000000000000000000000000000";

    private.initrd-host-key = {
      neededFor = "bootloader";
      acceptUnencryptedBoot = true;
    };

    sharedWith.web.initrd-host-key = { };
  };
  # --8<-- [end:declare]
}
