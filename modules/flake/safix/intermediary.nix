# What a store mapping may do with an entry declared `intermediary`: such an
# entry is only read by generators and `composed` values and is delivered to
# nothing, so no mapping may offer it to a store. A pull may still fill one,
# because the value then stays inside safix.
{ lib }:
{
  # The refusal for each mapping that writes an intermediary out, or compares
  # one so that it could. `mode` is the attribute holding a mapping's mode.
  offered =
    {
      option,
      placements,
      mode ? "mode",
    }:
    lib.concatMap (
      m:
      lib.optional
        (!(lib.hasSuffix "-to-safix" m.${mode}) && placements.${m.safix.user}.${m.safix.name}.intermediary)
        "${option}.mappings.${m.id} is ${m.${mode}} of flake.safix.users.${m.safix.user}.${m.safix.name}, which is intermediary and is never delivered"
    );
}
