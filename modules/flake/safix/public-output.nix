# What a store mapping may do with a public output, which sits in the clear in a
# file only its generator writes: a mapping reads it, and none writes it.
{ lib }:
{
  # The refusal for each mapping that writes safix's side onto one. `mode` is
  # the attribute holding a mapping's mode. An entry a generator is declared on
  # is refused as having two producers already.
  pulledOnto =
    {
      option,
      placements,
      mode ? "mode",
    }:
    lib.concatMap (
      m:
      let
        entry = placements.${m.safix.user}.${m.safix.name};
      in
      lib.optional
        (
          (lib.hasSuffix "-to-safix" m.${mode} || m.${mode} == "two-way")
          && entry.public != null
          && entry.generator == null
        )
        "${option}.mappings.${m.id} is ${m.${mode}} into flake.safix.users.${m.safix.user}.${m.safix.name}, which is a public output: only its generator writes it, and a value from another place would not belong to what it minted"
    );
}
