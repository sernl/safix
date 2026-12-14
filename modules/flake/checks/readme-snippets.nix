# Holds every titled block of ../../../README.md against the file it names
# under ../../../examples/, through `./mk-snippets-check.nix`.
# `./examples-audiences.nix` is the evaluation and the run of those files;
# this one is about the text.
#
# ── severity: three drills, all observed ──
# Adding one space to a quoted line in the README fails the block, naming
# `README.md:<line>` and the source file. Observed.
# Dropping the `title=` from a nix block fails naming that block's line rather
# than passing it over. Observed.
# Naming a region no example file marks fails naming the region, which is what
# keeps a renamed region from silently comparing against nothing. Observed.
{
  perSystem =
    { pkgs, ... }:
    {
      checks.safix-readme-snippets = import ./mk-snippets-check.nix pkgs {
        name = "readme-snippets";
        document = ../../../README.md;
        documentName = "README.md";
        examples = ../../../examples;
        examplesName = "examples";
        description = "every titled README block matches the example file it names";
      };
    };
}
