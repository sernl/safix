# Holds every titled block of the documents below against the file it names
# under ../../../examples/, through `./mk-snippets-check.nix`.
# `./examples-audiences.nix` evaluates and runs those files; these checks are
# about the text.
#
# A tutorial or guide whose blocks are all quoted from a sample is listed here,
# so a sample changed without its document, or the reverse, fails naming both.
{
  perSystem =
    { lib, pkgs, ... }:
    let
      documents = {
        safix-tutorial-without-nix-snippets = "docs/tutorials/first-secret-without-nix.md";
        safix-guide-flake-parts-snippets = "docs/guides/flake-parts.md";
        safix-guide-templates-and-services-snippets = "docs/guides/templates-and-services.md";
        safix-guide-onboarding-snippets = "docs/guides/onboarding-an-existing-project.md";
        safix-guide-migrating-snippets = "docs/guides/migrating-from-sops-nix-and-agenix.md";
      };
    in
    {
      checks = lib.mapAttrs (
        name: document:
        import ./mk-snippets-check.nix pkgs {
          name = lib.removePrefix "safix-" name;
          document = ../../.. + "/${document}";
          documentName = document;
          examples = ../../../examples;
          examplesName = "examples";
          description = "every titled block of ${document} matches the example file it names";
        }
      ) documents;
    };
}
