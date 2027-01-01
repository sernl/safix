# Holds every titled block of the documents below against the file it names
# under ../../../examples/, through `./mk-snippets-check.nix`.
# `./examples-audiences.nix` evaluates and runs those files; these checks are
# about the text.
#
# A tutorial or guide whose blocks are all quoted from a sample is listed here,
# so a sample changed without its document, or the reverse, fails naming both.
#
# `fixtureGuides` are the guides whose titled blocks are regions of a `guide-*`
# declaration-file fixture: those of the sync targets, of process delivery, of
# recovery keys and of certificates and keys, whose nix files
# ./declaration-file.nix and ./key-formats.nix evaluate.
# ./declaration-file.nix resolves each fixture with both resolvers and
# ./json.nix holds it to the published schema. The other nix blocks
# carry no title and are evaluated nowhere, so the fixture is what a
# `safix.toml` sample rests on and the nix blocks are not.
{
  perSystem =
    {
      lib,
      pkgs,
      self',
      ...
    }:
    let
      documents = {
        safix-tutorial-start-snippets = "docs/tutorials/start.md";
        safix-tutorial-without-nix-snippets = "docs/tutorials/first-secret-without-nix.md";
        safix-guide-flake-parts-snippets = "docs/guides/flake-parts.md";
        safix-guide-system-manager-snippets = "docs/guides/system-manager.md";
        safix-guide-templates-and-services-snippets = "docs/guides/templates-and-services.md";
        safix-guide-onboarding-snippets = "docs/guides/onboarding-an-existing-project.md";
        safix-guide-migrating-snippets = "docs/guides/migrating-from-sops-nix-and-agenix.md";
      };

      # Titled blocks alone: the guide also shows fragments no sample holds.
      partlyQuoted.safix-guide-unattended-hosts-snippets = "docs/guides/unattended-hosts.md";

      fixtureGuides = [
        "age-dotenv"
        "bitwarden-secrets-manager"
        "certificates-and-keys"
        "cloud-secret-stores"
        "cloudflare-secrets-store"
        "cloudflare-worker-secrets"
        "dashlane"
        "doppler-and-infisical"
        "ejson"
        "fly-secrets"
        "gitlab-variables"
        "gopass-and-passage"
        "heroku-config-vars"
        "keeper"
        "kubernetes"
        "lastpass"
        "macos-keychain"
        "passbolt"
        "process-delivery"
        "proton-pass"
        "recovery-keys"
        "rotating-secrets"
        "secret-servers"
        "secret-service"
        "setec"
        "sops-files"
        "syncing-password-managers"
        "vercel-environment-variables"
      ];
      fixtures = "modules/flake/checks/declaration-file/fixtures";
    in
    {
      checks =
        lib.mapAttrs (
          name: document:
          import ./mk-snippets-check.nix pkgs {
            name = lib.removePrefix "safix-" name;
            document = ../../.. + "/${document}";
            documentName = document;
            examples = ../../../examples;
            examplesName = "examples";
            description = "every titled block of ${document} matches the example file it names";
            untitledNix = partlyQuoted ? ${name};
          }
        ) (documents // partlyQuoted)
        // lib.listToAttrs (
          map (
            guide:
            let
              document = "docs/guides/${guide}.md";
            in
            lib.nameValuePair "safix-guide-${guide}-snippets" (
              import ./mk-snippets-check.nix pkgs {
                name = "guide-${guide}-snippets";
                document = ../../.. + "/${document}";
                documentName = document;
                examples = ./declaration-file/fixtures;
                examplesName = fixtures;
                description = "every titled block of ${document} matches the fixture region it names";
                untitledNix = true;
              }
            )
          ) fixtureGuides
        )
        // {
          safix-sync-evidence =
            pkgs.runCommand "safix-sync-evidence"
              {
                nativeBuildInputs = [
                  self'.packages.safix
                  pkgs.perl
                ];
              }
              ''
                perl ${./sync-evidence.pl} ${../../../docs}
                touch "$out"
              '';
        };
    };
}
