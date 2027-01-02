# `safix init`, `safix import` and `safix set --missing`, one claim per check,
# each run out of the integration suite `checks.safix-integration` compiles
# once.
{ ... }:
{
  perSystem =
    {
      config,
      pkgs,
      ...
    }:
    let
      integration = import ./integration.nix { inherit pkgs; };

      from =
        file: name: test:
        integration.runOne config.checks.safix-integration name file test;
      import' = from "import";
      init = from "init";
    in
    {
      checks = {
        # The dotenv reader reads every accepted corpus case as bash reads it,
        # byte for byte. The compiled test runs outside the tree it was built
        # in, so the corpus is named to it, and bash is carried by name rather
        # than assumed of the build environment.
        #
        # Keeping the backslash of a `\"` or `\\` escape inside double quotes
        # fails it on the double-escapes case, where bash drops the backslash.
        # Observed during this change.
        safix-import-dotenv-differential =
          (integration.runOneWith [ pkgs.bash ] config.checks.safix-integration
            "safix-import-dotenv-differential"
            "dotenv_corpus"
            "bash_reads_every_accepted_case_the_same_way"
          ).overrideAttrs
            (old: {
              env = old.env // {
                SAFIX_DOTENV_CORPUS = "${../../../crates/safix-core/tests/corpus/dotenv}";
              };
            });

        # A key no entry delivers stops the run before anything is written.
        safix-import-undeclared = import' "safix-import-undeclared" "an_undeclared_key_stops_the_run_unwritten";

        # Each key lands under the entry delivering it, and no value reaches
        # the output, a commit message or the tree.
        safix-import-values = import' "safix-import-values" "a_dotenv_import_lands_each_value_under_its_entry";

        # An entry holding a value keeps it, byte for byte.
        safix-import-held = import' "safix-import-held" "a_held_value_is_never_replaced";

        # A run stopped by a refused commit is finished by running it again.
        safix-import-resume = import' "safix-import-resume" "an_interrupted_import_resumes";

        # The source is removed only after every key in it is verified.
        #
        # Verifying against the candidate held in memory rather than the
        # committed file fails `delete-mismatch`: the rewritten entry passes
        # and the source is deleted. Skipping the digest comparison fails
        # `delete-changed`, whose appended source is deleted. Counting a key
        # whose entry holds other bytes as accounted fails `delete-unaccounted`
        # on its held-value case, the source deleted while `import-held` stays
        # green. Observed during this change.
        safix-import-delete-verified = import' "safix-import-delete-verified" "the_source_is_deleted_only_when_every_key_is_verified";
        safix-import-delete-unaccounted = import' "safix-import-delete-unaccounted" "one_unaccounted_key_keeps_the_source";
        safix-import-delete-changed = import' "safix-import-delete-changed" "a_changed_source_is_kept";
        safix-import-delete-unconfirmed = import' "safix-import-delete-unconfirmed" "no_confirmation_keeps_the_source";
        safix-import-delete-disclosed = import' "safix-import-delete-disclosed" "a_committed_source_is_disclosed";
        safix-import-delete-mismatch = import' "safix-import-delete-mismatch" "a_verification_mismatch_keeps_the_source";

        # --declare edits safix.toml in place and commits it before any value.
        #
        # Reformatting the whole document before writing it, which drops the
        # file's leading comment, fails it on the file before the run no longer
        # being a prefix of the file after it. Auto-formatting alone kept that
        # prefix and the check green. Observed during this change.
        safix-import-declare = import' "safix-import-declare" "declare_preserves_the_file_and_precedes_the_values";

        # init writes names, never values, and touches no identity or nix file
        # it did not have to.
        #
        # Writing each value as its declaration's `default` fails `init-names`
        # on the canary. Emptying what an identity file held before appending
        # the minted identity fails `init-identity` on its annotated file; with
        # the earlier contents treated as absent instead, the no-clobber
        # publication refuses the mint and the check fails on that refusal.
        # Observed during this change.
        safix-init-names = init "safix-init-names" "init_writes_names_and_never_values";
        safix-init-policy = init "safix-init-policy" "set_without_a_project_policy_points_to_fix_before_prompting";
        safix-init-identity = init "safix-init-identity" "init_mints_an_identity_only_when_none_exists";
        safix-init-second = init "safix-init-second" "a_second_init_is_refused";
        safix-init-flake = init "safix-init-flake" "init_beside_a_flake_edits_no_nix";
        safix-init-unmappable = init "safix-init-unmappable" "an_unmappable_key_is_refused_at_init";

        # set --missing asks only for required entries without a value.
        #
        # Dropping the generator filter prompts for the typed password the
        # fixture declares, and dropping the required filter prompts for the
        # optional entry; each extra prompt reads the end of input the feed
        # closes with and the run fails within seconds. Observed during this
        # change.
        safix-set-missing =
          from "set_missing" "safix-set-missing"
            "set_missing_prompts_for_each_empty_required_entry";

        # init, import and run take a dotenv file to a running process.
        #
        # Mapping keys to entries by their lowercase form instead of by the
        # variable the contract names fails it at the import, which refuses
        # with the unknown-name refusal for `api`, the entry the fixture
        # declares `API_KEY` under. Observed during this change.
        safix-onboarding-path =
          from "onboarding" "safix-onboarding-path"
            "three_commands_from_a_dotenv_to_a_running_process";
        safix-add = from "onboarding" "safix-add" {
          prefix = "add_";
          minimum = 11;
        };
        safix-add-signed =
          from "signing" "safix-add-signed"
            "declarations::add_signs_the_new_generator_and_the_document_in_one_commit";
        safix-add-vault =
          from "declaration_vault" "safix-add-vault"
            "add_restores_the_vault_when_the_outer_commit_fails";
      }
      // import ./add-secret.nix {
        inherit pkgs;
        inherit (config.packages) safix;
      };
    };
}
