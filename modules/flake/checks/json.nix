# The JSON reports' claims: that every committed schema is a schema, that every
# document the suite emitted validates against the schema its `schema` field
# names, and that the check schema names exactly the finding codes the command
# defines. The declaration-file schema is held to the parser the same way:
# every case the suite's parser accepted validates, every case it refused for
# its shape does not, and every `safix.toml` the repository ships validates.
#
# The documents come from `safix-integration`, whose check phase sets
# `SAFIX_JSON_CORPUS` and installs what the unit and integration tests wrote
# there under `share/safix/json-corpus`, one directory per schema stem. The
# integration tests also run one at a time below, each as its own attribute, in
# the shape `./cli.nix` registers its modes.
#
# Drills, observed with `nix build`:
#   - a `RecipientDrift` wire field renamed: the every-finding document fails
#     validation.
#   - the `rotationDue` definition deleted from the check schema: every
#     `rotation_due` finding fails validation.
#   - the `sync` corpus writes removed: "the suite emitted no sync document".
#   - a variant dropped from the unit test's list: that test fails first.
#   - the dry run calling `rotate::all`: `safix-rotate-dry-run-inert` fails
#     with "a dry run committed".
#   - a two-way mapping's agreement line in its `sync` entry:
#     `safix-json-value-free` fails on the value's SHA-256.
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

      mode = name: test: integration.runOne config.checks.safix-integration name "json_output" test;
    in
    {
      checks = {
        safix-json-schemas =
          pkgs.runCommand "safix-json-schemas"
            {
              nativeBuildInputs = [
                pkgs.check-jsonschema
                pkgs.jq
                pkgs.python3
              ];
              schemas = ../../../schema;
              corpus = "${config.checks.safix-integration}/share/safix/json-corpus";
              # The `safix.toml` files the repository ships, each one the
              # declaration-file schema must accept.
              examples = ../../../examples;
              fixtures = ./declaration-file/fixtures;
              reference = ../../../docs/reference/declaration-file.md;
            }
            ''
              set -euo pipefail
              export HOME="$PWD"

              toml_to_json() {
                python3 -c 'import json, sys, tomllib; json.dump(tomllib.load(open(sys.argv[1], "rb")), sys.stdout)' "$1"
              }

              # Every committed schema is a draft 2020-12 schema.
              check-jsonschema --check-metaschema "$schemas"/*.schema.json

              # The declaration-file cases are TOML, the form the parser reads;
              # each is validated as the JSON an editor reads it as. Those the
              # parser refuses are set aside: each must fail validation.
              cp -r "$corpus" corpus
              chmod -R u+w corpus
              corpus="$PWD/corpus"
              for toml in "$corpus"/declaration-file/*.toml "$corpus"/declaration-file-refused/*.toml; do
                toml_to_json "$toml" >"''${toml%.toml}.json"
                rm "$toml"
              done
              mv "$corpus/declaration-file-refused" refused

              # Every committed schema has at least one emitted document, and
              # a corpus stem with no committed schema is a failure rather than
              # a skip.
              for schema in "$schemas"/*.schema.json; do
                stem="$(basename "$schema" .schema.json)"
                find "$corpus/$stem" -name '*.json' -print -quit 2>/dev/null | grep -q . \
                  || { echo "the suite emitted no $stem document" >&2; exit 1; }
              done

              # Every document validates against the schema its stem names.
              documents=0
              for directory in "$corpus"/*/; do
                stem="$(basename "$directory")"
                schema="$schemas/$stem.schema.json"
                [ -f "$schema" ] || { echo "no schema for corpus stem $stem" >&2; exit 1; }
                check-jsonschema --schemafile "$schema" "$directory"*.json
                documents=$((documents + $(find "$directory" -name '*.json' | wc -l)))
              done

              # Every case the parser refuses for its shape, the declaration-file
              # schema refuses too: exit status 1 is a validation failure, where
              # any other status is a failure to run.
              refusals=0
              for document in refused/*.json; do
                status=0
                check-jsonschema --schemafile "$schemas/declaration-file.schema.json" "$document" \
                  >/dev/null 2>&1 || status=$?
                [ "$status" -eq 1 ] \
                  || { echo "the declaration-file schema accepts $(basename "$document"), which the parser refuses (status $status)" >&2; exit 1; }
                refusals=$((refusals + 1))
              done
              [ "$refusals" -gt 0 ] || { echo "the suite emitted no refused declaration file" >&2; exit 1; }

              # Every `safix.toml` the repository ships, and every TOML block in
              # the declaration-file reference, validates. The fixtures under
              # `refused/` are files safix refuses, many for rules that relate
              # fields, which no schema states.
              mkdir samples
              n=0
              for toml in $(find "$examples" "$fixtures" -name safix.toml -not -path '*/refused/*'); do
                n=$((n + 1))
                toml_to_json "$toml" >"samples/file-$n.json"
              done
              awk '/^```toml$/ { n++; file = "samples/reference-" n ".toml"; next }
                   /^```$/ { file = ""; next }
                   file != "" { print > file }' "$reference"
              for toml in samples/reference-*.toml; do
                toml_to_json "$toml" >"''${toml%.toml}.json"
              done
              ls samples/reference-*.json >/dev/null \
                || { echo "no TOML block found in the declaration-file reference" >&2; exit 1; }
              check-jsonschema --schemafile "$schemas/declaration-file.schema.json" samples/*.json

              # The finding codes the check schema names are the codes the
              # command defines, in both directions.
              jq -r '."$defs"[] | .properties.code.const? // empty' \
                "$schemas/check.schema.json" | sort >schema-codes.txt
              sort "$corpus/finding-codes.txt" >command-codes.txt
              diff -u command-codes.txt schema-codes.txt

              # Every code the command defines was emitted at least once, and no
              # emitted finding was accepted by the shape for unknown codes
              # alone: its code is one the schema names.
              jq -r '.findings[]?.code' "$corpus"/check/*.json | sort -u >emitted-codes.txt
              diff -u command-codes.txt emitted-codes.txt

              echo "$documents documents validated" >"$out"
            '';

        # A refusal under `--json` is one refusal document; standard error is
        # unchanged and the exit status is the refusal's own.
        safix-json-refusal = mode "safix-json-refusal" "a_refusal_under_json_is_one_refusal_document";

        safix-json-usage = mode "safix-json-usage" "a_usage_error_under_json_is_a_refusal_document";

        safix-json-no-report = mode "safix-json-no-report" "a_verb_without_a_report_refuses_json";

        safix-json-causes = mode "safix-json-causes" "a_cause_chain_carries_its_codes";

        # `safix schema` prints the committed bytes with no repository, no `nix`
        # and no identity, lists every name, and refuses an unknown one.
        safix-schema-verb = mode "safix-schema-verb" "schema_prints_a_committed_file_verbatim_without_a_repository";

        safix-schema-listing = mode "safix-schema-listing" "schema_lists_every_name";

        safix-schema-unknown = mode "safix-schema-unknown" "an_unknown_schema_is_refused_naming_the_known_ones";

        safix-check-json = mode "safix-check-json" "check_json_reports_findings_with_codes_and_fails";

        safix-check-json-position = mode "safix-check-json-position" "check_json_flag_position_is_irrelevant";

        safix-check-json-notes = mode "safix-check-json-notes" "check_json_notes_alone_are_ok";

        safix-check-explain = mode "safix-check-explain" "check_explain_matches_the_findings";

        safix-check-explain-no-identity = mode "safix-check-explain-no-identity" "check_explain_needs_no_identity";

        safix-check-explain-json = mode "safix-check-explain-json" "check_explain_and_json_together_are_refused";

        safix-list-json = mode "safix-list-json" "list_json_matches_the_table";

        safix-list-json-empty = mode "safix-list-json-empty" "list_json_of_nobody_is_an_empty_array";

        # Drill: return "default" from `context::profile`; both go red on the profile.
        safix-list-json-contract = mode "safix-list-json-contract" "list_json_reports_the_declaration_file_profile_and_contract";

        safix-check-json-contract = mode "safix-check-json-contract" "check_json_reports_the_declaration_file_profile_and_contract";

        safix-audit-json = mode "safix-audit-json" "audit_json_reports_divergence_and_lingering";

        safix-audit-json-fields = mode "safix-audit-json-fields" "audit_json_names_diverged_fields_without_contents";

        safix-sync-json = mode "safix-sync-json" "sync_json_reports_each_mapping_and_its_outcome";

        # The dry run's order is the order the minting run commits in, and the
        # dry run writes nothing.
        safix-rotate-dry-run = mode "safix-rotate-dry-run" "a_dry_run_lists_the_order_a_rotation_takes";

        safix-rotate-dry-run-inert = mode "safix-rotate-dry-run-inert" "a_dry_run_writes_nothing";

        safix-rotate-dry-run-refusals = mode "safix-rotate-dry-run-refusals" "rotate_json_without_dry_run_is_refused";

        # No form carries a value from either side, its SHA-256 or its base64.
        safix-json-value-free = mode "safix-json-value-free" "no_document_carries_a_value";
      };
    };
}
