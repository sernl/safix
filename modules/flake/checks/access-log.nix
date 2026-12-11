# The access log and the reason requirement, one claim per check, each run out
# of the integration suite `checks.safix-integration` compiles once.
#
# The records those tests read are copied into the JSON corpus, so
# `safix-json-schemas` validates what the binary wrote against
# `schema/access-log-record.schema.json`.
#
# Drills, observed: a user config inside the repository accepted by the
# config reader fails `safix-access-log-repository-cannot-disable` ("a read
# under a config inside the repository was accepted"); `SAFIX_ACCESS_LOG=off`
# turning the log off in `access::config` fails `safix-access-log-repository`,
# whose configured log is then never written.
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

      mode = name: test: integration.runOne config.checks.safix-integration name "access_log" test;
    in
    {
      checks = {
        # A read is one record, written before the decryption, and no record
        # and no form of `safix log` carries the value, its SHA-256 or its base64.
        safix-access-log-canary = mode "safix-access-log-canary" "a_read_is_recorded_without_its_value";

        # `view` by name, a rested preview, a picker choice and `edit` each
        # write their record, and none carries the value.
        safix-access-log-reading-verbs = mode "safix-access-log-reading-verbs" "every_reading_verb_records_without_the_value";

        # A coding agent is refused a value without --reason, SAFIX_REASON is
        # not taken in its place, and both refusals are recorded.
        safix-access-log-agent-reason = mode "safix-access-log-agent-reason" "an_agent_needs_the_flag";

        # A repository raises the requirement and the user's config cannot
        # lower it.
        safix-access-log-repository-raises = mode "safix-access-log-repository-raises" "a_repository_raises_the_requirement_and_the_user_cannot_lower_it";

        # A config inside the working tree is refused, so a checked-in file
        # cannot turn the log off.
        safix-access-log-repository-cannot-disable = mode "safix-access-log-repository-cannot-disable" "a_repository_cannot_turn_the_log_off";

        # A log the user's config enables and places outside the repository,
        # at a level the user raised, holds against the repository's declared
        # level, its state directory, guessed variables and the declaration file.
        safix-access-log-repository = mode "safix-access-log-repository" "a_repository_cannot_disable_a_user_enabled_log";

        # A log that cannot be written refuses the read before decryption
        # unless the user's own config says warn.
        safix-access-log-unwritable = mode "safix-access-log-unwritable" "an_unwritable_log_refuses_unless_the_user_says_warn";

        safix-access-log-first-note = mode "safix-access-log-first-note" "the_first_record_names_the_log_once";

        safix-access-log-unreadable-line = mode "safix-access-log-unreadable-line" "an_unreadable_line_is_reported_by_number";

        safix-access-log-identity-backup = mode "safix-access-log-identity-backup" "an_identity_backup_is_recorded_first";

        safix-access-log-silent-verbs = mode "safix-access-log-silent-verbs" "verbs_that_reveal_nothing_record_nothing";
      };
    };
}
