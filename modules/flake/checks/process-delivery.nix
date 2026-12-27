# `safix run` and `safix env`, one claim per check, each run out of the
# integration suite `checks.safix-integration` compiles once.
{ ... }:
{
  perSystem =
    {
      config,
      lib,
      pkgs,
      ...
    }:
    let
      integration = import ./integration.nix { inherit pkgs; };

      run = name: test: integration.runOne config.checks.safix-integration name "process_delivery" test;
      env = name: test: integration.runOne config.checks.safix-integration name "env_formats" test;
      fallback =
        name: test: integration.runOne config.checks.safix-integration name "store_fallback" test;
    in
    {
      checks = {
        # A child killed by a signal leaves no staged file behind.
        # Drill: exiting with the child's status before the delivery is
        # dropped turns it red on the leftover root.
        safix-run-killed-child = run "safix-run-killed-child" "no_file_survives_a_killed_child";

        # A root left by a run killed with SIGKILL is removed by the next run
        # on the same mount.
        # Drill: deleting the orphan sweep turns it red.
        safix-run-orphan-sweep = run "safix-run-orphan-sweep" "a_killed_runs_root_is_swept_by_the_next";

        # The variables naming the decrypting identity are not handed to the
        # child unless --inherit-identity is given.
        # Drill: skipping the identity removal turns it red.
        safix-run-identity = run "safix-run-identity" "the_identity_is_withheld_unless_asked_for";

        # SIGTERM to safix reaches the child exactly once, and run exits with
        # the child's status.
        safix-run-signals = run "safix-run-signals" "a_termination_reaches_the_child_once";

        # Every mask command reaches standard output before the runner's
        # environment file is opened: the file is a FIFO the test opens only
        # once the masks have arrived.
        # Drill: writing the append before the masks turns it red on the
        # timeout.
        safix-env-gha-order = env "safix-env-gha-order" "gha_masks_every_line_before_appending";

        # env refuses a terminal on standard output in every format, and
        # nothing reaches the terminal or the runner's file.
        # Drill: disabling the terminal test turns it red.
        safix-env-terminal = env "safix-env-terminal" "a_terminal_is_refused";

        # An entry safix holds a value for is delivered without starting a
        # store it falls back on.
        safix-fallback-stored = fallback "safix-fallback-stored" "a_stored_value_wins_and_starts_no_store";

        # A store that is signed out, sealed or refuses ends the run, and the
        # next store is not asked.
        # Drill: answering a refused read as an absent item turns it red.
        safix-fallback-stops = fallback "safix-fallback-stops" "a_store_that_cannot_answer_ends_the_run";

        # A server only the repository names is refused with no client started.
        # Drill: returning from the comparison without judging it turns it red.
        safix-fallback-server = fallback "safix-fallback-server" "a_declared_server_is_asked_only_where_the_operator_names_it";
      }
      # Linux only, as the two tests are. The canary scan reads every argument
      # vector and two environments out of `/proc`, which darwin does not have
      # and whose environments it shows no unprivileged reader. The foreground
      # interrupt needs the run to lead a session, which the suite starts through
      # util-linux's `setsid`, a program darwin does not ship. On darwin the
      # suite's `process_delivery` target says what it did not observe instead.
      // lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux {
        # A delivered value is in no process's argument vector and not in
        # safix's own environment, and is in the child's, which is what makes
        # the scan mean something.
        # Drill: appending the first delivered value to the child's arguments
        # turns it red on the argument-vector scan.
        safix-run-canary = run "safix-run-canary" "a_canary_reaches_no_argument_vector";

        # An interrupt typed at the terminal reaches the child once, and run
        # exits with the child's status.
        safix-run-foreground-interrupt = run "safix-run-foreground-interrupt" "a_foreground_interrupt_reaches_the_child_once";
      };
    };
}
