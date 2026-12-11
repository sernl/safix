# Tasks

## 1. A card tool prompts only on the wrapper's terminal

- [x] 1.1 Add `pty::SessionLeader`, `pty::lead_session` and the internal `__card-session -- <absolute program> <arguments>` entry point, reached by argument before any of the command's own setup; listed in `grammar.rs` as internal and named by no verb.
- [x] 1.2 Run every prompted card drive through the leader: the tool resolved to an absolute path first, the same arguments, environment and directory; no leader, or a leader that cannot make the session, refuses with `safix::card_session_unavailable` and runs nothing.
- [x] 1.3 Give the card stub a mode that prompts on `/dev/tty` when it opens, as `getpass` does, and add the enrollment tests for a run whose session is controlled by the operator's terminal and for one with no terminal of its own; the operator's terminal holds a line no tool may read.
  Drill: running the tool through `env` instead of the leader (a plain spawn into the run's session) turned `a_card_tool_prompting_on_dev_tty_is_answered_by_the_wrapper_and_not_the_operator` red: the tool read `CANARY-typed-on-the-operators-terminal` as its PIN, then stalled; "the five ykman prompts were not each answered exactly once", left 1, right 5.
  The run with no terminal of its own stayed green under that drill, as it should: with no controlling terminal `getpass` falls back to its standard streams.
- [x] 1.4 Add `the_card_session_leader_runs_nothing_without_a_terminal` (status 125, the leader's line, the program never run), the unit tests `without_a_session_leader_the_command_is_not_run` and `a_leaders_refusal_needs_both_its_status_and_its_line`, and `the_card_session_word_is_offered_nowhere` in the completions suite.

## 2. Enrollment survives running as a session leader

- [x] 2.1 Open the wrapper's pseudo-terminal slave with `O_NOCTTY`.
- [x] 2.2 Add `run_leading_a_session` to the harness and `a_run_leading_its_own_session_drives_every_card_tool_to_the_end`.
  Drill: dropping `NOCTTY` from the slave's open turned it red with `left: Some(129)`, `right: Some(1)`; restored, green.

## 3. Verification

- [x] 3.1 Ordinary runs (each suite a child of a non-leading `bash`): `safix_core enroll::` 51 passed, `enrollment` 18 passed, `completions` 15 passed.
- [x] 3.2 `openspec validate run-card-tools-in-their-own-session --strict`: valid.
