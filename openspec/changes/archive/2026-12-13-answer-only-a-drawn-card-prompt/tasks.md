# Tasks

## 1. Answer a prompt only once it is drawn

- [x] 1.1 In `crates/safix-core/src/enroll/pty.rs`, count as prompt text only non-whitespace output on the line the tool has not ended, and reset it on every newline and after every answer.
  Done: `cargo test -p safix-core --lib -- enroll::pty` passed 11.
- [x] 1.2 Add the unit test `commentary_before_echo_goes_off_does_not_stand_in_for_the_prompt`: a line of commentary, echo off, a pause, the prompt, and echo held off after the read.
  Drill: making the newline reset unreachable (`*byte == 0xff`) turned it red with `CardPinRejected { serial: "12345678" }`; restored, green.
- [x] 1.3 Reproduce and re-measure under CPU starvation (test pinned to one CPU at `chrt -i 0` beside a `yes` on the same CPU).
  Before: `the_prompt_is_answered_once_and_the_answer_reaches_the_command` failed 1 of 30 with `CardPinRejected`; `enrollment` `a_rejected_pin_aborts_after_one_attempt` failed with "more than one attempt was made, left 0 right 1" in 4 of the first ~16 runs; `a_person_with_no_custody_record_is_refused_before_the_recipient_is_wired` failed 9 of 30 with output ending at the generator's PIN prompt.
  After: `the_prompt_is_answered_once_and_the_answer_reaches_the_command` 0 of 30.
  After, with the test pinned to one CPU (`taskset -c 0`) beside a pinned `yes`: `a_rejected_pin_aborts_after_one_attempt` 0 of 30 and `a_person_with_no_custody_record_is_refused_before_the_recipient_is_wired` 0 of 30.
- [x] 1.4 Give the pty unit tests an idle limit of 120 s (`PATIENT`), so a shell starved for many seconds is not refused as stalled; the stall test keeps its own 300 ms limit.
