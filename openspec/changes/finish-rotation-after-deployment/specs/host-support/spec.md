## ADDED Requirements

### Requirement: Schedule daily user rotation on OpenRC

On OpenRC, `host setup --user --rotate DIR` SHALL register a daily job with the system cron daemon.
Status SHALL report the schedule and removal SHALL leave unrelated cron jobs unchanged.

#### Scenario: Remove a schedule

- **WHEN** a user with an existing cron job sets up rotation and later removes safix
- **THEN** the daily rotation job disappears and the existing job remains
