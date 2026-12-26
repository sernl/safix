# Tasks

## 1. The declared target

- [x] 1.1 Accept `deploymentTarget: "declared"` with each entry's `destination.user`, and refuse `deployment`, `templates` and `deploymentOutput` beside it.
- [x] 1.2 Land every value in its declared placement in one commit, verified with the plan's target identities, or land nothing.
- [x] 1.3 Refuse a plan whose recipients differ from the declared audience, a different value already held, and a second run.

## 2. Verification

- [x] 2.1 Verify `cargo test -j 2 -p safix --locked --test migrate_plan -- an_agenix_rules_file_lands a_candidate_the_target_cannot_open a_declaration_wider_than_the_plan`.
- [x] 2.2 Verify `openspec validate migrate-into-declared-entries --strict`.
