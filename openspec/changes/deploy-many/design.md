## Context

A standalone receiver already verifies and publishes one encrypted bundle atomically.
Each operator needs to see a bad installation before the same mistake reaches every server.

## Decisions

- Resolve destinations from the same machine records that supply tags, omit absent fields and sign the effective destination and selection rules.
  A separate inventory could disagree with the project.
- Hold prepared ciphertext in memory rather than rebuilding it after review or rereading it during transfer.
  Check all requested installations, combine changed plans into one question and verify the resulting proofs before starting SSH.
- Preserve name order, or use lexical order for automatic selection.
  Automatic selection excludes the names of system configurations without evaluating their bodies.
- Keep single-target SSH in the foreground for interactive authentication and live messages.
  Isolate multiple transfers from terminal interrupts and drain them before exiting.
  Use existing shared sessions and set a keepalive on new connections to detect a lost reply.
  A failed first installation stops the rollout even when later failures would be tolerated.
  Only an unambiguous connection failure allows a replacement first machine.

## Limits

A preview cannot know what is installed without contacting a server.
It shows the proposed outputs and approval differences, not remote state.
A lost acknowledgement requires checking host status, not an automatic retry.
