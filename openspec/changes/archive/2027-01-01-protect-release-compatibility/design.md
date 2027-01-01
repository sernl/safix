## Context

Grammar, diagnostic codes, Nix options and JSON schemas are already enumerable.
The integration suite uses one binary and isolated identities.
The host workflow also has disposable machines on which services can run.

## Goals / Non-Goals

Protect the interfaces users write against, not Rust APIs or help wording.
Do not add compatibility modes or teach old programs new features.

## Decisions

Compare the evaluated grammar, codes, options and schema constraints to a reviewed floor rather than freezing generated help or requiring equality after additions.
Keep release tests separate from the single-runtime integration suite.
Use published archives pinned by digest rather than rebuilding old code with new tools.
Check observable outcomes and preservation of unrelated files, not equality of randomized ciphertext after a requested write.
Start each scenario at the first release able to create its inputs.

## Risks / Trade-offs

Structural checks cannot prove semantics.
Behavioral tests cover exit statuses, reading, editing, rotation, conflict resolution, installation and rollback.
An old program cannot be retrofitted to reject an extension it already ignores, so teams must upgrade all readers before enabling it.
