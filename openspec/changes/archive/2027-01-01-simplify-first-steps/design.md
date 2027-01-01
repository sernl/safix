## Context

The help and the reference already enumerate commands and targets.
A declaration can change the file in which a value belongs, so adding a reader after writing the value can require writing it again.

## Goals / Non-Goals

Give Linux and Mac users the same checked path, without requiring Nix, a remote Git server or a real secret.
Do not add a command, a persistent setup flag or a warning to normal runs.

## Decisions

- Group the existing command list below five common commands so that search and completion still find every verb.
- Inspect only project markers and identity locations for a bare run, without evaluation or decryption.
- Declare both readers before encryption and verify that the colleague can use the committed value from a separate checkout.
- Keep evidence in the reference table and check labels against the command target list.
  The published sync/1 schema refuses additional target properties, so adding a JSON label would break existing validators.

## Risks / Trade-offs

A file at an identity location does not prove access.
Suggest listing names rather than claiming that decryption will work.
A real client talking to an imitation cannot prove compatibility with a hosted service.
