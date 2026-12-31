# Design

## Context

Git supplies up to three independent blobs per unmerged path, including when the working file has no markers.
A placement supplies a path, format and entry boundary, while the declarations supply the current audience.
These are trustworthy for an explicit resolution after review, not during an automatic merge.

## Goals and non-goals

Preserve independent edits, authenticated values and the association between generated files, without putting plaintext in Git, arguments, diagnostics or scratch files.
Do not commit, advance Git, resolve declarations or invent a decryption-free MAC check.

## Decisions

- Use index stages rather than parsing conflict markers or comparing ciphertext.
  Compare present values in memory and treat absence as a distinct state, including an absent base.
  Keep whole-file values atomic and follow declared boundaries in structured documents.
- Decide every choice before publishing, and use one final path set to verify encrypted replacements and stage only the resolved paths.
  Carry the chosen side's timestamps, definition and public files with the values, not whichever record has the latest time.
  Reject conflicting choices within one generator.
- Encrypt from scratch rather than updating an existing document under its inherited key.
  Refuse a declaration that would restore an observable removal from the base; never union the sides or take recipients from a creation rule.
- Install a local driver only on request.
  Use the current document's audience only after exact comparison with the other side.
  Leave cases requiring declaration context, including generated groups and uninspectable recipients, to explicit resolution.
- Keep stage numbers stable during rebase and show commit identities instead of guessing what a branch nickname means.

## Risks and trade-offs

An index without unmerged entries does not prove authenticity.
Only decryption authenticates the MAC, and native age hides the roster, so operators must inspect declaration changes.
Git cannot atomically replace a group of working files; keep the index unmerged until all replacements have been verified so a retry can use the original stages.
