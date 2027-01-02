# Design

## Context

`safix import --declare` adds names found in a file to `safix.toml`.
A single secret, a generated one, or any secret in a Nix project starts with editing a file by hand.

## Decisions

`safix add [USER] NAME` declares one entry and gives it a value in one step, in `safix.toml` and in Nix.

- With `--type TYPE` and `--option KEY=VALUE`, safix generates the value; a key type also declares its public half with `--public NAME`.
- Otherwise it asks for the value as `set` does, or reads standard input.
- `--description`, `--rotation POLICY`, `--share-with NAME`, `--machine NAME` and `--profile NAME` fill in the declaration.
- Open: add `--expires DATE` after both resolvers support the entry field and validate dates.
- `--no-value` declares the entry only.
- Only an explicit `--allow-disk-staging` accepts a disk-backed temporary directory for a generator that needs files, as for `generate`.
- On a terminal, `safix add` without a name asks for these in plain words, shows the result and confirms.

Use the existing editors for both formats rather than a second writer, and the existing paths of `set` and `generate` for the value.
Keep every byte of the file that is not part of the insertion.
Load the edited declarations with the normal resolver before anything is replaced.
Validate everything, including the type's options, the policy and the readers, before asking for a value.
Commit the declaration, the policy and the value together; if the value cannot be stored, put the declaration back.
Prepare the proposal in the private checkout shared with `removeuser`.
Check the original checkout and its Git revision again before publishing.
Keep only file digests, Git revisions and the operation identity in the recovery journal shared with rotation and removal.
After an interruption, `check` and `list` direct the user to repeat the command.
Readers can still use entries that verify but never repair the checkout.
For addition, removal and service rotation, a reader checks every signature and every version already trusted.
It does not record a newer version while a private recovery record is present: the next writer may still take that version back.
Only a record in the user's Git directory, bound to that directory and the recorded changes, counts.
Reject damaged, foreign or non-private records instead of reading provisionally.
An interrupted 0.10 service rotation has no checkout binding, so resume it before reading signed files.
After recovery the resulting signed state advances local trust as usual.
An editing command repairs the checkout first, without asking for a password or signing key.
Repeating an addition completed by recovery succeeds without storing a second value.
Never accept a value as an argument; say why when somebody tries.
Refuse an existing name and point to `set` or `rotate`.
When a Nix declaration is not in a shape the editor knows, print the exact lines to add and where.

Show the one command that uses the new secret next.

## Evidence required

- Every generator type, both formats, all options alone and together, inside a vault, and in a signed project.
- Comments, ordering, inline tables, dotted keys and split Nix modules stay as they were.
- Cancelling at the prompt, closing the terminal and a refused commit leave no trace.
- Killing the writer at each installation, index update and commit in TOML, Nix, a signed project and a vault recovers one complete state.
- An edit made during encryption survives unchanged.
