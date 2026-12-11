# Proposal

## Why

Three defects of the same shape: what the operator asked for, or was told, is not what happened.

After the installer publishes a new generation on Linux it restarts or reloads the units that declared an interest.
When systemctl refuses one, or cannot be run, the refusal names no unit and stops at the first failure, so later units are never attempted and the operator is not told that the new values are already published.
The darwin path was fixed for the same defect; Linux still has it.

`safix upload --to` stages the host key it seeds, and staging on macOS needs an explicit acknowledgement that a disk-backed root is acceptable.
`upload` takes no `--allow-disk-staging`, so on macOS it cannot run at all, though every other verb that stages takes the flag.

`safix keygen --kind age` and `safix init` mint with the `age-keygen` that `SAFIX_AGE_KEYGEN` names or `PATH` finds, and ask for a hybrid identity only by adding `-pq`.
age 1.4.0 mints a hybrid identity unflagged, so with it on `PATH` a plain run mints a hybrid identity where a classic one was asked for, and `--hybrid` changes nothing.

## What Changes

- A Linux post-publication hook runs systemctl once per unit and attempts every unit; one refusal states that the new values are published and names each unit not restarted or reloaded, with its verb and systemctl's exit status or the reason systemctl could not be run, in the wording the darwin refusal already uses.
- `upload --to` takes `--allow-disk-staging`, with the semantics, refusal and help wording of the other staging verbs; `upload --directory` stages nothing and refuses the flag.
- An age mint asks for the kind by name, `-pq=true` or `-pq=false`, from every `age-keygen` whose help names `-pq`, reads the minted recipient back, and refuses with the new code `safix::keygen_kind_mismatch` before appending anything when the kind is not the one asked for.
- The test harness mints its fixture identities as classic X25519 by name, so the suite's recipients do not depend on which age is on `PATH`.

Breaking for no surface that worked: the systemctl refusal's text grows, and a plain `keygen --kind age` or `init` under age 1.4 now mints the classic identity its help promised instead of a hybrid one.

## Capabilities

### Modified Capabilities

- `secret-installation`: a Linux hook failure names every unit left on old values.
- `plaintext-staging`: every verb that stages plaintext takes the acknowledgement.
- `identity-custody`: a minted age identity is the kind asked for, or nothing is minted, from `keygen`, `init` and the home-manager activation alike.
