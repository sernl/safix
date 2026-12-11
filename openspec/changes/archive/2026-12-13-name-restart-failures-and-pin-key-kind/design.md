# Design

## Context

Three findings share `install.rs`, `staging.rs` and `identity.rs`, and each is a case of the runtime reporting less than happened, or doing other than was asked.
The darwin post-publication path was fixed first: `kickstart` attempts every label and names each one left on old values in one refusal.

## Decisions

### D1. systemctl runs once per unit

The Linux path ran `systemctl --no-block <verb> -- <units...>` once per verb and returned on the first non-zero status.
systemctl's status for a run naming several units does not say which one failed, so a refusal naming the unit needs one run per unit.
`systemctl_hooks` takes the program as a parameter, as `kickstart` does, so a test stands a recording script in for systemd; `propagate` reads `SAFIX_SYSTEMCTL` and passes it.
Both paths build their refusal through one function, `hook_refusal`, so the wording cannot drift between platforms.
The darwin test fixture becomes `program_fixture(directory, name, body)`, keeping its probe guard against `ETXTBSY`.

Rejected: one run per verb, then a second pass per unit on failure.
It runs units twice and still cannot name a unit systemctl could not be run for.

### D2. `upload --to` takes the acknowledgement; `--directory` refuses it

`upload --to` stages the key in a tarball, so it takes `--allow-disk-staging` with the meaning, refusal (`safix::staging_not_memory_backed`) and help wording of `run`, `generate`, `edit`, `rotate` and `enroll`.
`upload --directory` writes straight into the named tree and stages nothing, so the flag there is a usage error, as `rotate --due --dry-run` refuses it where nothing stages.
Every other caller of `Staging::establish` was checked: `edit`, `generate` (and `rotate` through it), `enroll` and `run` take the flag; `upload` was the only one that did not.

### D3. The age kind is asked for by name and read back

age 1.3.0 added `-pq`; age 1.4.0 made hybrid the unflagged default and documents `-pq=false` for classic.
Both accept `-pq=true` and `-pq=false` (Go's boolean flag syntax), observed against the flake's pinned age 1.3.2 and the host's age 1.4.0.
`generate_age` reads `age-keygen --help` and passes `-pq=true` or `-pq=false` when the help names `-pq`; an older `age-keygen` gets no flag, because it would refuse an unknown one, and mints classic.
After the mint, the recipient is classified with `ciphertext::is_hybrid_recipient`; a kind other than the one asked for is `Error::KeygenKindMismatch` (`safix::keygen_kind_mismatch`), raised before `append_age_identity`, so the private half never reaches disk.

Rejected: passing `-pq=false` unconditionally.
It turns a pre-1.3 `age-keygen` into an opaque `key_management` failure for a request it could have honoured.

Rejected: parsing `age-keygen --version`.
A wrapper or a distribution build can print anything there, and the help is what states which flags are accepted.

### D4. Test fixtures pin the classic kind

The harness mints alice, bob, a stranger and the proof's stand-in identities with `-pq=false`, so a fixture's recipients do not depend on the age on `PATH`; age refuses to encrypt one file to a classic and a hybrid recipient together, which is what failed `migrate` and `raw_age_roster` under age 1.4.0.

## Where plaintext exists

No new place.
The systemctl change touches no value.
`upload --to` under the acknowledgement stages the host key it already staged, now possibly on a disk-backed root, where an unlink leaves its bytes in free blocks; that is what the flag's name and help state, and without the flag nothing is staged on disk.
A refused mint holds the minted private half in zeroizing memory only, and drops it.
