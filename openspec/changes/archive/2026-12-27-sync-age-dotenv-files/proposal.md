# Proposal

## Why

secretspec's `age` provider and several deployment tools keep a whole dotenv file encrypted with age.
safix could not read a value out of one or put one in.

## What Changes

- An `age-dotenv` store target, declared under `flake.safix.ageDotenv`, with the four modes, converged by `safix sync age-dotenv` and compared by `safix audit age-dotenv`.
- Each file is declared once, by a name, with its path and the complete list of recipients it has after a write, `allRecipientsAfterWrite`.
- An age file does not say who its recipients are, so a mode that writes is refused where the list is empty, and a list that would lock out the writer is refused before the file is replaced.
- `age-dotenv` becomes a reserved mapping word.

## Impact

- `crates/safix-core/src/age_dotenv.rs`, new; `import/dotenv.rs` gains a writer of one line; `target_report.rs`.
- `modules/flake/safix/age-dotenv.nix`, new.
- `crates/safix/tests/age_dotenv.rs` and `checks.safix-age-dotenv`, new.
- `docs/guides/age-dotenv.md`, new.
