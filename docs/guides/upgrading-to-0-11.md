---
title: "Upgrading to 0.11"
---

## A rotation was interrupted in 0.10

First compare `git rev-parse HEAD` with the expected commit from a trusted source and check which password the service accepts.
If either is uncertain, stop: a real rollback produces the same refusal.

In a signed project on 0.10.0 or 0.10.1, a read during an interrupted service rotation could make the clone remember a version that recovery later undid.
This can happen even if you read another secret in the same file.
After recovery, `safix get` reports `safix::signing_refused` and says a newer version was seen.
Upgrading prevents a repeat but does not clear a version the clone already remembers.

Once you have verified the restored state, `safix --allow-older get alice token` permits a single read without changing trust.
For a lasting repair, an authorized signer must review and sign the restored file named in the refusal, then check that an ordinary read succeeds:

```sh
safix sign secrets/safix/users/alice/secrets.yaml
safix get alice token > /dev/null
```

## Check values synced by 0.10

Before your next sync, check these mappings if you used safix 0.10.0 or 0.10.1:

- `pass`, `gopass` or `passage`: an empty password, or one whose final lines look like fields, such as `login: alice`.
  The reader can treat lines starting with `login: `, `url: `, `notes: ` or `tags: ` as fields instead of part of the password.
  `pass` could report success; `gopass` and `passage` could report failure after writing.
- `age-dotenv`, `sops-file` or `secret-service`: a successful write of an empty value could look like a missing value on the next read.
- `secret-service`: a write longer than 8192 bytes could leave just the first 8192 bytes in the keyring even though sync reported failure.
- Bitwarden and 1Password: check empty passwords.
  If 0.10 sent an empty value to Bitwarden or 1Password, look at the login: its password may be blank or missing.
  What the services themselves keep in that case was not tested.
  Put the intended value back on the authoritative side and run `safix audit` before the next sync.
- 1Password: 0.10 help incorrectly promised that JSON edits preserve passkeys.
  Check the history of any Login that safix edited and restore a previous version if necessary.
  Use a dedicated Login without a passkey.
  Safix now refuses to edit unmarked Logins unless you [accept possible passkey loss](syncing-password-managers.md#1password).

With the stores available and unlocked, run this in the declaration repository:

```sh
safix audit
```

This reads both sides without printing values or changing either copy.
Even 0.10.1 reports the silent `pass` and empty-value mismatches as `diverged` while the original remains in safix.
Resolve any `unjudgeable` results and run the audit again.
Agreement only means the two copies match now.
A `safix-to-…` push leaves the original in safix untouched, but `two-way` or `…-to-safix` may already have copied a shortened password back into safix.
If so, neither `audit` nor a dry run can reconstruct the original.
Check a known good revision or another trusted copy before syncing again.

Restore the complete value on the side your mapping reads from.
For a password that looks like fields, use a store that preserves the entire password or change the password at the service first.
For an intentional empty value, choose a store that distinguishes empty from absent, or set a non-empty replacement at the service.
For an oversized keyring item, move the complete value to a store that accepts its length.
If no trusted copy remains, replace the credential at the service rather than relying on a shortened copy.
With 0.11, preview the repaired mapping with `safix sync --dry-run` and check the proposed direction before syncing.
