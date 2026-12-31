---
title: "Migrating from sops-nix and agenix"
---

## What you will have

This page moves secrets you keep with agenix, agenix-rekey or sops-nix into entries a safix repository declares.
At the end each value sits in a safix entry, encrypted to the same people and machines it was encrypted to before, verified byte for byte, and committed in one commit; a receipt records what was verified; and every original file is where it was, unchanged.

The walk has three steps:

1. `safix migrate plan` reads the old tool's configuration and writes a plan and the declarations it lands in.
2. You review the declarations, put them in the repository and let `safix fix` write the policy.
3. `safix migrate` decrypts each value, writes it into its entry, reads it back, and commits.

Nothing is decrypted until the third step, and nothing is published unless every value has verified.

## Walk it with agenix

The commands below build a small agenix repository after agenix's own example, `example/secrets.nix`, and migrate it.
Run them in an empty directory with `safix`, `age`, `ssh-keygen`, `git` and `nix-instantiate` on `PATH`.

Step 1: Make two people's keys:

```console title="examples/migrating-from-agenix/walk.sh#keys"
$ mkdir keys legacy repo migration
$ ssh-keygen -q -t ed25519 -N '' -f keys/user1
$ ssh-keygen -q -t ed25519 -N '' -f keys/user2
$ user1=$(cut -d' ' -f1,2 keys/user1.pub) user2=$(cut -d' ' -f1,2 keys/user2.pub)
```

Step 2: Save agenix's rules as `legacy/secrets.nix`.
`-leading-hyphen-filename.age` is agenix's own example of a file name, and it is not a name safix declares, which step 4 deals with:

```nix title="examples/migrating-from-agenix/secrets.nix"
let
  user1 = "@user1@";
  user2 = "@user2@";
in
{
  "secret1.age".publicKeys = [
    user1
    user2
  ];
  "secret2.age".publicKeys = [ user1 ];
  "-leading-hyphen-filename.age".publicKeys = [
    user1
    user2
  ];
  "armored-secret.age" = {
    publicKeys = [ user1 ];
    armor = true;
  };
}
```

Put the two keys in it and encrypt a value for each file, as `agenix -e` would:

```console title="examples/migrating-from-agenix/walk.sh#legacy"
$ sed -i -e "s|@user1@|$user1|" -e "s|@user2@|$user2|" legacy/secrets.nix
$ printf one | age -r "$user1" -r "$user2" -o legacy/secret1.age
$ printf two | age -r "$user1" -o legacy/secret2.age
$ printf three | age -r "$user1" -r "$user2" -o legacy/-leading-hyphen-filename.age
$ printf four | age -a -r "$user1" -o legacy/armored-secret.age
```

Step 3: Say whose each key is.
safix does not guess: a key the subjects file does not name is refused, with every secret that uses it:

```console title="examples/migrating-from-agenix/walk.sh#subjects"
$ printf '[users.user1]\nkeys = ["%s"]\n\n[users.user2]\nkeys = ["%s"]\n' "$user1" "$user2" >keys/subjects.toml
```

Step 4: Generate the plan.
Without `--rename`, the run is refused with `-leading-hyphen-filename is not a name safix declares; pass --rename '-leading-hyphen-filename.age=<name>'`, and writes nothing:

```console title="examples/migrating-from-agenix/walk.sh#plan"
$ safix migrate plan --from agenix --rules legacy/secrets.nix --subjects keys/subjects.toml --source-identity keys/user1 --out migration --rename -leading-hyphen-filename.age=leading-hyphen
```

The run prints each subject, each entry with who holds it and who it is shared with, and what is not carried, here agenix's `armor`.
`migration/` now holds `plan.json`, `declarations.nix` and `declarations.toml`:

```toml
[users.user1]
recipient = "ssh-ed25519 AAAA…"

[users.user2]
recipient = "ssh-ed25519 AAAA…"

[profiles.default]
leading-hyphen = { format = "age", held_by = "user1", shared_with = ["user2"] }
# armored-secret: armor = true is not carried: safix writes binary raw age
armored-secret = { format = "age", held_by = "user1" }
secret1 = { format = "age", held_by = "user1", shared_with = ["user2"] }
secret2 = { format = "age", held_by = "user1" }
```

Step 5: Put the declarations in a repository and let safix write the policy:

```console title="examples/migrating-from-agenix/walk.sh#declare"
$ cd repo && git init -q
$ cp ../migration/declarations.toml safix.toml
$ git add safix.toml && git commit -qm 'declare the migrated secrets'
$ safix fix --yes && git add -A && git commit -qm 'safix policy'
```

In a flake, add `migration/declarations.nix` to the modules your flake hands `safix.lib.mkVault` instead, and run `safix fix` the same way.

Step 6: Migrate:

```console title="examples/migrating-from-agenix/walk.sh#migrate"
$ safix migrate ../migration/plan.json
Migration complete: 4 entries written into their declared placements, 0 already held; the receipt is …/migration/receipt.json, and every source was retained.
```

The run made one commit, `chore(safix): migrate 4 entries from plan.json`.
`safix check` reports no drift, `user2` can open `secret1` and not `secret2`, and every file under `legacy/` is byte for byte what it was.

The check `safix-example-walk-migrating-from-agenix` runs `examples/migrating-from-agenix/walk.sh`, the file these blocks are quoted from, and checks each of those claims after it.

## Hosts, machines and groups

With `--hosts` or `--flake`, the hosts' own configurations name the entries and say where they land.
For agenix, each enabled `age.secrets` entry names the value its `file` reads and carries its `path`, `mode`, `owner` and `group` where they differ from agenix's defaults; a rules path no host reads keeps its file name.
A host's key in a rules file is a machine, which you name in the subjects file:

```toml
[machines.system1]
key = "ssh-ed25519 AAAA…"
```

An entry encrypted to a machine, or to every member of a group the subjects file declares, is granted to that machine or group in both declaration files.

```console
$ safix migrate plan --from agenix --rules secrets.nix --flake . \
    --subjects subjects.toml --out migration
```

What is evaluated, and with which restrictions, is in [Generating a plan](../reference/migration-plan.md#what-is-evaluated-and-how).

## Coming from agenix-rekey

agenix-rekey keeps each secret twice: a `rekeyFile` encrypted to the master identities, and copies rekeyed for each host.
With `storageMode = "local"` the copies sit under `age.rekey.localStorageDir`, which the example configuration sets to a directory per host; with `storageMode = "derivation"` they sit in `age.rekey.cacheDir` and the Nix store.
The `rekeyFile` is the source; the copies are derived, and are neither migrated nor deleted.

```console
$ safix migrate plan --from agenix-rekey --flake . --holder alice --out migration
```

Each host's `hostPubkey` is a machine named after the host, the master identities' keys are `--holder`'s, and `extraEncryptionPubkeys` become that person's recovery recipients.
A secret every host marks `intermediary` is declared [`intermediary`](../reference/declarations.md#flakesafixcataloguenameintermediary) and granted to no host, as agenix-rekey does not rekey it for the host.
A host still on agenix-rekey's placeholder key is refused.
The built-in generators become typed safix generators, listed in [the reference](../reference/migration-plan.md#generating-a-plan); a generator script runs outside any sandbox and is reported rather than carried.

A master identity protected by a passphrase is opened once: `safix migrate` asks for the passphrase on the terminal, and the unlocked identity stays in its memory for the run and is written to no file.
A YubiKey or FIDO2 master identity is read by `age` and `sops` through its plugin, `age-plugin-yubikey` or `age-plugin-fido2-hmac`, which has to be on `PATH` and asks for its own PIN or touch; neither has been observed in a migration here.

## Coming from sops-nix

```console
$ safix migrate plan --from sops-nix --flake . --sops-config .sops.yaml \
    --subjects subjects.toml --out migration
```

Each `sops.secrets` entry's audience is read from the metadata of the SOPS file it names, and a key nothing names is refused with the anchor `.sops.yaml` gives it, such as `&admin_bob`.
A file with several key groups, a Shamir threshold or a cloud KMS key is refused, because a safix audience cannot express it.
A key such as `myservice/my_subdir/my_secret` is not a safix name; the refusal gives the `--rename` to pass, `example.yaml#myservice/my_subdir/my_secret=<name>`.
`restartUnits` and `reloadUnits` carry over, and `neededForUsers = true` becomes `needed_for = "users"` in TOML or `neededFor = "users"` in Nix.
Numeric secret owners and groups are reported for you to translate to names.
Check `machines.<host>.templates` for public sops-nix templates and the report for any template marked as omitted.
If you use the Nix scaffold instead, declare these under `safix.templates` on the host.

## What the run verifies before it publishes

Each value is written into a candidate of its declared file, and every candidate is decrypted again with the plan's `targetIdentities` alone and compared with the source byte for byte.
Those identities are explicit on purpose: ambient keys cannot satisfy the check, because a key that happened to be lying around would let a wrong write pass.
Before anything is written, the plan's `recipients` must equal the audience the declarations give each entry, so a migration cannot quietly widen or narrow who reads a value.

A failure at any step puts every file back and publishes nothing.
An entry already holding the same value is left and reported; one holding a different value is refused.
Sources are retained on every path, so the originals stay the recovery path until you remove them yourself.

## Plans that write files instead

A plan whose `deploymentTarget` is `safix`, `sops-nix` or `agenix` writes new ciphertext files, a module declaring how each deploys, and a receipt, at paths the plan names, rather than into declared entries.
It is written by hand; every field is in [The migration plan](../reference/migration-plan.md):

```json
{
  "version": 1,
  "sourceIdentities": { "ageKeyFile": "/home/alice/keys/source.txt" },
  "targetIdentities": { "ageKeyFile": "/home/alice/keys/target.txt" },
  "entries": [
    {
      "name": "service-token",
      "source": { "path": "old/token.age", "format": "age", "key": "" },
      "destination": { "path": "new/token.binary", "format": "binary", "key": "" },
      "recipients": ["age1TARGET..."],
      "deployment": { "path": "/run/service/token", "mode": "0400", "restartUnits": ["service.service"] }
    }
  ],
  "deploymentTarget": "safix",
  "deploymentOutput": "new/deployment.nix",
  "receipt": "new/receipt.json"
}
```

Create the destination directories first, run `safix migrate plan.json`, and import the generated module beside the consumer it targets.
The module declares deployment and nothing else; private identities stay yours to configure, as [`safix.identity.keyFile`](../reference/profile-options.md#safixidentitykeyfile) describes.
Encrypted sources are copied into the Nix store where the module names them, and no plaintext and no private identity is.

The agenix target is written for agenix 0.18.0 or later and names a group for every entry.
Under the sops-nix target, a JSON destination whose key is nested with `/` needs sops-nix at or after commit `311ef94` (2026-10-09), and a destination encrypted to an SSH public key opens only with `sops.age.sshKeyFile` or `sops.age.sshKeyCmd` set, which exist from sops-nix commit `59705de` (2026-11-06) on.

### Recovering an interrupted run

A file-writing run that is killed part-way leaves a journal at the receipt's path plus `.journal`, recording the plan and each output already published; it holds no plaintext and no digest of plaintext.
Rerun the same plan to resume: each recorded output is re-verified and kept, the rest are published, and the journal is removed last.
`safix migrate --abandon plan.json` instead removes exactly the outputs the journal records and still match their records, then the journal.
A journal for another plan, and a recorded output that changed, are refused by name.
The tests `a_rerun_finishes_what_the_crash_left` and `abandoning_removes_only_what_the_journal_proves` in `crates/safix/tests/migrate.rs` run both.

A plan into declared entries writes no journal: it commits once, or puts everything back.

## RSA host keys

agenix encrypts to whatever SSH public key a rule names, so a host that has only an RSA host key has its files wrapped to an `ssh-rsa` line.
safix accepts that line as the machine's recipient, `flake.safix.machines.<name>.recipient = "ssh-rsa AAAA…"`, and as a recipient in a migration plan.
The key must be 2048 bits or more, the smallest age and sops encrypt to; a smaller `ssh-rsa` recipient is refused with `safix::rsa_recipient_too_small` before anything is written, and the remedy is a new host key (`ssh-keygen -t rsa -b 4096`, or better an ed25519 key).

The host decrypts with the RSA key only when its profile says so, because the default derives from ed25519 host keys alone: set `safix.identity.deriveHostKeyTypes = [ "ed25519" "rsa" ];`.

An RSA key is not converted to an age identity; the installer hands its path to sops and age, which decrypt with it directly.
`safix upload <machine> --identity <rsa-private-key>` writes it to `etc/ssh/ssh_host_rsa_key`, and refuses a key whose public half is not the declared `ssh-rsa` line.
Once the host also has an ed25519 key, declare its `ssh-to-age` form as the recipient, run `safix fix`, and drop `"rsa"` from the list.

## A note on `secrets.nix`

agenix 0.16.0 renamed its rules file from `secrets.nix` to `agenix-rules.nix` and still discovers a `secrets.nix` in the working directory as a legacy rules file.
safix's own NixOS example also names its declarations `secrets.nix`, so running `agenix` beside it picks up safix's declarations as its rules.
Run `agenix` from another directory, or select its rules file with `AGENIX_RULES`.

## What can go wrong

Everything below refuses rather than dropping what it cannot express, under `safix::migration_refused`, with the message naming which it hit:

- a key no subject names, a key named as both a person and a machine, or a person named only by card keys;
- a name safix cannot declare, or two sources reaching one name;
- two hosts placing one secret differently;
- an output that already exists, from `migrate plan` or from `migrate`;
- recipients that differ from an entry's declared audience;
- an entry holding a different value already;
- a passphrase-protected identity with no terminal to ask on;
- an unknown field anywhere in a plan;
- for the file-writing targets, a format the destination cannot represent, a keyed binary or empty value under sops-nix, and a template or service hook under agenix.

Every code is listed in [Refusals](../reference/refusals.md).
