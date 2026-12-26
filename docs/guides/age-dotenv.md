---
title: "Syncing with an age-encrypted dotenv file"
---

## What you will have

This page shows you how to keep a safix entry and one line of a dotenv file encrypted with age from drifting apart, which is the file secretspec's `age` provider keeps.
At the end one mapping names both sides, `safix audit age-dotenv` says whether they agree, and `safix sync age-dotenv` converges the side that has not moved.

What every target shares, the modes, the conflict rule and the cross-store hub, is in [Syncing to password managers](syncing-password-managers.md).

## Read this before you let safix write the file

**A write replaces the file's recipients with the list you declare.**
The file is one ciphertext, so changing a line means encrypting every line again, and age encrypts to exactly the recipients it is given.
Anyone who could open the file before and is not on your list loses access at the next write.
safix cannot warn you: an age file does not say who its recipients are, and decrypting it proves the bytes, not the audience.

So ask every person and machine that reads the file for their recipient, and keep the list complete.

## What you need

- `age`, which safix already uses.
- An age identity of yours that opens the file.
  safix reads it with the file `SOPS_AGE_KEY_FILE` or `SAFIX_AGE_KEY_FILE` names, else `sops/age/keys.txt` in your configuration directory, and with the SSH keys `SAFIX_AGE_SSH_KEY_PATHS` names.

## Declare the file and a mapping

```nix
{
  flake.safix.ageDotenv = {
    files.team = {
      path = "deploy/team.env.age";
      allRecipientsAfterWrite = [
        "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p"
        "age1lggyhqrw2nlhcxprm67z43rta597azn8gknawjehu9d9dl0jq3yqqvfafg"
      ];
    };
    mappings.api-token = {
      mode = "safix-to-age-dotenv";
      safix = {
        user = "alice";
        name = "api-token";
      };
      ageDotenv = {
        file = "team";
        key = "API_TOKEN";
      };
    };
  };
}
```

In a `safix.toml` the same file and mapping are:

```toml title="modules/flake/checks/declaration-file/fixtures/guide-stores/safix.toml#age-dotenv"
[age-dotenv.files.team]
path = "deploy/team.env.age"
all_recipients_after_write = [
  "age1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p",
  "age1lggyhqrw2nlhcxprm67z43rta597azn8gknawjehu9d9dl0jq3yqqvfafg",
]

[age-dotenv.mappings.api-token]
mode = "safix-to-age-dotenv"
safix = { user = "alice", name = "api-token" }
age-dotenv = { file = "team", key = "API_TOKEN" }
```

`path` is an absolute path, a path under `~/`, or one relative to your repository root.
`allRecipientsAfterWrite` takes age recipients and SSH public keys.
Leave it out where you only pull from the file: `age-dotenv-to-safix` needs no list, and every other mode is refused without one.

## Run it

```console
$ safix audit age-dotenv
safix: api-token  alice.api-token <-> team#API_TOKEN safix-to-age-dotenv  diverged
  safix sync age-dotenv api-token
$ safix sync age-dotenv
safix: api-token  alice.api-token -> team#API_TOKEN  safix-to-age-dotenv  updated
$ age --decrypt -i ~/.config/sops/age/keys.txt deploy/team.env.age
```

The last command prints the whole file, with the one value changed.
safix commits nothing for this file.

## The four modes here

| mode | what it does | needs the list |
|---|---|---|
| `safix-to-age-dotenv` | the line follows safix | yes |
| `age-dotenv-to-safix` | safix follows the line, through the write path a hand-set value takes | no |
| `two-way` | whichever side changed since the last agreement wins; both changed is a conflict that writes nothing | yes |
| `backup` | safix's value is written where the file has no such key, and a value that differs is reported, never overwritten | yes |

A two-way mapping remembers its last agreement in a comment inside the encrypted file, `# safix-sync-state API_TOKEN ...`, holding a salted, slow hash of the agreed value.
Every dotenv reader skips it.
A tool that rewrites the file without its comments loses the record, and the next change on one side is then reported as a conflict rather than guessed.

## What a write keeps

safix changes the bytes of one value.
Every other line, comment and blank line stays as it was, and so do the `export`, the spacing and the trailing comment on the line itself; a new key is added at the end.
A value is written bare where nothing in it means anything to a reader, else in single quotes, else in double quotes.
An armored file stays armored, and the file keeps its permissions.

The plaintext crosses to and from `age` on standard input and standard output and is never written to disk; the recipients, which are public keys, are in the argument vector.
Before the file is replaced, safix decrypts the new one with your own identity and compares it with what it meant to write.

No line is ever removed, and removing a mapping leaves its line in the file.

## What it refuses

- A mode that writes the file, where `allRecipientsAfterWrite` is empty: at evaluation, and again at run time.
- A list none of your own identities is on, because that write would lock you out.
- A list mixing post-quantum recipients (`age1pq1...`, `age1tagpq1...`) and classic ones, which age refuses to encrypt one file to.
- A file that is not there, that no identity of yours opens, or that is encrypted with a passphrase.
- A key the file assigns twice, because dotenv readers disagree on which wins.
- A mapped value dotenv readers disagree on, such as one holding `$` outside single quotes.
  Such a value under another key is left alone.
- A value no dotenv spelling carries alike everywhere: one holding both `'` and `$` or a backtick, a carriage return, or bytes that are not UTF-8.
- A declared field: a line is a key and a value.

The refusal codes are under [Registered store targets](../reference/refusals.md#registered-store-targets).

## What was observed and what was not

Every claim above is checked on every build by `checks.safix-age-dotenv` against the `age` this repository pins, with files the test encrypts itself.
secretspec was not run against a file safix wrote.
A passphrase-encrypted file is recognised by its header; the test writes that header itself, because `age` asks for a passphrase only on a terminal.
