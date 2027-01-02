---
title: "Syncing with gopass and passage"
---

## What you will have

This page shows you how to keep a safix entry and an entry of a gopass or passage store from drifting apart.
At the end one mapping names both sides, `safix audit gopass` says whether they agree, and `safix sync gopass` converges the side that has not moved.

gopass and passage are both descendants of `pass`: gopass keeps several stores, encrypted with GnuPG or age, and passage keeps one, encrypted with age.
Each is its own target, reached through its own command, and everything below holds for both unless it names one.
What every target shares, the modes, the conflict rule and the cross-store hub, is in [Syncing to password managers](syncing-password-managers.md).

## What you need

- For gopass: `gopass`, with a store you already made or cloned.
- For passage: `passage`, a store, and your identities file at `~/.passage/identities` or where `PASSAGE_IDENTITIES_FILE` says.
- A key that opens the entry, unlocked in your own agent.
  safix never unlocks one.

## Declare a mapping

A mapping names an entry by its path, as `gopass show` or `passage show` takes it.

```nix
{
  flake.safix.gopass.mappings.grafana = {
    mode = "safix-to-gopass";
    safix = {
      user = "alice";
      name = "grafana-token";
    };
    gopass = {
      path = "team/grafana";
      fields.username = "alice@example.com";
    };
  };

  flake.safix.passage = {
    store = "~/.passage/store";
    mappings.router = {
      mode = "two-way";
      safix = {
        user = "alice";
        name = "router-password";
      };
      passage.path = "home/router";
    };
  };
}
```

In a `safix.toml` the same mappings are:

```toml title="modules/flake/checks/declaration-file/fixtures/guide-stores/safix.toml#gopass-and-passage"
[gopass.mappings.grafana]
mode = "safix-to-gopass"
safix = { user = "alice", name = "grafana-token" }
gopass = { path = "team/grafana", fields = { username = "alice@example.com" } }

[passage]
store = "~/.passage/store"

[passage.mappings.router]
mode = "two-way"
safix = { user = "alice", name = "router-password" }
passage = { path = "home/router" }
```

A gopass path may begin with the name of a mounted store.
`flake.safix.passage.store` is `~/.passage/store` unless you say otherwise, and safix names it to passage as `PASSAGE_DIR` whatever your environment holds.

## Run it

```console
$ safix audit gopass
safix: grafana  alice.grafana-token <-> team/grafana safix-to-gopass  diverged
  safix sync gopass grafana
$ safix sync gopass
safix: grafana  alice.grafana-token -> team/grafana  safix-to-gopass  updated
$ gopass show team/grafana
```

The last command prints the value, and then the fields.

## The four modes here

The table spells them for gopass; for passage the word is `passage`.

| mode | what it does |
|---|---|
| `safix-to-gopass` | the entry follows safix |
| `gopass-to-safix` | safix follows the store, through the write path a hand-set value takes |
| `two-way` | whichever side changed since the last agreement wins; both changed is a conflict that writes nothing |
| `backup` | safix's value is written where the store has no such entry, and one that differs is reported, never overwritten |

A two-way mapping remembers its last agreement in an entry of its own, `<path>.safix-sync-state`.
It holds a salted, slow hash of the agreed value, not the value.

## What an entry looks like

The value comes first, then an empty line, then one line for each declared field: `login:`, `url:`, `notes:` and `tags:`.
That is the layout the `pass` target writes, and browser extensions for `pass` read it.
Multi-line values are allowed, including a final newline.

## Who can read what you write there

Whoever the store encrypts to: the ids in its `.gpg-id`, `.gopass-recipients` or `.age-recipients`.
safix does not read that list, change it, or compare it with your entry's audience.
Look at it before you map a value into a shared store.
An entry's path is a file name anybody who can see the store can read.

gopass commits each write to the store's git repository where it has one, and may push it, as your gopass configuration says.
passage commits too where the store is a repository.
safix writes through the tool and adds nothing of its own, so an older value stays in that history as it does when you write by hand.

## What it refuses

- A store that is not there: gopass with nothing initialised, or a passage directory that does not exist.
  safix creates none, because that would be choosing who reads it.
- An entry your keys do not open, naming the command to run yourself.
  It is never taken for an absent one, so a backup cannot replace it.
- A gopass entry kept as an encoded attachment.
- An empty password or a record that reads back differently, such as a password ending in `login: alice` with no field separator.
- Into gopass, a value holding a carriage return: gopass stores `\r\n` as `\n`.
- A write the store does not give back as it was sent.

A path that names a folder counts as no entry.
Nothing is ever removed, and an entry in the store no mapping names is listed and left alone.
gopass ends an entry with a newline when you type one in; safix leaves out one closing newline when it reads a gopass entry, and none when it reads a passage entry.

The refusal codes are under [Registered store targets](../reference/refusals.md#registered-store-targets).

## What was observed and what was not

Every claim above is checked on Linux by `checks.safix-pass-tree-cli` against gopass 1.17.4 over GnuPG and passage 1.7.4a2 over age, with keys made for the test.
A gopass store that encrypts with age, a mounted second store, a store with a git remote and a key on a hardware token were not run.
