# Design

## Context

The store targets already read an item by a declared address, and `sync` already decides what to do when a store cannot answer.
What is new is a caller that acts on "no such item" by asking somebody else, which is safe only where that answer cannot mean anything else.

## Decisions

### The mapping is the address

`fallback` holds target words and nothing else.
Evaluation finds the one mapping of each named target that reads the entry and writes both on the placement, so the runtime resolves nothing and both resolvers refuse the same declarations.
Two placements that agree on file and key hold one value, so the owner's mapping answers for a grantee, and any carrier's for a shared entry.
A mapping in a mode that never reads the store, `safix-to-<target>` or `backup`, does not qualify: it declares that the store follows safix.
No mapping, or several, is refused at evaluation rather than guessed at.

Alternative: an address in the `fallback` itself.
Rejected, because one item would then be named in two places that can disagree, and `sync` would not store what `run` delivered.

### Which stores may be named

A store may be named when either safix reads the whole of it, or it is asked about the one item and distinguishes "not there" from "not yours".
The adapters were read one by one against that rule.

| Target | Named | What an absent item rests on |
|---|---|---|
| `keepassxc` | yes | The whole database is listed once it is open |
| `pass`, `passage` | yes | The entry's own path is looked for when the listing does not name it |
| `1password` | yes | `op item get` with the vault named; a vault out of reach is its own refusal |
| `sops-file`, `age-dotenv`, `ejson` | yes | The file is read, and a missing or unreadable file is a refusal |
| `kubernetes` | yes | `NotFound`, which the API server gives only after authorization |
| `macos-keychain` | yes | `errSecItemNotFound`, once the keychain file is known to open |
| `setec` | yes | "not found", which is answered after the access check |
| `openbao`, `hashicorp-vault` | yes | 404 for the path or the key; a policy denial is a 403 |
| `aws-secrets-manager`, `aws-parameter-store` | yes | The service's not-found code; a denial is `AccessDeniedException` |
| `google-secret-manager`, `azure-key-vault` | yes | `NOT_FOUND` and `SecretNotFound`; a denial is its own code |
| `doppler` | yes | The config's names are listed whole |
| `bitwarden`, `bws`, `lastpass`, `protonpass`, `dashlane` | no | A listing leaves out what the account may not see |
| `gopass` | no | A listing does not say that a mounted store is missing |
| `secret-service` | no | A search of a locked KeePassXC collection returns no item |
| `passbolt`, `keeper`, `infisical` | no | One answer for "does not exist" and "not shared with you" |
| `scaleway-secret-manager` | no | A listing filtered by name |
| `fly`, `cloudflare` | no | The value is never returned |

Three adapters read something they could not look at as absent, or answered with one of several items, where `sync` reports a mapping's outcome to a person.
`Endpoint::vouch` is asked after a delivery's read and refuses those cases: an unreadable directory of a pass or passage store, an unopenable keychain file, a KeePassXC path two entries share, and an AWS secret that exists with no current version, which the service gives the same code as a name it does not hold.
`sync` does not call it, so its behaviour does not change.

### An empty item ends the run

`sync` refuses to pull an item that exists without a value.
A delivery does the same with `safix::fallback_empty`, and treats an empty value alike, because an entry holding an empty value in safix is one that holds none.

### Order of a run

1. A required entry no store could supply is refused, before a store is opened.
2. The reason is settled.
3. Each pending entry is asked for, opening each store once and only when an entry reaches it.
4. The selection is judged again, with presence groups counted over what the stores answered.
5. The access is recorded, naming the store of each value.
6. Stored values are decrypted and the delivery is made.

The record follows the store's answer, because it names the store, and precedes every delivery and decryption; where it cannot be written nothing is delivered.
Under `--set-missing` step 3 comes first, so that a prompt is made only for what no store holds.
A `default` is used only once every store has said the item is not there.

### What does not fall back

- `safix credential` answers a tool's protocol with no operator reading its standard error, so it reads no store.
- `safix view` and the picker show what safix holds.
- A profile's installation runs with no operator's session, and never reads one.
- The secretspec provider reads none.
  Its endpoint writes nothing to standard error, its claim passes no store client's session variables, `provider.exists` may not decrypt, and a request carries a deadline of at most 300 seconds after which a client would be left running behind an abandoned request.
  An entry that names a fallback and holds no value is answered with an error, `safix::fallback_not_served`, because `missing` would tell secretspec that nothing holds it.

### The check finding does not fail

An entry resting on a fallback is a declared state, so `check` lists it as a note, `safix::check::rests_on_fallback`.
The note says that no profile installs the value, which is what a host rebuilt from the repository would meet.
A presence group with no stored member and one resting on a fallback is left to the delivery, which is the only thing that can judge it without asking a store from `check`.

## Risks

- A repository cloned from someone else can name a server, and a delivery from it sends that server what the operator's store client sends.
  `sync` already did; the threat model now says it of `run`, `env` and `get`.

- A store's client is started by `safix run`, which started none before; it is opt-in per entry, and `--no-fallback` turns it off for a run.
- An operator pointed at the wrong region or server reads "not there" for an item that is elsewhere; the address asked is printed for every store.
