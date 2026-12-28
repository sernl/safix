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
| `age-dotenv`, `ejson` | yes | The file is read, and a missing or unreadable file is a refusal |
| `kubernetes` | yes | `NotFound`, which the API server gives only after authorization |
| `macos-keychain` | yes | `errSecItemNotFound`, once the keychain file is known to open |
| `setec` | yes | "not found", which is answered after the access check |
| `openbao`, `hashicorp-vault` | yes | 404 for the path or the key; a policy denial is a 403 |
| `aws-secrets-manager`, `aws-parameter-store` | yes | The service's not-found code; a denial is `AccessDeniedException` |
| `google-secret-manager`, `azure-key-vault` | yes | `NOT_FOUND` and `SecretNotFound`; a denial is its own code |
| `doppler` | yes | The config's names are listed whole |
| `heroku` | yes | One answer holds every var of the app; an app the token may not read is a 403, and a var listed without text is a refusal |
| `gitlab` | no | Not for its answer, but for its destination, below |
| `sops-file` | no | The file's own header names the key services sops contacts |
| `bitwarden`, `bws`, `lastpass`, `protonpass`, `dashlane` | no | A listing leaves out what the account may not see |
| `gopass` | no | A listing does not say that a mounted store is missing |
| `secret-service` | no | A search of a locked KeePassXC collection returns no item |
| `passbolt`, `keeper`, `infisical` | no | One answer for "does not exist" and "not shared with you" |
| `scaleway-secret-manager` | no | A listing filtered by name |
| `fly`, `cloudflare`, `cloudflare-worker`, `vercel` | no | The value is never returned |

Three adapters read something they could not look at as absent, or answered with one of several items, where `sync` reports a mapping's outcome to a person.
`Endpoint::vouch` is asked after a delivery's read and refuses those cases: an unreadable directory of a pass or passage store, an unopenable keychain file, a KeePassXC path two entries share, and an AWS secret that exists with no current version, which the service gives the same code as a name it does not hold.
`sync` does not call it, so its behaviour does not change.

### Who picks the destination

`get`, `env` and `run` contacted no server before this change, and an entry holding no value needs no identity to reach a fallback.
A clone could otherwise name a server and be sent the operator's token by a `get`.
So `deliver::destination` settles every store the pending entries name before the first is opened.

| Target | Destination picked by | What is sent | Rule |
|---|---|---|---|
| `openbao`, `hashicorp-vault` | The declared `address`, else the client | The token | Equal to `BAO_ADDR` or `VAULT_ADDR`, by the client's own precedence |
| `setec` | The declared `server` | No secret; the server sees the tailnet identity | Equal to `SETEC_SERVER` |
| `aws-secrets-manager`, `aws-parameter-store` | The declared `endpoint`, else AWS | A signed request: key id, session token, signature | Equal to the service's `AWS_ENDPOINT_URL_*`, else `AWS_ENDPOINT_URL`; `region` is a host label |
| `kubernetes` | The operator's kubeconfig, from which `context` picks | That context's credential | No `KUBECONFIG` file inside the repository |
| `google-secret-manager` | Google | An access token | `location` is a host label |
| `azure-key-vault` | Azure | An access token | `vault` is a host label; no `.azure/config` of the repository above the working directory |
| `heroku` | Heroku: the host is fixed | The token | None |
| `gitlab` | The declared `address`, else gitlab.com | The token | Not named at all |
| `doppler`, `1password` | The operator's own client configuration or environment | The client's session | None |
| `keepassxc`, `pass`, `passage`, `age-dotenv`, `ejson`, `macos-keychain` | A local file | Nothing | None: `pass show` and `passage show` run no git and no extension |
| `sops-file` | The file's header | The operator's cloud session | Not named at all |

A signed AWS request does not hand over the secret key, and its signature covers the host it was made for.
It still discloses the access key id and any session token, and the endpoint answers with a value of its own choosing, so `endpoint` is held to the rule of a token.

The comparison ignores the case of the scheme and host, the scheme's default port and a closing slash, and nothing else.
All stores are settled first, although a later one might never be asked, so that a refused run has contacted nobody and the same declaration is refused whatever the first store happens to hold.
The operator's address is never used in place of the declared one: a run that silently read another server would hide the disagreement.

`sops-file` could have been admitted for files opened by `age` and `pgp` alone.
That needs safix to read four formats' metadata exactly as sops does, as a security boundary, for a value `safix sync` stores in one command.

`gitlab` answers well enough: `authorize!` runs before the lookup in `lib/api/ci/variables.rb`, so a token without the right is answered 403, a project out of its sight `404 Project Not Found`, and only the adapter's `404 Variable Not Found` is absence.
What it lacks is something to hold the address to.
`GITLAB_TOKEN` does not say which instance it is for, `curl` reads no variable that does, and safix documents that it does not read `GITLAB_HOST`.
Leaving `address` out is no safer, because a token for another instance would then go to gitlab.com by the repository's choice.
Admitting it needs a variable of the operator's that `safix sync` honours as well, which can be added later without breaking a declaration.

A client's configuration inside the repository can name a server or a program to run, so the variables that lead one there are refused.
A setting beginning with `-` is refused for the same reason: a client could read it as an option naming another host.
Evaluation already refuses such an address.

### An empty item ends the run

`sync` refuses to pull an item that exists without a value.
A delivery does the same with `safix::fallback_empty`, and treats an empty value alike, because an entry holding an empty value in safix is one that holds none.

### Order of a run

1. A required entry nothing could supply is refused, before a store is opened.
2. A run whose question to the operator is certain is refused where there is no terminal to ask at.
3. The reason is settled.
4. Each pending entry is asked for, opening each store once and only when an entry reaches it.
5. The selection is judged again, with presence groups counted over what the stores answered.
6. `run` asks the operator for what no store holds, where the entry or a flag has it ask: first what is stored and committed, then what is not.
7. The access is recorded, naming the store of each value and each entry asked for and not stored.
8. Stored values are decrypted and the delivery is made.

The record follows the store's answer, because it names the store, and precedes every delivery and decryption; where it cannot be written nothing is delivered.
A store that cannot answer ends the run and never becomes a question, whichever way of asking is in force.
`env` and `get` have no sixth step: they put no question.
A question that arises only because no store held the value is refused for want of a terminal after step 5, since before it nobody could know.
An unstored entry takes no `fallback`, having no stored value a mapping could address; one with `prompt = true` does, and one with a `prompt` table does not, because that is a generator and no store is pulled onto a generated entry.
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

- A repository cloned from someone else still picks which of the operator's items is read, at a store the operator is signed in to, and under which variable the typed command receives it.
  Each is named on standard error, and the threat model says so.
- An environment loaded from the clone by a tool such as direnv counts as the operator's once the operator allowed it.

- A store's client is started by `safix run`, which started none before; it is opt-in per entry, and `--no-fallback` turns it off for a run.
- An operator pointed at the wrong region or server reads "not there" for an item that is elsewhere; the address asked is printed for every store.
