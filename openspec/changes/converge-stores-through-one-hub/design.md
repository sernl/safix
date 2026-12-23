# Design

## What exists today

`safix sync` with no target runs clan, then keepassxc, pass, bitwarden and 1password, each through its own `run`.
Each `run` selects its mappings, preflights its store, and for every mapping resolves the declared fields, reads the store, reads safix, decides by mode, and writes.
Four of those loops (`sync.rs`, `pass.rs`, `bitwarden.rs`, `onepassword.rs`) are the same decision written four times; `endpoint::judge` already holds the two-way verdict they share.
Each mapping is judged alone, so an entry mapped to two stores is two unrelated decisions made in sequence.

What differs between the four is small and nameable:

| Question | keepassxc | pass | bitwarden | 1password |
| --- | --- | --- | --- | --- |
| how it unlocks | composite key prompted once on a terminal | the ambient gpg agent | master password on standard input, session key in the child's environment; refresh before the first read | an existing session or service-account token |
| how a value travels | standard input, one line | standard input, whole record | base64 JSON on standard input | JSON on standard input |
| addressing | group/path | path | folder/item name, ambiguity refused | vault/item title |
| two-way memory | companion entry | companion entry | hidden field on the item | concealed field on the item |
| absence under a pulling mode | `store_entry_absent` | `pass_entry_absent` | `bitwarden_item_absent` or `_empty` | `onepassword_item_absent` or `_empty` |
| a read that refuses rather than leaves unjudged | none | none | an ambiguous item | none |

## The adapter

A store target is an adapter: an implementation of `endpoint::Endpoint` plus a declaration module.
The trait is the smallest set of questions under which the engine needs nothing else about a store:

- `target()`: the word the command line, the modes and the refusals use.
- `capabilities()`: per field, whether it travels standard input, an argument vector, or not at all, and whether a value may span lines.
  A field read from another entry is a secret and is refused on an argument vector, as today.
- `read(address, declared)`: the value and the declared fields at one address, `None` where the store holds nothing there, an empty value where the item exists without one.
  An adapter that finds two items for one address refuses with its own ambiguity error and answers `refuses(error)` true for it.
- `recall(address)`: the two-way memory, asked only when a two-way mapping's two values differ.
  An adapter whose memory rides on the item returns it from `read` instead and leaves `recall` empty.
- `write(address, record, existing, memory)`: the value, the declared fields and, when a mode records one, the memory, in one write where the store allows; otherwise the memory follows the value, never precedes it.
- `remember(address, memory, declared)`: record the memory after a pull, against what the store already holds.
- `list()` and `claims(address)`: what the store holds under the declared namespace, and which of those names one mapping accounts for (its address and its companion), for the lingering report.
- `absent(...)`, `failed(...)`: the adapter's own refusal words for an absent item under a pulling mode and for a pull safix's write path refused.

Rules every adapter keeps, stated once here rather than per store:

- A value, and a field read from another entry, travel standard input, a pipe, or a channel the tool documents that the same account alone can read; never an argument vector, and never a file another account can read.
  A target whose tool offers no such channel for a direction is not built in that direction.
- safix never authenticates to a store: it requires the state the operator established (a session, a token in the environment, an unlocked keyring, an agent) and refuses before reading any mapping when that state is absent.
  The one exception kept is today's Bitwarden master-password prompt, which unlocks a client the operator already logged in.
- A store with a local copy that must be refreshed is refreshed once before the first read, and a failed refresh refuses the run rather than comparing against the stale copy.
- An address that resolves to more than one item is refused, never guessed.
- No verb an adapter issues deletes anything.
- What cannot be tested offline is named in the target's guide section and in the change that adds it, with how its stub's fidelity was established.

## The engine

`converge::converge` takes the opened adapters and the selected mappings and works in three phases.

1. Read. For every mapping: resolve its declared fields (refusing what the target cannot carry), read the store, and read safix's side once per entry.
   No store is written in this phase.
2. Decide. Each mapping's own decision is the one its mode made before this change.
   Mappings are then grouped by safix entry, and a group of more than one mapping is reconciled:
   - movers are mappings whose decision is a pull, and two-way mappings in conflict (their store moved while safix also moved);
   - movers holding different values contest the entry: every mapping that would write, and every mover, is reported `conflict` with the mappings that moved, and nothing is written for the entry;
   - one mover value `V` (several movers may hold the same bytes): the first pull in declaration order writes `V` into safix, the other pulling mappings record their memory against `V`, and every pushing mapping pushes `V` instead of safix's earlier value, including a two-way mapping that was unchanged against the earlier value;
   - a `backup` mapping holding the earlier value now differs from `V` and is reported as `backup`'s own conflict; a `<target>-to-safix` mapping holding the earlier value cannot be written and contests the entry;
   - any mapping of the group that could not be read withholds the group's pull, because a store nobody could see may also have moved; pushes of safix's own value still happen.
3. Write. Every pull lands first, through `set::run_committing`, then the memory of each pulling mapping, then every push grouped by target, so a keepassxc database's writes stay one consecutive burst and a push never carries a value safix's own write path refused.

Single-mapping groups take exactly the decision they took before, so a declaration that maps each entry once behaves as 0.6.1 did.

## Precedence and conflict, stated as the rule

There is no ranking of stores.
One-way modes are directions and not priorities: `safix-to-<target>` never moves safix, `<target>-to-safix` always does where its store differs, unless another mover makes that a contest.
A two-way mapping follows the one side that moved.
Two movers with different bytes are a conflict for the whole entry, reported per mapping and never resolved by order, clock or target.

## Mirrors

A mirror is expanded at evaluation, in nix, into ordinary mappings of each target it names.
So two mirror legs, or a mirror and a hand-written mapping, writing one address are refused by the target's own two-mappings-one-address rule, a pull into a generated entry by its own two-producers rule, and so on.
Selection is by `users` (a list, empty meaning every declared user), `group` (a declared group whose user members are taken) and `names` (glob patterns with `*` and `?`).
Entries carry no tags in safix's declarations, so selection by tag is not offered.

## The audit table

`safix audit` with no target, or with a store target, adds a table of every safix entry that more than one selected mapping names, built from phase 1 of the engine with nothing written.

## Alternatives not taken

- Ordering targets so pulls run first, without grouping: it removes the second run but still lets the first store's change win silently.
- A declared priority between stores: it resolves a conflict by a rule set long before the conflict, which is the silent resolution the brief forbids; the one-way modes already say what a person decided.
- Moving the four existing targets' declarations under one `stores` attribute: a breaking change to the option surface with nothing gained by a user.
