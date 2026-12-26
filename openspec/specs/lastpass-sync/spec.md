# lastpass-sync Specification

## Purpose

How LastPass site accounts are kept in step with safix entries through the client's own session, with each address naming one account and each value on standard input.

## Requirements

### Requirement: A LastPass mapping converges in its declared mode

`safix sync lastpass` SHALL converge each selected mapping of `flake.safix.lastpass.mappings` in its declared mode, and `safix audit lastpass` SHALL compare them and write nothing.
No mode SHALL delete, move or rename an account.

#### Scenario: Each mode does what its name says

- **WHEN** one mapping of each mode is declared and `safix sync lastpass` runs
- **THEN** a `safix-to-lastpass` account holds safix's value and its declared username, url and notes
- **AND** a `lastpass-to-safix` entry holds the account's value
- **AND** a `backup` account that already held a different value still holds it
- **AND** a second run straight after writes nothing

#### Scenario: Nothing is deleted

- **WHEN** any `sync` or `audit` of the lastpass target runs
- **THEN** `lpass` is run only as `sync`, `show`, `ls` and `edit`

### Requirement: A value reaches lpass only on standard input

Every value and every declared field SHALL cross to `lpass` on the standard input of its own `edit --non-interactive` call, followed by one newline, and SHALL NOT appear in an argument vector or an environment variable.
Every invocation SHALL set `LPASS_ASKPASS=false`.

A value or field `lpass` would store changed, one holding a NUL byte or a url naming no scheme, SHALL be refused with `safix::manager_change_refused` before anything of its account is written.

#### Scenario: A multi-line value with sourced fields

- **WHEN** a two-way mapping declares a username, a url and notes sourced from another entry, and its value spans two lines
- **THEN** each of them crosses standard input alone with exactly one trailing newline
- **AND** none of them is in any argument vector or environment the client was given
- **AND** the account holds the value byte for byte

#### Scenario: A url without a scheme

- **WHEN** a mapping declares the url `grafana.example.invalid` and safix would write its account
- **THEN** the mapping is refused and the account does not change

### Requirement: An address names exactly one account

A mapping whose address matches several accounts, or matches one account whose full name is not the address, SHALL be refused with `safix::manager_item_ambiguous` and nothing SHALL be written for it.

#### Scenario: Two accounts share a full name

- **WHEN** two accounts are named `safix/grafana` and a mapping names `safix/grafana`
- **THEN** the mapping is refused and neither account changes

### Requirement: The session is the operator's

A run SHALL refuse before reading any side when `lpass sync` finds no key it can use without asking, with `safix::manager_signed_out` naming `lpass login`, and when `lpass ls --sync=now` cannot refresh the local copy, with `safix::manager_refresh_failed`.
safix SHALL NOT run `lpass login`.

#### Scenario: A signed-out client

- **WHEN** the client's agent holds no key and `safix sync lastpass` runs
- **THEN** the run is refused with `safix::manager_signed_out`
- **AND** `lpass` was run once, as `sync`

### Requirement: A two-way agreement is kept in a companion account

A two-way mapping SHALL record its last agreement as the password of the account `<address>.safix-sync-state`, holding the agreement record and never the value.
The companion SHALL NOT be read as a mapping's value, and a missing companion with differing sides SHALL be a conflict that writes nothing.

#### Scenario: The companion is removed

- **WHEN** a two-way mapping's companion is deleted and both sides then differ
- **THEN** the mapping reports a conflict and neither side changes

#### Scenario: Only the companion exists

- **WHEN** a `lastpass-to-safix` mapping's account is absent and its companion is present
- **THEN** the mapping is refused as absent and safix's entry does not change
