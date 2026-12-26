# protonpass-sync Specification

## Purpose

How Proton Pass login items are created from and pulled into safix entries, and why an existing item is never changed: the client takes a changed value only in its argument vector.

## Requirements

### Requirement: Proton Pass items are created and pulled, never changed

`safix sync protonpass` SHALL create an absent item from a template on standard input for `safix-to-protonpass` and `backup` mappings, SHALL pull an item's password for `protonpass-to-safix` mappings, and SHALL refuse to write an item that exists with `safix::manager_change_refused`.
safix SHALL NOT run `item update`, `item delete`, `item trash` or `item move`.

#### Scenario: A push over an existing item

- **WHEN** a `safix-to-protonpass` mapping names an item that exists and holds a different value
- **THEN** the mapping is refused with `safix::manager_change_refused`
- **AND** the item still holds its value

#### Scenario: An absent item is created

- **WHEN** a `safix-to-protonpass` mapping declaring a username and a url names an absent item
- **THEN** the item is created holding safix's value, the username and the url
- **AND** none of them was in an argument vector or an environment variable

### Requirement: Two-way is refused

A `two-way` protonpass mapping SHALL be refused at evaluation, and at run time with `safix::manager_mode_refused` before `pass-cli` is run.

#### Scenario: A two-way mapping reaches a run

- **WHEN** a projection carries a two-way protonpass mapping and `safix sync protonpass` runs
- **THEN** the run is refused with `safix::manager_mode_refused`
- **AND** `pass-cli` was not run

### Requirement: A title names one active item, and the session is the operator's

A mapping whose title several active items in its vault share SHALL be refused with `safix::manager_item_ambiguous`, and a run whose `pass-cli info` does not answer for a session SHALL be refused with `safix::manager_signed_out` before any side is read.

#### Scenario: Two items share a title

- **WHEN** the vault holds two active items titled `grafana` and a pulling mapping names `grafana`
- **THEN** the mapping is refused and safix's entry does not change
