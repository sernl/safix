# heroku-config-sync Specification

## Purpose

How config vars of one Heroku app converge with safix in one change and one restart, and how a change that replaced another writer's value is found and reported.

## Requirements

### Requirement: A Heroku mapping converges one config var of one app

safix SHALL converge each mapping declared under `flake.safix.heroku.mappings` with the config var it names, in any of the four modes, and SHALL read back every var it sets.
No config var SHALL be removed, and no name or value of a var that no mapping names SHALL be reported.

#### Scenario: A push

- **WHEN** a mapping names `DB` of an app that has other vars
- **THEN** the app holds `DB` with the value byte for byte and its other vars as they were
- **AND** no output names another var

### Requirement: The pushes of one app are one change

A run SHALL set the vars it pushes to one app in one request, and SHALL report each mapping's own outcome.
The documentation and the help SHALL say that a sync that writes restarts the app.

#### Scenario: Two vars of one app

- **WHEN** two mappings of one app are pushed
- **THEN** the app has one release more
- **AND** both are reported as updated

#### Scenario: One of two vars moved

- **WHEN** another writer changed one of the two after this run compared it
- **THEN** that mapping is refused with `safix::store_moved` and the other var is set

### Requirement: A change is conditional on the vars this run read

Every change SHALL carry `If-Match` with the `ETag` of a read made after the app's newest release was read, and a var that read shows to have moved since the run compared it SHALL be refused.
safix SHALL send no change that sets no declared var, and SHALL NOT send a refused change again.

#### Scenario: The ETag is stale

- **WHEN** another writer changes a var between the read and the change, and Heroku answers 412
- **THEN** the mapping is refused with `safix::store_moved` and the other writer's change stays

#### Scenario: No ETag

- **WHEN** Heroku's answer carries no `ETag`
- **THEN** the mapping is refused with `safix::store_write_refused` and no change is sent

### Requirement: A replaced value is found in the releases

A run SHALL read the app's newest release after a change, and where more than one was made since the last look, SHALL compare each mapped var in each of them with the value read and the value sent.
A release that held neither SHALL be reported with `safix::store_write_contested`, naming it, and so SHALL a change whose releases cannot be read.
After such a report the run SHALL make no further change to that app.

#### Scenario: Heroku takes a stale ETag

- **WHEN** another writer changes the var between the read and the change, and Heroku makes safix's change all the same
- **THEN** the mapping is refused with `safix::store_write_contested`, naming the release that still holds the other writer's value

#### Scenario: Another var changed

- **WHEN** the release in between changed only a var no mapping names, and Heroku made safix's change
- **THEN** the mapping is reported as updated

### Requirement: A two-way memory is set with the value

A `two-way` mapping SHALL record its last agreement in the config var `<NAME>_SAFIX_SYNC_STATE`, in the same request as a value it pushes, and a declaration naming such a var SHALL be refused at evaluation.

#### Scenario: A push of a two-way mapping

- **WHEN** a two-way mapping pushes its value
- **THEN** the value and the record are in one release

### Requirement: The Heroku token and value stay off the command line

The value SHALL reach curl only in the request body of the configuration it reads on standard input, and the token SHALL be imported by curl from `HEROKU_API_KEY`.
A read Heroku refuses SHALL leave its mappings unjudged, and SHALL NOT be taken for absent vars.

#### Scenario: The token may not read the app

- **WHEN** Heroku answers a read with 403
- **THEN** the mapping is not judged and nothing is written
