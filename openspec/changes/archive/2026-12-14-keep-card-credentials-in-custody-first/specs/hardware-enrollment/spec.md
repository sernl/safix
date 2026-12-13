## MODIFIED Requirements

### Requirement: Enrollment provisions a fresh card without asking a human to invent anything

On a card that itself reports its factory PIN and PUK, enrollment SHALL generate the PIN and the PUK, set both, and have the card generate a random management key stored on it under the PIN.
The management key SHALL be stored nowhere else.
Enrollment SHALL submit a factory value only to a card reporting that value in use, and SHALL never submit a guessed one.

#### Scenario: A factory-fresh card is provisioned

- **WHEN** enrollment runs against a card reporting its factory PIN and PUK
- **THEN** the PIN and PUK are safix-generated, distinct, and set without prompting anyone to choose them
- **AND** the management key is random and lives only on the card, PIN-protected

#### Scenario: A provisioned card is not re-provisioned

- **WHEN** enrollment runs against a card that does not report both factory values
- **THEN** access provisioning is skipped and the PIN is taken from the person's custody record for the card, or else from one hidden prompt
- **AND** nothing attempts to change the card's existing access

#### Scenario: A card reporting no defaults is not guessed at

- **WHEN** the card's firmware reports no default values at all
- **THEN** no factory PIN, PUK or management key is submitted to it

### Requirement: One identity per card, generated where a terminal is required and supplied

Enrollment SHALL generate one age identity in the card's first empty retired slot, or in the empty slot `--slot` names, under a pseudo-terminal that supplies the PIN, named for the person and the serial.
A touch during generation SHALL be surfaced as an instruction, and is the only act the operator performs.
A card the person's committed declaration already names SHALL get no further identity unless `--slot` asks for one.

#### Scenario: The one interactive step is the touch

- **WHEN** identity generation runs
- **THEN** the PIN is supplied by enrollment, not typed by the operator
- **AND** the operator is told when to touch the card

#### Scenario: More than one connected card is refused

- **WHEN** two cards are connected and no serial is named
- **THEN** enrollment refuses, naming both serials and the flag that selects one

#### Scenario: Re-running for an enrolled card is refused

- **WHEN** enrollment runs for a card the person's declaration already names, without `--slot`
- **THEN** it refuses with `safix::card_already_enrolled` before generating anything or changing the card
- **AND** the refusal prints the commands that repeat only the proof

#### Scenario: An identity appended but never wired is used

- **WHEN** the identity file holds a block for the card in a slot the card reports occupied, and the declaration does not yet name its recipient
- **THEN** that block is wired and no second identity is generated

#### Scenario: A declaration left uncommitted is finished

- **WHEN** a run wrote the card into the declaration and its commit did not land
- **THEN** the next run is not refused as already enrolled
- **AND** it commits the declaration without generating a second identity

### Requirement: The generated PIN and PUK land in the root of trust

Enrollment SHALL hold the PIN and PUK it generates as a safix secret in the person's own custody, named for the serial, and SHALL additionally write them to the operator's password store when asked: the session's secret service when it answers, else the store's own command with one password prompt.
Neither SHALL appear on standard output unbidden, in an argument vector, or in an environment variable.

#### Scenario: Custody holds the credentials without a human copying them

- **WHEN** enrollment provisions a card
- **THEN** the PIN and PUK are committed to the person's custody through the ordinary write path
- **AND** the values travel no argument vector and no environment variable

#### Scenario: The store receives the PIN without a human copying it

- **WHEN** enrollment is asked to mirror the credentials and the database is unlocked
- **THEN** they arrive through the secret service with no prompt at all
- **AND** the values travel no argument vector and no environment variable

## ADDED Requirements

### Requirement: Every check that needs no change to the card runs before the first change

Before changing the card, enrollment SHALL validate the PIN policy, touch policy and slot, evaluate the enrollment hook, read the person's declaration, refuse a card it already names, verify the plugin's release, read the card's own report, refuse an occupied slot, establish the staging root and read custody's record for the serial.
Each refusal SHALL have its own code and change nothing on the card.

#### Scenario: A refusal before the card changes nothing on it

- **WHEN** any of those checks refuses
- **THEN** no PIN, PUK or management key was changed and no identity was generated
- **AND** the refusal carries its own code

### Requirement: Custody holds a card's new access before the card does

At no moment SHALL a card hold a PIN or PUK that the person's committed custody does not hold.
Enrollment SHALL commit the generated values as a pending record before the first change, record the PUK once the card takes it, and mark the record current once the PIN is taken.
`--no-store-pin` SHALL refuse a card that needs new access.

#### Scenario: Custody is committed before each change

- **WHEN** a factory card is provisioned
- **THEN** a pending record holding the new PIN and PUK is committed before the card changes
- **AND** the record is current only after the card holds both

#### Scenario: A stopped run is finished from its record

- **WHEN** a run stops after any change to the card and enrollment runs again
- **THEN** custody already held every value the card holds
- **AND** the second run finishes from the record's values without generating new ones

#### Scenario: A key generated and never recorded is read back

- **WHEN** custody holds a record and the run stops after the plugin generated a key and before the identity file held its block
- **THEN** the record names the slot, noted before the plugin ran
- **AND** the next run reads that slot's identity from the card rather than generating a second

#### Scenario: A card without custody keeps its note locally

- **WHEN** custody holds no record for the card and the run stops after the plugin generated a key
- **THEN** the slot was noted before the plugin ran in `$XDG_STATE_HOME/safix/enroll/<serial>`, mode 0600, holding only the serial and the slot
- **AND** the next run reads that slot's identity from the card and removes the note once the identity file holds it

#### Scenario: A key left without its certificate is generated over

- **WHEN** the run stopped after the card made the key and before it wrote the certificate
- **THEN** the next run generates into the noted slot again rather than skipping or refusing it

#### Scenario: Declining custody on a card that needs it

- **WHEN** `--no-store-pin` is given for a card reporting its factory PIN and PUK
- **THEN** enrollment refuses with `safix::card_custody_declined` before changing the card

### Requirement: Only a plugin release whose output enrollment reads is run

Enrollment SHALL run `age-plugin-yubikey --version` before changing the card and SHALL refuse with `safix::plugin_unsupported`, naming the version found and the releases supported, when it is not a 0.5 release.

#### Scenario: A later plugin is refused before the card

- **WHEN** the plugin reports version 0.6.0
- **THEN** enrollment refuses naming 0.6.0 and 0.5.x
- **AND** nothing on the card changed

### Requirement: A refused PIN costs one retry and has its own code

When the plugin ends with its wrong-PIN error, enrollment SHALL refuse with `safix::card_pin_rejected` and stop.
A run SHALL answer the generator's PIN prompt once, so a run spends at most one of the card's retries.

#### Scenario: A mistyped PIN

- **WHEN** the operator's PIN is refused by the card
- **THEN** the run refuses with `safix::card_pin_rejected` after one attempt
- **AND** nothing is committed

### Requirement: A flake without an enrollment hook runs none

Enrollment SHALL read `flake.safix.enrollHook` so that a flake which does not declare it is answered as one that sets it to null.
A hook that is declared and does not evaluate SHALL be refused with `safix::enroll_hook_unreadable` before the card changes.

#### Scenario: A plain flake enrolls

- **WHEN** the flake's `safix` output has no `enrollHook`
- **THEN** enrollment completes and says the hook is unset

#### Scenario: A broken hook is refused before the card

- **WHEN** `enrollHook` is declared and its evaluation fails
- **THEN** enrollment refuses with `safix::enroll_hook_unreadable`
- **AND** nothing on the card changed

### Requirement: A key safix did not note is never generated over

Enrollment SHALL use a retired slot without a certificate only when `ykman piv keys info` reports no key in it or a stopped run noted it.
A slot `--slot` names that holds a key with no certificate SHALL be refused with `safix::card_slot_holds_key`, naming the command that deletes that one key.
Firmware before 5.3 answers no such query, and its slot SHALL be treated as the plugin treats it.

#### Scenario: A foreign key is skipped

- **WHEN** retired slot 1 holds a key with no certificate that no run noted and `--slot` is not given
- **THEN** enrollment generates in the next slot and leaves that key alone

#### Scenario: A named slot holding a foreign key is refused

- **WHEN** `--slot` names that slot
- **THEN** enrollment refuses with `safix::card_slot_holds_key` before changing the card
- **AND** the refusal names `ykman --device <serial> piv keys delete <slot> -P <PIN>`
