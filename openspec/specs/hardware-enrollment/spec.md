# hardware-enrollment Specification

## Purpose

Enrolling a hardware key becomes one verb with a proof at the end, instead of a hand ceremony with nothing at the end.

## Requirements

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

### Requirement: Enrollment is additive custody, wired end to end

Enrollment SHALL append the identity block to the same identity file `keygen` appends to, add the card's recipient to the person's `recoveryRecipients`, regenerate the policy, re-wrap the governed files, and commit — and SHALL never remove or replace any recipient.
The primary `recipient` SHALL remain software-only; the existing hardware-recipient refusal stands.

#### Scenario: The card joins every file the person's audience covers

- **WHEN** enrollment completes for a person
- **THEN** the card's recipient appears in `recoveryRecipients` and every re-wrapped file carries its stanza
- **AND** every file that opened before still opens with what opened it

#### Scenario: A second card is a second enrollment

- **WHEN** a backup card is enrolled
- **THEN** it gets its own identity and its own recipient beside the first
- **AND** neither enrollment knows about or modifies the other

### Requirement: An enrollment ends with a decrypt proof or it has not ended

Enrollment SHALL prove the card alone opens a governed file in the person's audience — using an identity source holding only the card's stub, exercising the PIN and the touch — and SHALL report the enrollment incomplete when the proof has not passed.

#### Scenario: The proof is the real store, not a canary

- **WHEN** the proof runs
- **THEN** the file it opens is one the person's audience actually governs
- **AND** no software identity is reachable by the decryption that proves it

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

### Requirement: No OTP slot is ever written

Enrollment SHALL NOT write, reprogram, or delete any OTP slot under any flag.
The refusal SHALL name why: a programmed challenge-response slot guards a database whose loss is permanent.

#### Scenario: The forbidden surface stays forbidden

- **WHEN** any enrollment path is exercised
- **THEN** no OTP configuration command is issued
- **AND** asking for one is refused with the hazard named

### Requirement: Enrollment is an operator's act, and delegation stays delegation

Enrollment SHALL refuse without a controlling terminal.
When a clan is declared, the recipient SHALL be registered through clan's own command; consumer-specific wiring SHALL go through `flake.safix.enrollHook`, which receives the person, the serial, and the recipient — and running without a hook succeeds, having done less, and says so.

#### Scenario: Headless invocation is refused

- **WHEN** enrollment runs with no terminal
- **THEN** it refuses before touching the card, naming why a terminal is required

#### Scenario: clan learns about the recipient from its own command

- **WHEN** a clan is declared and enrollment completes
- **THEN** the registration ran through clan's command, and safix wrote nothing into clan's store

### Requirement: A card tool's hidden prompt is answered only once it is drawn

Enrollment SHALL answer a card tool's hidden prompt only while the terminal's echo is off, no output has arrived for a polling interval, and the line the tool has not yet ended holds non-whitespace output that arrived after the previous answer.
Output the tool ended with a newline SHALL NOT count as a prompt.

#### Scenario: Commentary before the prompt draws no answer

- **WHEN** a card tool prints a line of progress, turns echo off, and draws its PIN prompt only after a pause
- **THEN** the PIN is written once, after the prompt is drawn
- **AND** the tool reads it and the run does not report the PIN as rejected

#### Scenario: The newline closing a hidden read is not another prompt

- **WHEN** a card tool reads the PIN and writes a newline while echo is still off
- **THEN** nothing further is written to the terminal

### Requirement: A card tool prompts only on the wrapper's terminal

Enrollment SHALL run each card tool whose prompts it answers as the leader of a new session whose controlling terminal is the pseudo-terminal it answers on, so that a prompt the tool makes on `/dev/tty` reaches that pseudo-terminal and never the operator's terminal.
The program that leads the session SHALL do nothing but make the session and execute the tool, resolved to an absolute path beforehand.

#### Scenario: A tool prompting on its controlling terminal is answered by the wrapper

- **WHEN** a card tool prompts for its PIN on `/dev/tty` during a run whose own session is controlled by the operator's terminal
- **THEN** the prompt reaches the wrapper and the generated PIN answers it
- **AND** nothing typed on the operator's terminal is read by the tool

#### Scenario: A run with no terminal of its own

- **WHEN** a card tool prompts on `/dev/tty` during a run that leads its own session and has no controlling terminal
- **THEN** the prompt reaches the wrapper and the generated PIN answers it

### Requirement: A card tool whose session cannot be made is not run

When the session a card tool would lead cannot be made, enrollment SHALL NOT run the tool and SHALL refuse with `safix::card_session_unavailable` rather than running it in the run's own session.

#### Scenario: The session cannot be made

- **WHEN** the session leader's standard input is not a terminal it can make its session's own
- **THEN** it exits without running the tool and says why
- **AND** enrollment refuses with `safix::card_session_unavailable`

### Requirement: Enrollment survives running as a session leader

The wrapper SHALL open its pseudo-terminal without making it the run's controlling terminal, so that a run that leads its own session and has no controlling terminal is not hung up when a card drive ends.

#### Scenario: Enrollment started by setsid

- **WHEN** `safix enroll` runs as the leader of its own session with no controlling terminal
- **THEN** every card tool is driven to its end, each prompt answered exactly once
- **AND** the run does not end with a hangup between one drive and the next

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

### Requirement: A tagged plugin key is enrolled only where its plugin opens what safix writes

`safix enroll --plugin` SHALL refuse a key whose recipient is tagged with `safix::tag_recipient_plugin_unsupported` when the plugin release on `PATH` is not known to decrypt `p256tagv2` stanzas, before anything is appended, declared, re-wrapped or committed.

#### Scenario: A tagged TPM key is refused

- **WHEN** `safix enroll alice --plugin tpm --identity <file>` names an identity whose recipient is `age1tag1…`, with age-plugin-tpm 1.0.1 on `PATH`
- **THEN** it is refused with `safix::tag_recipient_plugin_unsupported`, the message names `--tpm-recipient`, and the head commit, the declaration and the identity file are unchanged

### Requirement: A declared plugin's key is enrolled as a proven recovery recipient

`safix enroll <user> --plugin <name>` SHALL enroll a declared plugin's key from `--identity <file>`, from `--recipient <age1…>` as the plugin's default identity, or from the plugin's declared generator, whose output is printed nowhere.
It SHALL append the identity line, add the recipient to the person's `recoveryRecipients`, re-wrap, commit, and prove the key with that identity line alone.

#### Scenario: A TPM key enrolls through its generator

- **WHEN** `tpm` is declared with `generate = ["--generate", "--tpm-recipient"]` and `safix enroll alice --plugin tpm` runs against a software TPM
- **THEN** the proof passes with the appended identity line alone, alice's declaration carries the `age1tpm1` recipient under its `tpm-` anchor, and the identity line reaches neither output stream

#### Scenario: A FIDO2 key with no identity file enrolls its default identity

- **WHEN** `safix enroll alice --plugin fido2-hmac --recipient <age1fido2-hmac1…>` runs
- **THEN** the identity line appended is the plugin's name with no data, as `age -j fido2-hmac` builds it, and the proof passes

### Requirement: A plugin enrollment that cannot name one key changes nothing

`safix enroll --plugin` SHALL refuse before appending, declaring or re-wrapping anything when the plugin is the card, is undeclared, has neither a generator nor a given identity, or gives no identity for exactly one recipient, or when the anchor is unusable.

#### Scenario: The card and an undeclared plugin are refused

- **WHEN** `safix enroll alice --plugin yubikey`, or `--plugin` naming an undeclared plugin, runs
- **THEN** it is refused with `safix::plugin_is_the_card` or `safix::recipient_kind_undeclared` and nothing is committed

### Requirement: An enrollment commits every file its re-wrap wrote

The commit an enrollment makes of the files it re-wrapped SHALL hold the audience record of each raw age file beside the file, at the vault root when a vault is declared.

#### Scenario: A person holding a raw age entry enrolls a key

- **WHEN** `safix enroll` re-encrypts a raw age file to its new audience
- **THEN** the file and its audience record are in one commit
- **AND** neither repository is left with an uncommitted change
