# secret-custody Specification

## Purpose

Who can read a secret: the user record under `flake.safix.users`, the audience algebra over carrying, private declaration and outbound sharing, the placement scopes that adjust where a secret lands without changing who owns it, the refusals that make an incoherent custody claim an evaluation error, and the limits of revocation.

## Requirements

### Requirement: The user record carries custody and nothing else

A safix user record SHALL carry only `recipient`, `recoveryRecipients`, `carries`, `private`, `sharedWith`, `perHost`, and `perTag`.
It SHALL NOT carry account, profile, or host-membership information of any kind.

#### Scenario: The declarable fields

- **WHEN** a user is declared
- **THEN** the record accepts their recipient, further recipients of their own custody, the catalogue entries they carry, the secrets they declare alone, the secrets they grant outward, and their per-host and per-tag adjustments
- **AND** it accepts no uid, shell, home directory, group, or module-selection field

#### Scenario: A recipient is a public key and never an identity

- **WHEN** a recipient is recorded
- **THEN** the value is a public recipient
- **AND** no field in the record names, escrows, or deploys a private key

### Requirement: The audience picks the file, and one audience gets one file

Every encrypted file SHALL belong to exactly one audience. Ordinary keyed YAML entries of one audience SHALL share their existing file; other formats and whole-document entries SHALL use separately derived files within that same audience. Vault filenames SHALL remain opaque and preserve the format needed to interpret them.

#### Scenario: Separating containers does not widen custody
- **WHEN** two entries of one audience use different formats
- **THEN** their files name exactly the same declared recipients
- **AND** an entry of another audience cannot inherit their rules

#### Scenario: A sole-owner audience

- **WHEN** a secret's audience is one person
- **THEN** it resolves to that person's own file
- **AND** no other person's recipient appears on it

#### Scenario: A multi-member audience

- **WHEN** a secret's audience is several people
- **THEN** it resolves to a file belonging to exactly that audience, in a directory named for its members in sorted order
- **AND** the path states who can open the file without opening it

#### Scenario: Sharing moves the value rather than widening a personal file

- **WHEN** an owner grants one of several secrets to another person
- **THEN** the granted secret moves to the audience's own file
- **AND** the owner's remaining secrets stay in the owner's file, unreadable by the grantee

#### Scenario: A multi-member audience in vault mode

- **WHEN** a secret's audience is several people and a vault is declared
- **THEN** it still resolves to a file belonging to exactly that audience
- **AND** the file's name is opaque rather than a directory named for its members in sorted order, so the path no longer states who can open it — that guarantee is scoped to the case with no vault declared

### Requirement: Carrying is not sharing

Two users carrying one catalogue entry SHALL by default hold independent values in separate files.
An entry marked shared SHALL resolve to one value in one file whose audience is every user who carries it.

#### Scenario: The default is independent values

- **WHEN** two users carry the same catalogue entry and it is not marked shared
- **THEN** each resolves it to their own audience's file
- **AND** setting one value leaves the other untouched

#### Scenario: A shared entry is one value

- **WHEN** two users carry an entry marked shared
- **THEN** both resolve the same file and the same bytes
- **AND** a user joining the carriers can read the existing value

#### Scenario: A shared carrier leaving requires rotation, not a re-wrap

- **WHEN** a user stops carrying a shared entry
- **THEN** the arrangement records that the value needs minting anew rather than merely re-wrapping
- **AND** for inspectable SOPS files that finding is derived from recipient stanzas rather than a stored record of the former audience
- **AND** for raw age files a leaving carrier's SSH key is reported from its stanza tag, and a recorded audience digest that no longer matches is reported as an audience no longer declared
- **AND** raw age checks report every other recipient of the old audience as unverifiable instead of declaring custody unchanged

### Requirement: Placement scopes adjust where a secret lands, never who owns it

Per-host and per-tag scopes SHALL adjust which secrets resolve on a given host, and SHALL NOT change any secret's audience.

#### Scenario: Omitting on one host preserves custody

- **WHEN** a user omits one of their secrets on a particular host
- **THEN** they remain in that secret's audience
- **AND** the secret simply does not land on that host

#### Scenario: A shared entry reached only through a host-scoped selection is refused

- **WHEN** a user resolves a shared entry solely through a per-host or per-tag selection
- **THEN** evaluation fails naming the user, the entry, and the host
- **AND** the message states that a host-scoped selection puts nobody in the audience, and directs the declaration to the carrying option instead

#### Scenario: Deny wins within one resolution

- **WHEN** a scope both omits and re-adds a secret
- **THEN** the re-adding slot beats the omitting slot within that resolution
- **AND** the rule is the same one the consumer's other scope resolutions use

### Requirement: A custody claim that cannot be satisfied fails at evaluation

Every declaration that names an audience which cannot be encrypted to, or that states one audience twice in ways that can disagree, SHALL fail evaluation with a message naming the offending declaration.

#### Scenario: A keyless owner

- **WHEN** a user declares or is granted a secret while recording no recipient
- **THEN** evaluation fails naming that user and that secret
- **AND** the message states that there is no key to wrap the file's data key for

#### Scenario: A keyless carrier of a shared entry

- **WHEN** a user carries a shared entry while recording no recipient
- **THEN** evaluation fails naming that user and that entry
- **AND** the message states that no copy can be encrypted to them

#### Scenario: Two mechanisms naming one audience

- **WHEN** an entry is marked shared and is also granted by an owner to a named recipient
- **THEN** evaluation fails naming the entry, the owner, and the recipient
- **AND** the message directs the declaration to one mechanism, since both name an audience and one audience picks one file

#### Scenario: A shared private entry

- **WHEN** a secret declared under a user's private declarations is marked shared
- **THEN** evaluation fails naming that user and that secret
- **AND** the message states that a private entry has no carriers but its holder

#### Scenario: A name declared twice by one user

- **WHEN** a user both carries a catalogue entry and declares a private entry of the same name
- **THEN** evaluation fails naming the user and the name

#### Scenario: A grant naming something that does not exist

- **WHEN** a grant names a user who is not declared, or names a secret the owner declares in neither carried nor private form
- **THEN** evaluation fails naming the grant and the missing element

#### Scenario: A grant colliding with the recipient's own declaration

- **WHEN** a grant hands a name to a user who already declares that name themselves
- **THEN** evaluation fails naming both declarations
- **AND** the message states which of the two must be dropped

### Requirement: Revocation is not retroactive and rotation is never automatic

Narrowing an audience SHALL stop future encryptions from reaching the removed party and SHALL NOT be presented as taking back what they have already read.
No evaluation or rebuild SHALL claim to detect a removal or to rotate on one.

#### Scenario: What narrowing an audience does

- **WHEN** a grant is dropped or a recipient is cleared
- **THEN** the recipient policy and the re-wrap of governed files stop reaching that party
- **AND** the arrangement states that the value they already read stays read, and that only minting a new value revokes it

#### Scenario: Rotation on revoke cannot be automatic

- **WHEN** the removal of a recipient is considered as a trigger
- **THEN** the arrangement states that an evaluation sees only the audience that is declared, never the audience that used to be
- **AND** no rebuild is presented as able to detect the removal

#### Scenario: Re-wrapping is aligned policy, not revocation

- **WHEN** governed files are re-wrapped to the audiences now declared
- **THEN** the operation is described as aligning ciphertext with policy
- **AND** it is explicitly distinguished from revocation in the command's own output

#### Scenario: The statement appears where the choice is made

- **WHEN** a person reads the option that grants a secret outward, the option that records a recipient, or the generated policy file
- **THEN** the non-retroactivity of revocation is stated in each of those places
- **AND** the named alternative — minting a new value — is stated with it

### Requirement: Independent custody is expressible and its cost is disclosed

A person SHALL be able to hold secrets that no other party, the operator included, can decrypt.
Where that is chosen, the absence of any recovery path SHALL be stated where the choice is recorded.

#### Scenario: A person's rule names only their own recipients

- **WHEN** a person records a recipient and no recipients belonging to another party
- **THEN** their rule's recipient list contains only recipients they hold
- **AND** no operator-held, master, or shared identity appears in it

#### Scenario: The disclosure is present at the point of choice

- **WHEN** a person is offered custody of their own secrets
- **THEN** the disclosure states that no party recovers their secrets if their key is lost
- **AND** states that listing a further recipient held by another party is the escrowed alternative, and that it means that party can read everything they hold

#### Scenario: A second recipient of the person's own choosing

- **WHEN** a person chooses independent custody
- **THEN** they are directed to record a second recipient they themselves hold
- **AND** the direction states that this is the mitigation which removes the single point of loss without surrendering independence

#### Scenario: Recovery cannot be retrofitted after loss

- **WHEN** a person has lost their only key
- **THEN** no change to the recipient policy recovers the affected files
- **AND** the arrangement does not present after-the-fact recovery as available

### Requirement: A hybrid post-quantum age recipient is an age recipient

Wherever a recipient field accepts a native age recipient, it SHALL also accept a hybrid X25519 + ML-KEM-768 recipient, written `age1pq1` followed by 1952 bech32 characters.
Such a recipient SHALL be rendered into the recipient policy and wrapped into sops files like any other age recipient.
A recipient beginning `age1yubikey1` SHALL remain a hardware recipient and SHALL NOT be taken for a hybrid one.

#### Scenario: A person's primary recipient is hybrid

- **WHEN** a person's `recipient` is a well-formed hybrid recipient
- **THEN** evaluation accepts it and the person's rule in the generated policy names it
- **AND** a file in that person's audience is wrapped to it by sops

#### Scenario: A further recipient is hybrid

- **WHEN** a hybrid recipient is listed under a person's `recoveryRecipients`
- **THEN** it is accepted and every file in that person's audience is wrapped to it as well as to their primary recipient

#### Scenario: A card stays a card

- **WHEN** a recipient beginning `age1yubikey1` is offered where a hybrid recipient would be accepted
- **THEN** it is judged as a hardware recipient, never as a hybrid or native one

### Requirement: A native-age file does not mix hybrid and classic recipients

A write to a native-age (`format = "age"`) destination whose recipient set holds both a hybrid recipient and a classic one (X25519 or SSH) SHALL be refused before any ciphertext is produced, naming the mix as the cause.
A sops-format file MAY mix them, and the documentation SHALL state that such a file is only as resistant to a quantum adversary as its weakest recipient.

#### Scenario: A mixed native-age write is refused

- **WHEN** a native-age destination is written to one hybrid and one X25519 recipient
- **THEN** the write is refused before `age` runs
- **AND** the destination is left as it was

#### Scenario: A migration plan that mixes them is refused when read

- **WHEN** a migration plan names an `age`-format destination with one hybrid and one classic recipient
- **THEN** the plan is refused before any source is decrypted or any destination is written

#### Scenario: An all-hybrid native-age write succeeds

- **WHEN** a native-age destination is written only to hybrid recipients
- **THEN** the write succeeds and each recipient's identity decrypts it

#### Scenario: A sops file mixes them

- **WHEN** a sops-format file's audience holds a hybrid recipient and an X25519 recipient
- **THEN** the file is wrapped to both
- **AND** either identity decrypts it

### Requirement: fix gives a file a recipient left a new data key

`fix` SHALL re-encrypt every value of a SOPS file whose re-wrap removed a recipient under a newly drawn data key, in the same run as the re-wrap.
It SHALL keep the data key of a file whose re-wrap removed no recipient.

#### Scenario: fix replaces the data key at the narrowing

- **WHEN** carol is taken out of a shared file's audience and `safix fix --yes` runs
- **THEN** the file no longer names carol
- **AND** no data key carol could unwrap from an earlier commit decrypts any of the file's current values
- **AND** a value written into the file afterwards with `sops set` directly is out of her reach the same way

#### Scenario: A file nobody left keeps its data key

- **WHEN** `safix fix --yes` runs over a file whose recipients already match its audience
- **THEN** no value's ciphertext in the file changes

### Requirement: A new value is written under a new data key

Every write of a new value into an existing SOPS file SHALL leave the file under a data key drawn by that write, whether or not anything records that the file was ever narrowed.
A write that leaves the file's values unchanged SHALL NOT change the file.

#### Scenario: A write reaches a file narrowed before this

- **WHEN** carol was taken out of a shared file with a bare `sops updatekeys`, as `safix fix` did up to 0.6.0, and a new value is then written with `safix set`, `safix generate --regenerate` or `safix rotate`
- **THEN** no data key carol could unwrap from an earlier commit decrypts the new value

#### Scenario: The other values of the file keep their values

- **WHEN** `safix set` writes a new value into an existing file holding other values
- **THEN** every other value decrypts as it did, under ciphertext that has changed
- **AND** setting the value the file already holds leaves the file byte-identical and commits nothing
