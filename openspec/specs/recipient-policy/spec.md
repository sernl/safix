# recipient-policy Specification

## Purpose

The recipient policy the encryption tool reads off disk: that it is generated from the declarations rather than hand-written, that it carries one rule per audience, that every rule is anchored, extension-terminated and scoped to one directory level, that no catch-all exists so an unmatched path fails closed, and that the committed file is held to the generated one by a check.

## Requirements

### Requirement: The policy file is generated and never hand-edited

The recipient policy SHALL be rendered from the same declarations the resolver reads, SHALL be committed to the declaring repository because the encryption tool reads the committed file from there — whether or not a vault is declared — and SHALL carry a header stating that it is generated and naming the command that regenerates it.

#### Scenario: One declaration, two projections

- **WHEN** the resolver computes a secret's audience and the renderer emits that audience's rule
- **THEN** both are derived from the same declarations
- **AND** no arrangement of declarations produces a file whose rule and whose resolved audience disagree

#### Scenario: Drift from the committed file is a finding

- **WHEN** the committed policy file differs from the one the declarations imply
- **THEN** a check fails
- **AND** the failure names the command that regenerates the file

#### Scenario: The generator does not overwrite the people

- **WHEN** the policy is regenerated
- **THEN** every declared person's rule is present in the output, because the people are the generator's input
- **AND** regeneration cannot drop a rule that no declaration removed

#### Scenario: A vault does not move the committed file

- **WHEN** a consumer declares a vault
- **THEN** the committed policy file still lives in the declaring repository, exactly where it lives with no vault declared
- **AND** the vault repository never carries a committed policy file of its own

### Requirement: The policy header's worked examples follow the configured storage roots

Every path the header's worked examples spell SHALL be derived from the configured storage roots, because a committed header documenting a layout the repository does not have is a false statement in the one file a reviewer reads to learn who can open what.

#### Scenario: A renamed encrypted root moves the rules and the header together

- **WHEN** the encrypted root is renamed and the policy is regenerated
- **THEN** every rule's pattern is anchored under the new root
- **AND** every path the header's worked examples spell names the new root
- **AND** the drift check reports the committed file until it is regenerated

### Requirement: A vault-rooted command gets a disposable rendering of the rules

For a command that needs creation rules to reach a vault-rooted document, the runtime SHALL additionally render a disposable, uncommitted copy of the rules into the vault working tree, scoped to that command alone.

#### Scenario: A vault-rooted command reads a disposable rendering, not the committed file

- **WHEN** a command needs creation rules to encrypt or re-key a vault-rooted document
- **THEN** it reads a rendering produced for that run alone, inside the vault working tree, never the committed file at the declaring root
- **AND** that rendering is never committed

### Requirement: One rule per audience, naming exactly that audience's recipients

Every format-specific file rule SHALL name exactly the recipients of its audience. Native age and explicit GnuPG fingerprints SHALL be rendered in the corresponding recipient groups without introducing extra recipients or a threshold between recipient kinds. Governed metadata checks SHALL report unsupported recipient providers and threshold groups explicitly rather than treating their recipient union as an ordinary audience.

#### Scenario: Mixed age and GnuPG custody
- **WHEN** an audience declares both kinds of recipient for a SOPS document
- **THEN** either authorized identity kind can decrypt the document
- **AND** metadata drift compares both recipient kinds

#### Scenario: A rule's recipient list

- **WHEN** a rule is emitted for an audience
- **THEN** it names every recipient held by every member of that audience, including their further recipients of their own custody
- **AND** it names no recipient held by anyone outside the audience

#### Scenario: Recipients are declared once and referenced

- **WHEN** a recipient appears in more than one rule
- **THEN** the key is declared once under a stable anchor and referenced from each rule
- **AND** an anchor's name is subject to the same alphabet every other name is

#### Scenario: A widened rule is a disclosure rather than untidiness

- **WHEN** a rule is widened such that it matches another person's file
- **THEN** a recipient-update sweep would re-encrypt that file to recipients its owner did not choose
- **AND** the arrangement records that the owner's operator cannot undo it, because they cannot decrypt the file to restore it

### Requirement: A raw-age recipient roster is never claimed as verified

Raw age declarations SHALL reject GnuPG recipients and SHALL NOT claim a raw-age recipient roster is verified: SSH recipients SHALL be compared only by the tag age writes into their stanzas, and every other recipient kind SHALL be reported as unverifiable.

#### Scenario: Reconciliation cannot inspect a raw-age roster
- **WHEN** fix or enrollment is about to re-wrap a raw-age file
- **THEN** it requires explicit trust in the declared recipients before rewrapping that file
- **AND** its diagnostics do not describe the previous roster as verified

#### Scenario: An SSH tag match is not a verified roster
- **WHEN** a raw-age file's SSH stanzas match the tags of its declared SSH recipients
- **THEN** every report of that match states that it is by a four-byte tag and does not establish the keys
- **AND** no report describes an X25519, plugin or scrypt recipient as verified or as absent

### Requirement: Every rule is anchored, extension-terminated, and scoped to one directory level

Every path pattern SHALL begin with a start-of-string anchor, SHALL end with the literal file extension anchored at end of string, and SHALL match exactly one directory level.
A pattern violating any of the three SHALL fail a check that names the offending rule.

#### Scenario: A well-formed rule

- **WHEN** a rule is emitted
- **THEN** its pattern begins with a start-of-string anchor
- **AND** ends with the literal file extension anchored at end of string
- **AND** matches a single directory level, admitting no nested path and no prefixed path

#### Scenario: What the start anchor prevents

- **WHEN** a pattern omits the start anchor
- **THEN** it also matches the same suffix under any prefix, because the encryption tool matches patterns unanchored against the path relative to the policy file
- **AND** the check fails naming the rule

#### Scenario: What the extension anchor prevents

- **WHEN** a pattern omits the extension anchor
- **THEN** it can match encrypted material this package did not place, whose recipients a sweep would silently rewrite
- **AND** the check fails naming the rule

#### Scenario: What one directory level prevents

- **WHEN** a pattern admits nested paths through an unrestricted wildcard
- **THEN** a file dropped in a subdirectory would inherit a person's recipients rather than failing closed
- **AND** the check fails naming the rule

#### Scenario: A file placed beside a person's secrets rides their custody

- **WHEN** a file is added inside a directory an existing rule already covers
- **THEN** it is governed by that rule with no new rule required
- **AND** no review round is needed for it

#### Scenario: Anchoring makes rule order immaterial

- **WHEN** two people's rules coexist
- **THEN** their patterns match disjoint directories
- **AND** reordering the rules changes no file's recipients

#### Scenario: A vault-mode rule matches one opaque file, not a directory wildcard

- **WHEN** a rule is emitted for a vault-rooted, opaquely named document
- **THEN** its pattern is the literal opaque filename, anchored at both ends
- **AND** it still satisfies every clause of this requirement, because a single-file match is the limiting case of one directory level rather than an exception to it

### Requirement: No catch-all exists and an unmatched path fails closed

The policy SHALL contain no catch-all rule and the generator SHALL emit none.
A path matching no rule SHALL fail encryption with the tool's own no-matching-rule error.

#### Scenario: An unmatched path

- **WHEN** encryption is attempted against a path no rule matches
- **THEN** it fails with an explicit no-matching-rule error
- **AND** the file does not acquire a default recipient set

#### Scenario: How a new person acquires a rule

- **WHEN** a person is added
- **THEN** their rule appears because a user record with a recipient was declared
- **AND** there is no second registration step and no fallback rule to rely on

#### Scenario: A declared person holding nothing yet

- **WHEN** a person is declared with a recipient but holds no secret
- **THEN** their key appears as an anchor
- **AND** no rule is emitted for them until they hold something, since no audience includes them

### Requirement: Placement is derived and an authored file is refused

Governed file placement SHALL be derived from the audience, selected format and secret name where the format requires a separate file. Existing keyed YAML placements SHALL retain their paths. Authored governed source files SHALL still be refused; explicit external deployment imports SHALL not pretend to be governed audience placements.

#### Scenario: Format selection preserves audience scope
- **WHEN** an entry changes its storage format
- **THEN** its derived file remains scoped to the same audience
- **AND** no recipient is added because of that format choice

#### Scenario: The derivation

- **WHEN** a secret's audience is known
- **THEN** its file is derived from that audience and the entry's declared format
- **AND** ordinary keyed YAML secrets with the same audience share one file; other formats remain in that audience's derived directory

#### Scenario: An authored file is refused by name

- **WHEN** a declaration names the encrypted file directly
- **THEN** evaluation fails naming the declaration
- **AND** the message states that a file's recipients are a property of the file, and names the option that widens an audience instead

#### Scenario: The refused field stays in the vocabulary

- **WHEN** an author reaches for the field that names a file
- **THEN** the field exists and refuses with an explanation
- **AND** the author is not left with an unknown-option error that says only that they were wrong

### Requirement: An unchanged raw-age audience is not re-wrapped

Each declared raw-age entry SHALL have a committed plaintext audience record holding a format tag, a digest of the audience the file was last wrapped to, and the SHA-256 of the bytes that wrap produced.
`fix` SHALL leave a raw-age file untouched when its record reads, matches the declared audience and matches the file's current bytes, and SHALL rewrite the record after every raw-age re-wrap it performs.

#### Scenario: A second fix run changes nothing

- **WHEN** `safix fix --yes` runs twice with no change to the declarations or to any raw-age file between the runs
- **THEN** the second run rewrites no raw-age file and no audience record
- **AND** says, per skipped file, that it is already wrapped to the declared audience

#### Scenario: A skip needs no authorization

- **WHEN** `safix fix` runs without `--yes` and every raw-age file's record matches
- **THEN** it does not refuse over those files, because nothing about them is replaced

#### Scenario: A changed audience is re-wrapped

- **WHEN** a raw-age file's declared audience differs from the one its record names
- **THEN** `fix --yes` re-wraps it to the declared audience and writes a record naming that audience and the new bytes

#### Scenario: Bytes the record does not describe are re-wrapped

- **WHEN** a raw-age file's bytes differ from those its record names, or its record is absent, in another format, or does not parse
- **THEN** `fix --yes` re-wraps it as it does today and writes a fresh record

#### Scenario: A file no declaration places has no record

- **WHEN** a raw-age file is governed only through `extraGovernedFiles`
- **THEN** it has no audience record and `fix --yes` re-wraps it on every run

#### Scenario: The record carries no value

- **WHEN** an audience record is inspected
- **THEN** it holds the format tag, a digest of recipient strings and a digest of ciphertext, and nothing derived from the plaintext

### Requirement: The audience record's path is the resolver's

The audience record's path SHALL be emitted by the declaration-side resolver on the placement of every raw-age entry, under the generator-record root, and SHALL be absent on every other placement.
In vault mode it SHALL be an opaque name with its readable form carried beside it, and a vault migration or rollback SHALL move it with the value.

#### Scenario: The readable path sits beside the stamps

- **WHEN** no vault is declared and an entry's format is `age`
- **THEN** its audience record is its definition record path with an `.audience` suffix
- **AND** the runtime reconstructs no part of it

#### Scenario: A vault relocation moves the record

- **WHEN** `fix` relocates a vault-mode fleet into or out of a vault
- **THEN** a raw-age entry's audience record moves between its readable and opaque names and rolls back with the other records, and `check` reports a readable-layout record left at the declaration root as pending relocation
- **AND** this says nothing about the raw-age file itself, whose relocation is the document relocation's own contract

### Requirement: The policy header names the declaration file when one is in play

When a declaration file contributes to the declarations, the generated policy's header SHALL name `safix.toml`'s `[users]` and `[profiles]` tables, together with any `flake.safix` declarations beside them, as its input.
When none does, the header SHALL name the `flake.safix` options as its input and no table of a declaration file, and SHALL otherwise be byte-identical to the header a declaration file gets.

#### Scenario: A project with no Nix

- **WHEN** `safix fix` writes `.sops.yaml` for a `safix.toml` resolved without nix
- **THEN** the header names `safix.toml` as the input and names no option the project does not have

#### Scenario: An existing consumer

- **WHEN** a flake consumer that sets no declaration file regenerates its policy
- **THEN** the header names `flake.safix.users` and `flake.safix.catalogue` as its input
- **AND** it names no table of `safix.toml`

### Requirement: The policy header describes the rules the file carries

The header SHALL describe the rules the same file carries: a policy whose every rule is a directory-wildcard keyed YAML rule, naming no PGP recipient, SHALL explain the directory wildcard, and any other policy SHALL say which documents use the wildcard, which use exact file rules, and what a raw `.age` rule does and does not declare.
The Nix resolver and the resolver built into `safix` SHALL render the header byte for byte alike, for either kind of policy.

#### Scenario: A keyed YAML policy explains the directory wildcard

- **WHEN** a policy holds only directory-wildcard keyed YAML rules and no PGP recipient
- **THEN** its header says that every pattern ends in a literal `\.yaml$`
- **AND** it says a file placed beside a person's secrets rides the same custody instead of being stranded with no rule

#### Scenario: Any other policy describes no wildcard it lacks

- **WHEN** a policy holds a rule for a format other than keyed YAML, or a PGP recipient
- **THEN** its header says that only ordinary keyed YAML uses the directory wildcard and that other documents use exact file rules
- **AND** it says that raw `.age` rules declare recipients for the safix driver, not SOPS operations, and that raw age has no verifiable recipient roster
- **AND** it carries no sentence saying a file placed beside a person's secrets rides the same custody

#### Scenario: Both resolvers render one header

- **WHEN** the same declarations are resolved by the Nix resolver and by the resolver built into `safix`
- **THEN** the two policies' headers are byte-identical, for a keyed YAML policy and for any other

### Requirement: The header's anchoring section is headed by what it holds

The section of the header that explains why every path rule is anchored SHALL be headed by what the section holds, that path rules stay anchored at both ends, rather than by a claim about its own importance.

#### Scenario: The anchoring section says what it holds

- **WHEN** any policy is rendered
- **THEN** the section on anchoring is headed "path rules stay anchored at both ends"
- **AND** it opens by saying that every rule is anchored at both ends and that each end guards against a different failure

### Requirement: A difference in the header alone converges in one fix without re-encryption

When the committed policy differs from the generated one only in comment lines, `check` SHALL report the policy as drifted and name `safix fix` as the remedy, and no other verb SHALL refuse because of the difference.
`fix` SHALL then write the generated policy in one run, changing only comment lines, and SHALL rewrite no ciphertext, because no creation rule and no recipient changed.

#### Scenario: A policy written by 0.4.0

- **WHEN** a repository's committed policy carries the header 0.4.0 wrote and the creation rules the current declarations imply
- **THEN** `check` reports that `.sops.yaml` differs from the policy the declarations imply, naming `safix fix`
- **AND** `set`, `get` and `list` succeed under it as they did before

#### Scenario: One fix converges it

- **WHEN** `safix fix` runs on that repository
- **THEN** `.sops.yaml` equals the generated policy
- **AND** every line of it that is not a comment is byte-identical to the committed file's
- **AND** no ciphertext file changes
- **AND** a second `check` reports no policy drift

### Requirement: An RSA recipient is at least 2048 bits

An `ssh-rsa` recipient whose modulus is under 2048 bits SHALL be refused with `safix::rsa_recipient_too_small`, naming its size, wherever a recipient is taken, before any file or commit changes.

#### Scenario: A 1024-bit RSA key is refused

- **WHEN** `safix adduser carol <ssh-rsa key of 1024 bits> --yes` runs
- **THEN** it is refused with `safix::rsa_recipient_too_small`, the message says `1024-bit RSA key`, and the head commit is unchanged

### Requirement: A tagged recipient is a recovery recipient only

A tagged recipient SHALL be accepted as a recovery recipient and in an audience, and SHALL be refused as a person's or a machine's own recipient with `safix::hardware_recipient`.

#### Scenario: A tagged recipient is refused as a primary one

- **WHEN** `safix adduser carol <age1tag1…> --yes` runs
- **THEN** it is refused with `safix::hardware_recipient` and nothing is committed

### Requirement: A tagged recipient is written only in the stanza form that does not link files

A raw age file SHALL be written to a tagged recipient only by an age reporting 1.4.0 or later, and a SOPS file only by a sops reporting a release after 3.13.3; otherwise the write SHALL be refused with `safix::tag_recipient_needs_age` or `safix::tag_recipient_needs_sops` before any file changes.
No tool's version SHALL be asked when no recipient of the write is tagged.

#### Scenario: age 1.4.0 writes a raw age file to a tagged recipient

- **WHEN** a raw age file's audience names a tagged recipient and `safix set` writes it with age 1.4.0
- **THEN** the file carries a `p256tagv2` stanza and no `p256tag` one, and the tagged identity opens it

#### Scenario: An older age is refused

- **WHEN** the same write runs with age 1.3.2
- **THEN** it is refused with `safix::tag_recipient_needs_age` and no file is left

#### Scenario: sops 3.13.3 is refused and a later release is not

- **WHEN** a SOPS file's audience gains a tagged recipient and `safix fix --yes` runs with sops 3.13.3
- **THEN** it is refused with `safix::tag_recipient_needs_sops` and the file is unchanged
- **AND** when `SAFIX_SOPS` reports 3.14.0 the version is asked of it and that refusal is not given

### Requirement: A plugin recipient is accepted only for a declared plugin

A recipient of the form `age1<name>1…` SHALL be refused with `safix::recipient_kind_undeclared` unless `<name>` is the card plugin or a declared age plugin, wherever a recipient is taken: a person's or machine's recipient, a recovery recipient, a migration plan.
A declared plugin's recipient SHALL be refused as a person's or a machine's own recipient with `safix::hardware_recipient` unless the plugin is declared `interactive = false`.

#### Scenario: An undeclared plugin is named in the refusal

- **WHEN** `safix adduser carol <age1tpm1…> --yes` runs with no `tpm` plugin declared
- **THEN** it is refused with `safix::recipient_kind_undeclared`, naming `[age_plugins.tpm]`, and nothing is committed

#### Scenario: A non-interactive plugin may be a primary recipient

- **WHEN** `tpm` is declared `interactive = false` and `safix adduser carol <age1tpm1…> --yes` runs
- **THEN** carol is declared with that recipient

#### Scenario: An interactive plugin may not

- **WHEN** `tpm` is declared with `interactive = true` and the same command runs
- **THEN** it is refused with `safix::hardware_recipient`

### Requirement: A note adds no line of policy

Every note written into the policy as a comment SHALL be refused by both resolvers where it holds a control character other than a line feed or a tab, a line separator (U+2028) or a paragraph separator (U+2029).
The nix form SHALL refuse to render a policy from such a note, a person's, a machine's, an organization's or a recovery key's.
A storage root SHALL be refused where it holds any of these, a line feed or a tab.

#### Scenario: A carriage return in a note

- **WHEN** `recipient_note` holds a carriage return followed by an anchor redefining another key
- **THEN** the file is refused, and no policy is written

#### Scenario: A note of several lines

- **WHEN** a note holds line feeds alone
- **THEN** each of its lines is written as a comment
