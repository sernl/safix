## ADDED Requirements

### Requirement: The PEM reader is held to both encodings

The reader of stored certificates and keys SHALL have an inventory row, seed inputs, and an oracle asserting that PEM and DER convert to each other, that a chain is its leaf followed by its issuers and holds no private key, and that no refusal carries text planted outside a block, in a label or in a body.

#### Scenario: A perturbed bundle holds

- **WHEN** a bundle of certificates and a key has one byte changed or is cut short
- **THEN** each conversion either satisfies the oracle or is refused without quoting the value
