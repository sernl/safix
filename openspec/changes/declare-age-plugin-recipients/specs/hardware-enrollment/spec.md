## ADDED Requirements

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
