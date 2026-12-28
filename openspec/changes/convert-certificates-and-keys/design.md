# Design

## Context

secretspec 0.22 converts from one source kind, an `x509_identity`, which is a PKCS#12 archive.
safix stores what the operator has, which is PEM or DER, and already mints PEM outputs from its own `x509_identity` generator.

## Goals / Non-Goals

**Goals:**

- Deliver one certificate, a chain, its issuers or a PKCS#8 key in the encoding a program reads, to a process and on a host, from one stored value.
- Refuse everything else by naming what was found, without quoting it.

**Non-Goals:**

- Changing a key's structure (PKCS#1 or SEC 1 to PKCS#8) at delivery, opening an encrypted key, or reading or writing PKCS#12.
- Verifying signatures, names, validity, issuer order, or that a key matches a certificate.
- Serving converted values through the secretspec provider, which serves stored values and no derived ones.

## Decisions

### `format` means the encoding only beside a conversion type

`format` already names the ciphertext format.
A conversion requires `from`, as in secretspec, so it is always derived, and a derived declaration has no ciphertext and never took `format`.
The two sets of values are disjoint, and 0.7.0 refused the conversion types and both encodings, so the reading of `format` follows from `type` and no accepted file changes.
A separate field such as `encoding` or `key_format` was rejected: `encoding` already says how the stored value is decoded, and a new name would leave a secretspec manifest unreadable for no gain.
`type` may be inherited from the default profile, so the rule is judged after profiles are merged rather than by the parser; the editor schema states the union of values.

### A host declares its conversions beside its secrets

A derived declaration has no placement, and where a value lands is a host's choice, so `safix.convertedSecrets` is an option of the consumption modules and not a field of `safix.toml`.
It is an option of its own rather than fields on `importedSecrets`, whose `format` is the ciphertext format.
The entry it adds to `safix.secrets` carries the source's document, key and ciphertext format, so nothing about what the host decrypts changes, and the manifest gains one optional field, absent where nothing is declared.

### DER must be a file

An environment variable cannot carry NUL, and DER nearly always holds one.
secretspec falls back to base64 inline; safix refuses at declaration, because the consumer would otherwise be handed something other than what `format` says.
A template that references a DER secret is refused for the same reason.

### Which blocks are passed over

For a certificate type, private keys and key parameters are passed over, since a bundle carrying the key is common and the type says a certificate is wanted.
A passed-over key is never decoded.
Any other block is refused, because dropping, say, a `TRUSTED CERTIFICATE` would shorten a chain without saying so.
For `pkcs8_private_key` every block that is not a private key is passed over, and a second private key of any kind is refused.

### What is verified

Each delivered block has the label the type asks for, strict base64, and bytes that are one DER SEQUENCE of exactly the declared length.
The tags of its outer elements must also be those of a certificate or of a PKCS#8 key, so that a key relabelled as a certificate is not delivered as one.
Issuer order is not verified.
Comparing issuer and subject bytes would refuse valid chains whose issuers spell a name in two string types, and a full comparison needs the name normalisation of a certificate library.
The order stored is the order delivered, and the first certificate is the leaf.

### A reader of our own

The PEM reader is about a hundred lines, works over bytes, and builds on the DER cursor already in the tree, so it adds no dependency.
It has a fuzz target whose oracle holds that both encodings convert to each other, that a chain is its leaf and its issuers, and that no refusal carries a planted label, body or surrounding text.
Every buffer it fills is sized before the first byte and zeroed on drop, and the base64 decoder now zeroes what it decoded before refusing a later group.

## Risks / Trade-offs

- A chain stored in the wrong order is delivered in the wrong order. The guide says to store the leaf first, and says that safix does not check.
- PEM output is written afresh in 64-column lines, so text around the stored blocks is not delivered. That is what a strict consumer wants, and the stored entry can be delivered as it is.
- Masking a converted value adds its other encoding to the masked spellings, which counts toward the 1 MiB limit.
