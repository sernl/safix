# Design

## Decisions

### Output only

A PKCS#12 file is written and never read in.
The faults on record in PKCS#12 readers need a crafted file, and a value from safix's own store is not one.
The one file opened is the one written a moment before.
A source holding a PKCS#12 file, in DER or in base64, is recognised by its version field before OpenSSL sees it.

### Names of their own

secretspec gives `pkcs12`, `pkcs8_private_key` and the `x509_certificate` names to values derived at delivery with `from`.
These types store a value, so they take other names.

### Sources are options, and dependencies are derived from them

A list of `dependencies` would not say which entry is the key.
The options name each source by its role, and both resolvers project `dependencies` from the options, so the plan, the cascade, the staleness check and the digest need nothing new.
An authored `dependencies` stays refused.

### In the sandbox, without nix

`x509_identity` needs nix because its shell, its `openssl` and its `bwrap` are resolved from nixpkgs by `nix shell`.
None of those has to be: `safix` already carries a pinned OpenSSL for `dhparams`, and no shell is needed where safix drives OpenSSL with argument vectors of its own.
The one missing part was the sandbox program, so the package carries `bwrap` as well, and the envelope is the one a script gets, with a cleared environment.
Both declaration forms therefore run the same code.

Running OpenSSL outside the envelope, as the key-minting types run their tools, was rejected: those tools read nothing they did not write, and these read certificates a third party issued.

Where OpenSSL is not in the nix store, as for a `safix` installed from an archive, the sandbox also shows the system's library directories, read-only.
The operator's home stays out of it.

### Judged before, compared after

PEM armour is read by safix, so a refusal can name an encrypted key, an OpenSSH key, or a key inside a chain.
Everything inside the armour is OpenSSL's to read.
OpenSSL's standard error is dropped rather than relayed: the refusal says what was asked, and nothing printed about a private file reaches a log.

The chain is held to issuer order by `openssl verify -partial_chain` on each pair, without dates: expiry is the reader's question on the day it reads.
Reordering a chain silently was rejected, because an entry that is not what its owner thinks is worth a refusal.

After writing, the keystore is opened with its password and its key, certificate and chain compared byte for byte with the sources' DER; a re-encoded key's public half is compared with the source's.

### The password

It reaches OpenSSL as `file:<path in the staging root>`.
OpenSSL reads the first line of that file, up to 1023 bytes, so a password with a line break, and a longer one, is refused: the keystore would otherwise open with another password than the entry holds, and the read-back would not notice, because it reads the same file.

### One profile

AES-256-CBC, PBKDF2 with HMAC-SHA-256, a MAC with SHA-256, 200,000 iterations.
A reader derives three keys, and .NET's default loader refuses more than 300,000 iterations in one or 1,000,000 in all, so OWASP's 600,000 for PBKDF2 would make a file .NET does not open.
The keystore's `localKeyID` attribute is a SHA-1 of the certificate, as PKCS#12 writers use it: a label that pairs the bags, protecting nothing.

### Binary or base64

`x509_identity` stores its archive as base64 because a YAML value is text.
A `binary` or `age` entry is a file of its own, and a Java service is given a file, so there the archive is stored as it is.
The entry's format already says which, so no option repeats it.

### The audience

A keystore holds its key, so whoever reads it reads the key.
Evaluation compares the recipients of the entry with those of each encrypted source and refuses any surplus, the password included: the rule has one form, and a reader who lacks the password has no use for the file.
Script generators are not judged by it, because what a script writes from a dependency is its author's to know.

## Risks

- Java's reader refuses a password outside printable ASCII for PBES2 encryption. The reference says so; safix cannot know who will read the file.
- The macOS path uses the profile a script gets and has not been observed with these types.
