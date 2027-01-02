---
title: "Generators"
---

## What you will have

This page shows you how to declare a value that writes itself: first from a type safix mints on its own, then from a script of your own, chained onto another, with a public half published in the clear.
At the end `safix generate` mints every declared value that is still empty, and the repository records which declaration minted each one.

A typed generator covers passwords, passphrases, random bytes, UUIDs and the common key pairs.
A script generator runs your program in a sandbox and can write several outputs.
Rotation, cascades and drift reporting behave the same for both.

## Typed generators

A generator can name a type instead of carrying a script.
safix then mints the value itself, from the operating system's random source or through the tool the type names, and apart from `command` runs no code the declaration wrote.

The smallest one is a password, here in `safix.toml` with a rotation policy beside it:

```toml
[rotation.quarterly]
every = "90d"

[profiles.default]
API_TOKEN = { type = "password", generate = true, rotation = "quarterly" }
```

```console
$ safix generate --yes
safix: generating api_token for alice
  committed ed72c32 — the value is not in the message.
  1 generator(s) ran.
```

`generate = true` takes the type's defaults, here 32 alphanumeric characters; `generate = { length = 64 }` sets an option.
In nix the same entry is `flake.safix.users.alice.private.api-token.generator.type = "password";`, with options under `generator.options`.

A key type writes two halves, and each file of the generator names the half it receives:

```nix
{
  flake.safix.users.alice.private.wg-key.generator = {
    type = "wireguard_private_key";
    files.wg-public = {
      secret = false;
      output = "public";
    };
  };
  flake.safix.users.alice.private.wg-public = { };

  flake.safix.users.alice.private.deploy-key.generator = {
    type = "ssh_private_key";
    options = {
      algorithm = "ed25519";
      comment = "deploy@example.org";
    };
    files.deploy-key-pub = {
      secret = false;
      output = "public";
    };
  };
  flake.safix.users.alice.private.deploy-key-pub = { };
}
```

`wg-key` holds the encrypted private key, and `wg-public` holds the public key in the clear, readable at evaluation with `flake.safix.lib.publicValue`.
`output` names which half a file receives; the halves each type writes, its options and their bounds are listed in the [declarations reference](../reference/declarations.md#typed-generators).
A public half is published only where `secret = false` says so.

The same declarations in `safix.toml`:

```toml
[profiles.default]
WG_KEY = { type = "wireguard_private_key", generate = { files = { WG_PUBLIC = { output = "public", secret = false } } } }
WG_PUBLIC = {}
DEPLOY_KEY = { type = "ssh_private_key", generate = { comment = "deploy@example.org", files = { DEPLOY_KEY_PUB = { output = "public", secret = false } } } }
DEPLOY_KEY_PUB = {}
```

Every type works without Nix.
`command` and `x509_identity` use the same [sandbox](#the-sandbox) as scripts.
With the standalone binary, put OpenSSL 3 or 4 on `PATH` before any LibreSSL installation for `x509_identity`, for example with `export PATH="$(brew --prefix openssl@3)/bin:$PATH"` on a Mac with Homebrew.
A key type checks that its two halves belong together before anything is written.
The key types that call `ssh-keygen` or `gpg` need a staging directory, as described under [The sandbox](#the-sandbox).
A typed generator rotates, cascades and reports definition drift exactly as a script generator does, and changing one of its options is drift.
The memory of a tool that mints a value is the tool's and outside safix's zeroing; the files it writes stay inside the staging root and are shredded with it.

### Tools for `safix add`

Install the tools for the type you choose before adding the entry.
The Nix package supplies its own tools.
Standalone installations use the following packages.

| Use | Debian or Ubuntu | Fedora | Alpine | Homebrew |
| --- | --- | --- | --- | --- |
| Store a value and manage age identities | `git`, `age`, [sops](install-linux-packages.md) | `git`, `age`, [sops](install-linux-packages.md) | `git`, `age`, `sops` | `git`, `age`, `sops` |
| SSH, RSA and JWK keys, SSH signatures | `openssh-client` | `openssh-clients` | `openssh-keygen` | `openssh` |
| OpenPGP keys | `gnupg` | `gnupg2` | `gnupg` | `gnupg` |
| DH parameters, X.509 and key conversion | `openssl` | `openssl` | `openssl` | `openssl@3` |
| Sandbox for commands, X.509 and key conversion | `bubblewrap` | `bubblewrap` | `bubblewrap` | macOS supplies `sandbox-exec` |
| Commands and X.509 scripts | `bash`, `coreutils` | `bash`, `coreutils` | `bash`, `coreutils` | `bash`, `coreutils` |

WireGuard and age generators use `age-keygen` from `age`.
For a hybrid age identity, install age 1.3 or newer.
The `command` generator also needs the programs your command invokes.
Safix cannot determine those programs from arbitrary shell code.
An unavailable tool or failed command stops the addition without committing a declaration.

## Script generators

A `script` writes files rather than printing a value.
In `safix.toml`, name each external command in `runtime_inputs` so safix can check it before minting:

```toml
[profiles.default.GRAFANA_TOKEN.generate]
runtime_inputs = ["openssl"]
script = 'openssl rand -hex 32 > "$out/grafana_token"'
```

The built-in resolver uses commands on `PATH` even if `nix` is installed.
The Nix package puts its own Bash, coreutils, OpenSSL and, on Linux, bubblewrap first on that path.
The Nix resolver uses packages from nixpkgs:

```nix
{
  flake.safix.users.alice.private.grafana-token.generator = {
    script = ''openssl rand -hex 32 > "$out/grafana-token"'';
    runtimeInputs = [ "openssl" "gnugrep" ];
    description = "a grafana service account token";
  };
}
```

The script runs under `bash -euo pipefail`, with the staging root as its working directory.
Three directories are addressed from there:

| path | what it holds |
|---|---|
| `$out/<name>` | one file per declared output, written by this script |
| `$prompts/<name>` | one answered prompt each, present only where prompts are declared |
| `$in/<generator>/<name>` | a dependency's plaintext, keyed by the entry its generator is declared on |

Those are clan's own directories, so a script written for either system runs under the other.
One difference is deliberate: only the dependencies this generator declares appear under `$in`.

Every declared output has to exist when the script exits.
A missing one refuses the whole run and lists what `$out` did contain.

Bytes are stored exactly as written.
`echo` leaves a trailing newline and `printf` does not, and nothing removes one.

## Building a script generator

1. Name the tools.
   With the built-in resolver, safix looks up each command on `PATH` and resolves links before the first generator runs.
   The default `["coreutils"]` means the system's basic utilities, not a command called `coreutils`.
   Name the commands you rely on explicitly, for example `runtime_inputs = ["cp", "wg"]`.
   In Nix, `runtimeInputs` holds package names instead, for example `[ "coreutils" "wireguard-tools" ]`.

2. Grant the network where the value comes from outside:

   ```nix
   {
     flake.safix.users.alice.private.acme-account.generator = {
       network = true;
       runtimeInputs = [ "curl" ];
       script = ''curl -fsS https://issuer.example/token > "$out/acme-account"'';
     };
   }
   ```

   The generator field `network` lives on the declaration rather than on the invocation, so which generators may reach out is a question your tree answers in a line a reviewer sees.
   It governs the script and the validation fragments alike.
   Both fields are described in [Declarations](../reference/declarations.md).

3. Chain one onto another, and ask where computing is not enough:

   ```nix
   {
     flake.safix.users.alice.private = {
       db-password.generator = {
         runtimeInputs = [ "coreutils" ];
         prompts.passphrase.description = "the account's login password";
         script = ''cp "$prompts/passphrase" "$out/db-password"'';
       };

       db-password-hash.generator = {
         dependencies = [ "db-password" ];
         script = ''mkpasswd -sm bcrypt <"$in/db-password/db-password" > "$out/db-password-hash"'';
         runtimeInputs = [ "mkpasswd" ];
       };
     };
   }
   ```

   `dependencies` names other entries of the same person whose plaintext this generator reads.
   Depending on another person's secret is refused at evaluation: your machine holds no identity that opens their file.
   A prompt asks instead of computing, and its answer arrives as a file under `$prompts`.

4. Write several outputs from one run, and publish the ones that are not secret:

   ```nix
   {
     flake.safix.users.alice.private.wg-public = { };
     flake.safix.users.alice.private.wg-private.generator = {
       runtimeInputs = [ "wireguard-tools" ];
       files.wg-public.secret = false;
       script = ''
         wg genkey > "$out/wg-private"
         wg pubkey < "$out/wg-private" > "$out/wg-public"
       '';
     };
   }
   ```

   Each name under `files` is a registry entry in its own right, with its own mode, path and key.
   Both halves land in one commit, because a keypair split across two commits is an incoherent state.

   An entry named there may carry no generator of its own and may not be named by a second generator.
   Two producers for one value is a race.

5. Read a public output while nix evaluates, from a flake-parts module of your own:

   ```nix
   { config, ... }:
   {
     flake.wireguardPeers = [
       { publicKey = config.flake.safix.lib.publicValue "alice" "wg-public"; }
     ];
   }
   ```

   `publicValue` is for a public key, a fingerprint or a derived identifier.
   `outputPath` answers for every output and is a path rather than a value.
   Asking for a value on a secret output fails with a sentence naming the entry.

   Where signatures are required, `publicValue` still returns the unverified value at evaluation.
   `nix eval` alone proves nothing about who signed it.
   The safix module bound to that repository checks all present public outputs when you build the system or home, even if you install no secrets.
   Without that module, add `safix.lib.verifyPublicOutputs pkgs` to `system.extraDependencies` or build it as a flake check before deployment.
   Supply a package set with `safix` for the build platform.

6. Judge a candidate before anything is written:

   ```nix
   {
     flake.safix.users.alice.private.grafana-token.generator.validation = ''
       grep -qE '^[0-9a-f]{64}$' || exit 1
     '';
   }
   ```

   The candidate arrives on standard input and `$out_name` names the output under judgement.
   A non-zero exit refuses the whole run while the values are still only in memory.
   The generator field `validation` is described in [Declarations](../reference/declarations.md).

7. Mint:

   ```console
   $ safix generate                              # every declared value with none yet
   $ safix generate --regenerate grafana-token   # rotate one
   $ safix generate --regenerate --yes alice     # rotate hers without the prompt
   ```

   Naming either half of a multi-output generator runs the generator that mints both.

## Prompted secrets

A prompt whose answer is the value itself needs no script: `persist` stores the answer as the generator's output of the same name, byte for byte, before any script runs.
`multiline-hidden` reads a value of several lines, such as a PEM key, without showing it.

```nix
{
  flake.safix.users.alice.private.tls-key.generator.prompts.tls-key = {
    type = "multiline-hidden";
    description = "the PEM private key the CA issued";
    persist = true;
  };
}
```

```console
$ safix generate alice tls-key
  tls-key (the PEM private key the CA issued): several lines, not echoed, entered twice; end each entry with Ctrl-D:
  tls-key again, to confirm; end it with Ctrl-D:
```

Paste the key, press Enter, then Ctrl-D, and do it again to confirm.
The value is the lines joined by newlines: the Ctrl-D on a line of its own does not add the newline before it, so an empty line before the Ctrl-D is how a value that must end in a newline is entered.
Ctrl-D after part of a line ends the entry too, with that part as its last line.
Two entries that differ are refused with `safix::entries_differ`, and nothing is written.
Each line is edited as the terminal edits a line, so Backspace does not reach back into a line already ended with Enter.

The prompt's name has to name an output of its generator, which is the entry it is declared on or one of its `files`, and evaluation refuses it otherwise.
A generator with a script as well runs it after the persisted outputs are in place, so the script can read `$out/<name>` and derive the rest.
A hidden answer persisted into an output with `secret = false` is refused, because it would put a value read without echo in the clear.
In `safix.toml`, use `prompt = { type = "multiline-hidden", description = "…" }` for an entry whose value is one answer, or `generate.prompts` for answers that feed a script.
See [Ask for a value when the command starts](process-delivery.md#ask-for-a-value-when-the-command-starts).

## Answering prompts without a terminal

A run reads every prompt's answer, and the cascade confirmation's, from the terminal it was started from whenever it has one, even when its standard input is redirected.
Standard input is read only when the run has no controlling terminal: in CI, under a service manager, or started with `setsid -w`.
There every answer of the run comes from one stream, in the order the run asks:

1. Generators run in the dependency order the declarations compute, and within a generator its prompts are asked in the byte order of their names.
2. A `hidden` or `line` answer is one line, without its newline.
3. A `multiline` answer is every line up to one reading `EOF`, each line with its newline.
4. A `multiline-hidden` answer is every line up to one reading `EOF`, joined by newlines, so the newline of its last line is not part of it; it is asked once, as `set` asks once on a pipe.
5. The cascade confirmation is one line, and `y`, `Y`, `yes` or `YES` is yes.

```console
$ printf '%s\n' 'line one' 'line two' EOF | setsid -w safix generate alice tls-key
```

A stream that ends before an answer does is refused with `safix::no_value_for_prompt`, and an empty answer with `safix::prompt_unanswered`; nothing is written either way.
This is how safix's own checks answer prompts.
safix has no option that answers prompts for you: an invented answer would be stored as a value nobody chose.

## Rotation cascades

`--regenerate` re-runs every generator that reads what the named one writes, transitively, in dependency order.

Otherwise a rotation would leave values derived from the value it replaced, and a hash of a retired password reads exactly like a hash of the current one.

The set is listed before anything runs and confirmed once, because each re-run commits as it goes.
`--yes` answers that confirmation in advance.
A generator nothing reads is not a cascade and asks nothing.

A value written by `set`, `edit` or `sync` cascades nothing, because none of them runs a generator.
`safix check` reports every generator that read such a value since it last ran, naming the dependency, and fails.
The remedy regenerates the dependent entry rather than the dependency, with `safix generate --regenerate <user> <entry>`, and that regeneration's own cascade re-runs everything derived from it in turn.

The comparison reads the stamp records alone and decrypts nothing: a dependency is reported when its last write is dated strictly later than the earliest write among the values the generator wrote.
The stamps are wall-clock seconds from whichever machine wrote them, so a skewed clock can report a derivation that is current or miss one that is not; regenerating clears a false report.
An entry with no stamp record on either side is not reported.

## Running a group of generators

A tag names a group of generators that are rotated together, such as everything a TLS front end reads:

```toml
[profiles.default]
DH_PARAMS = { type = "dhparams", generate = { tags = ["tls"] } }
SESSION_TICKET_KEY = { type = "base64", generate = { bytes = 80, tags = ["tls"] } }
DB_PASSWORD = { type = "password", generate = true }
```

```console
$ safix generate --tag tls --regenerate --yes
```

That run regenerates `DH_PARAMS` and `SESSION_TICKET_KEY`, and everything derived from either, and leaves `DB_PASSWORD` alone.
`--tag` can be given more than once to select generators carrying any of the tags.
A tag nothing carries is refused with `safix::unknown_tag`, which lists the tags that are carried, so a misspelling never reads as a run with nothing to do.
Tags are outside the definition digest: adding or renaming one asks for no regeneration.

## Reading another person's values

A generator reads another person's value in one of two ways, and neither widens who can read it.

An entry another person granted you is read by its bare name, exactly like one of your own.
The grant is the decision that you may read it; the dependency only says that your generator does:

```nix
flake.safix.users.alice = {
  private.db-password.generator.type = "password";
  sharedWith.bob.db-password = { };
};
flake.safix.users.bob.private.db-password-hash.generator = {
  dependencies = [ "db-password" ];
  runtimeInputs = [ "mkpasswd" ];
  script = ''mkpasswd -s -m sha-512 < "$in/db-password/db-password" > "$out/db-password-hash"'';
};
```

Another person's public output is read as `<owner>/<name>`, staged at `$in/<owner>/<generator>/<name>`:

```nix
flake.safix.users.bob.private.known-hosts-line.generator = {
  dependencies = [ "alice/deploy-key-pub" ];
  runtimeInputs = [ "coreutils" ];
  script = ''printf 'deploy %s\n' "$(cat "$in/alice/deploy-key/deploy-key-pub")" > "$out/known-hosts-line"'';
};
```

Naming another person's secret as `<owner>/<name>` is refused at evaluation, with the `sharedWith` line that would put it in your audience.

bob never runs alice's generator: `safix generate bob` runs bob's generators alone, and `safix generate bob db-password` is refused with `safix::no_generator`, naming `safix generate alice db-password`.
`safix set bob db-password` is a write of the one value both hold, as it is from alice: it is dated in the same record, `safix check` reports what was derived from the value it replaced, and alice's next `--regenerate` replaces it.
When alice regenerates `db-password`, her run ends by naming `safix generate --regenerate bob db-password-hash` and does not run it, because that write is bob's and is verified with bob's identity.
Until bob runs it, `safix check` reports bob's hash as derived from a value written since.

## Values only generators read

An intermediary entry is generated to be read by other generators and by `composed` values, and is delivered to nothing:

```toml
[profiles.default]
DB_SALT = { type = "hex", intermediary = true, generate = { bytes = 16 } }
DATABASE_URL = { composed = "postgres://app:${DB_SALT}@db/app" }
```

```console
$ safix generate --yes
$ safix run --all -- printenv DATABASE_URL
postgres://app:…@db/app
$ safix run --all -- printenv DB_SALT
$ safix run --only db_salt -- true
safix::intermediary_not_delivered
```

No machine or user profile installs an intermediary, the secretspec provider does not serve it, and a grant that reaches a machine is refused at evaluation, because the machine's host key could decrypt a value nothing installs.
No mirror picks it up, and a store mapping may pull into it but never write it out.
`safix get` still reads it, for the one time a person needs to see it.

## Diffie-Hellman parameters

`dhparams` writes a PKCS#3 `DH PARAMETERS` PEM for a TLS server or a VPN:

```toml
[profiles.default]
DH_PARAMS = { type = "dhparams", generate = true }
```

The default is RFC 7919's `ffdhe4096` group, written by `openssl genpkey -genparam` in a second or two; `group` chooses `ffdhe2048` through `ffdhe8192`.
For a fresh safe prime, set `group = "generated"` and `bits = 4096` in the `generate` table instead.
This runs `openssl dhparam` and can take minutes or hours.
Either way the parameters are checked before anything is written: the PEM label, the prime's size, and the generator; a named group's prime is also checked against the RFC 7919 pattern.

## Keystores and key formats

Two types write a value you already hold in the form another program reads.
`pkcs12_keystore` puts a private key, its certificate and the certificate's issuers into one password-protected PKCS#12 file, which is what Java programs such as NiFi and the PostgreSQL JDBC driver take.
`reencoded_private_key` writes an RSA key as PKCS#1 or PKCS#8, or an EC key as SEC1 or PKCS#8.

```toml
[profiles.default]
TLS_KEY = {}
TLS_CERTIFICATE = {}
TLS_CHAIN = {}
KEYSTORE_PASSWORD = { type = "password", generate = true }
NIFI_KEYSTORE = { format = "binary", type = "pkcs12_keystore", generate = { key = "TLS_KEY", certificate = "TLS_CERTIFICATE", chain = "TLS_CHAIN", password = "KEYSTORE_PASSWORD", friendly_name = "nifi" } }
TLS_KEY_PKCS8 = { type = "reencoded_private_key", generate = { key = "TLS_KEY", format = "pkcs8" } }
```

The same declarations in nix:

```nix
{
  flake.safix.users.alice.private = {
    tls-key = { };
    tls-certificate = { };
    tls-chain = { };
    keystore-password.generator.type = "password";

    nifi-keystore = {
      format = "binary";
      generator = {
        type = "pkcs12_keystore";
        options = {
          key = "tls-key";
          certificate = "tls-certificate";
          chain = "tls-chain";
          password = "keystore-password";
          friendly_name = "nifi";
        };
      };
    };

    tls-key-pkcs8.generator = {
      type = "reencoded_private_key";
      options = {
        key = "tls-key";
        format = "pkcs8";
      };
    };
  };
}
```

Store the three PEM values, then generate:

```console
$ safix set alice tls_key < key.pem
$ safix set alice tls_certificate < certificate.pem
$ safix set alice tls_chain < issuers.pem
$ safix generate alice
```

Each option names an entry, and safix treats those entries as the generator's dependencies.
`safix check` reports the keystore as stale when a source has been written since, `safix generate --regenerate alice nifi_keystore` renews it, and regenerating the password renews the keystore with it.
In nix the certificate may also be another person's public output, as `"<owner>/<name>"`.

An entry with `format = "binary"` holds the keystore file itself, which is the file a machine installs.
Any other format holds it as one line of base64.

The sources are judged before anything is written:

- `key` is one unencrypted RSA, EC or Ed25519 key in PEM: PKCS#8, PKCS#1 or SEC1.
- `certificate` is the one certificate of that key.
- `chain` starts with that certificate's issuer and goes on issuer by issuer, without the certificate itself and without a key. Leave the option out where there is none.
- `password` is one line. A trailing newline is refused, because a reader would stop before it and the keystore would open with another password than the entry holds: store it with `printf %s`, not `echo`.

A keystore anyone who reads it can open is written only for `empty_password = true` in place of `password`.
The keystore is encrypted with AES-256-CBC under PBKDF2 with HMAC-SHA-256 and 200,000 iterations, and nothing weaker is offered.
Java opens it with a password of printable ASCII characters, and Java 21 refuses any other, so choose one of those for a Java program; the `password` type writes one.

The finished file is opened again with the password, and its key, certificate and chain are compared with the sources, before it is stored.
The entry may be read only by people who can read every encrypted source, since it holds what they hold: to grant `nifi-keystore` to a machine, grant it the key, the password and any certificate you store encrypted as well.

OpenSSL does this work inside [the sandbox](#the-sandbox), but the sandbox is built from the `openssl` and `bwrap` that `safix` itself carries, so neither type needs nix.
A `safix` installed without nix needs OpenSSL 3 and, on Linux, bubblewrap on its `PATH`.

A PKCS#12 file is never a source.
Decoders of PKCS#12 files made elsewhere have a poor security record, so safix refuses one with `safix::pkcs12_not_imported` and leaves the opening to you:

```console
$ openssl pkcs12 -in store.p12 -nocerts -noenc | safix set alice tls_key
$ openssl pkcs12 -in store.p12 -clcerts -nokeys | safix set alice tls_certificate
$ openssl pkcs12 -in store.p12 -cacerts -nokeys | safix set alice tls_chain
```

## A backup key on a generated secret

agenix-rekey's `extraEncryptionPubkeys` adds a raw recipient to what it encrypts.
safix does not take a raw key on an entry, because every recipient comes from a declared audience, and one audience maps to one file.
The same backup is declared as a person holding the backup key and a grant to them:

```nix
flake.safix.users.backup.recipient = "age1backupkeyfromyourofflinecopy…";
flake.safix.users.alice.sharedWith.backup.db-password = { };
```

`safix generate` then encrypts `db-password` to alice and the backup key, `safix check` reports the file if the backup key ever falls out of it, and removing the grant removes the backup key at the next `safix fix`.

## The sandbox

A script and its validation fragments run confined.
Only the staging root is writable on the host.
Without a network grant, native fragments cannot connect even to a listener on the same machine.
The Nix sandbox reads the Nix store and on macOS permits loopback connections.

With the standalone binary, install Bash, basic Unix utilities and, on Linux, bubblewrap (`bwrap`).
On macOS safix uses `/usr/bin/sandbox-exec`.
If Linux refuses the sandbox, check whether the machine permits unprivileged user namespaces for `bwrap`.
On Ubuntu, ask the administrator to allow `userns` in the AppArmor profile for the exact `bwrap` executable rather than disabling the restriction system-wide.
A container must permit the unprivileged user to create nested namespaces and mounts.
Default Docker policies can block this, in which case safix refuses before minting anything.
Run generation on the host instead, or use a typed generator that needs no sandbox, such as `password`.

Native fragments start with a clean environment and a `PATH` restricted to system program directories.
Install tools in `bin` or `sbin` under `/`, `/usr` or `/usr/local`, or use Homebrew under `/opt/homebrew` or `/usr/local` on macOS.
An executable installed in your home directory is refused, even if a system copy comes later on `PATH`.
An absolute profile directory that resolves into the Nix store works without invoking Nix.
The sandbox can read system programs and libraries, the loader cache and, if a tool comes from the store, the store itself.
On Linux, `/etc/alternatives` and Perl module directories under `/usr/share` and `/usr/local/share` are read-only.
Programs such as `ssh-keygen` see a synthetic user and group with your numeric IDs, not the host account databases.
`/proc` is empty, so use pipelines instead of Bash process substitution through `/dev/fd`.
`runtime_inputs` is a preflight check, not an execution allowlist.
`network = true` also exposes resolver configuration and system CA bundles, not the rest of `/etc`.
The host's home directories, identity files and agent sockets are not mounted.

A validation fragment has no writable path at all: the staging root is already shredded by the time a candidate is judged.

A script has no terminal.
Its standard input is empty, and a prompt's answer reaches it only as the file under `$prompts`.
Its standard output and standard error are pipes, and safix copies what arrives on them to its own standard output and standard error, so a `set -x` trace or a progress line still reaches your screen.
On Linux it runs in a session of its own with no controlling terminal; on macOS the sandbox profile refuses to open `/dev/tty`.
Either way `/dev/tty` does not open, and the script holds no descriptor on the terminal you run safix from.
So a script cannot read what you type, at a prompt or anywhere else in the run, and cannot change the terminal's settings or push input into it.
What it prints still reaches your screen as it printed it, so a line it prints that looks like a question from safix is not one: safix asks only before or between scripts, never while one runs.
A validation fragment runs the same way, with the candidate on standard input.
Interrupting the run with Ctrl-C ends the script with it.

Up to 0.6.1 a script on Linux could open `/dev/tty` and read and write the terminal safix ran in; [Threat model](../concepts/threat-model.md#generator-scripts-and-the-terminal) says what that exposed.

The staging directory is created mode `0700` on a filesystem safix asks the kernel about rather than infers from its name, and it is overwritten and removed however the run ends.

There is no fallback to `/tmp`.
On a host whose `/tmp` is disk-backed that would leave plaintext in free blocks under a code path that looked like success.
Where no memory-backed filesystem is found the run refuses, and `--allow-disk-staging` accepts a disk-backed one.

On Linux safix checks for tmpfs or ramfs.
On macOS safix uses the [private tmpfs for this account](macs-without-nix.md#install-for-one-account) if the administrator has mounted it.
Otherwise `--allow-disk-staging` permits temporary files on disk, usually under `$TMPDIR`.

`SAFIX_STAGING_DIR` names the mount to use instead of the conventional ones, replacing them rather than being tried first — see [Environment](../reference/environment.md).

There is no flag that disables the sandbox.

## The records a mint leaves

A generated value carries nothing saying which declaration produced it, so `generate` writes a digest of the declaration it ran, in the same commit as the value.

The record sits under [`flake.safix.storage.generatorRecords`](../reference/declarations.md#flakesafixstoragegeneratorrecords), at `<generatorRecords>/<user>/<name>` or `<generatorRecords>/shared/<audience>/<name>`, as one plaintext line holding a format tag and a digest.

For a script generator it covers the script, its `runtimeInputs`, its network grant, its prompts, its dependencies, the outputs it writes with their secrecy, and the validation fragment.
For native tools the digest covers the declared command names, not the resolved paths or installed versions.
The same declaration can therefore produce different results on two machines without a drift finding.
For a typed generator it covers the type, its options with every default written out, and the role each file receives, so writing a default out is not a change; a script generator's digest is the same as before typed generators existed.
No value and no derivative of a value is in it, which is what lets it be committed in the clear.

`safix check` reads it back and reports a value whose declaration has changed since it was minted.
It names regeneration and reverting the edit as the two remedies and recommends neither.
A value with no record predates the record and is not a finding.
An old `safix-definition-v1` digest predates the network setting and cannot establish drift.
An unfamiliar format stops the check or regeneration with `safix::record_unsupported`; upgrade safix before continuing.

Beside each definition record sits one stamp record per value, named for the value with a `.stamps` suffix.
It holds the seconds the value was first written and the seconds it last changed, and it is what `safix list` prints as `CREATED` and `UPDATED`.

## Removing what a removed declaration left

Removing or renaming a generated entry leaves its records, and a public output, behind.
`safix check` reports each as `safix::check::generated_orphan`, and `safix prune` removes them:

```console
$ safix prune
safix: 2 generated file(s) no declaration names, which this removes in one commit:

    state/safix/definitions/alice/old-token
    state/safix/definitions/alice/old-token.stamps

  remove all 2? [y/N] y
```

It lists before it removes, asks once, and declines on anything but yes, including end of input where no terminal answers, unless `--yes` is given.
None of these files holds a secret, and a ciphertext document is never among them: a stranded encrypted file may hold the only copy of a value, so it stays `check`'s report and your `git rm`.

## What can go wrong

- `safix::no_generator` — the name you asked to regenerate has no generator declared on it, or its owner's generator mints it, and the message names the owner's command.
- `safix::unknown_tag` — `--tag` named a tag none of the person's generators carries; the message lists the tags that are carried.
- `safix::intermediary_not_delivered` — `run` or `env` named an intermediary entry, which only generators and composed values read.
- `safix::prune_declined` — `safix prune`'s removal was declined, and nothing was removed.
- `safix::generator_cycle` — the declared dependencies form a cycle, named with its participants.
  Self-reference is the same finding.
- `safix::dependency_has_no_value` — an upstream entry the script reads holds nothing yet.
- `safix::generate_needs_nixpkgs` — a fragment uses a plain Nix `--entry` with neither `--nixpkgs` nor `SAFIX_NIXPKGS` set.
- `safix::generator_command_unavailable` — a command is missing, outside the permitted directories, or unsuitable for the type.
  Correct the named command on `PATH` and run again.
- `safix::sandbox_unavailable` and `safix::sandbox_unsupported` — the backend cannot run or the platform has none.
  See [The sandbox](#the-sandbox) for the operating system requirements.
- `safix::staging_not_memory_backed` — no memory-backed filesystem was available.
  `--allow-disk-staging` is the explicit acceptance.
- `safix::staging_unusable` — the staging mount exists and cannot be used as required.
- `safix::prompt_unanswered` and `safix::no_value_for_prompt` — a declared prompt got no answer.
- `safix::generator_failed` — the script exited non-zero.
- `safix::generator_output_missing` — the script exited cleanly without writing a declared output.
- `safix::generator_produced_nothing` — a generator wrote an empty value for an output, or a `command` generator printed nothing but whitespace.
- `safix::randomness_unavailable` — the operating system's random source failed while a typed generator was minting; nothing was written.
- `safix::generator_tool_failed` — a tool a typed generator drives could not be started or exited non-zero, named with the variable that overrides it.
- `safix::typed_generator_mismatch` — a key type's public half did not belong to its private half; nothing was written.
- `safix::generator_source_refused` — an entry `pkcs12_keystore` or `reencoded_private_key` reads is not what the option takes, named with what is wrong with it.
- `safix::pkcs12_not_imported` — such an entry holds a PKCS#12 file; the message gives the commands that extract its PEM contents.
- `safix::validation_rejected` — a validation fragment refused the candidate.
  Nothing was written.
- `safix::cascade_declined` — the cascade set was shown and declined.
- `safix::stamp_record_unparsable` — a stamp record is not in a shape this build reads.

Every code is listed in [Refusals](../reference/refusals.md).
