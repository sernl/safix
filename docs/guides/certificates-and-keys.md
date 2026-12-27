---
title: "Certificates and keys"
---

## What you will have

This page shows you how to store one TLS bundle and hand each program the part of it that program reads: the leaf, the issuer chain, the whole chain or the private key, as PEM or DER.
At the end, a development server starts with a chain and a key, and a host has the leaf installed as `/run/safix/tls.der`.

safix converts in memory, after it decrypts.
The stored value does not change, and no converted value is stored beside it.

## Store the bundle

Store the certificate, its issuers and the key as they came, in PEM, in one entry:

```console
$ cat leaf.pem intermediate.pem key.pem | safix set tls
```

Put the leaf first and each issuer after the certificate it issued.
safix keeps the order you store and does not check it, because it reads no name and no signature.
Text between the blocks, such as the `subject=` lines some tools print, is allowed and is not delivered.

## Declare what a process is handed

```toml title="modules/flake/checks/declaration-file/fixtures/guide-key-formats/safix.toml#convert"
TLS = { description = "Certificate, issuer chain and private key, as PEM" }
TLS_CHAIN = { type = "x509_certificate_chain", from = "TLS", as_path = true }
TLS_KEY = { type = "pkcs8_private_key", from = "TLS", as_path = true }
TLS_CERTIFICATE_DER = { type = "x509_certificate", from = "TLS", format = "der", as_path = true }
```

Or, in nix, under `flake.safix`:

```nix title="modules/flake/checks/declaration-file/fixtures/guide-key-formats/module.nix#convert"
    delivery.entries = {
      tls.description = "Certificate, issuer chain and private key, as PEM";
      tls_chain = {
        type = "x509_certificate_chain";
        from = "tls";
        asPath = true;
      };
      tls_key = {
        type = "pkcs8_private_key";
        from = "tls";
        asPath = true;
      };
      tls_certificate_der = {
        type = "x509_certificate";
        from = "tls";
        format = "der";
        asPath = true;
      };
    };
```

```console
$ safix run --only tls_chain --only tls_key -- sh -c 'serve --cert "$TLS_CHAIN" --key "$TLS_KEY"'
```

`TLS_CHAIN` and `TLS_KEY` are paths of files only you can read, removed when the server exits.
Without `as_path` a PEM value is the variable's own text.
DER is binary, which no environment variable carries, so `format = "der"` without `as_path = true` is refused when the declarations are read; `safix env` refuses it as it does every entry delivered as a file.

[Certificates and keys](../reference/declaration-file.md#certificates-and-keys) in the reference lists the four types and what each takes from the bundle.
A certificate type never delivers the private key stored beside the certificates.

## Install them on a host

On NixOS, nix-darwin, Finix and home-manager, name each file in `safix.convertedSecrets`, with `from` naming a secret the host already resolves:

```nix title="modules/flake/checks/declaration-file/fixtures/guide-key-formats/host.nix#convert"
  safix.convertedSecrets = {
    "tls-chain.pem" = {
      from = "tls";
      type = "x509_certificate_chain";
      mode = "0444";
    };
    "tls.der" = {
      from = "tls";
      type = "x509_certificate";
      format = "der";
      restartUnits = [ "gateway.service" ];
    };
    "tls-key.pem" = {
      from = "tls";
      type = "pkcs8_private_key";
    };
  };
```

Each becomes an entry of `safix.secrets`, installed at `/run/safix/<name>` on a system, and a service reads it from `config.safix.secrets."tls.der".path`.
The mode, owner and units are set on the converted entry and are not taken from the bundle's.
A converted value that changes restarts its own units, so replacing only the key leaves `gateway.service` running.

The bundle itself is installed too, readable by root alone unless its entry says otherwise.

## When a value does not convert

The refusal is `safix::key_unconvertible`.
It names the entry, the type and what was found, and quotes nothing of the value.
Nothing is started, and on a host the previous generation stays in place.

| Found | What to do |
| --- | --- |
| A PKCS#1, SEC 1, DSA or OpenSSH private key | safix changes a key's encoding at delivery and never its structure: convert the key to PKCS#8 with a generator, or deliver the stored value as it is |
| An encrypted private key | Store it without its password; safix encrypts the file it is stored in |
| A PKCS#12 archive | Extract the certificate and the key as PEM and store those; safix imports no archive, because decoding containers other tools wrote has a poor security record |
| Several private keys | Store each in an entry of its own |
| A label that disagrees with the contents, or malformed PEM | Store the block again from the tool that wrote it |

## What safix does not check

safix checks that each block it delivers is labelled as the type asks, is valid base64, and holds one complete DER structure shaped as a certificate or a PKCS#8 key.
It does not check that a certificate is valid, that a chain's certificates issued one another, or that the key belongs to the certificate.
The [secretspec provider](secretspec.md) serves stored values, so a converted entry is not among what it serves, as a composed one is not.
