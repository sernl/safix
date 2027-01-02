---
title: "Refusal codes"
---

## What this page is for

This page lets you look up what a refusal code means and what to do about it.
Every refusal safix raises carries one of the codes below, and the set is closed: a new refusal does not compile until it is given a code.
Where a remedy begins "It names" or "It lists", it describes what the message prints.

Branch on the code, not on the prose.
Diagnostic wording may change between releases; the code names the same refusal after it does.
Every code is prefixed `safix::`, and a program may enumerate the whole set from the library.

Set `SAFIX_ERROR_FORMAT=plain` to render a refusal in the retired shell runtime's shape; see [Environment](environment.md#safix_error_format).

A reporting verb run with `--json` also writes the refusal as one document on standard output.
Its `code` is the code below; see [JSON output](json-output.md#the-refusal-document).

## Documents and evaluation

| Code | What it means | Remedy |
| --- | --- | --- |
| `safix::signing_refused` | Trust, the roster, a statement or the signing key failed a check | Restore the signed version or [review the change](../guides/signing.md) before signing it |
| `safix::document_operation` | A ciphertext format or cryptographic subprocess operation failed | It names the operation, the path and a diagnostic carrying no plaintext; where no identity opened the file, it names each place safix looked for one and the variables that name one, as [Which identity decrypts](environment.md#which-identity-decrypts) states |
| `safix::not_a_repository` | Nothing here is a repository, so no path resolves against one | Run inside the repository holding the declarations, or set `SAFIX_REPO_ROOT` |
| `safix::project_missing` | The repository has neither `safix.toml` nor `flake.nix` at its root | Run `safix init` to start a project, or change to your project's directory |
| `safix::nix_eval_failed` | The nix half could not be evaluated | It names the attribute and the root; a nix that ran and refused has already said why on its own stderr |
| `safix::nix_schema_mismatch` | The nix half evaluated to a shape this runtime does not read | It names the attribute, what the deserializer objected to and the version of the command; bring the command and the flake input to one release, because every schema denies unknown fields and a field one of them does not know arrives here rather than being dropped |
| `safix::file_unreadable` | A file could not be read | It names the path |
| `safix::file_unwritable` | A file could not be written | It names the path |
| `safix::storage_path_unwalkable` | A path under the repository or vault root that safix was about to read or write passes through a symbolic link, a `.git` directory, or a component that is not a plain name, or the root `SAFIX_REPO_ROOT` or `SAFIX_VAULT_ROOT` names is reached through a symbolic link, so safix did not open the path | It names the root, the path and the component, or the root as given and the path it resolves to; replace that component with a plain directory or file, correct the declaration that names the path, or set the variable that named the root to the resolved path |
| `safix::document_unreadable` | The bytes are not a YAML document | It names what the parser objected to |
| `safix::stanza_unreadable` | A `sops.age` entry is not a mapping carrying a string recipient | Repair the document's own metadata |
| `safix::stamp_record_unparsable` | A per-value timestamp record is unreadable | Upgrade safix if a newer release wrote it, otherwise restore the record from Git history |
| `safix::record_unsupported` | The generator definition, raw age audience, timestamp, clan agreement or installation receipt uses an unreadable format | Upgrade safix before changing the record |

## Declaration files

These codes belong to `safix.toml`, read by the resolver built into `safix`; see [Declaration file](declaration-file.md).
No message quotes a `default`: a refusal names the file, the table and the key.

| Code | What it means | Remedy |
| --- | --- | --- |
| `safix::declaration_file_unparsable` | The declaration file is not a TOML document | It names the line and column the parser stopped at and what it objected to, never the text of the line |
| `safix::declaration_field_refused` | A field safix does not honour in a declaration file, such as a provider | It names the table, the field and why safix declines it |
| `safix::declaration_invalid` | A declaration breaks a rule or `add` cannot safely insert an entry | Follow the diagnostic; use `set` or `rotate` for an existing name and never pass a secret in an argument |
| `safix::declaration_name_collision` | Two keys reach one entry name or one variable | It names both keys; rename one |
| `safix::declaration_not_at_root` | A `safix.toml` was found below the repository root | Move it to the root, or name it with `--entry` |
| `safix::declaration_extends_unresolvable` | A declaration path passes through a symbolic link below the repository root, or an `extends` target is missing, unreadable, outside the repository or part of a cycle | Use a regular declaration file and write its real path in `extends`; remove any cycle |
| `safix::unknown_profile` | `--profile` or `SAFIX_PROFILE` selects a profile the declarations do not declare | It lists every declared profile |
| `safix::needs_nix` | The clan bridge needs a nix project | Configure the bridge in the flake and run against that flake |

## Naming and resolution

| Code | What it means | Remedy |
| --- | --- | --- |
| `safix::unknown_user` | The declarations name no such person | It lists every person they do name, in name order |
| `safix::unknown_name` | This person holds no secret by that name | It lists what they hold and where a secret is declared: under nix, the catalogue selected by `carries`, the person's `private`, or a grant from outside; under a `safix.toml`, a profile table whose `held_by`, `shared_with` or `carried_by` names them |
| `safix::no_default_user` | No person can be assumed | Name one: `safix <subcommand> <user> <name>` |
| `safix::no_file_for_name` | The placement record carries no file, so there is nowhere to read or write | It names the entry |
| `safix::not_a_yaml_path` | The placement is outside the suffix every creation rule ends in | Place the entry at a `*.yaml` path; every generated rule ends in `\.yaml$`, so no rule covers anything else |
| `safix::no_value_yet` | The file the name resolves to does not exist, so the name has no value | `safix set <user> <name>` |
| `safix::unknown_machine` | The declarations name no such machine | It lists every machine they do name |
| `safix::unknown_group` | The declarations name no such group | It lists every group they do name |
| `safix::unknown_subject` | No declaration of any subject kind covers that name | It lists the declared subjects, and says an organization is not one: an audience wanting its custody names the organization |

## Reading a value

| Code | What it means | Remedy |
| --- | --- | --- |
| `safix::secret_unreadable` | A value could not be read from the stream it was being read from | Whatever had been read was zeroed first, so no partial value survives; retry the read |
| `safix::recipients_unreadable` | A governed file's recipients could not be read | It names the file |
| `safix::age_header_unreadable` | A raw age file does not begin with the age v1 header, its ASCII armor does not decode, or its header has no closing MAC line | It arrives as the cause of `safix::recipients_unreadable`, which names the file; nothing was decrypted |
| `safix::sops_unavailable` | The encryption tool could not be run | Install it, or name the one to use in `SAFIX_SOPS` |
| `safix::sops_pipe_missing` | The tool was started with a pipe that was not there to read | Retry; nothing was written |
| `safix::sops_key_index` | A key name could not be rendered as the index the tool extracts by | It names the key and the parse failure |

## Writing a value

| Code | What it means | Remedy |
| --- | --- | --- |
| `safix::no_value_read` | Nothing was read at the value prompt | Re-run and supply one |
| `safix::no_confirmation_read` | Nothing was read at the confirmation prompt | Re-run and supply one |
| `safix::entries_differ` | The two entries differ, and nothing was written | Re-run and type the same value twice |
| `safix::empty_value` | The value is empty | Supply a value; an empty pipe is the state a failed upstream command leaves behind |
| `safix::mid_operation` | The repository is part-way through an operation a commit would disturb | Finish or abort it before setting a secret |
| `safix::conflict_entries` | Git has unmerged index stages for the named file | Review declarations and run [`safix merge`](../guides/merging.md) |
| `safix::merge` | Resolution or driver setup cannot proceed safely | Resolve declaration conflicts, check identities and answer disputed entries as directed in [Merging encrypted files](../guides/merging.md) |
| `safix::uncommitted_changes` | The target file already has changes a commit here would sweep up | Commit or discard them first, then re-run |
| `safix::git_unavailable` | The git binary could not be run | Install it, or name the one to use in `SAFIX_GIT` |
| `safix::git_command_failed` | git ran and refused | It names the arguments it ran |
| `safix::git_output_not_text` | git printed something that is not text | It names what the decoder objected to |

## Audiences and the recipient policy

| Code | What it means | Remedy |
| --- | --- | --- |
| `safix::no_audience_for_file` | The audience map declares no audience for that file, so there is nothing to hold its recipients to | It names the file; nothing was written |
| `safix::candidate_recipients_unreadable` | The recipients of the document prepared for a file could not be read | It names the file; nothing was published |
| `safix::recipient_drift` | A file is not encrypted to the audience declared for it | It lists who can open it and is not in its audience, and who is in its audience and cannot; re-wrap with `safix fix`, which also gives the file a new data key when a recipient leaves it, review `git diff`, then re-run |
| `safix::check::exposed` | A former reader may still know the current value | Run `safix rotate --exposed` and finish each replacement |
| `safix::no_creation_rule` | The committed policy has no creation rule for that file | Regenerate the policy, review the diff, then re-run; there is deliberately no catch-all rule to fall back on |
| `safix::rewrap_unschedulable` | A governed file's re-wrap could not be run | It names the cause |
| `safix::sops_create_failed` | The tool could not create the file | It names the file and carries the tool's own output |
| `safix::tag_recipient_needs_age` | A raw age file would be written to a tagged recipient (`age1tag1`, `age1tagpq1`) by an age before 1.4.0, which writes the `p256tag` stanza that lets anyone holding the files tell which were written to the same key; nothing was written | Point `SAFIX_AGE` at age 1.4.0 or later |
| `safix::tag_recipient_needs_sops` | A SOPS file would be written to a tagged recipient by a sops that does not parse tagged recipients itself (3.13.3 and earlier), which reaches one only through whichever `age-plugin-tag` is on `PATH`; nothing was written | It lifts when `SAFIX_SOPS` reports a later release; until then keep tagged recipients to raw age files (`format = "age"`) |

## Generators

| Code | What it means | Remedy |
| --- | --- | --- |
| `safix::service_rotation` | A rotation, addition or removal cannot safely advance | Preserve unrelated edits and repeat the indicated command in the same checkout; never discard the recovery record |
| `safix::invalid_notification` | The notification command is not a valid argument vector | Give a JSON array of strings starting with an absolute executable path, without NUL bytes |
| `safix::machine_update` | A scheduled update could not safely proceed | Check the clock, HTTPS certificate, root-only credential file, machine name and published bundle; run `safix host fetch` to retry |
| `safix::no_generator` | The entry has no generator, so there is nothing to run, or it was granted to this person and its owner's generator mints it | Declare one on the entry, or set the value by hand with `safix set <user> <name>`; for a granted entry, run the `safix generate <owner> <name>` the message names |
| `safix::unknown_tag` | `generate --tag` named a tag none of the person's generators carries, so nothing ran | It lists the tags their generators do carry; check the spelling or declare the tag in `generator.tags` |
| `safix::generator_cycle` | The run order carries a cycle of generators, so nothing can run first | It prints the cycle; a cycle is refused at evaluation, so an order carrying one did not come from that refusal |
| `safix::dependency_has_no_value` | A declared dependency has no value yet, so its file cannot be written into `$in` | Give the dependency a value first |
| `safix::generate_needs_nixpkgs` | A fragment uses a plain Nix `--entry` and neither `--nixpkgs` nor `SAFIX_NIXPKGS` is set | Drop `--entry` and run against the declaring flake, or pass `--nixpkgs <flake-ref>` or set `SAFIX_NIXPKGS` |
| `safix::generator_command_unavailable` | The built-in resolver could not prepare a command for a fragment | Put the named executable on `PATH` in a [system program directory](../guides/generators.md#the-sandbox); for `x509_identity` use OpenSSL 3 or 4 |
| `safix::sandbox_unavailable` | The sandbox backend is missing or cannot apply its restrictions, so no generator ran | Check the named backend and, on Linux, permission to create user namespaces, including the AppArmor profile for `bwrap`; no flag runs a generator unsandboxed |
| `safix::sandbox_unsupported` | This platform has no sandbox backend | It names the platform and the two backends safix uses |
| `safix::generator_output_missing` | A generator did not write a file for a declared output | It lists what `$out` did contain; nothing was written |
| `safix::no_value_for_prompt` | Nothing was read for a declared prompt | Re-run and answer it |
| `safix::prompt_unanswered` | A prompt was answered with nothing | Answer it; an empty input is refused rather than generated from |
| `safix::generator_failed` | The generator exited non-zero | Its own diagnostics are above, on standard error; nothing was written |
| `safix::generator_produced_nothing` | A generator produced an empty value for an output, or a `command` generator printed only whitespace | An empty value is the state a truncated write leaves behind, so fix the script |
| `safix::randomness_unavailable` | The operating system's random source failed while a typed generator was minting | Nothing was minted and no weaker source is consulted; it names what the source reported |
| `safix::generator_tool_failed` | A tool a typed generator drives (`age-keygen`, `ssh-keygen`, `gpg`, `openssl`) could not be started or exited non-zero | It names the tool, its status, and the environment variable that names the tool to run instead; nothing was written |
| `safix::typed_generator_mismatch` | A typed generator's public half did not belong to its private half, or a derived value did not read back as its sources | It names the generator and the role; nothing was written |
| `safix::generator_source_refused` | An entry a `pkcs12_keystore` or `reencoded_private_key` generator reads is not what the option naming it takes, such as an encrypted key, a certificate of another key or a chain out of order | It names the option, the entry and what to store instead, and quotes nothing the entry holds; nothing was written |
| `safix::pkcs12_not_imported` | Such an entry holds a PKCS#12 file | It gives the `openssl pkcs12` commands that extract the PEM key, certificate and chain into entries; nothing was written |
| `safix::validation_rejected` | The generator's validation rejected the candidate value | Fix the script or the validation; nothing was written |
| `safix::cascade_declined` | The regeneration cascade was declined | Pass `--yes` to answer that confirmation in advance |
| `safix::prune_declined` | `safix prune`'s removal of generated files no declaration names was declined | Nothing was removed; pass `--yes` to answer that confirmation in advance |

## Staging plaintext

| Code | What it means | Remedy |
| --- | --- | --- |
| `safix::staging_not_memory_backed` | No memory-backed filesystem is available to stage plaintext on | It lists what was tried and which of those are disk-backed; re-run with `--allow-disk-staging`, or set `SAFIX_STAGING_DIR` to a tmpfs mount |
| `safix::staging_unusable` | Plaintext could not be staged at the chosen path | It names the path |

## Delivering to a process

`safix run` and `safix env` refuse each of these before any value is decrypted, except where a row says otherwise.

| Code | What it means | Remedy |
| --- | --- | --- |
| `safix::selection_required` | None of `--scope`, `--only` and `--all` was given, or more than one of them was | It lists the three; nothing is delivered by default |
| `safix::unknown_scope` | The scope is not declared under `[scopes]` | It lists the declared scopes |
| `safix::intermediary_not_delivered` | `--only` or a scope named an entry declared `intermediary`, which is generated for other generators and composed values and delivered to nothing | Read it with `safix get`, or drop `intermediary` if a process is meant to receive it |
| `safix::variable_refused` | An entry would be delivered under a variable the loader, the shell, the runtime or safix itself reads, such as `PATH`, `LD_PRELOAD` or `BASH_ENV` | Declare the entry under another name; under `--format gha`, a name beginning `GITHUB_` is refused too |
| `safix::variable_collision` | Two selected entries would be delivered under one variable | It names both entries; rename one or select one |
| `safix::value_missing` | A selected required entry holds no value | It lists the entries to `safix set` and those to `safix generate`, and what each store an entry falls back on was asked |
| `safix::fallback_empty` | A store an entry falls back on holds the item without a value; the item exists, so no later store was asked | Give the item a value, or delete it where a later store is the one that holds it |
| `safix::fallback_server_unconfirmed` | An entry would be read from a server only the repository names; no store was contacted | Check the address and export the variable it names with that address, or store the value with `safix sync` |
| `safix::fallback_config_in_repository` | A store's client would read its own configuration from inside the repository; no store was contacted | Keep that configuration outside the repository, or store the value with `safix sync` |
| `safix::fallback_not_served` | The secretspec provider was asked for an entry that holds no value and declares `fallback`; the provider reads no store | Store it with `safix sync` or `safix set`, or start the command with `safix run` |
| `safix::entry_not_stored` | A verb other than `run` named an entry declared `stored = false`, or one read from it | Deliver it with `safix run`, or drop `stored = false` to store a value |
| `safix::prompt_needs_terminal` | `run` has entries to ask for and no terminal to ask on; nothing was decrypted or started | It names the entries; start it from a terminal, or give a stored one its value beforehand with `safix set` |
| `safix::answer_empty` | A required entry `run` asked for was answered with nothing; nothing was decrypted or started | Run it again and answer, or declare the entry `required = false` |
| `safix::presence_violated` | A presence group among the selected entries is not satisfied | It names the group's rule and its members |
| `safix::encoding_invalid` | A decrypted value is not in its declared `encoding` | Store the value encoded; refused after decryption, naming the entry and no value |
| `safix::extraction_failed` | A declared `extract` pointer selects nothing, or what it selects is not text | It names the entry, the format and the pointer; refused after decryption |
| `safix::key_unconvertible` | A stored value cannot be delivered or installed as the certificate or key it is declared to convert to: it is empty or malformed, holds a key that is not PKCS#8 or is encrypted, more than one private key, or no certificate | It names the entry, the type and what was found, and no byte of the value; store what the type reads, or convert a key's structure with a generator |
| `safix::composition_unresolved` | A `composed` reference names no deliverable entry or one holding no value, the references form a cycle, or the template does not parse | It names the entry and which of these it is; declare the referenced entry, let this person hold it, or correct the template |
| `safix::value_not_environment_safe` | A value holds a NUL byte, which no environment variable can carry | Declare the entry `as_path = true` so that it is delivered as a file |
| `safix::value_not_representable` | `env` was asked for a format that cannot spell the value | It names the entry, the format and why; `shell` spells every byte but NUL |
| `safix::path_not_deliverable` | `env` was asked for an entry delivered as a file | Use `safix run`, which removes the file when the command exits |
| `safix::env_to_terminal` | `env`'s standard output is a terminal | Redirect it, or pass `--allow-terminal` to print the values on screen |
| `safix::redaction_too_large` | `run` was to mask values whose forms, with their encoded spellings, hold more than 1 MiB together; nothing was started | It names the largest entries; declare them `redact = false`, leave them out of the selection, or run without `--redact` |
| `safix::credential_variable_missing` | `credential aws` found neither `AWS_ACCESS_KEY_ID` nor `AWS_SECRET_ACCESS_KEY`, or only one of them, among the selected entries | Declare both, by those names or with `variable = "..."`, and select them |
| `safix::credential_to_terminal` | A `credential` command's standard output is a terminal; nothing was decrypted | Run it as the tool's helper, or redirect its output |
| `safix::credential_write_refused` | Terraform asked its helper to `store` or `forget` a token | safix writes values with `safix set`; declare the token as `TF_TOKEN_<host>` and set it there |
| `safix::github_env_unset` | `--format gha` ran without `GITHUB_ENV` | Run it in a GitHub Actions step, where the runner sets it |
| `safix::command_unavailable` | `run`'s command was not found or could not be executed | The run exits 127 or 126, as a shell does |

## Editing a value

| Code | What it means | Remedy |
| --- | --- | --- |
| `safix::no_editor` | Neither `$VISUAL` nor `$EDITOR` is set | Set one and re-run; safix opens no editor of its own choosing |
| `safix::public_not_editable` | `set`, `edit`, `import` or `migrate` was given a public output, which only its generator writes | It names the plaintext file and the `safix generate` that mints it again; nothing was changed |
| `safix::editor_failed` | The editor exited non-zero | Nothing was written or committed, and the staged buffer has been shredded |

## Choosing from a list

| Code | What it means | Remedy |
| --- | --- | --- |
| `safix::picker_needs_terminal` | Choosing needs a terminal and there is none | Name the entry, `safix view <name>`, or see what is there with `safix list [<user>]` |
| `safix::nothing_to_pick` | The person holds nothing to choose from | It is a state of the declarations rather than of the session; `safix list <user>` prints the same emptiness without refusing |
| `safix::selection_cancelled` | You left the list without choosing | Nothing was written and nothing decrypted was kept; the message is the code alone |

## Minting an identity

| Code | What it means | Remedy |
| --- | --- | --- |
| `safix::key_management` | A key operation cannot preserve private-key custody | It names the violated precondition |
| `safix::keygen_for_someone_else` | The name given is not you, and this writes a private key into your own identity file | They should run it themselves and hand you the public half; or say so explicitly with `safix keygen --for-someone-else <user>` |
| `safix::keygen_failed` | The key generator failed | Nothing was appended |
| `safix::keygen_no_public_key` | The key generator wrote no public key | Check the identity file before re-running |
| `safix::keygen_kind_mismatch` | The key generator minted a classic identity where a hybrid one was asked for, or the reverse; nothing was appended | Point `SAFIX_AGE_KEYGEN` at the `age-keygen` of age 1.3.0 or later, which mints either kind on request |
| `safix::identity_order_invalid` | `SAFIX_IDENTITY_ORDER` is not a comma-separated list of `file`, `plugin`, `ssh` and `pgp`, each named at most once; nothing was decrypted | It names the value and what is wrong with it; correct or unset the variable, or `safix.identity.order` in a home-manager profile |
| `safix::identity_passphrase_needs_terminal` | The age identity file is encrypted with a passphrase, and there is no terminal to read it from; nothing was decrypted | It names the file; run at a terminal, or point `SAFIX_AGE_KEY_FILE` at an identity file that is not encrypted for a run with no terminal |
| `safix::identity_passphrase_rejected` | The passphrase typed did not decrypt the identity file to an age identity; nothing was decrypted | It names the file; run again and type the passphrase it was encrypted with by `age -p` |
| `safix::identity_passphrase_unsupported` | The age identity file is encrypted with a passphrase, and no `age-plugin-batchpass` is beside `age` or on `PATH` to decrypt it | It names the `age`; point `SAFIX_AGE` at the `age` of release 1.3.1 or later, which ships the plugin |
| `safix::identity_file_encrypted` | `safix keygen`, `safix init` or enrolment was about to append an identity to an identity file encrypted with a passphrase; nothing was minted or appended | It names the file; point `SAFIX_AGE_KEY_FILE` at a plain identity file, or decrypt, append and re-encrypt the file yourself |
| `safix::raw_age_recipients_mixed` | A raw age file's audience holds both hybrid (`age1pq1…`) and classic recipients, such as a hybrid person beside a machine or a hardware key, which age cannot encrypt one file to; nothing was written | It names the file; give the hybrid person a classic identity with `safix keygen --kind age --classic` and declare its recipient, or keep the value in a SOPS format, which may mix them |
| `safix::keygen_no_identity_yet` | `--show` was asked and no identity has been minted here | Mint one first with `safix keygen` |
| `safix::identity_key_file_unreadable` | The age key file could not be read | It names the path |

## Onboarding a person

| Code | What it means | Remedy |
| --- | --- | --- |
| `safix::bad_user_name` | The name is outside the alphabet a path and a rule pattern are built from | It prints the anchored pattern: lowercase letters and digits, then any of those plus underscore and hyphen |
| `safix::bad_recipient` | The recipient is not well-formed: safix encrypts to an X25519 recipient (`age1` and 58 bech32 characters), a hybrid one (`age1pq1` and 1952), a tagged one (`age1tag1`, `age1tagpq1`), a declared plugin's (`age1<plugin>1…`), an `ssh-ed25519` or `ssh-rsa` key, or a PGP fingerprint; every age form is checked down to its bech32 checksum | They mint one with `safix keygen` (or `safix keygen --kind age --hybrid`), or convert an ed25519 ssh key with `ssh-to-age` |
| `safix::hardware_recipient` | A recipient needing a person present cannot be the primary one: the card, a tagged recipient, or a declared plugin whose declaration does not say `interactive = false` | Pass their software recipient, then enroll the key into their `recoveryRecipients` with `safix enroll` or `safix enroll --plugin <name>`, which is additive |
| `safix::recipient_kind_undeclared` | The recipient is an `age1<plugin>1…` one whose plugin is not declared, and encrypting to it would run `age-plugin-<plugin>` from `PATH` on every write | It names the plugin and the declared ones; declare it under `flake.safix.agePlugins.<plugin>` or `[age_plugins.<plugin>]`, saying whether it is `interactive` |
| `safix::rsa_recipient_too_small` | An `ssh-rsa` recipient smaller than 2048 bits, which age and sops refuse to encrypt to | Generate a larger key (`ssh-keygen -t rsa -b 4096`), or use the host's ed25519 key |
| `safix::already_declared` | The declarations already name that person | `safix list <user>` shows what they hold; changing their recipient is an edit to their declaration followed by `safix fix` |
| `safix::removal_refused` | Removal or acceptance would be unsafe or ambiguous | Follow the message to resolve ownership, permissions, declaration edits or the reason for acceptance |
| `safix::scaffold_exists` | The file exists and declares no person | Resolve that by hand before scaffolding over it |
| `safix::host_without_hook` | `--host` was given and no onboarding hook is set | Set the hook, which receives the name, the recipient and every `--host`; or drop `--host` |
| `safix::unparsable` | The generated file does not parse | Nothing was staged; report it |
| `safix::scaffold_declined` | The confirmation was declined | Nothing was written |
| `safix::policy_eval_after_scaffold` | The policy could not be evaluated after the scaffold was written | The scaffold is written, the policy is untouched and nothing is committed; fix the declarations and re-run |
| `safix::hook_failed` | The onboarding hook exited non-zero | The scaffold and the policy are committed; whatever the hook left behind is yours to review |

## Hardware keys

| Code | What it means | Remedy |
| --- | --- | --- |
| `safix::entropy_unreadable` | The entropy source could not be read, so no PIN or PUK was generated | It names the source |
| `safix::ykman_unavailable` | The card tool could not be run | Install it, or name the one to use in `SAFIX_YKMAN`; the card's access was not touched |
| `safix::pcscd_unavailable` | No smartcard service answered | Enable `services.pcscd`, re-insert the card and re-run; a card held exclusively by another agent presents the same way |
| `safix::no_card_connected` | No card is connected | Insert the one you mean to enroll and re-run |
| `safix::cards_ambiguous` | More than one card is connected | Name the one you mean with `safix enroll --serial <serial>`; guessing would reprovision the card that was not meant |
| `safix::card_command_failed` | The card tool ran and refused | It names the arguments and carries the tool's output |
| `safix::card_pin_rejected` | The card refused the PIN, or a card tool asked for it again | One of the card's three retries is spent; where safix provisioned the card, its PIN is the `PIN=` line of its record in that person's custody |
| `safix::otp_refused` | An OTP slot was asked for | No flag accepts it: a programmed challenge-response slot is what opens a password database, and writing it ends that database permanently |
| `safix::touch_policy_never` | `--touch-policy never` was asked for | The touch is the property a card is for; refused before the card is touched |
| `safix::card_option_invalid` | A PIN policy, touch policy or slot the plugin does not accept | It names the accepted values; nothing on the card was changed |
| `safix::card_already_enrolled` | The person's declaration already names this card | It prints the commands that repeat only the proof; `--slot <n>` asks for an additional identity |
| `safix::plugin_unsupported` | `age-plugin-yubikey` is not a 0.5 release | It names the version found; put a 0.5 release first on `PATH` or in `SAFIX_AGE_PLUGIN_YUBIKEY` |
| `safix::card_slot_occupied` | The retired slot `--slot` names already holds a key and its certificate | Name an empty slot, or leave `--slot` out; if a stopped run generated it, `age-plugin-yubikey --identity --serial <serial> --slot <n>` prints the block to append before re-running |
| `safix::card_slot_holds_key` | The retired slot `--slot` names holds a key with no certificate that no run noted | Name another slot, or delete the key with `ykman --device <serial> piv keys delete <piv slot> -P <PIN>` (firmware 5.7 or later); firmware before 5.3 cannot show such a key without the PIN |
| `safix::card_custody_declined` | `--no-store-pin` on a card that reports its factory PIN | Drop `--no-store-pin`, or set the card's PIN and PUK yourself first; nothing on the card was changed |
| `safix::enroll_hook_unreadable` | `flake.safix.enrollHook` is declared and could not be evaluated | Make it evaluate to a string or to null; a flake that leaves it out runs no hook; nothing was touched |
| `safix::card_record_unreadable` | The card's custody record is there and could not be read | Make it readable with your own identity, then re-run; nothing was touched |
| `safix::no_terminal` | Enrollment needs a terminal and there is none | Run it where you can type; nothing was touched |
| `safix::pty_unusable` | A pseudo-terminal could not be driven, so the generator's PIN prompt was not reached | Re-run on a terminal that allows one |
| `safix::card_session_unavailable` | A card tool could not be given a session whose terminal is safix's own, so it was not run | Its PIN prompt would otherwise have reached your terminal; run enrollment through the `safix` executable, which leads that session |
| `safix::plugin_unavailable` | The age plugin could not be run | Install it, or name the one to use in `SAFIX_AGE_PLUGIN_YUBIKEY`; no identity was generated |
| `safix::plugin_failed` | The age plugin exited non-zero | Its own message is above; nothing was appended and no recipient was added |
| `safix::plugin_stalled` | The age plugin said nothing for long enough to be ended | A card that is not inserted, a reader another agent holds exclusively, or a touch nobody made all look like this |
| `safix::plugin_no_identity` | The plugin succeeded and printed no identity block | There is nothing to append and no recipient to add; re-run |
| `safix::no_declaration_file` | The person has no custody record this can extend | `safix adduser <user> <age-recipient>` writes one, or move an existing record to that path |
| `safix::recipients_lost` | A re-wrap took away a recipient the file had before the run | It lists who can no longer open it; run `safix check`, read `git diff`, converge deliberately, then re-run |
| `safix::no_file_to_prove_with` | The person's audience covers no file the proof could open | Give them a secret with `safix set <user> <name>`, then re-run `safix enroll <user>` |
| `safix::store_unavailable` | The password-store client could not be run, so the credentials were not mirrored | It names the program |
| `safix::store_mirror_failed` | The mirror transport exited non-zero, so the credentials are not there | The card is enrolled and everything else is committed: this is a copy that was not made, not a step that failed halfway |
| `safix::clan_user_registration_failed` | clan would not register the card as that person's key | The safix side is committed; clan owns its own store, so the registration is clan's to accept |
| `safix::enroll_hook_failed` | The enrollment hook exited non-zero | The identity, the recipient and the policy are committed; whatever the hook left behind is yours to review |
| `safix::plugin_is_the_card` | `--plugin yubikey` names the card, which the card ceremony enrolls; nothing was touched | Run `safix enroll` without `--plugin` |
| `safix::plugin_no_generator` | The declared plugin has no generator, and neither `--identity` nor `--recipient` was given; nothing was touched | Pass the identity file the plugin wrote with `--identity <file>`, its recipient with `--recipient <age1...>` for a plugin whose default identity decrypts, or declare `generate` for it |
| `safix::plugin_generate_failed` | The plugin's declared generator exited non-zero or could not be run; nothing was appended, declared or re-wrapped | It names the command and its status; the plugin's own messages are on your terminal |
| `safix::plugin_identity_unreadable` | The identity file or the generator's output holds no recipient the plugin decrypts for, or more than one identity line for it; nothing was appended, declared or re-wrapped | It names where it read; pass the file the plugin wrote for this one key |
| `safix::plugin_anchor_unusable` | The recovery anchor is not a name, or the person's declaration already gives it another recipient; nothing was appended, declared or re-wrapped | Name another with `--anchor <name>` |
| `safix::tag_recipient_plugin_unsupported` | The key is a tagged recipient and the plugin on `PATH` is a release that cannot open the `p256tagv2` stanzas safix writes tagged recipients in, so the key would be enrolled to open nothing; nothing was appended, declared or re-wrapped | It names the release that reads them where one exists (`age-plugin-se` 0.3.0); otherwise enroll the plugin's own recipient type, such as `age1tpm1` from `age-plugin-tpm --generate --tpm-recipient` |

## The clan bridge

| Code | What it means | Remedy |
| --- | --- | --- |
| `safix::no_clan_flake` | A transfer was asked for and no clan is declared | Set the bridge's clan flake reference, declared once for the consumer |
| `safix::clan_unavailable` | The clan binary could not be run | Install clan, or name the one to use in `SAFIX_CLAN`; no mapping was transferred |
| `safix::clan_pipe_missing` | clan was started with a pipe that was not there to use | Retry |
| `safix::clan_var_unknown` | The clan half of a mapping names a var clan does not have | It prints the machine, generator and file, and names `clan vars list <machine>` |
| `safix::clan_command_failed` | clan ran and refused | clan's own message is carried verbatim |
| `safix::clan_machines_list_failed` | clan refused to list its machines | clan's own message is carried |
| `safix::clan_machine_list_failed` | clan refused to list one machine's vars | clan's own message is carried |
| `safix::clan_address_unresolved` | No machine in clan's fleet resolves a shared mapping's generator and file | Check them against every var of the clan with `clan vars list`, which lists shared vars under Shared; clan releases up to 26.05 require a machine, `clan vars list <machine>` |
| `safix::generator_definition_drifted` | clan already considers the mapping's generator outdated | Either run clan's generation now and accept the value it mints, or declare the mapping `clan-to-safix`; there is no option that exports anyway |
| `safix::source_has_no_value` | An export's source entry holds no value | Put a value there first: `safix generate` where a generator mints it, `safix set` where it is typed |
| `safix::source_unreadable` | An export's source did not decrypt, for a reason other than that no identity opens it, which is `safix::document_operation` | The tool has said why; a value that cannot be read cannot be verified |

## Selecting a mapping

| Code | What it means | Remedy |
| --- | --- | --- |
| `safix::unknown_mapping` | A bridge mapping name nothing declares | It lists the declared ones, or names the option to declare one under |
| `safix::unknown_sync_mapping` | A mirror mapping name nothing declares | It lists the declared ones, or names the option to declare one under |
| `safix::mapping_wrong_direction` | A named mapping is declared with a direction the `--direction` filter does not accept | Drop `--direction` to act on it, or narrow to its own declared direction |
| `safix::reserved_mapping_word` | A target keyword was given where a mapping name belongs | Name the mapping you meant, or drop it to act on every mapping of the target already named |
| `safix::mapping_name_needs_target` | A mapping name was given before any target was named | Name a target first; a mapping id may be declared under more than one target's namespace |
| `safix::direction_on_wrong_target` | `--direction` was given to a target that declares a mode instead | Drop `--direction`, or name the clan target |

## The password database

| Code | What it means | Remedy |
| --- | --- | --- |
| `safix::no_store_database` | Mappings are declared and no database is | Declare the database as a string path; there is no default, because which database holds a person's credentials is a fact about their machine |
| `safix::store_locked` | The database needs its password and there is no terminal to ask on | Run it where you can type, or leave the mapping to a run that can; the session's secret service is not a second way in |
| `safix::database_unreadable` | The database did not open, so no mapping was judged | The store's own message tells a wrong password from an unreadable file |
| `safix::store_pipe_missing` | The store's command was started without the pipe its value travels | Retry |
| `safix::store_command_failed` | The store's command refused over one entry | It prints the arguments it ran, which carry no value, and the command's own output |
| `safix::store_entry_absent` | A pulling mapping's database side holds no entry | Create it, and the next run converges safix onto it; or declare the mapping the other way round |
| `safix::value_spans_lines` | The value carries a newline and the store's command reads one line | Re-establish the value without the trailing byte, `printf '%s' "$VALUE" \| safix set <user> <name>`, or change the generator's last write to `printf` and regenerate |

## pass

| Code | What it means | Remedy |
| --- | --- | --- |
| `safix::pass_unavailable` | The store's own command could not be run | Install it, or point safix at the one you have with `SAFIX_PASS` |
| `safix::pass_locked` | One entry did not decrypt | The unlock belongs to your own agent, and gpg's own message is carried; safix does not interpose on it |
| `safix::pass_command_failed` | The store's command refused over one entry | It prints the arguments it ran, which carry no value or field, and the command's own output |
| `safix::no_pass_store` | The declared root is not a pass store | Either the location is wrong, or there is no store there yet and `pass init <your-gpg-id>` is yours to run |
| `safix::pass_entry_absent` | A pulling mapping's store side holds no entry | Create it, and the next run converges safix onto it; or declare the mapping the other way round |

## Bitwarden

| Code | What it means | Remedy |
| --- | --- | --- |
| `safix::bitwarden_unavailable` | The vault's client could not be run | Install it, or point safix at the one you have with `SAFIX_BW` |
| `safix::bitwarden_locked` | The client is locked with no terminal to ask on, or is not logged in at all | Unlock the client, or log in yourself; safix unlocks a vault and never logs one in |
| `safix::bitwarden_command_failed` | The client refused an operation or an item changed | Run `bw status` and `safix audit bitwarden` before retrying |
| `safix::bitwarden_blank_search` | A title reduces to an empty search and would return the whole vault | Give `bitwarden.item` a distinct, nonblank title |
| `safix::bitwarden_server_mismatch` | The declared server is not the one the unlocked client reports reaching | Point the client at the declared server, or declare the one it reaches; the refusal precedes every read |
| `safix::bitwarden_stale` | The client could not refresh its local copy | Check the connection and run `bw sync` before comparing the vault |
| `safix::bitwarden_item_ambiguous` | One declared address matches more than one item | Rename one of the items, or move it to another folder, so the address names exactly one |
| `safix::bitwarden_item_absent` | A pulling mapping's vault holds no item at its address | Create the item, and the next run converges safix onto it; or declare the mapping the other way round |
| `safix::bitwarden_item_empty` | A pulling mapping's item exists and holds no value | Give the item its value, and the next run converges safix onto it; or declare the mapping the other way round |

## 1Password

| Code | What it means | Remedy |
| --- | --- | --- |
| `safix::onepassword_unavailable` | The service's own command could not be run | Install it, or point safix at the one you have with `SAFIX_OP` |
| `safix::onepassword_signed_out` | The command would not answer for the account | Check `op whoami`, unlock the desktop app or refresh the service account token |
| `safix::onepassword_command_failed` | A command failed or the item changed | Run `safix audit 1password` before retrying |
| `safix::onepassword_rate_limited` | The service rejected a request because a limit was reached | Check `op service-account ratelimit`, wait for the reported reset, then audit and retry |
| `safix::onepassword_passkey_risk` | A JSON edit could remove a Login's passkey | Use a dedicated item without a passkey or accept the risk for that mapping with `onepassword.replaces_passkey = true` (Nix: `onepassword.replacesPasskey = true`) |
| `safix::onepassword_item_absent` | A pulling mapping's vault holds no item under its title | Create the item, and the next run converges safix onto it; or declare the mapping the other way round |
| `safix::onepassword_item_empty` | A pulling mapping's item exists and holds no value | Give the item its value, and the next run converges safix onto it; or declare the mapping the other way round |
| `safix::onepassword_vault_absent` | This session cannot see a vault by the declared name | Grant the session that vault or name one it already has; a service account cannot reach a built-in vault at all |

## Secret Service

| Code | What it means | Remedy |
| --- | --- | --- |
| `safix::secret_service_unavailable` | `secret-tool` could not be run | Install libsecret, or point safix at the `secret-tool` you have with `SAFIX_SECRET_TOOL` |
| `safix::secret_service_unreachable` | No session bus or the keyring did not answer in time | Check `DBUS_SESSION_BUS_ADDRESS` and unlock the keyring; the wait is five seconds in the background or two minutes at a terminal |
| `safix::secret_service_locked` | The collection holding a mapped item is locked | Unlock it from the desktop's keyring window, or run the `secret-tool search --unlock ...` command the refusal names; safix never unlocks a keyring |
| `safix::secret_service_ambiguous` | A mapping's attributes match more than one item | Declare the attribute that tells the item apart; `secret-tool search --all` lists every match with its attributes |
| `safix::secret_service_not_exact` | The item at the address carries attributes the mapping does not declare, so a write would add a second item | Declare the item's full attribute set |
| `safix::secret_service_command_failed` | `secret-tool` refused over one address or the keyring stopped answering | If a write timed out, run `safix audit secret-service` before retrying; the item may have changed |
| `safix::secret_service_item_absent` | A pulling mapping's address holds no item, or an empty one | Store the value in the keyring, and the next run converges safix onto it; or declare the mapping the other way round |

## LastPass, Proton Pass, Dashlane, Bitwarden Secrets Manager, Passbolt and Keeper

These targets share one set of codes; each refusal names the store, and a remedy names that store's own command.

| Code | What it means | Remedy |
| --- | --- | --- |
| `safix::manager_unavailable` | The store's own command could not be run | Install it, or point safix at the one you have with the variable the message names: `SAFIX_LPASS`, `SAFIX_PROTON_PASS`, `SAFIX_DCLI`, `SAFIX_BWS`, `SAFIX_PASSBOLT` or `SAFIX_KEEPER` |
| `safix::manager_signed_out` | The store would not answer for a session, a Dashlane vault is locked, or a Passbolt or Keeper client could not log in without asking | Run the command the message names, such as `lpass login`, `pass-cli login`, `dcli sync` or `export BWS_ACCESS_TOKEN=...`; safix never signs in, and refuses before decrypting anything of its own |
| `safix::manager_refresh_failed` | The store could not refresh its local copy | Its own message is carried; every mapping is refused rather than compared against a copy that may predate another device's change |
| `safix::manager_item_ambiguous` | One declared address matches more than one item, or matches one under another name | Rename one of the items so the address names exactly one; for Keeper, declare the record's own UID |
| `safix::manager_item_absent` | A pulling mapping's store holds no item at its address, or one with no value | Create the item or give it its value, and the next run converges safix onto it; or declare the mapping the other way round |
| `safix::manager_change_refused` | The store has no private way to change an item that already exists | Change the item in the store's own app, as the message says; for Proton Pass, removing it there lets the next run create it; for LastPass, a value or field holding a NUL byte, which `lpass edit` would cut short, or a `url` without a scheme, which it would change, is refused the same way |
| `safix::manager_mode_refused` | A mapping's mode would write a store safix only reads, or needs a change the store cannot make privately | Declare the mode the message names as possible, such as `dashlane-to-safix`, `bws-to-safix`, `passbolt-to-safix` or `keeper-to-safix`; under a 1Password Connect server, only `1password-to-safix` |
| `safix::manager_command_failed` | The store's command refused over one item | It prints the arguments it ran, which carry no value, and the command's own output |

## Registered store targets

The targets added since the Secret Service share these codes; each message names the target.

| Code | What it means | Remedy |
| --- | --- | --- |
| `safix::store_declaration_unreadable` | A target's settings or a mapping's store half evaluated to something this command does not read | It names the option, the mapping and what did not read; bring the command and the flake input to one release |
| `safix::store_tool_unavailable` | The target's own command could not be run | Install it, or name the one you have with the variable the message gives |
| `safix::store_unusable` | The store is absent, inaccessible, locked or managed by safix, the client timed out or TLS verification is disabled | Check for a prompt and run `safix audit` before retrying a timed-out write. On Fedora install `util-linux` if `pass` lacks `getopt`. Unset `BAO_SKIP_VERIFY` or `VAULT_SKIP_VERIFY` and trust the server's CA with `BAO_CACERT` or `VAULT_CACERT`. |
| `safix::store_address_ambiguous` | A mapping's address names more than one item | Tell the items apart as the message says |
| `safix::store_item_absent` | A pulling mapping's address holds nothing, or an empty value | Store the value there first, or declare the mapping the other way round |
| `safix::store_mode_refused` | A mapping declares a mode its target cannot honour, or an `age-dotenv` mapping writes a file whose `allRecipientsAfterWrite` is empty | Change the mode, or complete the declaration; `fly`, `cloudflare`, `cloudflare-worker` and `vercel` serve `backup` alone |
| `safix::store_write_refused` | safix will not make this write: the value would stay readable, the store cannot carry it, or the write would lock you out | What the message says; the store is as it was |
| `safix::store_moved` | The item or file changed after safix read it, so safix refused to replace it | Review the other writer's change and retry with a fresh comparison |
| `safix::store_write_contested` | The store took the write, and it cannot be reported as the declared one: a change to a Heroku app replaced another writer's or could not be shown not to have, or GitLab created a variable otherwise than declared | What the message says; safix writes no more there and takes nothing back |
| `safix::store_write_not_held` | The store did not give back the value just written | Look at the item with the store's own tool before running safix again |
| `safix::store_tool_failed` | The target's own command refused over one address | The message shows the command line, which carries no value, and what it said |

## Secret servers and cloud secret stores

| Code | What it means | Remedy |
| --- | --- | --- |
| `safix::secret_store_unavailable` | The store's client could not be run | Install it, or point safix at the one you have with the variable the refusal names |
| `safix::secret_store_signed_out` | The client holds no credential the store accepts | Authenticate the client yourself, with the command the refusal names; safix never logs in |
| `safix::secret_store_sealed` | The secret server is sealed | Unseal it yourself, with the command the refusal names; safix never holds an unseal key |
| `safix::secret_store_command_failed` | The client refused over one address | It prints the arguments it ran, which carry no value, and the client's own output |
| `safix::secret_store_entry_absent` | A pulling mapping's store holds no secret, or a secret without a value, at its address | Create it, and the next run converges safix onto it; or declare the mapping the other way round |
| `safix::secret_store_answer_unreadable` | The store answered in a shape safix does not read, such as a KV version 1 mount | Point the mapping at a KV version 2 mount, or at a secret holding a text value |
| `safix::secret_store_value_not_text` | The value is not UTF-8, and the store keeps text | Keep the entry out of the store, or store an encoding of it in safix |
| `safix::secret_store_value_altered` | The value holds bytes the store's channel would change on the way, such as a carriage return | Keep the entry out of the store, or store an encoding of it in safix; nothing was sent |
| `safix::secret_store_moved` | The secret changed between this run's read and its write | Run sync again; the next run compares against the new version |
| `safix::secret_store_address_ambiguous` | One declared address names more than one secret | Give the mapping an address that names exactly one |
| `safix::secret_store_value_too_large` | The value is longer than the store keeps in one secret | Keep the entry out of the store, or split it into entries that fit; nothing was sent |
| `safix::secret_store_write_unverified` | A write was reported as done and the secret did not read back as the value that was sent | Look at the secret in the store: it was changed on the way or by another writer; the version it superseded is still there; run sync again once you know which value is right |
| `safix::secret_store_name_exists` | The name exists in a store that never returns a value, such as Fly.io, Cloudflare Secrets Store or Vercel, or in a Worker's deployed version, so safix can neither compare it nor replace it | Nothing, if the secret is the one you want; otherwise replace it yourself with the command the refusal prints, which overwrites |
| `safix::secret_store_client_too_old` | The store's client predates an option safix needs to keep the token out of argument vectors | Install the version the refusal names, or point safix at one with the variable it names |
| `safix::worker_version_undeployed` | The latest version of a Cloudflare Worker is not the only one deployed, so deploying what safix stages would put more into service than the secret | Deploy the latest version alone with the command the refusal prints, or finish the rollout, and run `sync` again |
| `safix::worker_secret_staged` | A Worker has the secret in a version nobody has deployed, and not in the deployed one | Deploy that version with the command the refusal prints, if it is the one you want |
| `safix::worker_binding_exists` | A Worker has a binding by the secret's name that is not a secret, such as a plain-text variable | Remove the binding from the Worker, or map the entry to another name |
| `safix::worker_stage_conflict` | The version safix made is not the one it asked for: another version came in between, its other bindings differ, or the deployment changed | Do not deploy the version the refusal names; look at what else changed the Worker, then stage again |
| `safix::worker_stage_unconfirmed` | Cloudflare did not say what became of a change safix sent, or its list did not show the version in time | Run `safix audit cloudflare-worker`, and deploy the version only once you know what it holds |

## One entry across stores

| Code | What it means | Remedy |
| --- | --- | --- |
| `safix::sync_copy_unconfirmed` | A rotated entry or field is missing, differs on verification or would need a pull or conflict resolution | Run `safix audit`, reconcile the mapping and retry before retiring the old credential |
| `safix::sync_group_incomplete` | Another store moved the value of a safix entry, and a mapping of the same entry could not be read, so this mapping was not written | It names the mappings that could not be read; make them readable and run sync again, or run sync naming only the mappings you mean to converge |
| `safix::sync_group_pull_refused` | This mapping would have carried the value another mapping of the same entry pulled into safix, and safix's write path refused that value | It names the pulling mapping, whose own refusal says why; a store is never given a value safix did not take |
| `safix::sync_memory_unreadable` | A two-way mapping's agreement record is damaged or uses a format this version cannot read | Upgrade safix if a newer release wrote it; otherwise settle the two sides with a one-way mode before replacing the damaged record |
| `safix::sync_preview_depends_on_clan` | The mapping reads an entry a proposed clan import would change | Review and run the clan sync first, then preview this mapping again |

## Mapped fields

| Code | What it means | Remedy |
| --- | --- | --- |
| `safix::field_unsupported` | The mapping declares a field the target cannot carry | Remove the field, or move the mapping to a target whose own command can write it |
| `safix::field_source_in_argv` | A field is sourced from another entry, and the target carries that field in an argument vector | Write the field as a literal, or declare it on a target whose channel for it is a pipe |
| `safix::sync_source_empty` | A mapping's safix side holds no value to mirror | Give it a value: `safix generate` where a generator mints it, `safix set` where it is typed |

## Groups, rotation policies and delegation

| Code | What it means | Remedy |
| --- | --- | --- |
| `safix::no_group_declaration` | The file is not a group declaration this verb can edit | Move the declaration to that path, or edit the membership by hand, which owes the same disclosure this verb prints |
| `safix::unknown_rotation_policy` | `safix rotation set` named a policy `flake.safix.rotation` does not declare | It lists the declared policies; nothing was written |
| `safix::no_entry_declaration` | The person's declaration file does not declare the entry in a shape `safix rotation` can edit | Move the declaration to that path, or write the `rotation` line by hand; nothing was written |
| `safix::actor_undeclared` | A commit made here would be authored by a name no person declares, where a delegation asked who is acting | Set this repository's commit identity to a declared name, or declare the person these commits already name |
| `safix::scaffold_out_of_scope` | The acting person is not among the managers the covering delegation names | A manager runs it, or this name joins them with one line under that organization's managers, committed first |

## Machines and host identities

| Code | What it means | Remedy |
| --- | --- | --- |
| `safix::boot_identity` | The boot credential could not be sealed, verified or opened | Check the TPM, `systemd-creds` and the credential path; after replacing the board, enrol a new boot identity and rewrap the values |
| `safix::machine_has_no_recipient` | The machine is declared with no recipient, so there is nothing to check supplied identity material against | Declare that machine's recipient, and remove its `pending` where it has one |
| `safix::upload_needs_identity` | A host identity was to be written and none was supplied | Pass `--identity`; nothing was written |
| `safix::supplied_identity_mismatch` | The supplied identity derives to something other than the machine's declared recipient | It names both; seeding it would not match what that machine's audience is already wrapped to |
| `safix::presented_identity_mismatch` | The machine already presents a host key that is neither absent nor its declared recipient | Seed it anyway with `--force` and a matching `--identity`, or investigate first |
| `safix::upload_tool_unavailable` | A tool the transport needs could not be run | It names the program, and each has its own override variable |
| `safix::upload_pipe_missing` | The key converter was started without the pipe its input travels | Retry |
| `safix::upload_tool_failed` | A tool the transport ran exited refusing | It names the program and carries its output |
| `safix::upload_destination_unsafe` | The destination is shallower than the wipe-then-extract transport allows | Name a deeper destination; nothing was touched |

## The vault

| Code | What it means | Remedy |
| --- | --- | --- |
| `safix::vault_declared_without_root` | A vault is declared and `SAFIX_VAULT_ROOT` names no path | Set it to the vault repository's working tree before running safix again |
| `safix::vault_unfetched` | The nested vault checkout is absent or empty | Fetch it with the submodule or clone command the refusal prints |
| `safix::vault_commit_failed` | Git did not confirm the vault commit, so safix did not attempt the declaration commit | Check the vault’s status and last commit with the printed commands, resolve the git error and review staged files before retrying |
| `safix::vault_record_failed` | The vault commit succeeded but its submodule update failed | Check the vault commit and run the printed commit command in the declaration repository |
| `safix::vault_root_without_declaration` | `SAFIX_VAULT_ROOT` names a path and no vault is declared | Declare the vault or unset the variable; a declaration removed without first running the rollback is recovered by re-declaring it |
| `safix::vault_not_a_repository` | The named path is not a git repository | The vault root must name a git repository's working tree |
| `safix::vault_root_not_top_level` | The named path is not a repository's top level | It names the top level git reports instead; the vault root must be that top level itself |
| `safix::vault_commit_half_landed` | The vault committed and the declaration-root commit that was to follow it failed | It lists what is still staged; re-running the same command completes the operation and does not repeat the vault commit |
| `safix::vault_relocation_unreadable` | A file did not decrypt while it was being relocated | Nothing there was changed, and re-running `safix fix` completes it once the cause is fixed |
| `safix::vault_relocation_unclaimed` | A document to move into or out of the vault holds a value no declaration claims, which the move would leave behind | Declare each value it names, or delete it with `sops unset`, commit, and run `safix fix` again; nothing was changed |
| `safix::vault_relocation_conflict` | A name holds one value at the declaration root and another in the vault, or a public output or definition record does | It names both places; delete the one you do not want, a key with `sops unset` and a file with `git rm`, commit, and run `safix fix` again; nothing was changed |

## Installing a manifest

| Code | What it means | Remedy |
| --- | --- | --- |
| `safix::manifest_unreadable` | The installer manifest could not be read | It names the path |
| `safix::manifest_unparsable` | The file is not an installer manifest this runtime reads | It names the path and what the deserializer objected to |
| `safix::bundle_version_unknown` | This machine cannot read the bundle version | Upgrade safix on the machine or send a compatible bundle |
| `safix::manifest_version_unknown` | The manifest declares a schema version this build does not read | It names the version found and the one supported |
| `safix::manifest_mode_unparsable` | An entry's mode is not an octal file mode | It names the entry and the value |
| `safix::manifest_owner_unknown` | An entry names an owner this host declares no user for | Declare the user, or pass `--ignore-passwd` where no such user is meant to exist |
| `safix::manifest_group_unknown` | An entry names a group this host declares no group for | Declare the group, or pass `--ignore-passwd` |
| `safix::manifest_key_missing` | A document holds no value at the key an entry names | It names the document, the key and the entry |
| `safix::install_ssh_key_unconvertible` | An SSH identity did not convert to an age identity | It names the path and the reason |
| `safix::install_decrypt_failed` | The encryption tool exited non-zero decrypting a document | It names the document and the exit status |
| `safix::install_document_unparsable` | A document decrypted to something this runtime does not read | It names the document and what the parser objected to |
| `safix::install_mount_failed` | A secret store's filesystem could not be mounted | It names the filesystem and the path |
| `safix::install_runtime_dir_unknown` | The variable a user-mode manifest's `%r` expands from names no runtime directory | It names the variable |
| `safix::install_ssh_key_command_failed` | The command `identity.sshKeyCommand` names could not be run, exited non-zero, printed nothing, or printed a key that does not convert | It names the program and how it failed; its own error output is above |
| `safix::machine_pending` | The host is declared `pending`, so no recipient is declared for it and there is nothing to install; the store is as it was | The host's recipient is printed above it; set `flake.safix.machines.<name>.recipient` to it, remove `pending`, run `safix fix` and deploy again |
| `safix::install_copy_destination_unsafe` | A copy is declared at a path whose filesystem keeps a value less well than the store does | It names the entry, the path and the filesystem; place the copy at its default path, or on ramfs or a `noswap` tmpfs |

## Migration

| Code | What it means | Remedy |
| --- | --- | --- |
| `safix::migration_refused` | A migration cannot preserve its source or destination guarantees | It names the violated precondition; sources are retained and nothing is published; see [Migration plan schema](migration-plan.md) |

## Importing and initialising

Each of these is raised before the step it guards: an `import` refusal before its first write leaves the repository as it was, and a deletion refusal leaves the source in place.

| Code | What it means | Remedy |
| --- | --- | --- |
| `safix::import_source_unparsable` | The dotenv or JSON source holds something the reader will not guess at: an expansion, an escape other than `\"` or `\\`, a shell character in an unquoted value, a repeated key, an unterminated quote, or a non-string JSON value | It names the line and the key, never a value, and the rewrite every reader agrees on |
| `safix::import_source_not_regular` | The source is a symbolic link, a directory, a device or larger than 1 MiB | It names the path and which |
| `safix::import_key_unmappable` | A key maps to no entry name, names a variable `run` refuses, or, under `--declare`, is not upper-case | It names the key and its line; declare it by hand with `variable = "<key>"` |
| `safix::import_undeclared` | A key in the source is delivered by no entry | It names every such key with its line, and prints `--only`, `--declare`, or the declaration lines to add |
| `safix::import_entry_derived` | A key names an entry whose value is derived from another and is not stored | It names the key and the entry |
| `safix::import_declare_needs_file` | `--declare` ran where the declarations are nix | Declare the keys in nix, or point the flake at a `safix.toml` |
| `safix::import_delete_from_stream` | `--delete-source` was given with `-` | There is no file to delete; drop the flag |
| `safix::import_delete_unaccounted` | A key of the source is not in custody with the source's bytes | It names each key and why; the source is kept |
| `safix::import_verification_failed` | An entry's committed ciphertext does not decrypt to the source's value | It names the entry and the file; the source is kept |
| `safix::import_source_changed` | The source is not the file that was read, or its bytes changed | The source is kept; run the import again |
| `safix::import_delete_unconfirmed` | Deletion was not confirmed, or there was no terminal to ask on | Answer yes, or pass `--yes` |
| `safix::init_declarations_exist` | `safix.toml` or `.sops.yaml` exists at the root, or `--entry` names a nix file | It names the file; this project already declares its secrets |
| `safix::missing_needs_terminal` | `set --missing` ran with a standard input that is not a terminal | Several values from a stream are `safix import -` |

## The access log

Each of these is raised before a value is decrypted, so a refused run revealed nothing; see [The access log](../concepts/access-log.md).

| Code | What it means | Remedy |
| --- | --- | --- |
| `safix::reason_required` | A verb that reveals a value was given no reason where one is required: by your config, by the repository's `flake.safix.requireReason` or `[project] require_reason`, or by default in a coding-agent session, where `SAFIX_REASON` alone does not count | It names the setting that required one and the agent variable it saw; give one with `--reason`, or with `SAFIX_REASON` outside an agent session |
| `safix::reason_unusable` | The reason given is empty, longer than 512 bytes, or holds a control character | It says which, never the text; a reason is one line of printable text |
| `safix::access_log_unwritable` | The record could not be appended, and your config does not say to warn | It names the log, why, and `on_failure = "warn"` in your config as the way to reveal values without a record |
| `safix::user_config_unusable` | `$XDG_CONFIG_HOME/safix/config.toml` is not a regular file owned by you or root, is group- or world-writable, lies inside the repository, names a log inside it, or does not parse | It names the file and the problem; nothing is revealed until it is fixed or removed |

## The secretspec provider

The endpoint answers these on the wire as an error kind with the code as its message; see [the secretspec guide](../guides/secretspec.md).

| Code | What it means | Remedy |
| --- | --- | --- |
| `safix::provider_on_terminal` | Bare `safix provider` was started with a terminal on standard input or standard output | secretspec starts it; `safix provider register` lets secretspec find it |
| `safix::provider_root_not_allowed` | The repository holding the manifest is not on your provider-roots list | `safix provider allow <directory>` with the repository root |
| `safix::provider_roots_unsafe` | The provider-roots list, or a directory above it, is not a regular file or directory you own, is a symlink, or is writable by someone else | It names the path and the problem; fix the ownership or the mode |
| `safix::provider_claim_conflict` | A claim for `safix://` exists in secretspec's `providers.d` and differs from the one `register` would write | Remove the existing claim, or make it match, and register again |

## The command line

These codes belong to the command rather than the library.

| Code | What it means | Remedy |
| --- | --- | --- |
| `safix::usage` | The subcommand was given arguments it does not take, or `--json` on a verb that defines no report | It prints the subcommand's one-line form |
| `safix::unknown_subcommand` | No subcommand has that name | It lists every subcommand |
| `safix::unknown_option` | An option the subcommand does not take | It names the option, and `safix <subcommand> -h` lists the ones it takes |
| `safix::option_needs_value` | An option that takes a value was the last argument | It names the option |
| `safix::host_needs_hostname` | `--host` was the last argument | Give the hostname after it |
| `safix::unknown_schema` | `safix schema` was asked for a schema it does not print | It lists every schema name; `safix schema` alone prints the list |
| `safix::not_a_count` | `safix log -n` was given something other than a whole number | It names the option and the word |
