---
title: "Environment variables"
---

## What this page is for

This page lists every environment variable the `safix` command reads, what each one changes, and which one wins where two answer the same question.
A second part lists the variables safix sets or removes in the environment of a program it starts, which it does not read itself.

Variables whose names begin `SAFIX_TEST_`, and the variables the repository's own test suite sets, are not listed: they drive a test double and change nothing in a real run.

An empty value counts as unset for every variable on this page unless its entry says otherwise.

## File signing

#### `SAFIX_SIGNING_KEY`

The absolute path of a signing key outside the repository and vault, instead of `key` in `[signing]` in your personal `config.toml`.
Use the public key file for a key held by an SSH agent.

#### `SAFIX_TRUSTED_ROSTER`

The SHA-256 digest of a signed roster that the checkout must contain in its roster history or use as its current roster.
Copy the line from `safix trust --show` in a trusted clone into [protected CI settings](../guides/signing.md), never from the checkout under review.
Update the pin after removing a signer or recipient or changing a key or directory limit.
A clone with its own trust record checks both that record and the pin.

## Where a run is rooted

#### `SAFIX_REPO_ROOT`

The repository a run stages and commits in, instead of the one git reports for the current directory.
A path that is not a repository takes the refusal a missing repository takes, `safix::not_a_repository`.
A path any component of which is a symbolic link, as `/tmp` is on macOS, is refused with `safix::storage_path_unwalkable`, which names the path it resolves to; set the variable to that path.
Any other path is used in its canonical form, the one git reports.

#### `SAFIX_ENTRY`

The file to evaluate instead of the repository's flake, as `--entry` does; the flag wins where both are given.
A file ending in `.toml` is a [declaration file](declaration-file.md) and is resolved without nix.

#### `SAFIX_PROFILE`

The profile of a declaration file whose names a run reads, as `--profile` does; the flag wins where both are given.
Unset, a run reads the `default` profile.
A profile the declarations do not declare is refused with `safix::unknown_profile`.

#### `SAFIX_NIXPKGS`

The flake reference a generator's sandbox resolves its tools against with a plain Nix `--entry`, as `--nixpkgs` does; the flag wins where both are given.
Without either, a `generate` or `rotate` run that would execute a fragment refuses with `safix::generate_needs_nixpkgs` before probing the sandbox.
With the built-in resolver a fragment uses [commands on `PATH`](../guides/generators.md#the-sandbox) instead.

#### `SAFIX_VAULT_ROOT`

The vault repository's working tree: a mutable path, different from the locked path the declaration resolves at evaluation.
The Nix resolver requires this variable with a vault and refuses it without one, with `safix::vault_declared_without_root` and `safix::vault_root_without_declaration` respectively.
The Rust resolver reads the checkout from `[vault].root` in `safix.toml`.
Leave the variable unset there; if set, it must point at that same checkout.
A path any component of which is a symbolic link, as `/tmp` is on macOS, is refused with `safix::storage_path_unwalkable`, which names the path it resolves to; set the variable to that path.
Any other path is used in its canonical form.
See [The vault](../guides/vault.md).

#### `USER`

The person a `<user>` argument defaults to, when the declarations name a person by that name.
`safix init` declares this name when `--user` is not given, and asks `id -un` when the variable is unset.
The access log records it as the acting user.

## Where plaintext is staged

#### `SAFIX_STAGING_DIR`

The mount to stage plaintext on.
It replaces the conventional candidates rather than being tried ahead of them.
On Linux these are `/dev/shm` and then `XDG_RUNTIME_DIR`; on macOS safix first looks for the [private tmpfs](../guides/macs-without-nix.md#install-for-one-account) mounted for this account.
It is verified as a conventional candidate is: a disk-backed filesystem is refused with `safix::staging_not_memory_backed` unless the verb was given `--allow-disk-staging`.

#### `TMPDIR`

Under `--allow-disk-staging`, where no memory-backed mount is found, the staging root goes on the first conventional candidate that exists, and where none does, in `TMPDIR`.
On macOS this can happen when the private tmpfs is absent.
Plaintext staged there is on a disk until the run removes it, and blocks freed from a disk filesystem are not overwritten by the removal.

A root is mode `0700`, and a file `safix run` stages for an entry delivered as a file is `0400` inside it.
A run killed with `SIGKILL` leaves its root behind; the next run on the same mount removes every root of yours whose process has gone, and a logout or a reboot clears a memory-backed mount before that.

## Which identity decrypts

safix looks for an age identity file, SSH private keys and a GnuPG keyring, and offers what it finds to the sops or age it runs, one kind at a time.
Neither sops nor age looks for an identity on its own: every sops child runs with `HOME` and `XDG_CONFIG_HOME` set to `/var/empty`, so it reads no `~/.ssh` key and no default `keys.txt` that safix did not choose.

The age identity file is `SOPS_AGE_KEY_FILE`, then `SAFIX_AGE_KEY_FILE`, then a default: `$XDG_CONFIG_HOME/sops/age/keys.txt`, or `~/.config/sops/age/keys.txt` where `XDG_CONFIG_HOME` is unset.
On macOS with `XDG_CONFIG_HOME` unset, `~/Library/Application Support/sops/age/keys.txt`, where standalone sops keeps it, is the default looked for after `~/.config`.
A default is used only where the file exists.
One file is offered, the first of these, so an identity in a later one does not open a file while an earlier one is there.
A file encrypted with a passphrase, as `age -p` writes one, is unlocked once per run; see [Passphrase-encrypted identity files](#passphrase-encrypted-identity-files).

One rule decides which SSH private keys are offered, for a SOPS file and a raw age file alike.
They are the keys `SAFIX_AGE_SSH_KEY_PATHS` names where it is set, and none where it is set and empty.
Where it is unset, they are the key `SOPS_AGE_SSH_PRIVATE_KEY_FILE` names where that is set, and otherwise `~/.ssh/id_ed25519` and `~/.ssh/id_rsa`, each where it exists, which are the keys standalone sops 3.13.3 tries.
So the default is ambient: a file encrypted to the SSH recipient of either default key opens with no setting.
A person who wants nothing ambient declares the list, in a profile with the home-manager options `safix.identity.sshKeyPaths` and `safix.identity.exportToSession`, or by exporting `SAFIX_AGE_SSH_KEY_PATHS=` to offer none.
The NixOS installer never uses this rule: it offers the keys its manifest names and nothing else.

The kinds are offered in the order `SAFIX_IDENTITY_ORDER` names, by default the identity file's software identities (`file`), then the identities in it a plugin answers for, such as a hardware key (`plugin`), then each SSH key (`ssh`), then the GnuPG keyring (`pgp`).
Each kind is a separate sops or age child, and the first that opens the file ends the search, so a hardware key is not touched when a file identity opens the file, and a kind left out of the order is never offered.
A read or a write that no offered identity opens is refused, naming what was offered, where each kind was looked for and found, any default a variable replaced, and the variables that name an identity.
A child that fails for another reason, such as a damaged file, ends the search, and that failure is the one reported.
`safix fix` follows the same order for its `sops updatekeys` re-wrap and for the `sops rotate` that replaces a narrowed file's data key: it runs each with one kind, and runs it again with the next kind only where sops exits with status 128, which sops 3.13.3 gives when no identity it was offered opens the data key.
Without `--yes`, a re-wrap that the next kind runs again asks for its confirmation again.
A mixed identity file, holding both software identities and plugin identities, reaches a sops child as text through `SOPS_AGE_KEY` rather than as a path, so that each kind can be offered alone.

The GnuPG keyring is `GNUPGHOME`, then `SAFIX_GNUPGHOME`, then `$XDG_DATA_HOME/safix/gnupg`, with `$HOME/.local/share` where `XDG_DATA_HOME` is unset, then `~/.gnupg`.
The last two are used only where they are directories rather than links to one.

Standalone sops and clan's sops backend on macOS read `~/Library/Application Support/sops/age/keys.txt` by default where `XDG_CONFIG_HOME` is unset.
safix looks there after `~/.config`, appends to that file where it is the only one of the two, and otherwise writes under `~/.config` on every platform.
This order is tested as a rule on Linux and was not observed on a Mac.
On macOS, when the file `safix keygen` appended to is not the one standalone sops reads and `SOPS_AGE_KEY_FILE` does not already name it, `keygen` prints an `export SOPS_AGE_KEY_FILE=` line naming that file for those two.
clan's age backend reads none of these: it takes `AGE_KEY`, then `AGE_KEYFILE`, then each of `~/.config/age/identities`, `sops/age/keys.txt` under `$XDG_CONFIG_HOME` (`~/Library/Application Support` on macOS where it is unset) and `~/.age/key.txt` that exists.
On macOS with `XDG_CONFIG_HOME` unset, a clan using that backend finds the file `safix keygen` wrote only through `AGE_KEYFILE`.

#### `SOPS_AGE_KEY_FILE`

The first source of the age identity file.
safix passes the file it chose to sops in this variable.
`safix keygen` reads it only to decide whether to print the macOS line above.

#### `SOPS_AGE_KEY`

The text of an age identity.
safix offers its lines with the identity file's, software lines with the `file` kind and plugin lines with the `plugin` kind, to sops through `SOPS_AGE_KEY` and to `age` on its standard input; this is how a CI runner with no identity file decrypts; see [Using safix in CI](../guides/ci.md).
It is removed where the identity is withheld from sops, and from a `safix run` command unless `--inherit-identity` is given.

#### `SOPS_AGE_KEY_CMD`

A command sops runs to print an age identity.
safix passes it to the sops child that is offered the `file` kind; `age` does not read it, so it does not open a raw age file.

#### `SAFIX_AGE_KEY_FILE`

The second source of the age identity file, and the file `safix keygen` and `safix init` append a minted identity to.
Unset, they append to the default file that [the rule above](#which-identity-decrypts) names.

#### `SAFIX_AGE_SSH_KEY_PATHS`

The SSH private keys offered to sops and age, as a list in the platform's path-list form (`:`-separated on Linux and macOS).
Set and empty, it offers none.

#### `SOPS_AGE_SSH_PRIVATE_KEY_FILE`

The SSH private key offered where `SAFIX_AGE_SSH_KEY_PATHS` is unset, for raw age files as well as SOPS files.
`SOPS_AGE_SSH_PRIVATE_KEY_CMD` is not read for this rule, and is removed from the environment of every sops child safix starts to read or write a file, so sops cannot run a command for a key safix did not choose; it says nothing about how the NixOS installer obtains a host key.

#### `SAFIX_IDENTITY_ORDER`

The kinds of identity offered and their order, as a comma-separated list of `file`, `plugin`, `ssh` and `pgp`, each named at most once, such as `file,ssh`.
A kind left out is not offered, so `plugin` offers the hardware key alone.
Unset or empty, it is `file,plugin,ssh,pgp`.
A value that is not such a list is refused as `safix::identity_order_invalid` before anything is decrypted.
The home-manager option `safix.identity.order` exports it.

#### Passphrase-encrypted identity files

An age identity file encrypted with a passphrase, by `age -p` or `age -a -p`, works for SOPS and raw age files at a terminal.
safix reads the passphrase from `/dev/tty` without echo, under the same rules as a typed value, and hands it to the `age-plugin-batchpass` that ships beside `age` from release 1.3.1 on, over a pipe rather than in an argument or a variable.
The identities it decrypts stay in memory for the rest of the run and reach sops through `SOPS_AGE_KEY` and `age` on its standard input; neither the passphrase nor the identities are written to disk, and the passphrase is asked once per run.
Without a terminal, such as in a systemd unit or under the NixOS installer, the run is refused as `safix::identity_passphrase_needs_terminal` before anything is decrypted.
safix does not append to such a file: `safix keygen`, `safix init` and enrolment refuse it as `safix::identity_file_encrypted`.
`safix identity backup --kind age` unlocks it and backs up the identities inside.
sops's own support for such files, which caches the passphrase in gpg-agent, is not used.

#### `GNUPGHOME`

The first source of the GnuPG keyring.

#### `SAFIX_GNUPGHOME`

The second source of the GnuPG keyring, and the keyring `safix keygen --kind pgp` writes into.

#### `GPG_TTY`

The terminal GnuPG's pinentry asks for a passphrase on.
Where it is unset, safix sets it in the environment of each sops and gpg child to the terminal on its own standard input, standard error or standard output, the first of the three that is one.

## Which program is run

Each variable below names the executable to run instead of the one `PATH` finds.

| Variable | The program |
| --- | --- |
| `SAFIX_SOPS` | `sops` |
| `SAFIX_AGE` | `age` |
| `SAFIX_AGE_KEYGEN` | `age-keygen` |
| `SAFIX_AGE_PLUGIN_YUBIKEY` | `age-plugin-yubikey`, which `enroll` generates a card identity with |
| `SAFIX_SSH_TO_AGE` | `ssh-to-age` |
| `SAFIX_OPENSSL` | `openssl`, which the `dhparams` generator type mints Diffie-Hellman parameters with, and the `pkcs12_keystore` and `reencoded_private_key` types convert keys with |
| `SAFIX_BWRAP` | `bwrap`, the Linux sandbox for key conversions and for scripts, validations, `command` and `x509_identity` with the built-in resolver; the Nix resolver gets a fragment's sandbox from nixpkgs |
| `SAFIX_GPG` | `gpg` |
| `SAFIX_GPGCONF` | `gpgconf`; unset, the `gpgconf` beside `SAFIX_GPG` |
| `SAFIX_GIT` | `git` |
| `SAFIX_NIX` | `nix` |
| `SAFIX_NIX_INSTANTIATE` | `nix-instantiate`, which `safix migrate plan` evaluates a rules file or a hosts file with |
| `SAFIX_CLAN` | `clan` |
| `SAFIX_KEEPASSXC_CLI` | `keepassxc-cli` |
| `SAFIX_SECRET_TOOL` | `secret-tool`, the session secret service's client |
| `SAFIX_PASS` | `pass` |
| `SAFIX_BW` | `bw`, the Bitwarden client |
| `SAFIX_OP` | `op`, the 1Password client |
| `SAFIX_LPASS` | `lpass`, the LastPass client |
| `SAFIX_PROTON_PASS` | `pass-cli`, the Proton Pass client |
| `SAFIX_DCLI` | `dcli`, the Dashlane client |
| `SAFIX_BWS` | `bws`, the Bitwarden Secrets Manager client |
| `SAFIX_PASSBOLT` | `passbolt`, the `go-passbolt-cli` client |
| `SAFIX_KEEPER` | `keeper`, Keeper Commander |
| `SAFIX_GOPASS` | `gopass` |
| `SAFIX_PASSAGE` | `passage`, the password store that encrypts with age |
| `SAFIX_EJSON` | `ejson` |
| `SAFIX_KUBECTL` | `kubectl` |
| `SAFIX_SECURITY` | `security`, macOS's keychain command; unset, `/usr/bin/security` and never one found on `PATH` |
| `SAFIX_SETEC` | `setec`, the client of Tailscale's secrets server |
| `SAFIX_OPENBAO` | `bao`, the OpenBao client |
| `SAFIX_HASHICORP_VAULT` | `vault`, the HashiCorp Vault client |
| `SAFIX_AWS` | `aws`, the AWS CLI, for Secrets Manager and Parameter Store |
| `SAFIX_GCLOUD` | `gcloud`, the Google Cloud CLI, for Secret Manager |
| `SAFIX_AZ` | `az`, the Azure CLI, for Key Vault |
| `SAFIX_SCW` | `scw`, the Scaleway CLI, for Secret Manager |
| `SAFIX_DOPPLER` | `doppler`, the Doppler client |
| `SAFIX_INFISICAL` | `infisical`, the Infisical client |
| `SAFIX_CURL` | `curl`, 8.3.0 or later, for Fly.io app secrets, Cloudflare Secrets Store and Workers, Vercel environment variables, GitLab CI/CD variables and Heroku config vars |
| `SAFIX_YKMAN` | `ykman` |
| `SAFIX_SSH` | `ssh` |
| `SAFIX_SSH_KEYGEN` | `ssh-keygen` |
| `SAFIX_SSH_KEYSCAN` | `ssh-keyscan` |
| `SAFIX_TAR` | `tar` |
| `SAFIX_SYSTEMCTL` | `systemctl` |

The `safix` package the flake builds sets `SAFIX_SOPS`, `SAFIX_AGE`, `SAFIX_AGE_KEYGEN`, `SAFIX_GPG`, `SAFIX_GPGCONF`, `SAFIX_SSH_TO_AGE`, `SAFIX_OPENSSL` and, on Linux, `SAFIX_BWRAP` to its pinned tools where the environment does not already set them, and puts age, sops, GnuPG, OpenSSH, OpenSSL, ssh-to-age, git, nix and, on Linux, bubblewrap ahead of the operator's own `PATH` entries.
It appends `age-plugin-yubikey` after the operator's entries and sets no `SAFIX_AGE_PLUGIN_YUBIKEY`, because sops finds the plugin through `PATH` alone, and `enroll` has to generate with the same plugin sops wraps to.
The NixOS, home-manager and nix-darwin installers set the same six variables for `safix install`, again only where they are unset; see [`safix.installer.environment`](profile-options.md#safixinstallerenvironment).

A `safix` run outside that package, under a declaration file, finds `sops` and `age` on `PATH` unless `SAFIX_SOPS` and `SAFIX_AGE` name them, and `safix check` reports each tool found that way as a note.

#### `PATH`

Where every program above is found when its variable is unset.
`safix provider register` also reads it: a `safix` invoked by a bare name is recorded in the claim as the first match on `PATH`.

## How a run behaves

#### `SAFIX_ERROR_FORMAT`

`plain` renders a refusal as one `safix: <message>` paragraph with no code and no colour, rather than the default rendering with its code and its help line.
Scripts branch on the refusal code instead; see [Refusal codes](refusals.md).

#### `SAFIX_FIX_CONCURRENCY`

How many governed files `safix fix` re-wraps at once; four where it is unset.

#### `SAFIX_COMPLETION_CACHE`

`off` makes shell completion evaluate the declarations on every Tab and write no cache.
See [`completions`](cli/tooling.md#completions).

#### `SAFIX_COMPLETION_DEADLINE`

A whole number of seconds above zero after which a completion kills the evaluation it is waiting on and offers no names from it; any other value sets no deadline.
The nushell script sets it, to ten unless you set it yourself.
See [`completions`](cli/tooling.md#completions).

#### `NIX_PATH`

Read by shell completion as part of the cache key for names read through `--entry`, so a change to it is a cache miss.

#### `SAFIX_REASON`

Why a value is being revealed, recorded in the access log where `--reason` is not given: one line of printable text of at most 512 bytes, as the flag takes.
In a coding-agent session it does not satisfy the reason requirement, because an exported variable answers for every later run; only `--reason` does.
The secretspec provider endpoint reads it after the reason secretspec passes in the session.
See [The access log](../concepts/access-log.md).

#### `FLY_API_TOKEN`

The Fly.io token `safix sync fly` and `safix audit fly` need.
safix does not read it: `curl` imports it from the environment it inherits; see [How a value travels](../guides/fly-secrets.md#how-a-value-travels).

#### `CLOUDFLARE_API_TOKEN`

The Cloudflare token `safix sync` and `safix audit` need for `cloudflare` and `cloudflare-worker`, read by `curl` and not by safix in the same way.

#### `VERCEL_TOKEN`

The Vercel token `safix sync vercel` and `safix audit vercel` need, read by `curl` and not by safix in the same way.

#### `GITLAB_TOKEN`

The GitLab access token `safix sync gitlab` and `safix audit gitlab` need, read by `curl` and not by safix in the same way.
The instance is the declared `address`; `GITLAB_HOST` is not read.

#### `HEROKU_API_KEY`

The Heroku token `safix sync heroku` and `safix audit heroku` need, read by `curl` and not by safix in the same way.

#### `GITHUB_ENV`

The file `safix env --format gha` appends the selected variables to, as a GitHub Actions runner sets it.
`--format gha` is refused with `safix::github_env_unset` where it is unset.
The values are in that file, in plaintext, for the rest of the job.

#### `VISUAL` and `EDITOR`

The editor `safix edit` opens, `VISUAL` first.
Neither set is refused with `safix::no_editor`: the verb opens no editor of its own choosing.
The value is split on whitespace and run directly rather than through a shell, so `code --wait` works.
A program word whose last path component is `vim` or `nvim` is opened with options that switch off its swap, undo, backup and history files for the staged buffer, as the [`edit` section](cli/writing-values.md#edit) states.

#### `NIXOS_ACTION`

`dry-activate` makes `safix install` behave as though `--dry-run` and `--ignore-passwd` were passed.

#### `SOPS_RESTART_UNITS_VIA_SYSTEMCTL`

Any value makes `safix install` restart and reload changed units through `systemctl` at once, rather than writing them to the lists a NixOS activation script reads afterwards.
The NixOS installer's systemd units set it to `1`; the activation-script path does not.
A home-scope install always uses `systemctl --user`.

#### `SOPS_GPG_EXEC`

The GnuPG binary sops runs.
safix sets it in each sops child from `SAFIX_GPG` only where it is unset, so a value an operator chose is left alone.

#### `SOPS_HC_VAULT_ALLOWLIST`

The HashiCorp Vault servers sops may contact.
safix sets it to `none` in each sops child where it is unset, and passes a value an operator chose unchanged.
This defends against GHSA-jgf3-f6rg-8x3h, a decryption that sends the operator's Vault token to whatever address a file's metadata names.
safix supports no Vault recipients.

#### `SOPS_AZKV_ALLOWLIST`

The Azure Key Vault URLs sops may contact.
safix sets it to `none` in each sops child where it is unset, and passes a value an operator chose unchanged.
A file's metadata can name any Key Vault URL, and sops would present the operator's Azure credentials to it, the same shape as GHSA-jgf3-f6rg-8x3h.
sops 3.13.3, the release safix is tested against, does not read the variable and ignores it, so with that release it protects nothing; it takes effect with the first sops release that reads it.
safix supports no Azure Key Vault recipients.

#### `AGE_PQC_REQUIRED`

age 1.4 and later read it; safix passes it to `age` unchanged and does not set it.
`YES` and `ALLOW_ONLY_DECRYPT` make age refuse to encrypt to a recipient that is not post-quantum, which every X25519 `age1` recipient and every SSH key is, so a raw age write to such an audience fails.
`YES` also makes age refuse to decrypt a file encrypted to such a recipient.
age 1.4's documentation names `ALLOW_ONLY_DECRYPT` as a future default.
What stays classic under safix's hybrid default is exactly what these values refuse: a machine's recipient, derived from its SSH host key, an SSH recipient, and a hardware key's recipient, so with either value a raw age file can be written only to an audience of hybrid identities.
Where an `age` call fails with this variable set to a value that refuses it, the `safix::document_operation` refusal names the variable and the value that allows the call.
sops encrypts and decrypts age recipients itself rather than through `age`, so SOPS formats do not read the variable, and a SOPS file keeps opening with classic recipients whatever it is set to.

### Variables of store clients a fallback reads

`run`, `env` and `get` compare these with a declared server before an entry's [`fallback`](declaration-file.md#who-is-sent-your-session) is read; safix sets none of them.

| Variable | Compared with |
| --- | --- |
| `BAO_ADDR`, else `VAULT_ADDR` | `[openbao] address` |
| `VAULT_ADDR` | `[hashicorp-vault] address` |
| `SETEC_SERVER` | `[setec] server` |
| `AWS_ENDPOINT_URL_SECRETS_MANAGER`, else `AWS_ENDPOINT_URL` | `[aws-secrets-manager] endpoint` |
| `AWS_ENDPOINT_URL_SSM`, else `AWS_ENDPOINT_URL` | `[aws-parameter-store] endpoint` |

A variable that is present and empty names no server, and the next one is not read.

## Coding-agent detection

A run is a coding-agent session when one of these variables is set as shown, and the access log records the agent named.
Detection reads only; a caller can unset any of them, which is why `[reason] require = "always"` in the user config does not depend on it.

| Variable | Condition | The agent recorded |
| --- | --- | --- |
| `SAFIX_AGENT` | non-empty | `unknown` |
| `AI_AGENT` | non-empty | its value, when it is a plain identifier |
| `AGENT` | equal to `amp` | `amp` |
| `CODEX_SANDBOX`, `CODEX_CI`, `CODEX_THREAD_ID` | non-empty | `codex` |
| `GEMINI_CLI` | non-empty | `gemini-cli` |
| `COPILOT_CLI` | non-empty | `copilot-cli` |
| `OPENCODE` | non-empty | `opencode` |
| `OMPCODE` | non-empty | `omp` |
| `CLAUDECODE`, `CLAUDE_CODE` | non-empty | `claude-code` |
| `CURSOR_AGENT` | non-empty | `cursor-cli` |
| `CURSOR_EXTENSION_HOST_ROLE` | equal to `agent-exec` | `cursor-cli` |

`safix provider register` lists these variables in its claim, with the identity variables, `SAFIX_ENTRY`, `SAFIX_PROFILE` and `SAFIX_REASON`, so that secretspec passes them to the endpoint.

## Where safix keeps its own files

#### `XDG_CONFIG_HOME`

The root of the default age identity file (`sops/age/keys.txt`), the only place one is looked for where this is set, the [user config](#user-config) (`safix/config.toml`), the [provider-roots list](#provider-roots) (`safix/provider-roots`) and, on Linux, secretspec's `providers.d` directory that `safix provider register` writes into.
Unset, or for the user config and the provider-roots list not absolute, it is `$HOME/.config`.

#### `XDG_DATA_HOME`

The root of the managed GnuPG keyring, `safix/gnupg`; unset, `$HOME/.local/share`.

#### `XDG_STATE_HOME`

The root of the access log, `safix/access.jsonl`, created `0600` in a `0700` directory, and of the picker's remembered state, `safix/picker.json`, created `0600`.
It is used only where it is an absolute path; otherwise `$HOME/.local/state`.
With neither available there is no state file: the picker behaves as on a first run, and a verb that reveals a value refuses under the default `on_failure`.

#### `XDG_CACHE_HOME`

The root of the shell-completion name cache, `safix/completion/`, used only where it is an absolute path; otherwise `$HOME/.cache`.

#### `XDG_RUNTIME_DIR`

The second staging candidate after `/dev/shm`, and on Linux the directory a home-scope manifest's `%r` expands to.
A home-scope `safix install` on Linux refuses with `safix::install_runtime_dir_unknown` where it is unset; on macOS `%r` is what `getconf DARWIN_USER_TEMP_DIR` prints.

#### `HOME`

The fallback root for every path above that has one.
A verb that needs it and cannot read it refuses rather than guessing.

## User config

`$XDG_CONFIG_HOME/safix/config.toml`.
It is read by the verbs that reveal a value and by `safix log`.
It must be a regular file owned by you or by root, writable by no one else, outside the repository; otherwise those verbs refuse with `safix::user_config_unusable`.
No file means the defaults below.

| Key | Default | Meaning |
| --- | --- | --- |
| `[access_log] enabled` | `true` | `false` writes no records |
| `[access_log] path` | `$XDG_STATE_HOME/safix/access.jsonl` | An absolute path outside the repository |
| `[access_log] max_size` | `1048576` | Bytes before the log is renamed to `<path>.1`; at least 4096 |
| `[access_log] on_failure` | `"refuse"` | `"warn"` reveals the value with a warning when the record cannot be written |
| `[reason] require` | `"agents"` | `"never"`, `"agents"` or `"always"`; a repository can raise it and never lower it |

No environment variable disables the log, moves it, or makes it fail open; this file is the only place that does.

## Provider roots

`$XDG_CONFIG_HOME/safix/provider-roots` holds one canonical absolute repository root per line, written by `safix provider allow` and `revoke`.
The secretspec provider endpoint serves only a repository whose root is listed exactly.
It must be a regular file, not a symlink, owned by you and writable by no one else, in directories up to your home that only you or root can write; otherwise the endpoint refuses with `safix::provider_roots_unsafe`.
No file lists nothing.

## What `safix run` hands its command

`safix run` starts its command with the environment it was started with, and changes three things.

Every selected entry's variable is set to the entry's value, or to the path of a staged file for an entry delivered as a file.

The variables of entries the person holds that the selection leaves out, and of selected optional entries holding no value, are removed, so a value exported earlier in the shell does not stand in for one the run did not deliver.

Unless `--inherit-identity` is given, `SOPS_AGE_KEY`, `SOPS_AGE_KEY_CMD`, `SOPS_AGE_KEY_FILE`, `SOPS_AGE_SSH_PRIVATE_KEY_FILE`, `SAFIX_AGE_KEY_FILE`, `SAFIX_AGE_SSH_KEY_PATHS`, `SAFIX_GNUPGHOME` and `SOPS_AGE_SSH_PRIVATE_KEY_CMD` are removed, so the command cannot open entries it was not given through safix.
`GNUPGHOME` is not among them, and nothing stops the command from reading an identity file at its default path.

An entry is delivered under its declared variable, or under its name in upper case with every character outside `A-Z`, `0-9` and `_` written `_`.
No entry is delivered under a variable the dynamic loader, a shell, a language runtime or safix itself reads; see `safix::variable_refused` in [Refusal codes](refusals.md).

The values are in the command's environment for its lifetime, readable by any process of the same user through `/proc/<pid>/environ`, and inherited by every process the command starts.

## Variables safix sets in a child's environment

safix does not read the variables in this section; it sets or removes them in the environment of a program it starts.

#### Identity material withheld from sops

Every sops child is started without the identity material of the environment it inherits: safix removes `SOPS_AGE_KEY`, `SOPS_AGE_KEY_CMD`, `SOPS_AGE_KEY_FILE`, `SOPS_AGE_SSH_PRIVATE_KEY_FILE`, `SOPS_AGE_SSH_PRIVATE_KEY_CMD` and `GNUPGHOME`, sets `HOME` and `XDG_CONFIG_HOME` to `/var/empty`, `SOPS_AGE_KEY_FILE` to `/dev/null` and `GNUPGHOME` to `/var/empty/.gnupg`, and then sets the identities of the one kind that child is offered.
An age plugin that sops runs inherits that environment, so one that keeps a file of its own under `HOME` does not find it there; whether any plugin does was not established.
`age` keeps the `HOME` safix was started with, so a plugin it runs for a raw age file sees yours.
`SOPS_AGE_KEY_FILE` or `SOPS_AGE_KEY` carries age identities, `SOPS_AGE_SSH_PRIVATE_KEY_FILE` one SSH key, and `GNUPGHOME` the keyring.
Where a sops child must not use ambient identity material at all, such as when a migration verifies its output against the plan's own identities, safix also removes `SSH_AUTH_SOCK`, `GPG_AGENT_INFO`, `VAULT_TOKEN` and `VAULT_ADDR`, and does not pass on `SOPS_AGE_KEY` or `SOPS_AGE_KEY_CMD`.

#### Recipients withheld from sops

When sops encrypts, safix removes `SOPS_AGE_RECIPIENTS`, `SOPS_PGP_FP`, `SOPS_KMS_ARN`, `SOPS_KMS_CONTEXT`, `SOPS_GCP_KMS_IDS`, `SOPS_AZURE_KEYVAULT_URLS` and `SOPS_HC_VAULT_TRANSIT_URI`, and passes `--config /dev/null` with the recipients on the command line, so a document is encrypted to its declared audience and to nothing the environment adds.

#### `PASSWORD_STORE_DIR`

Set for `pass` children to the declared store, with a leading `~` expanded by safix.
It is a location rather than a value.

#### `BW_SESSION`

Set for the Bitwarden client's children to the session key an unlock returned.
The key is in their environment, which the same user can read, and in no argument vector.
A session the operator established before the run reaches the client by inheritance.

#### `OP_SERVICE_ACCOUNT_TOKEN`

Not set and not read: safix signs nothing in to 1Password, and the `op` child inherits whatever authentication the operator's environment carries.
The refusal for a signed-out session, `safix::onepassword_signed_out`, names this variable as one way to authenticate.

#### `OP_CONNECT_HOST` and `OP_CONNECT_TOKEN`

Not set and not read: safix asks only whether both are set and non-empty.
When they are, `op` talks to a 1Password Connect server, where 1Password documents `op item get --format json` but no command that creates or edits an item, so `safix sync 1password` refuses every chosen mapping whose mode writes 1Password with `safix::manager_mode_refused`, skips `op whoami`, and reports no lingering items.

#### `LPASS_ASKPASS`

Set to `false` for every `lpass` child, so a client that has lost its key fails rather than reading the value on its standard input as a master password.

#### `PROTON_PASS_AGENT_REASON`

Set for `pass-cli` children to `safix sync protonpass` when the operator's environment does not already set it; an agent session of `pass-cli` records it as the reason for each item command.

#### `BWS_ACCESS_TOKEN`

Not set and not read: safix checks only that it is set and non-empty before running `bws`, which inherits it, and never passes `--access-token`.

#### `SERVERADDRESS`, `USERPRIVATEKEY` and `USERPASSWORD`

Not set and not read: `passbolt` children inherit them, and `go-passbolt-cli` reads each of its settings from a variable of the setting's name in capitals before its configuration file.

#### `KEEPER_CONFIG_FILE`

Not set and not read: `keeper` children inherit it, and run from `/`, so a relative path in it names no file of yours.

#### `SAFIX_X509_SAN`, `SAFIX_X509_CN`, `SAFIX_X509_USAGES` and `SAFIX_X509_DAYS`

Set for the `openssl` script an `x509_identity` generator runs inside the sandbox, from the generator's declared options; they are not settings an operator makes.
`SAFIX_X509_SAN` holds the subject alternative names as `DNS:<name>` and `IP:<address>` joined by commas, and `SAFIX_X509_CN` the first DNS name of at most 64 characters, or `safix generated identity` where there is none.
`SAFIX_X509_USAGES` holds `serverAuth` and `clientAuth` as declared, joined by commas, and `SAFIX_X509_DAYS` the lifetime in days.
