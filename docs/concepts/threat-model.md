---
title: "Threat model"
---

## What this page is for

This page states, surface by surface, what safix protects, what it exposes, and to whom.
Each surface says where plaintext exists, for how long, and who can read it there.
The guides repeat the part that concerns them; this page is the whole list.

## What safix protects, and against whom

A value is encrypted in the repository to its audience: the recipients of the people, machines, services, groups and organizations its declarations name, each person's recovery recipients, and the recovery keys the entry names.
Someone who can read the repository and holds none of those identities learns no value.
That covers a public mirror, a fork, a CI log of a `git clone`, a backup of the repository, and a vault host.

safix does not protect a value from a holder of an identity that opens its file, from anything running as that holder on a machine that holds the identity, or from root on that machine.
Every guarantee below is about where safix itself puts plaintext, and stops at the process it hands a value to.

## What the repository discloses

The encrypted files keep their structure in the clear.
Anyone who can read the repository learns the entry names, which are the keys inside each SOPS document, the audience of each file from its directory name, every recipient public key, the length of each ciphertext, and one commit per write with its author and time.
The plaintext trees hold a timestamp record beside each value, a digest of each generator's definition, and every public output a generator published with `secret = false`.
`safix.toml` and the nix declarations are plaintext, and a `default` declared in `safix.toml` is a value committed in the clear.

A [vault](../guides/vault.md) replaces every file name and in-document key with an opaque name, so its host learns counts, lengths, recipients and commit times, and no names.

A [recovery key](custody.md#recovery-keys) is disclosed the same way: its name, its recipient, its note and the directory of every file it opens are in the clear, so a note says where the key is kept to everybody who can read the repository.

## A repository cloned from someone else

A repository is input, and a clone carries whatever links and declarations its author put in it.
Before reading or writing under the repository root or the vault root, safix walks each component of the path without following links, and refuses with `safix::storage_path_unwalkable` when one is a symbolic link, is named `.git`, or is empty, `.` or `..`; `check` reports the same paths as `safix::check::storage_root_unwalkable` instead.
So a link planted in a clone cannot make `set`, `generate`, `edit`, `fix`, `import` or `enroll` write ciphertext, a record or a policy outside the repository, and cannot make `get`, `view`, `run`, `env`, `list`, `audit`, `sync` or the secretspec provider read a stored file outside it.
A writer walks every path the declarations name before any subprocess runs and before any staging root exists, so a refused run has minted, encrypted and written nothing.
A declaration path below the repository root cannot pass through a symbolic link, including `safix.toml` itself and all the files its `extends` names.
Both readers refuse the link with `safix::declaration_extends_unresolvable`.

What a clone can still do:

- `safix sync` contacts the servers, accounts and files its mappings name, with the sessions your store clients hold, so a clone that names a server of its author's choosing is given what your client sends to a server, its token included: read `safix.toml` before running `sync` or `audit` in a clone;
- `run`, `env` and `get` read an entry that declares `fallback` and holds no value from a mapped store. They send no session to a server only the repository names, and start no client whose configuration variable leads into the repository; [who is sent your session](../reference/declaration-file.md#who-is-sent-your-session) goes through every store. The clone still picks which of your own items is read, at a store you are signed in to, and delivers it to the command you typed: standard error names each one, and `--no-fallback` reads none;
- a variable a clone's `.envrc` exports counts as yours once you have allowed that file, so read it for `BAO_ADDR`, `VAULT_ADDR`, `KUBECONFIG` and their like before you do;
- a flake's declarations are code that nix evaluates, and a declared vault root names a repository safix writes into, so evaluating a clone's flake trusts its author as far as nix's own evaluation does;
- `safix migrate` writes where the plan you pass it says, which may be outside the repository by design, and refuses to overwrite anything already there;
- `safix migrate plan` evaluates the rules file, hosts file or flake you name for public metadata alone: the rules file under `restrict-eval` confined to its own repository, a hosts file with nix's defaults, and a flake in pure flake mode, so naming a hosts file or a flake trusts its author as far as `nixos-rebuild` on it would.

The walk and the read or write after it are two steps, and the read or write opens its path again.
A process that replaces a component with a link between the two can still redirect it, and safix makes no attempt to close that window: such a process runs as you or as root with write access to your working tree, and this page already excludes both from what safix protects against.

## Who wrote a value

Encrypting needs only public recipients, and every encrypted file names its own.
Someone who can change the repository and holds no identity cannot read a value, but can replace a whole encrypted file with one holding values of their choosing, encrypted to the same recipients.
Without [file signing](../guides/signing.md), `safix check` reports no drift, and `run`, `get`, `sync` and an installation deliver what the replacement holds.
A service can be pointed at another server this way, or given a password somebody else knows.
sops has [the same property](https://github.com/getsops/sops/issues/224): its message authentication code is made with a data key that whoever encrypts the file chooses.

The same person can put back an older version of a file, and with it a value you have replaced.
They can also change the declarations, and a recipient added there is given the file at the next `safix fix` or by the first write into a new file.

With signing required, each statement identifies the entries a file holds and binds the file, public outputs and records to their paths and repository.
Readers check the bytes they use and writers check them before making changes.
The signed roster names signers, their limits and recipients, not every change to a grant.
Review new access even if the reader already has other entries in the same file.
A raw age audience record is a signer's assertion, not a way to read hidden recipient names from the ciphertext.
A file used as another store inside either repository is not covered by these signatures: a signer must approve each changed value pulled from it, and fallback is refused.
The first signature vouches for what is already there.
It cannot detect an earlier substitution, a dishonest signer or a change to the code you run, including the Nix configuration.
The clone compares signed versions by digest and ancestry on each branch, not by serial alone.
During an interrupted addition, removal or service rotation, readers still enforce the versions the clone already trusts but do not remember newer ones until recovery, since the interrupted write may be undone.
A shallow checkout cannot check versions whose parents it lacks.
A stateless CI job trusts the roster pinned by `SAFIX_TRUSTED_ROSTER` and its signed successors, including any parallel chain from that pin.
Advance the protected pin after a removal or key change.
A fresh clone cannot detect a rewritten branch whose newer history is gone.

Until you can rule that person out, limit who may push to the branch you use, have changes to the storage roots and to the declarations reviewed, and read `git log` for a file before you rely on what it holds.
Where hosts deploy by themselves, have them accept signed commits only, as comin and Flux can.

## Who decides how a value is used

Replacing a destination in a store mapping can send a genuine token to the wrong project.
Changing a generator can expose its inputs or produce a predictable password that the next writer would then sign.
Neither change needs to touch an encrypted file.

With signing required, an unrestricted signer approves the [rules safix uses](../guides/signing.md#review-a-declaration).
These include delivery defaults, composition, transformations, fallback stores, prompts, scopes and redaction, generator definitions, rotation schedules, store mappings, onboarding and enrollment hooks, and the policies for access reasons, age plugins and vault routing.
Removing a rule also requires approval.
The record contains the rules in clear text, not the values they read from encrypted files.

This is not a signature on the entire project.
In a Nix project, safix compares the result of evaluation, not the code it had to evaluate.
An approved command also cannot prove that the program it names, the remote service it contacts or the account you chose is trustworthy.
Review those separately.

## Who can change a machine without Nix

An unsigned bundle grants the sender the installation account's authority.
A [signed installation](../guides/signing.md#sign-an-installation-plan) requires an unrestricted signer to approve the effective plan for that machine or person.
A directory signer can supply a document in that directory, not redirect it or choose another program to run.
The machine verifies signatures against its own record before installation and at boot, without consulting the network.
The signed records disclose file names, installation rules, signer and recipient information, not decrypted values.

A machine learns about a removed signer only when it accepts a newer roster.
Until then, that signer can still use their former authority.
Afterwards an old bundle cannot be sent as an update, even if the administrator rolls back locally.
Rollback can deliberately restore the retained, previously accepted generation, including the values of a since-retired signer.
It does not undo disclosure or lower the newest versions the machine remembers.

For scheduled updates, the HTTPS server sees the requested machine, bearer credential, request times and published encrypted files.
Without per-machine authorization, anyone who can reach the server can read the names and ciphertext.
The HTTPS client runs as `nobody` with an empty environment, so it does not use proxy environment variables.
Where tracing is permitted, other processes running as `nobody` can read the bearer token from that client's memory.
Grant the token read access to one machine's ciphertext and metadata only, never permission to publish or decrypt.
The network sees endpoints, times and transfer sizes, but TLS protects the requests and responses in transit.
The server or network can withhold an update.
The server can replay the current release indefinitely, so check `safix deploy --status --all` against a trusted checkout even if every timer reports success.

Protect the host state directory and the boot image independently of the repository.
Someone able to replace both a local record and the files it authenticates, or to restore a whole machine snapshot, can replace its history.
A checksum detects damage, not a privileged local attacker.

## Taking access away

One SOPS document has one data key, so whoever can open the file has read every value in it.
Removing someone from an audience and running `safix fix` re-wraps the file to the new audience and takes nothing back: they keep what they read, and every earlier commit still opens with their identity.
sops keeps a file's data key when it re-wraps the file and when it writes a value into it, and whoever left can still unwrap that key from an earlier commit with their own identity.
So `safix fix` also re-encrypts every value of a file it takes a recipient out of under a new data key, in the same diff as the re-wrap.
And every safix command that writes a new value into an existing SOPS file, such as `safix set`, `safix edit`, `safix import`, `safix sync`, `safix generate` and `safix rotate`, draws a new data key for that file as it writes.
A value written into a file after someone left it is therefore out of their reach, including in a file narrowed by an earlier version or by hand.
Removing a grant moves the entry to the file of its new audience and leaves the old file in the tree, still encrypted to the old audience, until you remove it.
`safix check` reports every encrypted file under the storage roots that no placement names, with everyone its metadata names who is outside the current audience of what it holds; `safix fix` neither re-wraps nor removes such a file.
Removing it with `git rm` keeps later checkouts from carrying it, and every earlier commit still holds it.
The only remedy is a new value, minted with `safix rotate`, `safix generate --regenerate` or `safix set`; [Custody](custody.md#the-revocation-rule) states the rule and [After removing access](../guides/after-removing-access.md) walks it.

`.safix/exposures.json` is not signed, even when the project requires signatures.
Someone who can push but cannot sign can accept or remove an exposure and hide a replacement that is still due.
This grants no access to an encrypted value.
Review the record and replacement stamps when access changes.
Git authors are claims, not proof, and a rewritten history can hide the edit.

### The exposure in 0.6.0 and earlier

From 0.2.0 through 0.6.0, neither `safix fix` nor a write replaced a SOPS file's data key.
Someone removed from a file's audience who could still read the repository could unwrap the data key from a commit that named them and, with it, decrypt every value written into that file after their removal, until something replaced its data key.
Those values include the new values the revocation rule asked for.
A raw age file was never exposed, because every age encryption draws its own file key, and neither was a value written into a file that did not exist yet, or into a file whose policy made safix encrypt it whole.
Someone holding an old data key with no access to the repository's later commits gains nothing from it.

If you removed someone under one of those versions, treat every value written into a narrowed file after the removal as read by them.
Find those writes with `git log` on each narrowed file, from the commit that re-wrapped it onward:

```console
$ git log --oneline -- 'secrets/safix/shared/alice,bob/secrets.yaml'
```

Then mint each of those values again with this version, which draws a new data key for the file as it writes:

```console
$ safix set alice deploy-key
$ safix rotate alice api-token
```

Before editing a narrowed file with `sops` directly, which keeps the data key it finds, give it a new data key and commit that first:

```console
$ sops rotate --in-place 'secrets/safix/shared/alice,bob/secrets.yaml'
$ git commit -m 'chore: new data key' -- 'secrets/safix/shared/alice,bob/secrets.yaml'
```

## Installed files on a host

Where signatures are required, a Nix build checks the exact store files the installer will decrypt against the signers in the configuration.
It reads the repository identifier from the signed roster beside the declarations, never from a separate vault.
Whoever can change the host configuration controls the host, and a build cannot detect a rollback to an older signed generation.

`publicValue` returns an unverified value during evaluation.
The build of the bound system or home checks all present public outputs, since it cannot tell which ones evaluation used.
A changed output can therefore stop even an unrelated host in the same repository.
`nix eval` alone proves nothing about the signature.
If you do not use a safix module, [build the public output check](../guides/generators.md#building-a-script-generator) before deployment.

The NixOS module installs values into a store on ramfs, or on tmpfs mounted `noswap`, so on a NixOS host that does not hibernate they are never written to a disk or to swap.
[Hibernation and copies of memory](#hibernation-and-copies-of-memory) says what a host that does writes.
Each installed file has the mode, owner and group its entry declares, and is readable by that account and root.
On nix-darwin the store is tmpfs, which macOS can page out to swap files it encrypts; [nix-darwin](../guides/nix-darwin.md) states what follows.
A host's own identity is unattended by construction, so whoever takes its disk takes every value granted to the machine and to the services on it.

An entry delivered as a copy is a regular file at its path rather than a link into the store.
Its directory must be on a filesystem no weaker than the store: on NixOS, ramfs or tmpfs mounted `noswap`, so a copy is kept out of disks and swap exactly as the store is; at home scope on linux, any tmpfs or ramfs, and a tmpfs without `noswap` can be paged out to swap; on nix-darwin, a tmpfs, or at home scope the store's own filesystem.
The store records the copies it placed, by path and with no value, and deletes a copy whose entry is gone after it publishes the next generation; a copy left by a module that was disabled stays until reboot, on NixOS, or until the module's removal, on nix-darwin.
A copy is not inside the store, so a program running as its owner that can write its directory can replace it, as it can replace a link.

A value installed in the activation phase is in its own root-only store, `<mount>-for-activation`, from the activation that installs it until the next reboot.

A value installed in the initrd phase is decrypted inside the initrd, into a ramfs store that is emptied and unmounted before the switch to the root filesystem, so it never reaches the running system.
With `safix.initrd.identity.sealedFrom` or `host setup --sealed-initrd-identity`, the boot image holds a TPM-only systemd credential and encrypted documents.
Copying the disk alone does not give the reader the identity, provided no other key on that disk can decrypt the documents.
The credential is bound to no platform measurements, so upgrades do not require resealing.
There is no PIN prompt: a stolen machine can unlock itself, and someone who can boot another system on it can ask its TPM to unseal.
Secure Boot can restrict which software starts, but does not bind this credential to that software.
Protect the boot chain separately and keep a recovery passphrase for a missing or cleared TPM.

Without sealing, the initrd reads its identity at `safix.initrd.identity.keyFile`.
Where that identity is embedded with `safix.initrd.identity.embedFrom`, the boot loader writes it into the initrd image on the boot partition, which on most machines is not encrypted: whoever reads the boot partition, or the disk while the machine is off, has that identity and every value encrypted to it.
Evaluation refuses an embedded identity unless `safix.initrd.acceptUnencryptedIdentity` is set, and refuses one in the Nix store in every case; granting the initrd identity only the values the initrd needs bounds what it exposes.

An identity printed by `safix.identity.sshKeyCommand` reaches the installer through a pipe and the converter through another, and is in no file and no argument vector; its age form is written to the identity file on the store, as a converted key file's is.
Whatever the command reads the key from is the command's.

A value installed in the bootloader phase ends up on the boot partition, because the boot loader's installation copies it there, into the initrd or into `grub.cfg`.
On most machines that partition is not encrypted: whoever reads it, or the disk while the machine is off, has the value, and a rotation does not erase the blocks the old one was in.
NixOS's own program that adds secrets to the initrd also copies them through a directory under `$TMPDIR` or `/tmp`, which it deletes and does not overwrite; the same holds for an identity embedded with `safix.initrd.identity.embedFrom`.
Evaluation refuses such an entry unless its declaration sets `acceptUnencryptedBoot`.
safix's own copy is in a root-only memory store that exists only while the boot loader is being installed.
The copy on the boot partition stays readable while the system runs, to whoever the mount lets read it: a FAT partition stores no owner or mode, so unless it is mounted with `umask=0077` or the like every local user can read the initrd and the value in it.
In the initrd the value is wherever `boot.initrd.secrets` puts it, and the initrd's own files are deleted at the switch to the root filesystem, except under `/run`, which becomes the booted system's.
Evaluation refuses a destination under `/run` for a bootloader-phase value, and one under a store's link for any value; an initrd identity whose `keyFile` is under `/run` stays readable to root after the boot, which evaluation warns about.

### Hibernation and copies of memory

While a command decrypts a value, safix and the tools it calls hold that value in process memory.
The operating system can page this memory out even when the installed store cannot be swapped.
Encrypted swap or no swap keeps those pages off disk in plaintext.

At startup safix sets the soft core file size limit (`RLIMIT_CORE`) to zero.
Children such as sops, age and generator scripts inherit it.
The hard limit stays unchanged, so a program can raise its own limit.
For `safix run`, safix restores your original limit while starting your command and lowers it again immediately afterwards.
During that interval both processes have your limit.
If changing the limit fails, safix warns and continues.

This prevents ordinary core files, not all crash reports.
Linux still passes a crash to a pipe handler configured in `kernel.core_pattern`.
[systemd-coredump](https://github.com/systemd/systemd/blob/0839b600ee75c1f0bf2412f457565cb8389e9060/src/coredump/coredump-submit.c#L323-L330) skips saving the dump when the limit is below one page.
Another collector can ignore the limit and save process memory, including decrypted values.
Check the host's crash collection policy before handling secrets.

Hibernating a machine writes its memory to the resume device, and the kernel makes no exception for ramfs or for tmpfs mounted `noswap`: every installed value, and the identity in the store, is in the image in plaintext, unless the device is encrypted.
The image is not erased when the machine resumes, so the values can stay readable on that device until something overwrites them.

One of these closes it:

- `security.protectKernelImage = true;`, or `"nohibernate"` in `boot.kernelParams`, either of which makes the kernel refuse to hibernate; NixOS sets the second itself on a host with ZFS, unless `boot.zfs.unsafeAllowHibernation` is set;
- a resume device encrypted with a key that is not on the disk, such as a LUKS volume opened with a passphrase.

The NixOS module warns when a configuration that installs values can hibernate to a device it does not know to be encrypted; [`safix.installer.acceptHibernation`](../reference/profile-options.md#safixinstalleraccepthibernation) says how it decides and how to silence it.
Suspending to memory writes nothing to a disk.
home-manager, nix-darwin and Finix give no such warning, and the same holds for a value installed there on a machine that hibernates; a Mac's sleep image is outside what safix controls.

Two other things copy memory in the same way, and safix can neither see nor prevent them:

- a snapshot of a virtual machine that includes its memory puts every installed value where the hypervisor keeps it;
- a kernel crash dump holds whatever memory it was told to keep.

On a host whose own identity is in the clear on the same disk, the image adds little, because whoever takes that disk can already decrypt every value granted to the host.
It matters most where the identity is held by a TPM or the root filesystem is encrypted and the swap device is not.

## Staging while a run is in progress

`edit`, script generators, the key-pair typed generators that call `ssh-keygen` or `gpg`, `enroll`'s proof, `upload` and `run` for an entry delivered as a file write plaintext into a staging root of mode `0700`, with files of mode `0600`, or `0400` for a file `run` delivers.
safix asks the kernel whether the mount is tmpfs or ramfs and refuses any other unless `--allow-disk-staging` is given; it never falls back to `/tmp`.
The root is overwritten and removed on return, on error and on interrupt.

What remains exposed is stated in [Generators](../guides/generators.md#the-sandbox) and here:

- every process running as you can read the root while the run lasts, your shell, your editor and any agent included;
- a tmpfs page can be written to swap before it is overwritten, and hibernating during the run writes it to the resume device, on tmpfs and ramfs alike; only encrypted swap on the host closes both;
- a run killed with `SIGKILL` leaves its root until the next run on that mount, a logout that clears the runtime directory, or a reboot;
- an editor or a script that copies the value elsewhere has put plaintext where safix does not look.

On Linux safix checks for tmpfs or ramfs; on macOS it checks for the [private tmpfs mounted for your account](../guides/macs-without-nix.md#install-for-one-account).
Without one, `--allow-disk-staging` permits a file on disk, where the blocks can outlive it.

## Generator scripts and the terminal

A script generator and its validation fragments run code from the declarations, which may have come with a clone or from a colleague, and from the tools `runtimeInputs` names.
The sandbox gives that code no terminal.
Its standard input is empty, and a prompt's answer reaches a script only as a file under `$prompts`.
Its standard output and standard error are pipes that safix copies to its own, so what a script prints reaches the screen and nothing else of the terminal reaches the script.
On Linux a script runs in a session of its own with no controlling terminal, so `/dev/tty` does not open, and no descriptor it holds is a terminal.
On macOS the sandbox profile refuses to open `/dev/tty`, and no descriptor a script holds is a terminal.
The script stays in safix's session but runs in its own process group.
When a script or validation finishes, fails or is interrupted, safix terminates that group before removing the staging directory.
A program that deliberately leaves the group can outlive the script, as can a child if safix itself is killed with `SIGKILL`.
On Linux bubblewrap puts the fragment in a private PID namespace whose remaining processes die when its init process exits.
So a script cannot read what you type, cannot change the terminal's settings, and cannot push input into it.
What a script prints reaches your screen as printed, escape sequences included, so a script can print a line that imitates a question.
safix asks nothing while a script runs, so nothing typed then answers anything.

The onboarding and enroll hooks, the command `safix run` starts, the editor `safix edit` opens and `sops` keep your terminal, because each is yours to interact with and none runs in the sandbox.

### The exposure in 0.6.1 and earlier

Up to 0.6.1 a script ran with safix's terminal as its standard output and standard error, in safix's session.
On Linux it could read what was typed at the terminal while it ran, through `/dev/tty` or its standard error, including keys typed ahead of a later prompt.
On macOS the profile already refused to open `/dev/tty`, but the standard error a script inherited was the terminal, and no macOS run has established whether the profile let a script read it or change the terminal's settings through it.
On Linux a script could also write to the terminal through `/dev/tty`, change the terminal's settings, and print a question of its own and read the answer.
On a kernel older than Linux 6.2, or a later one whose `dev.tty.legacy_tiocsti` setting is 1, it could also push input into the terminal, for the shell to run after safix exited.
safix discards pending input before each of its own prompts, so the answer to a safix prompt was typed after any earlier script had ended and was out of that script's reach.
Before 0.3.0 scripts ran with no sandbox at all and had the same access.

If you ran generators whose declarations or `runtimeInputs` you did not trust under one of those versions, treat what you typed while their scripts ran as read, and change any passphrase or PIN among it.

## A child process under `safix run`

`run` puts each selected value in the environment of the command it starts, for that command's lifetime.
The command, every process it starts, every process of the same user through `/proc/<pid>/environ`, and root can read it there.
The command inherits safix's own environment less the variables naming the identity safix decrypted with, unless `--inherit-identity` is given, and less the variables of held entries the selection leaves out; a value composed into another is not delivered on its own.
safix writes no value to its own output, its argument vector or its refusals; what the command does with a value is the command's.

Under masking (`--redact`, or a scope or entry declared `redact = true`), safix reads the command's standard output and standard error through pipes and replaces each masked value, and its base64, percent-encoded and JSON-escaped spellings, with `[REDACTED]` before copying them on.
The masked values sit in safix's memory for the command's lifetime, in buffers wiped when the run ends, beside the decrypted values `run` already held.
Masking is a filter over two streams, not containment: the command still holds every value and can write it to a file, a socket or another process, a spelling not listed is in the clear, a value shorter than 6 bytes is never masked, and when the command's write stops after the first three bytes or fewer of a value for 100 ms, those bytes are printed before the rest is matched and masked; a longer start of a value is printed as the mask.

## Credential helpers

`safix credential aws`, `cargo` and `terraform` print one credential on standard output for the tool that started them, and refuse a terminal there.
The tool keeps the credential as it keeps any other credential from a helper: AWS's SDKs in their credential cache, Cargo for its session, Terraform for one command.
A helper decrypts only the entry delivered under the variable the tool asked for, writes an access record first, and stores nothing the tool sends it; `terraform login` and `terraform logout` are refused, and `cargo login` and `cargo logout` are answered as not supported.
A Cargo request's `args` are words from Cargo's own configuration, read as a command line; a configuration you did not write can select any entry you hold, as a command line can.

## Values printed by `safix env`, `get` and `view`

`env` prints every selected value on standard output, for whatever reads it: the next program in a pipe, a file you redirect into, a shell that evaluates it.
It refuses a terminal unless `--allow-terminal` is given, because a value on a screen is also in its scrollback.
`get` prints one value on standard output and is meant for a pipe; `view` shows one on the terminal.
A file you redirect into is yours to remove, and safix does not track it.

`env --format gha` prints a mask command per line of each delivered value, and of each value decrypted to build one, and appends each variable to the file `GITHUB_ENV` names.
The runner hides a masked value in the job's log and hands it to every later step of the job, third-party actions included.
A value composed into a delivered one is masked on its own as well as part of the whole.
Masking is GitHub's best-effort filter over the job's log, not containment: a value a step transforms before printing is in the clear; [Using safix in CI](../guides/ci.md#what-the-runner-exposes) shows the case.

## Values typed at a terminal

A value typed at a hidden prompt reaches neither the screen nor anything safix writes but the file it is stored in.
A run that may ask for one holds the terminal's echo off from its start, and every prompt and every question discards what was typed before it appeared, so a value or an answer typed early is neither shown nor read; see [What a run does to the terminal](../reference/cli.md#what-a-run-does-to-the-terminal).
A `safix run` that asks because a declaration has it ask, without `--set-missing` or `--ask-missing`, learns of the question from the declarations, so what is typed before it has read them is shown, though never read as the answer.
A value typed for an entry declared `stored = false`, or under `--ask-missing`, reaches the command and nothing safix writes: no file, no commit and no digest.
What the terminal echoed before safix started, and what a tool safix starts reads at its own prompt, are outside that.
A visible prompt, `line` or `multiline`, shows its answer on the screen and in its scrollback, which is what the visible types are for.

## The access log

Every `get`, `view`, `edit`, `run`, `env`, `credential`, provider read and `identity backup` writes a record before anything is decrypted, to `$XDG_STATE_HOME/safix/access.jsonl`, mode `0600` in a `0700` directory.
Where a mapped store answered for an entry safix held no value for, the record names the store and is written after its answer and before anything is delivered.
A record holds the time, the verb, the holder, the entry names, the outcome, the reason, the uid and login name, the coding agent detected, the parent process id, the repository path, and for `run` the first word of the command, for `credential` the protocol.
It never holds a value, nor a digest or encoding of one.
Entry names, reasons and repository paths are themselves sensitive, and anyone who can read your files can read them.

The log is a record for the cooperative case and not a control: you can edit or delete it, and anything running as you can decrypt with `sops` and leave no record.
[The access log](access-log.md) describes the reason requirement and who can turn the log off.

## The secretspec provider endpoint

`safix provider` serves reads of the holder's entries to secretspec, over secretspec's standard input and output, and refuses every write.
It serves only repositories whose root is listed in `$XDG_CONFIG_HOME/safix/provider-roots`, a file it refuses unless you own it and nobody else can write it, so a `secretspec.toml` committed by someone else cannot direct it at a repository you did not list.
A value it serves leaves safix's custody: secretspec holds it in memory, may cache it, and hands it to the command it runs.
Each value served is recorded in the access log with the reason secretspec passes.
The claim `safix provider register` writes names the executable and the variables the endpoint may read, so secretspec passes it those and not your whole environment; [Reading safix entries from secretspec](../guides/secretspec.md) has the details.

## Values copied into another store

`safix sync` copies a mapped value into another store, one of [the targets](../reference/cli/password-managers.md#the-targets-at-a-glance) from clan and password managers to a cluster or a cloud secret store, and from there it is that store's: its encryption, its sharing, its backups, its devices and its own history decide who can read it, and nothing safix records reaches it.
Removing a person from a safix audience does not remove them from a store they can read, and a new value written in safix reaches a store only on the next `sync`.
On the way, a value travels on the store command's standard streams, never in an argument vector, and is held in memory by safix and by that command while it runs; the Bitwarden client's session key is in the environment of its child processes, where the same user can read it.
One run judges the mappings of one entry together on every target but clan, so a value moved in one of those stores reaches the others mapped to the same entry in that run; with safix as the hub, each store mapped to an entry can read what any other store mapped to it last changed.
A two-way mapping keeps the memory of its last agreement in the store, beside the value it is about, and never in the repository: a line naming its format, the cost of the hash, a random salt of its own, and an Argon2id hash of the agreed value.
Someone who can read that record and not the value, as where a store shares the companion entry and not the entry it is about, or keeps an old copy of the record after the value changed, can test guesses of the value against it.
Each guess costs a hash over 19 MiB of memory, for that one record, so a random password is out of reach and a weak one is only slower to find.
A release before 0.7.0 wrote an unsalted SHA-256 digest there, which costs almost nothing to test guesses against; such a record is replaced the next time its mapping writes an agreement, and deleting it removes it sooner.
A secret server or cloud secret store keeps the versions a sync supersedes: after a rotation the old value stays readable there to anyone allowed to read old versions, until the operator destroys them.
On OpenBao and HashiCorp Vault every write carries KV version 2's `-cas` with the version this run read, so a write never lands on a change another writer made in between, and is read back by the version it made; the memory of a two-way agreement sits in a companion secret beside the mapped one, under the same access policy.
AWS Secrets Manager and Parameter Store offer no check-and-set on a change: safix rechecks the version immediately before writing and reads the new version back, and a change another writer makes between that recheck and the write is superseded, though still readable as an older version.
Google Secret Manager, Azure Key Vault and Scaleway Secret Manager offer none either and are rechecked and read back the same way; none of the three has been observed, because they do not run offline.
Doppler and Infisical offer no condition on a write either: safix reads the secret again immediately before writing and reads it back after, and a change another writer makes between that second read and the write is replaced, remaining only in the service's version history.
On both, the companion secret of a two-way mapping is handed to every program the service injects its secrets into.
Fly.io, Cloudflare Secrets Store and Vercel's sensitive variables never return a stored value, so safix only creates a secret there that does not exist, by a request the service refuses where the name is taken, and can never confirm afterwards what the service holds; a rotated value does not reach any of them until you replace it yourself.
A Cloudflare Worker's secrets are not returned either, and adding one is not a request Cloudflare refuses where the name is taken: safix adds the secret to a version that is not deployed, checks that the version was built on the one it read and holds nothing else new, and leaves the deployment to you, so a change another writer makes at the same moment is found before it is in service.
GitLab replaces a variable without a condition and keeps no earlier value, so safix only creates one there that does not exist, which GitLab refuses where the key and scope are taken, and reads the rest; what it created is compared with the declaration and read back, except a hidden variable, whose value GitLab never returns.
On Heroku every change carries the `ETag` of a read made just before it, and nothing rests on Heroku enforcing that: the app's releases are read before and after, so a change of another writer's that was replaced all the same is reported with the release that still holds it.
A read of one Heroku config var returns every var of the app, which safix holds in memory and names to nobody, and the companion of a two-way mapping is in the app's environment.
On Kubernetes a patch carries the `resourceVersion` this run read, and a create fails where the Secret exists, so the server refuses safix's write over a change made in between and that change stays.

## Shell completion

Completion offers names, never values.
Names that a flake evaluation produced are cached under `$XDG_CACHE_HOME/safix/completion`, in a `0700` directory of `0600` files you own, until a tracked file of the repository changes, and names read through `--entry` are also dropped after ten minutes.
The cache holds user, entry, mapping, machine, group and policy names, which the repository already discloses to its readers, now also readable from your cache directory by you and root.
A cache another user owns or could write is ignored, and none is written inside a repository or a vault.
`SAFIX_COMPLETION_CACHE=off` keeps no cache.

## Importing a plaintext file

`safix import` reads a dotenv or JSON source into memory and writes each value through `set`'s own path, so no value is printed and none is staged.
`--delete-source` unlinks the source only after every value decrypts back from its committed ciphertext and the file is unchanged since it was read.
Unlinking does not overwrite: backups, editor history and the disk's free blocks can still hold the bytes.
A source that was ever committed is still in every commit that holds it and in every clone and fork; `import` says so, counts those commits, and names a new value at the issuer as the remedy, because no deletion reaches them.
`safix init --from` reads a source's values only to find where each assignment ends, and writes names alone.

## Reports

`check`, `list`, `audit`, `sync` and `rotate --due --dry-run` with `--json` print names, keys, paths, recipients, policies and record timestamps, and never a value, a mapped field's contents, or a digest of either.
`check` and `rotate --due --dry-run` decrypt nothing and need no identity, so they can run where no secret is available.

## Tools safix runs

safix runs `sops`, `age`, `git` and the other tools it needs from the paths the `SAFIX_*` variables name, else from `PATH`; see [Environment](../reference/environment.md#which-program-is-run).
The `safix` package the flake builds sets those variables for `sops`, `age`, `age-keygen`, `gpg`, `gpgconf` and `ssh-to-age` to pinned builds; a `safix` installed without nix finds every tool on `PATH` unless a variable names it, and under a declaration file `safix check` notes `sops` or `age` found that way.
Whoever controls your `PATH` controls the program that decrypts your values.
