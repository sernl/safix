//! What `-h` prints, for the subcommands this binary implements.
//!
//! Help that was asked for goes to standard output and exits successfully; a
//! bare `safix` prints [`SCAFFOLD`] to standard error and exits 1. Diagnostic
//! prose may evolve; stable refusal codes, not exact terminal wording, are the
//! contract.

/// `safix set -h`.
pub const SET: &str = "\
safix set [<user>] <name>
safix set --missing [<user>]

Prompt for a value twice without echoing it, write it into the file the
declarations place <name> in, then stage and commit that file together with the
entry's .stamps record, which dates the write, and nothing else.

A new value written into an existing sops file re-encrypts every value in that
file under a new data key, so the diff moves all of them: sops keeps a file's
data key, and anyone the file named in an earlier commit can unwrap it from
there. Re-setting the value the file already holds writes nothing.

Values are single-line and stored exactly as typed, with no trailing newline. A
multi-line value is `sops <file>`, or a generator — `generate` stores what a
script produces, newlines and all.

This is the hand-typed case, and it stays separate from `generate` on purpose: a
credential some server already knows cannot be minted, only transcribed.

\u{2500}\u{2500} scripted writes \u{2500}\u{2500}
When standard input is not a terminal the value is read from it instead, whole,
and stored exactly as sent — `echo` pipes a trailing newline and `printf` does
not, and nothing here removes one:

  printf '%s' \"$TOKEN\" | safix set alice grafana-token

This replaces nothing. A terminal still gets the prompt above, unchanged. What
the piped form drops is the confirmation, and that is the point rather than a
concession: the second prompt exists to catch a value mistyped invisibly, and a
piped value has no typist. An empty pipe takes the same refusal an empty prompt
takes, because it is what a failed upstream command leaves behind.

\u{2500}\u{2500} --missing \u{2500}\u{2500}
Ask, one after another, for every entry <user> holds in the selected profile
that is required, holds no value and has no generator, in entry-name order. The
file and key are printed before each prompt, and each value is committed as a
plain set commits it. An empty first answer skips the entry, and the skipped
entries are named at the end. It needs a terminal: several values from a stream
are safix import -.
";

/// `safix init -h`.
pub const INIT: &str = "\
safix init [--from <dotenv>] [--user <name>] [--recipient <public-key>]
           [--project <name>] [--hybrid|--classic] [--yes]

Write safix.toml and .sops.yaml at the repository root and commit them, for a
project that declares nothing yet. The file names the project (--project, else
the root directory's name), one person (--user, else the login name) with their
recipient, and, with --from, one declaration per key of that dotenv file, in
source order, in the default profile. Only names are written: the source's
values are read only to find where each assignment ends, and never reach the
file, the output or a commit.

The recipient is --recipient when given; else that of the identity this machine
already holds; else an identity is minted and appended to the identity file,
which is never replaced or truncated. The identity is a post-quantum hybrid, or
with --classic a classic X25519 one, asked of age-keygen by name whatever its
own default; an age-keygen that mints the other kind is refused before anything
is appended.

It refuses when safix.toml or .sops.yaml already exists, or when --entry names
a nix file. It edits no nix file: beside a flake.nix it prints the line that
points the flake at safix.toml,

  flake.safix.declarationFile = ./safix.toml;

or, in a plain flake, the same module passed to mkVault. Until then, the file is
resolved without nix. The path from a dotenv file to a running process is

  safix init --from .env
  safix import .env --delete-source
  safix run --all -- <command>
";

/// `safix import -h`.
pub const IMPORT: &str = "\
safix import [--only <key>]... [--format dotenv|json] [--declare]
             [--delete-source] [--yes] [<user>] <file>|-

Bring the values of a plaintext source into custody: each key is written under
the entry whose delivery variable it is, so safix run hands it back under the
same name. One commit per entry, through set's own path. No value is ever
printed: the plan lists each key with its line, its entry and one of import,
held (same), held (different) or empty.

The source is a dotenv file, a JSON object of strings (a path ending in .json,
or --format json), or - for a dotenv stream on standard input. The dotenv
reader expands nothing and refuses what it would have to guess: $ and backticks
outside single quotes, escapes other than \\\" and \\\\ in double quotes,
shell characters in an unquoted value, a repeated key. Single-quote such a value.

A key no entry delivers stops the run before anything is written. --only
narrows the run to the named source keys. --declare first adds the others to
safix.toml, in place, and commits that with the regenerated .sops.yaml. An entry
that already holds a value is never replaced: it is reported as the same or as
different, and safix set replaces it.

--delete-source removes the file once every key in it is verified from its
committed ciphertext and the file is unchanged since it was read; it asks first
on a terminal, and --yes answers. It unlinks and does not overwrite. A source
committed to git is still in its history and in every clone: the run says so,
and each of its values is to be replaced at its issuer and set again.
";

/// `safix merge -h`.
pub const MERGE: &str = "\
safix merge [--ours <entry>...] [--theirs <entry>...] [--accept-recipients]
safix merge --ours-all [--accept-recipients]
safix merge --theirs-all [--accept-recipients]
safix merge --setup
safix merge --driver <base> <ours> <theirs> <path>

Resolve encrypted Git conflicts by entry and stage the result without committing.
Review and resolve declarations first. Independent edits need no choice.
Repeat --ours or --theirs to force a choice by entry or user/entry.
Use --ours-all or --theirs-all for disputed entries only.
Use --accept-recipients to authorize the listed new SOPS recipients without prompting.
During rebase ours is the checkout being rebased onto, theirs the replayed commit.
Use --setup to install this clone's merge driver and update .gitattributes.
Signed files still need safix merge, even with the driver installed.
Only Git should invoke --driver with its three temporary files and the path.
";

pub const SIGN: &str = "\
safix sign <file>
safix sign --adopt
safix sign --roster
safix sign --declarations
safix sign --new-roster
safix sign --machine NAME [--full]
safix sign --user PERSON [--machine NAME] [--full]

Review one ciphertext and its records, adopt signing in a clean tree, approve
a roster or declaration change, or replace the repository identity after losing
the last key. --declarations shows the old and new rules before signing them.
Review a system or personal installation plan before bundling or deploying.
After the first approval, only changes are shown. Use --full for both plans.
Choose the key in your own config.toml under [signing] key or SAFIX_SIGNING_KEY.
";
pub const TRUST: &str = "safix trust [--show | --forget]\n\nCompare the repository identifier and SSH fingerprints with a colleague.\n--show prints this clone's record; --forget withdraws it after confirmation.\n";

/// `safix prune -h`.
pub const PRUNE: &str = "\
safix prune [--yes]

Remove every generated file no declaration names: a public output, a
definition record, a .stamps record or an .audience record under the
public-output root or the generator-records root, left behind when a
declaration was removed or renamed. `safix check` reports each one.
In signed projects this also removes unreachable installation history.

The files are listed first and the removal is asked once; --yes answers in
advance. Without a terminal the answer is read from standard input, and
anything but yes, including end of input, declines and removes nothing. The
removal is one commit per repository. An untracked file is removed and named,
nothing to commit for it.

None of these files holds a secret. A ciphertext document is never removed
here: a stranded one may hold the only copy of a value, so it stays check's
report and your `git rm`.
";

/// `safix fix -h`.
pub const FIX: &str = "\
safix fix [--yes] [--vault-rollback]

Regenerate .sops.yaml from the declarations, then re-wrap each governed file's
data key to the audience that policy declares. --yes answers sops' confirmation.
Raw age names its SSH recipients only by tag and its other recipients not at
all. For those files, --yes explicitly authorizes replacement with the declared
audience; decryption verifies bytes, not the previous roster. After each raw age
re-wrap the audience and the new bytes are recorded beside the definition
records, and a later run leaves a file whose record still matches alone, with
or without --yes. A raw age file named only in extraGovernedFiles has no record
and is re-wrapped every run.

The order is not interchangeable: re-wrapping first re-wraps to a policy that is
about to change.

The governed set is the union of the files the declarations imply and the ones
named in flake.safix.extraGovernedFiles. A file left out of it is a file a change
of audience reaches for every other file and not for that one.

In a signed project fix commits the files, signatures and .sops.yaml together.
Review that commit with git show. Commit your declaration edits separately.
Without signing, review git diff and commit the result yourself.
Re-wrapping does not revoke access to old values. A removed reader has already
read every value in the file, and re-wrapping the data key does not unread it;
revoking means a new value, which is `set` or `rotate`.

A file the re-wrap takes a recipient out of is then re-encrypted under a new
data key (`sops rotate`), in the same diff, so every value in it moves. sops
keeps a file's data key on a re-wrap and on a write, and whoever left can
unwrap the old one from an earlier commit; without a new key, a value written
into the file later would be theirs to read. Up to 0.6.0 fix did not do this;
set, edit, import, sync, generate and rotate now draw a new data key whenever
they write a new value into an existing sops file, which covers a file narrowed
then.

\u{2500}\u{2500} with a vault declared \u{2500}\u{2500}
Before re-wrapping, this relocates every readable-layout document, public
output and definition record still at the declaration root into its opaque
vault destination: decrypted under your own identity, re-encrypted under the
vault's disposable creation rules, then removed from the declaration root. A
destination already present is left alone, so an interrupted run resumes
where it stopped. This also writes the vault's own .gitignore entry for
.sops-vault-rules.yaml when it is missing. Nothing here commits; a note
names the commit order that follows — the vault first, then the
declaration root with a Safix-Vault: <short-id> trailer — and the lock
bump that comes after that.

--vault-rollback runs the same move the other direction and skips the
re-wrap: every document, output and record still in the vault is decrypted
and re-encrypted into the readable layout at the declaration root, then
removed from the vault. Run it while flake.safix.vault is still declared —
the naming key needed to find a vault-rooted entry's readable name is only
reachable through the still-standing declaration — then remove the
declaration and unset SAFIX_VAULT_ROOT yourself once it finishes.
";

/// `safix audit -h`.
pub const AUDIT: &str = "\
safix audit [<target>] [<mapping>...] [--direction <value>] [--json]

Compare declared mappings and change nothing. With no target it compares every
mapping of every target; naming one narrows to that target's own mappings,
and mapping names after it narrow further, to as many as are named \u{2014} with
none named it acts on every mapping of the target chosen. --direction narrows
the clan target to mappings declared with that value; it is refused on every
other, whose mappings declare a mode instead of a direction.

--json prints the report as one audit/1 document on standard output instead:
each mapping's outcome word, whether it fails, and the names of diverged fields,
never their contents. The exit status is the same with or without it.

\u{2500}\u{2500} the targets \u{2500}\u{2500}
  clan             a clan var
  keepassxc        an entry of a KeePassXC database
  pass             an entry of a pass store
  bitwarden        an item of a Bitwarden vault
  1password        an item of a 1Password vault
  secret-service   an item of the desktop keyring
  lastpass         an account of a LastPass vault
  protonpass       a login item of a Proton Pass vault
  dashlane         a credential of a Dashlane vault, read and never written
  bws              a Bitwarden Secrets Manager secret, read and never written
  passbolt         a Passbolt resource, read and never written
  keeper           a Keeper record, read and never written
  sops-file        a value in a SOPS file safix does not govern
  age-dotenv       a line of a dotenv file encrypted with age
  gopass           an entry of a gopass store
  passage          an entry of a passage store
  ejson            a value in an EJSON file, read and never written
  kubernetes       a key of a Kubernetes Secret
  macos-keychain   an item of a macOS keychain
  setec            a secret on a setec server
  openbao          a key of a secret on an OpenBao server
  hashicorp-vault  a key of a secret on a HashiCorp Vault server
  aws-secrets-manager
                   a secret in AWS Secrets Manager
  aws-parameter-store
                   a parameter in AWS Systems Manager Parameter Store
  google-secret-manager
                   a secret in Google Secret Manager
  azure-key-vault  a secret in an Azure key vault
  scaleway-secret-manager
                   a secret in Scaleway Secret Manager
  doppler          a secret of a Doppler config
  infisical        a secret of an Infisical folder
  fly              a Fly.io app secret, created where absent and never read
  cloudflare       a Cloudflare Secrets Store secret, created where absent and
                   never read
  cloudflare-worker
                   a secret of one Cloudflare Worker, added to a new version
                   and left undeployed
  vercel           a sensitive Vercel environment variable, created where
                   absent and never read
  gitlab           a GitLab CI/CD variable, created where absent and read
  heroku           a config var of a Heroku app, restarted by every change

\u{2500}\u{2500} every target \u{2500}\u{2500}
Both sides of each selected mapping are read and compared, through the store's
own command where it has one, and neither side is written. Under every target
but clan a mapping is reported as agreeing, diverged, diverged in named fields,
or unjudgeable. The sections below say what a target does besides; one with no
section adds nothing to this.

\u{2500}\u{2500} the clan target \u{2500}\u{2500}
Both sides of each mapping are read and compared, and nothing is written. A
mapping agrees when both sides hold the same bytes, and also when neither
side holds a value yet \u{2014} that is a bridge nothing has bootstrapped rather
than a disagreement. It is a finding when the two sides hold different
values, when one side holds a value the other does not, or when the
comparison could not be made, and each finding names the mapping, its two
endpoints and the command that converges it: safix sync clan <mapping>.

Clan vars no currently declared mapping's clan side accounts for are
reported alongside as information \u{2014} lingering, in the same shape
keepassxc's own report gives it \u{2014} scoped to the machines the selected
mappings name or resolve, and never move the exit status. Nothing here
removes one; a var leaves clan's listing once clan's configuration stops
declaring it.

\u{2500}\u{2500} the keepassxc target \u{2500}\u{2500}
Both sides of each mapping are read and compared per its declared mode, and
nothing is written. Each mapping's outcome is reported as agreeing, diverged,
or unjudgeable, and the remedy for a diverged mapping is safix sync
keepassxc <mapping>. Entries under the declared group that no mapping
declares are reported alongside as information \u{2014} lingering, in the same
shape sync's own report gives it \u{2014} and never move the exit status.

\u{2500}\u{2500} the pass target \u{2500}\u{2500}
Both sides of each mapping are read and compared per its declared mode, and
nothing is written \u{2014} no entry is created, no entry is replaced, and no
recipient declaration is touched. Each mapping's outcome is reported as
agreeing, diverged, diverged in named fields, or unjudgeable; a value
divergence takes precedence over a field divergence for the same mapping, so
a cosmetic drift is never mistaken for a secret drift. The remedy for a
diverged mapping is safix sync pass <mapping>. A diverged field is named and
never printed, because a notes body and a field sourced from another entry
are themselves secrets. Entries in the store that no mapping declares are
reported alongside as information \u{2014} lingering, in the same shape sync's own
report gives it \u{2014} and never move the exit status.

\u{2500}\u{2500} the bitwarden target \u{2500}\u{2500}
Both sides of each mapping are read and compared, and nothing is written \u{2014}
no item is created, no item is edited, and no folder is touched. The client
is asked for its own state first and its local copy is refreshed once, so a
comparison is never made against a copy that may predate another device's
change: a locked or unauthenticated client, a declared server that is not
the one reached, and a failed refresh each refuse exactly as they refuse
under sync. Each mapping's outcome is reported as agreeing, diverged,
diverged in named fields, or unjudgeable; a value divergence takes
precedence over a field divergence for the same mapping. A diverged mapping
under a pushing mode is given safix sync bitwarden <mapping> as its remedy;
one declared bitwarden-to-safix is told instead that the declaration is the
author of a field. A diverged field is named and never printed. Items under
a declared folder that no mapping declares are reported alongside as
information \u{2014} lingering \u{2014} and never move the exit status.

\u{2500}\u{2500} the 1password target \u{2500}\u{2500}
Both sides of each mapping are read and compared, and nothing is written \u{2014}
no item is created, no item is edited, and no vault is touched. Each
mapping's outcome is reported as agreeing, diverged, diverged in named
fields, or unjudgeable; a value divergence takes precedence over a field
divergence for the same mapping, so a cosmetic drift is never mistaken for a
secret drift. A diverged mapping under a pushing mode is given safix sync
1password <mapping> as its remedy; one declared 1password-to-safix is told
instead that the declaration is the author, because for that mode converging
toward the declaration is what the mode already means. A diverged field is
named and never printed, because a notes body and a field sourced from
another entry are themselves secrets. Items in a declared vault that no
mapping declares are reported alongside as information \u{2014} lingering \u{2014} and
never move the exit status.

\u{2500}\u{2500} the secret-service target \u{2500}\u{2500}
Both sides of each mapping are read and compared, and nothing is written. The
run first asks whether a Secret Service answers on the session bus, and is
refused where none does within 10 seconds; a locked collection, or attributes
matching more than one item, leaves that mapping unjudged.

\u{2500}\u{2500} the secret-store targets \u{2500}\u{2500}
openbao, hashicorp-vault, aws-secrets-manager and aws-parameter-store.
Both sides of each mapping are read and compared through the store's own
client (bao, vault or aws), which must already be authenticated; safix never
logs in. Secrets under a declared prefix that no mapping declares are
reported as lingering, leaving out the companion secrets named
<name>.safix-sync-state where a two-way mapping keeps its last agreement.

\u{2500}\u{2500} the Google, Azure and Scaleway targets \u{2500}\u{2500}
google-secret-manager, azure-key-vault and scaleway-secret-manager.
Compared the same way through gcloud, az and scw, which must already be
authenticated. The companion secrets left out are named
<name>-safix-sync-state.

\u{2500}\u{2500} the doppler and infisical targets \u{2500}\u{2500}
Both sides of each mapping are read and compared as stored text, references
such as ${OTHER} unexpanded, in the project and config or environment and
folder the declaration names. infisical needs a machine identity's token in
INFISICAL_TOKEN or INFISICAL_UNIVERSAL_AUTH_ACCESS_TOKEN; safix never logs in.
Secrets under a declared prefix that no mapping declares are reported as
lingering, leaving out the companions named <NAME>_SAFIX_SYNC_STATE.

\u{2500}\u{2500} the fly, cloudflare and vercel targets \u{2500}\u{2500}
Fly.io, Cloudflare Secrets Store and Vercel never return a stored value, so
only names are read, through curl and the service's API: a declared name that
is absent is diverged, and one that exists is unjudgeable, because its value
cannot be compared. curl reads the token from FLY_API_TOKEN,
CLOUDFLARE_API_TOKEN or VERCEL_TOKEN; safix does not. Names no mapping
declares, in an app, store or project some mapping names, are reported as
lingering. On vercel a name exists where one of the declared environments has
it for the same branch.

\u{2500}\u{2500} the cloudflare-worker target \u{2500}\u{2500}
The names of the Worker's deployed versions and of its latest one are read. A
name in neither is diverged. One in the deployed version, one only in a
version nobody has deployed and one another kind of binding has are each
unjudgeable, with the reason and, for the second, the version.

\u{2500}\u{2500} the gitlab target \u{2500}\u{2500}
Each mapped variable is read by its key and environment scope through curl and
GitLab's API, and compared as stored text. A hidden variable is unjudgeable,
because GitLab never returns its value. curl reads the token from
GITLAB_TOKEN; safix does not. Variables under a declared prefix that no
mapping declares are reported as lingering, and none is where the list breaks
off.

\u{2500}\u{2500} the heroku target \u{2500}\u{2500}
Heroku gives every config var of an app at once; only the mapped ones are
compared, and no other is named. curl reads the token from HEROKU_API_KEY;
safix does not.

\u{2500}\u{2500} why this is a verb of its own and not four more rows in `check` \u{2500}\u{2500}
`check` decrypts nothing, which is what lets one machine judge files
belonging to people whose keys it does not have, and it needs no other store.
This comparison needs both: safix's side decrypted, and the store reachable
and open, with its own password, session or credentials. Carrying them here is
what keeps both of `check`'s properties unconditionally true.

A mapping this operator cannot decrypt, or an item the store's own command
refuses over, is reported rather than skipped, as one that could not
be judged. A report that dropped it would be a report about who ran it, and
a clean one would mean `what I could see agrees` while reading as `the
mappings agree`.

Nothing here writes, on any target. No value, and no digest of one,
reaches the report.

This compares bridge mappings. The record of which values safix revealed, when
and why is the access log, which `safix log` prints.
";

/// `safix sync -h`.
pub const SYNC: &str = "\
safix sync [<target>] [<mapping>...] [--direction <value>] [--json]

Converge declared relationships. With no target it converges every mapping
of every target, each in its own declared direction or mode;
naming one target narrows to its own mappings, and mapping names after it
narrow further, to as many as are named \u{2014} with none named it acts on every
mapping of the target chosen. There is no all target: the bare form is the
one spelling for everything.

--json prints what each mapping did as one sync/1 document on standard output
instead, with the same exit status. A refusal part-way through reports the
refusal alone, in both modes.

\u{2500}\u{2500} the targets \u{2500}\u{2500}
  clan             a clan var
  keepassxc        an entry of a KeePassXC database
  pass             an entry of a pass store
  bitwarden        an item of a Bitwarden vault
  1password        an item of a 1Password vault
  secret-service   an item of the desktop keyring
  lastpass         an account of a LastPass vault
  protonpass       a login item of a Proton Pass vault
  dashlane         a credential of a Dashlane vault, read and never written
  bws              a Bitwarden Secrets Manager secret, read and never written
  passbolt         a Passbolt resource, read and never written
  keeper           a Keeper record, read and never written
  sops-file        a value in a SOPS file safix does not govern
  age-dotenv       a line of a dotenv file encrypted with age
  gopass           an entry of a gopass store
  passage          an entry of a passage store
  ejson            a value in an EJSON file, read and never written
  kubernetes       a key of a Kubernetes Secret
  macos-keychain   an item of a macOS keychain
  setec            a secret on a setec server
  openbao          a key of a secret on an OpenBao server
  hashicorp-vault  a key of a secret on a HashiCorp Vault server
  aws-secrets-manager
                   a secret in AWS Secrets Manager
  aws-parameter-store
                   a parameter in AWS Systems Manager Parameter Store
  google-secret-manager
                   a secret in Google Secret Manager
  azure-key-vault  a secret in an Azure key vault
  scaleway-secret-manager
                   a secret in Scaleway Secret Manager
  doppler          a secret of a Doppler config
  infisical        a secret of an Infisical folder
  fly              a Fly.io app secret, created where absent and never read
  cloudflare       a Cloudflare Secrets Store secret, created where absent and
                   never read
  cloudflare-worker
                   a secret of one Cloudflare Worker, added to a new version
                   and left undeployed
  vercel           a sensitive Vercel environment variable, created where
                   absent and never read
  gitlab           a GitLab CI/CD variable, created where absent and read
  heroku           a config var of a Heroku app, restarted by every change

\u{2500}\u{2500} the clan target \u{2500}\u{2500}
Moves values across the boundary to or from clan, one declared mapping at a
time \u{2014} see flake.safix.bridge.mappings. Each mapping converges in its own
declared direction, clan-to-safix, safix-to-clan and two-way mixed freely in
the same run; --direction clan-to-safix, --direction safix-to-clan or
--direction two-way narrows the run to mappings declared with that value,
without overriding any mapping's own direction. import and export do not
exist here: sync clan replaces both, converging every direction a run reaches
in the one invocation that used to take two.

The value is read or written by running clan's own command, on a pipe. safix
reads, writes and parses none of clan's stored files, in either direction, so
the bridge works whatever backend clan uses.

Both sides are read and compared before either is written. A mapping whose
two sides already agree is not written and not committed, so a second run
immediately after a first writes nothing; on the safix-to-clan direction the
comparison is what keeps clan's history unchanged, because clan's write
is unconditional and a re-encrypting backend produces fresh ciphertext for
an unchanged value.

Two refusals are the safix-to-clan direction's own. A source entry that
holds no value is refused rather than exported as nothing. A mapping whose
clan-side generator clan already considers outdated is refused, because
clan's next routine generation would replace whatever was written without
saying so; there is no option that writes anyway. A two-way mapping's push
toward clan carries the identical refusal, under the identical condition,
with no option that bypasses it either.

Each clan-target mapping is reported as unchanged, updated, absent at
source, or refused. An updated mapping's line names its direction as an
arrow \u{2014} pulled \u{2190} clan or pushed \u{2192} clan. Absent at source is not a
failure: a clan var that has not been generated yet is the ordinary state
during bootstrap. A refused mapping does not stop the others, and the run
exits non-zero.

\u{2500}\u{2500} two-way, across the clan boundary \u{2500}\u{2500}
A two-way mapping remembers the last state both sides agreed on, in a
companion entry it mints beside the mapped one, inside safix's own
sops-encrypted store \u{2014} never in clan's, and never in a plaintext, committed
file. When exactly one side has moved since \u{2014} including a side that has
never held a value, which converges rather than refuses \u{2014} the other
converges to it and the agreement is recorded. When both have moved, or the
two disagree and nothing has ever been recorded, nothing is written and the
finding names the mapping and its remedy: narrow a sync clan run to it with
--direction clan-to-safix or --direction safix-to-clan and run once, then put
the mapping's declared direction back to two-way. Forcing a resolution this
way never remembers the agreement, which is deliberate \u{2014} the same reason
keepassxc-sync's own two-way mode gives.

Each converged two-way mapping is reported as unchanged or converged \u{2014}
converged names no source and no destination, because a two-way convergence
is neither. A conflict or a refusal gets its own paragraph naming the remedy.
The companion's name is the mapped entry's plus -safix-bridge-sync-state,
distinct from keepassxc-sync's dot-prefixed suffix because a companion here
is a safix entry name rather than a database path; evaluation refuses a
hand-declared entry that collides with one.

A shared-placement mapping's clan side names no machine in its declaration.
The machine that answers for it on clan's command line is discovered at run
time by asking clan which machines it has, the same way for every direction,
one-way or two-way alike.

\u{2500}\u{2500} the keepassxc target: the four modes \u{2500}\u{2500}
The mode is declared per mapping, not passed here: a remembered flag on a verb is
exactly the drifting operational knowledge a declaration exists to end.

  safix-to-keepassxc   the database converges to safix's value. A database-side
                       edit to a mapped entry is overwritten, and reported.
  keepassxc-to-safix   safix converges to the database's value, through the same
                       path `safix set` writes through: the same empty-value
                       refusal, the same recipient-drift refusal, the same staged
                       write and rename, and a commit naming the mapping.
  two-way              whichever side changed since the last agreement wins.
                       Both changed is a conflict.
  backup               safix's value is written where the database has none, and
                       a database value that differs is never overwritten \u{2014} the
                       divergence is reported instead.

\u{2500}\u{2500} nothing is ever deleted \u{2500}\u{2500}
No mode deletes an entry, on either side, under any circumstances. Remove a
mapping and its last database value stays where it is until a person removes it;
the report says the entry is there and that no mapping declares it. Filen's
mirror modes do propagate deletions and that is the one part of the model
deliberately not taken: an accidental deletion of a secret is not a state a sync
should be able to reach.

\u{2500}\u{2500} what a conflict is, and is not \u{2500}\u{2500}
A two-way mapping remembers the last state both sides agreed on. When exactly one
side has moved since, the other converges to it. When both have, nothing is
written and the finding names the two one-way modes that each resolve it \u{2014} it
is never resolved by a heuristic, because last-writer-wins over secrets rewards
whichever clock lied best.

That memory is a salted hash of the agreed value, and it lives in a companion entry
beside the mapped one, inside the encrypted database. It is never in the
repository, and that is a security decision rather than a filing one: a committed
digest of a secret is an oracle for confirming a guessed value offline. The
companion's name is the entry's plus `.safix-sync-state`, which no mapping may
declare \u{2014} evaluation refuses one that tries.

Deleting the companion is safe and converts the mapping to bootstrap semantics:
the next run writes only where one side is empty and reports everything else. The
memory is written only as part of a converging write, so a two-way mapping whose
sides already agreed before safix ever ran has none, and its first divergence is
a conflict rather than a guess.

\u{2500}\u{2500} the database, and the one prompt \u{2500}\u{2500}
flake.safix.keepassxc.database names it, as a string rather than a nix path \u{2014}
a path would be copied into the world-readable store on every evaluation. The
password is asked for once per run and travels standard input; the value of every
entry travels standard input in and a pipe out. No value reaches an argument
vector or an environment variable on any leg.

Without a terminal to ask on, this refuses before reading anything. The session's
secret service is not a second way in: the collection it publishes is KeePassXC's
own exposed group, so it cannot address the group and path a mapping declares,
and a transport that silently landed a secret somewhere else is not one this verb
has.

\u{2500}\u{2500} it manages no keyring \u{2500}\u{2500}
No database is created, no database key is changed or added, and no hardware slot
is touched, under any flag. The store is a store being written, not a keyring
being managed. Writing a challenge-response slot is what would end a database
permanently, and there is nothing here that can. A database may additionally
declare a YubiKey slot, a key file, or both; both open alongside the one
password prompt, and reading a declared slot to answer the database's own
unlock challenge is not the touching this heading forbids.

\u{2500}\u{2500} convergence, and why a kdbx depends on it \u{2500}\u{2500}
A kdbx save rewrites and re-uploads the whole file. So both sides of every
mapping are read and compared first, every database write of a run is issued
consecutively, and a run over mappings that agree writes nothing anywhere.

A value carrying a newline is refused rather than written: the store's own
command reads an entry's password as one line, so what would land is the bytes
before the first newline. Nothing here strips the byte for you \u{2014} a mirror that
silently trims a value lies about what it holds. `printf` where `echo` minted it.

Each keepassxc-target mapping is reported as unchanged, updated, pulled, conflict,
refused, or not judged, and every declared mapping appears whatever happened to
it. A mapping whose safix side did not decrypt is reported rather than skipped,
because a report that dropped those would be a report about who ran it. The run
exits non-zero when any mapping conflicts, is refused, or could not be judged.

\u{2500}\u{2500} the pass target: the four modes \u{2500}\u{2500}
The mode is declared per mapping, not passed here, for the reason the keepassxc
target's own modes are.

  safix-to-pass        the store converges to safix's value. A store-side edit to
                       a mapped entry is overwritten, and reported.
  pass-to-safix        safix converges to the store's value, through the same
                       path `safix set` writes through: the same empty-value
                       refusal, the same recipient-drift refusal, the same staged
                       write and rename, and a commit naming the mapping.
  two-way              whichever side changed since the last agreement wins.
                       Both changed is a conflict.
  backup               safix's value is written where the store holds no entry,
                       and a store value that differs is never overwritten \u{2014}
                       the divergence is reported instead, and no field is
                       written either.

No mode deletes an entry, and `pass rm` is never run.

\u{2500}\u{2500} the pass target: the record layout is safix's own \u{2500}\u{2500}
The store fixes no metadata schema \u{2014} its own convention is that the value is
the record's first line and further information follows it \u{2014} so safix defines
the layout: the value's bytes, then one blank line, then one `login:`, `url:`,
`notes:` or `tags:` line per declared field, under the spellings the store's
ecosystem already reads. A read takes the field block to be the trailing run of
such lines, consumes one blank line before it as the separator, and takes every
byte above it as the value, verbatim; a body with no such run is a value and
nothing else, so an entry safix wrote with no field is indistinguishable from
one written by hand and `pass -c` still copies the value.

One ambiguity follows and is stated rather than refused: a value whose own
trailing lines are spelled like fields reads back as fields. safix's own writes
never produce it, because they emit the blank separator.

\u{2500}\u{2500} what sync's pass target is \u{2500}\u{2500}
It converges a declared safix entry with one entry inside the declared store,
per mapping and per mode \u{2014} see flake.safix.pass.mappings. The whole record
body, the value and every field together, travels standard input; the argument
vector carries the entry path and the child's environment carries
PASSWORD_STORE_DIR, which is a location rather than a value. Nothing here reads
or decrypts the store's files itself, creates a store, writes a recipient
declaration, or removes an entry.

There is no unlock step and no passphrase prompt: the store shells to gpg, and
the unlock belongs to your own agent, which may answer from its cache, from a
pinentry on your own terminal, or not at all. A decrypt the agent declined is
its own refusal carrying gpg's own words, told apart from an absent entry \u{2014}
absence is answered from the store's own listing of names, so a backup mapping
never writes over an entry it merely could not read. Before any mapping is
read, a declared store that is not one \u{2014} absent, or carrying no recipient
declaration \u{2014} refuses the run, naming the location.

A value carrying newlines is written and read back byte-identically, a trailing
newline included. There is no value-shape refusal for this target, and that is a
property of the transport rather than an omission: keepassxc's exists because
its own command reads a password as one line.

A two-way mapping's last agreement is a companion entry beside the mapped one,
named the mapped path plus `.safix-sync-state`, written as its own second write
strictly after the value's. Evaluation refuses a declared path carrying that
suffix, and each mapping accounts for its own companion, so a mapping's memory
is never reported as an entry nothing declares.

Each pass-target mapping is reported as unchanged, updated, pulled, fields
updated, fields diverged, conflict, refused, or not judged, and every declared
mapping appears whatever happened to it. A diverged field is named and never
printed. SAFIX_PASS points safix at the command to run.

\u{2500}\u{2500} the bitwarden target: the four modes \u{2500}\u{2500}
The mode is declared per mapping, not passed here, for the reason the keepassxc
target's own modes are.

  safix-to-bitwarden   the vault converges to safix's value. A vault-side edit to
                       a mapped item is overwritten, and reported.
  bitwarden-to-safix   safix converges to the vault's value, through the same
                       path `safix set` writes through: the same empty-value
                       refusal, the same recipient-drift refusal, the same staged
                       write and rename, and a commit naming the mapping.
  two-way              whichever side changed since the last agreement wins.
                       Both changed is a conflict.
  backup               safix's value is written where the vault holds no such
                       item, and a vault value that differs is never overwritten
                       \u{2014} the divergence is reported instead.

No mode deletes an item, a folder or a field, under any circumstances.

\u{2500}\u{2500} the bitwarden target: the client is unlocked, never logged in \u{2500}\u{2500}
Before any mapping's side is read, the client is asked for its own state. A
client that is not logged in refuses, naming logging in as your own act: safix
unlocks a vault and never authenticates one. A locked client with a terminal is
unlocked by one master-password prompt, and a locked client with none refuses
rather than prompting into the void. The master password travels the client's
standard input alone \u{2014} never an argument, never the client's own
password-from-environment option, which is not used. A run that unlocked the
client locks it again when it finishes; a run that found it unlocked leaves the
session as it found it.

The session key the unlock returns travels in the environment of the children
that need it, and in no argument vector, no file safix writes and no output. That
is a deliberate narrowing of the rule every other target keeps unconditionally,
and the reason is that this client offers no third channel: an argument vector is
readable by every process on the machine, an environment by the same user alone,
so the key goes in the lesser exposure rather than in none. No mapped value and
no master password is in either, on any invocation.

flake.safix.bitwarden.server is optional: the client already holds that
configuration, so an undeclared server is a working configuration rather than a
missing declaration. A declared server that is not the one the unlocked client
reports reaching refuses before any side is read, naming both \u{2014} a write against
the wrong vault is not correctable by a later run.

\u{2500}\u{2500} the bitwarden target: one refresh, and one item write \u{2500}\u{2500}
The client's reads answer from a local copy, so exactly one refresh runs after
the unlock and before the first read. A failed refresh refuses every mapping on
this target: a stale copy would report agreement that is not there, and a backup
mapping would write into an item that already holds a value.

An item is addressed by an optional folder and its name, never by the vault's own
item identifier, and an address that matches more than one item is refused naming
the count \u{2014} nothing picks between them. An address that matches none is created
by a pushing mode and refused by bitwarden-to-safix.

The value, the declared username, url and notes, and a two-way mapping's recorded
state all cross as one base64 JSON payload on standard input; no payload is ever
a positional argument. A write onto an existing item begins from that item's own
current content, because this client replaces a whole item \u{2014} so a totp, a second
website or your own custom field survives a value repair. Tags are refused at
evaluation rather than approximated: this vault has no tag concept, only folders
and collections, and both are placements rather than labels.

A value carrying newlines is written and read back byte-identically. There is no
value-shape refusal for this target, and that is a property of the transport
rather than an omission.

A two-way mapping's last agreement is a hidden custom field of the mapped item
itself, named safix-sync-state, written in the same item write as the value. So
this target reserves no item name: the companion object keepassxc needs exists
only because its own command cannot write a custom field. An unreadable or
unrecognised recorded state is treated as absent, which takes the mapping to
bootstrap semantics rather than to a refusal.

\u{2500}\u{2500} what sync's bitwarden target is \u{2500}\u{2500}
It converges a declared safix entry with one item in the operator's vault, per
mapping and per mode \u{2014} see flake.safix.bitwarden.mappings. Each mapping is
reported as unchanged, updated, pulled, fields updated, fields diverged,
conflict, refused, or not judged, and every declared mapping appears whatever
happened to it. A diverged field is named and never printed. Items under a
declared folder that no mapping declares are reported as information and never
removed.

No check of this repository runs the real client, and that absence is written
down where this target's checks live: the client cannot authenticate without a
network and a nix build has none. SAFIX_BW points safix at the command to run.

\u{2500}\u{2500} the 1password target: the four modes \u{2500}\u{2500}
The mode is declared per mapping, not passed here, for the reason the keepassxc
target's own modes are.

  safix-to-1password   the item converges to safix's value. An item-side edit to
                       a mapped value is overwritten, and reported.
  1password-to-safix   safix converges to the item's value, through the same
                       path `safix set` writes through: the same empty-value
                       refusal, the same recipient-drift refusal, the same staged
                       write and rename, and a commit naming the mapping.
  two-way              whichever side changed since the last agreement wins.
                       Both changed is a conflict.
  backup               safix's value is written where the item does not exist or
                       holds none, and an item value that differs is never
                       overwritten \u{2014} the divergence is reported instead.

No mode deletes an item, a field or a vault, under any circumstances.

\u{2500}\u{2500} the 1password target: one channel, and all four fields \u{2500}\u{2500}
The value and all four declared fields \u{2014} the username, the url, the notes and
the tags \u{2014} travel standard input, as one JSON item payload per command. No
field=value assignment statement is ever spelled: 1Password's own documentation
states such a statement is recorded in shell history and can be visible to other
processes. So no declared field of this target is refused for want of a channel,
and a field whose source is another entry of the mapping's own person is
admissible on every one of the four. A declared url becomes the item's own
autofill website rather than a similarly named custom field, because the custom
field is not what a browser fills from.

A value carrying newlines is written and read back byte-identically. There is no
value-shape refusal for this target, and that is a property of the transport
rather than an omission: the refusal keepassxc has exists because its own
command reads a password as one line.

\u{2500}\u{2500} the 1password target: the session is yours \u{2500}\u{2500}
Before any mapping's side is read, one invocation establishes that the service
answers and the session is authenticated; a signed-out run refuses there, naming
the declared account when one is declared and carrying the command's own words,
with safix's own side of no mapping decrypted. safix signs nothing in, mints,
holds, prints and stores no session token, and never puts one in an argument
vector \u{2014} what the child process inherits is whatever your own environment
carries, a service-account token or a session your own `op signin` established.
flake.safix.onepassword.account is optional: `op` resolves its own default
account and an automation token names one implicitly, so an undeclared account is
a working configuration rather than a missing declaration.

A two-way mapping's last agreement is a concealed custom field of the mapped
item itself, named safix-sync-state. So this target reserves no item name and has
no refusal keeping one out of your reach: the companion object keepassxc needs
exists only because its command cannot write a custom field. An unreadable or
unrecognised recorded state is treated as absent, which converts the mapping to
bootstrap semantics rather than to a refusal.

A write onto an existing item begins from that item's own current content and
replaces only the value, the declared fields and the recorded state; safix never
constructs an item from a template. 1Password's documentation carries an explicit
danger that a template-assembled edit loses the passkeys on an item, and safix
cannot reach that outcome \u{2014} so no refusal about passkey-bearing items exists,
and an ordinary login item carrying one stays mappable.

A failure against the service refuses its own mapping and does not end the run:
every declared mapping still appears in the report, and the run exits non-zero.
Items in a declared vault that no mapping declares are reported as information
and never removed.

No check of this repository runs the real command, and that absence is permanent:
the package is unfree, there is no self-hostable server to point a sandboxed node
at, and every authentication path needs the network. SAFIX_OP points safix at the
command to run.

\u{2500}\u{2500} the secret-service target \u{2500}\u{2500}
A mapping names a keyring item by its attributes and declares one of
safix-to-secret-service, secret-service-to-safix, two-way or backup. The run
first asks whether a Secret Service answers on the session bus. Values cross on
the standard input and output of libsecret's `secret-tool`, never in an argument
vector; the attributes do, and any client on the bus can read them. Attributes
matching more than one item are refused, and so is a write to an item carrying
attributes the mapping does not name. safix never unlocks a keyring. A two-way
mapping keeps its last agreement, a hash and never the value, in a second item
whose one attribute is safix-sync-state. No field is carried, and nothing is
deleted. SAFIX_SECRET_TOOL points safix at the command to run.

\u{2500}\u{2500} the lastpass target \u{2500}\u{2500}
A mapping names a site account by its full name, <folder>/<name>, and declares
one of safix-to-lastpass, lastpass-to-safix, two-way or backup. Before any side
is read, `lpass sync` must find the key without asking and `lpass ls
--sync=now` must refresh the local copy; a signed-out client is refused,
naming `lpass login`, and safix never logs in. The value, the username, the url and
the notes each cross on the standard input of their own `lpass edit
--non-interactive` call, never in an argument vector or the environment, and
every call sets LPASS_ASKPASS=false so a client that lost its key fails rather
than reading the value as a master password. A name that matches several
accounts, or one account under another full name, is refused. A two-way
mapping keeps its last agreement, a hash and never the value, as the password
of the account <name>.safix-sync-state beside it. No mode deletes, moves or
renames an account. SAFIX_LPASS points safix at the command to run.

\u{2500}\u{2500} the protonpass target \u{2500}\u{2500}
A mapping names a login item by vault and title and declares one of
safix-to-protonpass, protonpass-to-safix or backup; two-way is refused, because
pass-cli changes an existing item only with the value in an argument vector.
For the same reason safix creates an absent item from a template on standard
input and refuses to change an item that exists, telling you to change it in a
Proton Pass app. `pass-cli info` must answer for a session before any side is
read; safix never signs in. A title several active items share is refused.
Nothing is changed or deleted. SAFIX_PROTON_PASS points safix at the command.

\u{2500}\u{2500} the dashlane target \u{2500}\u{2500}
Read into safix only: dcli has no command that creates or changes a
credential, so dashlane-to-safix is the one mode, and every other is refused
before anything is read. A mapping names a credential by its exact title.
`dcli status` must say Logged in: Yes and Locked: No, and `dcli sync` must
succeed, before any side is read; safix never logs in. Undeclared credentials
are not listed. SAFIX_DCLI points safix at the command to run.

\u{2500}\u{2500} the bws target \u{2500}\u{2500}
Bitwarden Secrets Manager, read into safix only: bws writes a secret only with
its value in an argument vector, so bws-to-safix is the one mode, and every
other is refused before anything is read. A mapping names a secret by project,
a UUID, and key; a key two secrets of the project share is refused.
BWS_ACCESS_TOKEN must be set and bws must accept it before any side is read;
bws inherits it, and safix neither reads nor stores it. SAFIX_BWS points safix
at the command to run.

\u{2500}\u{2500} the passbolt target \u{2500}\u{2500}
Read into safix only: go-passbolt-cli writes a password only as --password
<value>, an argument vector, so passbolt-to-safix is the one mode, and every
other is refused before anything is read. A mapping names a resource by its
UUID. The client logs in on every call from its own configuration; safix closes
its standard input, so a passphrase or a TOTP code it would ask for is refused.
Undeclared resources are not listed. SAFIX_PASSBOLT points safix at the command
to run.

\u{2500}\u{2500} the keeper target \u{2500}\u{2500}
Read into safix only, through Keeper Commander, which has no private way to
write a password, so keeper-to-safix is the one mode, and every other is
refused before anything is read. A mapping names a record by its UID. Commander
must hold a persistent login, which you set up in its shell; safix closes its
standard input and runs it from /, because it runs a file named like its command
as a script. A password the vault does not let you view is refused rather than
read as its mask. Undeclared records are not listed. SAFIX_KEEPER points safix
at the command to run.

\u{2500}\u{2500} the secret-store targets \u{2500}\u{2500}
openbao, hashicorp-vault, aws-secrets-manager and aws-parameter-store.
The value reaches the client on standard input only: bao and vault read it as
kv put or kv patch with <key>=-, and aws reads it as file:///dev/stdin. Every
bao and vault write carries -cas with the version this run read, so a secret
another writer changed in between is refused and kept. aws offers no such
condition on a change: the version is rechecked just before the write, which
narrows that race without closing it, and a value holding a carriage return
is refused because the CLI would turn it into a newline. No mode deletes a
secret or a version; the versions a write supersedes stay readable in the
store. A signed-out client or a sealed server is refused before any mapping
is read, naming what you run.

\u{2500}\u{2500} the Google, Azure and Scaleway targets \u{2500}\u{2500}
google-secret-manager, azure-key-vault and scaleway-secret-manager.
The value reaches the client on standard input only: gcloud reads it as
--data-file=-, az as --file /dev/stdin and scw as data=@/dev/stdin. None of
the three services accepts a condition on a new version, so the version this
run read is rechecked just before the write, which narrows the race with
another writer without closing it, and every write is read back. A value
holding a carriage return is refused on azure-key-vault, because az would turn
it into a newline. No mode deletes, disables, recovers or purges anything; the
versions a write supersedes stay readable in the store. A signed-out client is
refused before any mapping is read, naming what you run.

\u{2500}\u{2500} the doppler and infisical targets \u{2500}\u{2500}
The value reaches the client on standard input only: doppler secrets set reads
it, and infisical secrets set reads it through a --file that links to it. What
the client or the server would change is refused before it is sent: on doppler
a carriage return at the end of a line or a line over 65535 bytes, on
infisical leading or trailing white space beyond one final newline. Neither
client offers a condition on a write: the secret is read again just before
it, which narrows a race with another writer without closing it, and read
back after it. No mode deletes a secret; the values a write replaces stay in
the service's version history. A run without a token the service accepts is
refused before any mapping is read, naming what you run.

\u{2500}\u{2500} the fly, cloudflare and vercel targets \u{2500}\u{2500}
Fly.io, Cloudflare Secrets Store and Vercel never return a value, so backup is
the only mode: it creates a name that is absent, with a request the service
refuses where the name exists, and replaces none. A name that exists is
refused with the command that replaces it. The request goes through curl 8.3.0
or later, the value in the body curl reads on standard input, and curl reads
the token from FLY_API_TOKEN, CLOUDFLARE_API_TOKEN or VERCEL_TOKEN itself. A
create that fails for any other reason ends this run's creates there. A
created secret reaches an app, a Worker or a project with its next deploy.

\u{2500}\u{2500} the cloudflare-worker target \u{2500}\u{2500}
backup is the only mode: it adds a secret the Worker does not have to a new
version and deploys nothing. The report names the version and prints the
command that deploys it. The latest version has to be the only one deployed,
so nothing but the secret waits in the new one; a name any binding has is
refused. safix then checks that the new version directly follows the one it
read, and refuses it as a conflict, naming the version not to deploy, where
another change came in between. Cloudflare's list of versions can lag, and the
run waits for it for up to five and a half minutes. Until the version is
deployed, wrangler secret put is refused for that Worker, and its next upload
inherits the secret.

\u{2500}\u{2500} the gitlab target \u{2500}\u{2500}
backup creates a variable, by a request GitLab refuses where the key and
environment scope are taken, and gitlab-to-safix reads one. safix-to-gitlab
and two-way are refused: GitLab replaces a value without a condition and keeps
no earlier one. The new variable is raw and has the declared protected, masked
and hidden; what GitLab made is compared with that and read back, except a
hidden value, which GitLab never returns. A value GitLab would not mask is
refused before it is sent. curl reads the token from GITLAB_TOKEN itself.

\u{2500}\u{2500} the heroku target \u{2500}\u{2500}
A sync that writes restarts the app: Heroku makes a release for every change.
The mappings of one app are set in one change, and so in one restart; a two-way
mapping that takes Heroku's value restarts it once more to record that. A change
carries the ETag of a read made just before it, and a var that changed since the
run compared it is refused. The app's releases are read before and after, and a
change of another writer's that was replaced is reported with the release that
still holds it. Every var is read back, and none is removed. curl reads the
token from HEROKU_API_KEY itself.
";

/// `safix get -h`.
pub const GET: &str = "\
safix get [--no-fallback] [--reason <text>] [<user>] <name>

Decrypt that one key to stdout. The output is plaintext by design and is meant
for piping. It needs an identity that opens the file, which is the owner's or a
recovery identity theirs names.

`get` is the pipe. `safix view` is the verb that shows a value on a terminal and
can offer a choice of what to show; a script wants this one.

Under a safix.toml, <name> is the entry name (`DATABASE_URL` is `database_url`)
and is read in the profile --profile selects. `get` prints the value as stored:
a declaration's `encoding`, `extract` and `as_path`, and a certificate or key
converted to PEM or DER, take effect in `safix run`, not here.

An entry declaring `fallback` that holds no value in safix is read from the
stores it names, as run reads it; --no-fallback refuses it as missing instead.

--reason <text> says why the value is read, and is recorded beside the access
in the access log; SAFIX_REASON supplies one where the flag is absent. A coding
agent is asked for one by default, and must give it with the flag. See
`safix log`.
";

/// `safix view -h`.
pub const VIEW: &str = "\
safix view [--no-preview] [--reason <text>] [<user>] [<name>]
safix view [--no-preview] [--reason <text>] [<user>]

Decrypt one key to the terminal. `safix get` writes the value to stdout and is
what a pipeline calls; this writes it to the terminal, so a pipeline wants
`get`. With no terminal to write to, the value goes to stdout instead \u{2014} what
needs a terminal here is offering a choice, not writing a value.

With no <name>, every entry <user> holds is offered for selection, showing seven
of the nine columns `safix list` prints: the name, where it came from, whether
one value serves every carrier, whether a generator mints it, the key it is read
under, and when the value was created and last updated. Tab adds the last two,
the file serving it and the time left before its rotation deadline. Choosing is
a way of naming: the run proceeds exactly as though the chosen name had been
given.

The list is drawn from the bottom of the screen upwards, alphabetically, with
the first entry as the bottom row under the cursor: the rows nearest the query
being typed are the ones a query is narrowing towards. Typing narrows without
reordering, so an entry does not move under the cursor between two keystrokes.

A lone argument is a user when flake.safix.users declares one by that name, and
an entry's name otherwise. An entry whose name is also a person's is reachable
by naming both.

\u{2500}\u{2500} the keys \u{2500}\u{2500}
  enter          read the entry under the cursor
  escape, ^C     leave without choosing
  up, down       move the cursor; up is later in the alphabet
  left, right    move the caret in the query
  home, ^A       move the caret to the start of the query
  end, ^E        move the caret to the end of the query
  backspace      delete the character before the caret
  del            delete the character under the caret
  ^left, ^right  scroll the columns; neither leaves and neither wraps
  tab            show or hide the FILE and ROTATES columns
  ^P             show or hide the value pane
Every other key is consumed and does nothing, including every function key and
every other key a terminal spells as an escape sequence: a key this does not
bind cannot put bytes in the query and cannot leave the list.

\u{2500}\u{2500} the query \u{2500}\u{2500}
KeePassXC's syntax. Terms are separated by whitespace and all of them have to
match; \"two words\" is one term. A term may name a column and may be modified:

  token                    a substring of any column, case-insensitive
  name:token, n:token      the same, in that column alone \u{2014} name, origin,
                           shared, generator, key, created, updated, file, each
                           also by its initial
  !token                   entries this term does not match
  +Token                   the whole cell, case included
  *^api-.*$                a regular expression
  api-*, api-toke?         * is any run and ? is one character, whole-cell
  api-token|mail-password  either, whole-cell

A regular expression that does not compile matches nothing rather than refusing
the frame, because every prefix of one being typed is a query this has to answer.

\u{2500}\u{2500} the preview \u{2500}\u{2500}
The value under the cursor is decrypted and shown in the pane once the cursor has
rested, so moving through twelve entries decrypts none of the eleven passed
through. Exactly one decrypted value is held at any moment: the previous one is
dropped and overwritten before the next is read. The rendering is bounded to the
pane, control bytes are shown as placeholders, and a value that is not valid text
is described by its size. It is drawn in a region the terminal clears on exit, so
no value enters scrollback, and nothing is staged: no plaintext of a previewed
value reaches a file at any point. A value that does not decrypt is reported in
the pane and the list stays usable \u{2014} failing to show one value says nothing
about choosing another.

^P and --no-preview both suppress it, and a suppressed preview decrypts nothing
at all until a choice is made \u{2014} for a shared screen, a recording, or a session
whose scrollback you do not control.

\u{2500}\u{2500} what the colours mean \u{2500}\u{2500}
  green    the decrypted value
  red      an entry past its rotation deadline, ahead of the two below
  yellow   the entry you chose last, as this user
  cyan     the entry created most recently
  dim      a cell with nothing in it

\u{2500}\u{2500} what is remembered \u{2500}\u{2500}
Whether the pane and the extra column were showing, and what you chose last, in
${XDG_STATE_HOME:-$HOME/.local/state}/safix/picker.json, created 0600. It is
written on every toggle and on every choice, and a file that does not parse is
ignored and overwritten rather than refused.

\u{2500}\u{2500} the three refusals \u{2500}\u{2500}
  no terminal to choose on   name the entry, or `safix list` what the user holds
  the user holds nothing     a state of the declarations, not of the session
  left without choosing      one line, safix::selection_cancelled, and exit 1:
                             nothing written, nothing decrypted kept, the
                             terminal as it was found

--reason <text> is recorded in the access log as get's is. Every preview
decryption is one record, and so is the value finally shown; an entry the
cursor passed over without resting was not decrypted and has none. See
`safix log`.
";

/// `safix run -h`.
pub const RUN: &str = "\
safix run --scope <scope> [<user>] -- <command> [<argument>...]
safix run --only <name>... [<user>] -- <command> [<argument>...]
safix run --all [<user>] -- <command> [<argument>...]
  [--inherit-identity] [--allow-disk-staging] [--redact | --no-redact]
  [--set-missing | --ask-missing] [--no-fallback] [--reason <text>]

Start <command> with the selected entries in its environment and exit with its
status. Exactly one of --scope, --only or --all is given: a scope the
declaration file declares, entries by name (--only repeats), or every entry
<user> holds under the profile. Every word after -- is the command's.

Each entry is delivered under its declared variable, or under its name in upper
case with every other character an underscore. An entry declared as_path, and
an age or binary entry, is written to a file readable by its owner alone in a
memory-backed staging root, and its variable holds the file's path; the root is
removed when the command exits. --allow-disk-staging accepts a disk-backed root
where no memory-backed one exists. A certificate, a chain or a PKCS#8 key read
`from` another entry is converted in memory to the PEM or DER it declares.

Refused before anything is decrypted: a variable the loader or the shell reads
(PATH, LD_PRELOAD, BASH_ENV and the rest safix::variable_refused lists), two
entries under one variable, a required entry that holds no value, and an
unsatisfied presence group.

--set-missing asks, at a terminal, for each selected required entry that holds
no value and has no generator, as set --missing does, committing each value,
and then starts the command; an entry left empty is still refused. An entry
declared prompt = true is asked for this way without the flag.

--ask-missing asks for the same entries once each and stores nothing: the
answers go to the command alone and are forgotten when it exits. An entry
declared stored = false is asked for this way at every run that selects it, or
an entry composed from it; answered with nothing, a required one is refused and
an optional one is left out. The access log names the entries asked for and
says nothing of the answers. Both ways of asking read the terminal, not
standard input, so a pipe into the command still reaches it, and without a
terminal the run is refused before anything is decrypted.

An entry declaring `fallback` that holds no value in safix is read from the
mapped stores it names, in order. The next store is asked only when one says
the item does not exist; any other answer ends the run with that store's
refusal. Standard error names the store that answered and the access log records
it. The value is delivered and never stored: safix sync stores it. --no-fallback
reads no store, and refuses such an entry as missing. With --set-missing the
stores are asked first, and only what none of them holds is prompted for.

The command inherits the environment safix was started with, less the
variables of held entries the selection leaves out and, unless
--inherit-identity, the variables naming the identity safix decrypted with
(SOPS_AGE_KEY, SOPS_AGE_KEY_FILE and the rest). SIGTERM is forwarded to the
command; a terminal's interrupt reaches it directly. A command that is not
found exits 127, one that cannot be executed 126, and one ended by signal n
exits 128 + n.

--reason states why the values are being revealed; the access is recorded with
it, before anything is decrypted, wherever the access log is enabled. A value
read from a store is recorded once the store has answered and before anything is
delivered.

--redact replaces every delivered value, and every value one is built from, with
[REDACTED] where the command writes it to standard output or standard error;
entries declared redact = true, and every entry of a scope declared redact =
true, are masked without it, and --no-redact masks nothing. A masked run pipes
both streams, so the command no longer sees a terminal there. Exact bytes and
their base64, percent-encoded and JSON-escaped forms are masked; a value
shorter than 6 bytes is not. Masking does not stop the command from sending a
value anywhere else.

The values are in the command's environment for its lifetime, readable by the
same user through /proc/<pid>/environ and by every process it starts. safix
writes no value to its own output.
";

/// `safix env -h`.
pub const ENV: &str = "\
safix env --scope <scope> --format <format> [<user>]
safix env --only <name>... --format <format> [<user>]
safix env --all --format <format> [<user>]
  [--allow-terminal] [--no-fallback] [--reason <text>]

Print the selected entries on standard output in one format, for another
program to read: shell (export NAME='value' lines, for eval), dotenv
(NAME='value' lines), json (one object of variable to value) or gha (a mask
command per line of every value, then every variable appended to the file
GITHUB_ENV names). Selection and variables are run's.

The values are printed. A standard output that is a terminal is refused unless
--allow-terminal is given, and an entry delivered as a file is refused, because
nothing would remove the file. A value a format cannot spell is refused naming
the entry and before anything is printed: dotenv takes no quote, line break or
byte that is not UTF-8, json and gha no byte that is not UTF-8. --reason and
--no-fallback are run's.
";

/// `safix credential -h`.
pub const CREDENTIAL: &str = "\
safix credential aws|cargo --scope <scope> | --only <name>... | --all [<user>]
safix credential terraform --scope <scope> | --only <name>... | --all
  get|store|forget <host>
  [--repository <dir>] [--reason <text>]

Answer a tool's credential helper protocol from the selected entries, each
found by the environment variable the tool itself reads, so the declaration
that serves safix run -- <tool> serves the helper too. Only the entry the tool
asked for is decrypted, after the access is recorded, and nothing is stored or
removed.

aws prints the JSON credential_process reads, from AWS_ACCESS_KEY_ID,
AWS_SECRET_ACCESS_KEY and, when one is delivered, AWS_SESSION_TOKEN.

cargo serves Cargo's credential provider protocol on standard input and output:
a get answers CARGO_REGISTRY_TOKEN for crates.io and CARGO_REGISTRIES_<NAME>_TOKEN
for the registry configured as <name>, or not-found; login and logout are
answered as not supported. Cargo starts a provider as <program> --cargo-plugin
with the configured words in the request, and safix --cargo-plugin is this
command with its words taken from there.

terraform is Terraform's credentials helper, which Terraform runs as
terraform-credentials-safix: a link of that name to safix runs this command.
get <host> answers the token delivered as TF_TOKEN_<host>, each . in the host
written _ and each - written __, or {} when there is none; store and forget are
refused.

--repository finds the repository from <dir> rather than the working
directory, for a tool that starts its helper elsewhere. --reason is run's.
A standard output that is a terminal is refused.
";

/// `safix list -h`.
pub const LIST: &str = "\
safix list [--json] [<user>]

Every name <user> holds, where it came from, whether one value serves every
carrier, whether it has a generator, the key it is read under, when the value
was created and last updated, the file serving it, and when it is due for
rotation.

The GENERATOR column shows a generator's own description when it has one, `yes`
when it has a generator and no description, and `-` when the value can only be
typed or transcribed.

CREATED and UPDATED are read from the record written beside each value, in local
time. They show `-` for a value written before that record existed: no record is
no claim about when a value arrived, and a date invented for one would be worse
than none.

ROTATES is the time left before the deadline the entry's rotation policy sets:
days, hours, minutes and seconds, days alone beyond a year, `due` once the
deadline has passed, and `-` for an entry that names no policy.

--json prints the same rows as one list/1 document on standard output, with
the dates as whole seconds since the epoch, or null where the table shows `-`.
";

/// `safix check -h`.
pub const CHECK: &str = "\
safix check [--json | --explain] [<user>]

Report drift and change nothing. Each finding prints the command that resolves
it, and the run exits non-zero when at least one finding fails:

  - the committed .sops.yaml against the policy the declarations imply
  - each governed SOPS file's recipients against the audience declared for it
  - each raw age file's SSH stanzas against its declared SSH recipients, by the
    four-byte tag age writes into each; any other recipient leaves the file
    unverifiable
  - a raw age file whose audience record names an audience no longer declared
  - declared names with no value, saying which have a generator
  - values in a governed file that no declaration claims
  - encrypted files under the storage roots that no placement names, with who
    can still open them beyond the audience of what they hold
  - a storage root that is, or sits under, a symbolic link or a .git
    directory, which is not searched for such files
  - generated values minted under a generator that has changed since
  - generated values a dependency of which was written after them, by set,
    edit or sync
  - values past the deadline their rotation policy set
  - a machine declared pending, whose recipient is not declared yet, with the
    files that wait for it

Some findings are notes, which do not fail the run: a raw age file whose
stanzas are all SSH and match its declared SSH recipients, because a four-byte
tag can be collided with, so the match does not establish the keys; an optional
entry that holds no value; an entry declaring `fallback` that holds none, which
run, env and get read from the mapped stores it names and no profile installs;
under a declaration file, a sops or age program found on PATH because SAFIX_SOPS
or SAFIX_AGE does not name one; and a recovery key that no entry names, that a
file does not hold yet, or whose entry left a value in the file it moved from,
with the commands that finish the move. A report of notes alone closes with
\"no drift\" and exits zero.

`fix` handles the policy and the recipients. The rest are decisions rather than
convergences — a value is minted or typed, an unclaimed one is declared or
deleted, a file no placement names is removed after a new value if its readers
are to lose it, a value whose generator has changed is either regenerated or
the edit is reverted, and a value derived before its input changed is
regenerated by its own entry — so nothing here does them for you.

Where recovery keys are declared, the report ends with each one, its note and
every entry it can open.

The generator classes are answered from the generator-record tree — plaintext
files per value, under `flake.safix.storage.generatorRecords` or
`generator_records` in the `[storage]` table of safix.toml, which defaults to
state/safix/definitions/. `generate` writes a digest of the definition it minted
under there, and every writer dates its write beside it, in the same commit as
the value. A value with no record predates the record and is not a finding: no
record, no claim. A record whose format tag this version does not write gets the
same answer, which is what keeps a change to what the digest covers from
reporting the whole tree as drifted.

It needs no identity for any file it examines: every question above is answered
from the document's structure, from a raw age file's header, and from plaintext
records, and nothing on this path decrypts.

--json prints the report as one check/1 document on standard output: every
finding with its stable safix::check:: code, whether it fails, and the commands
that resolve it, then what each entry resolved to. --explain prints that account
after the findings instead: whether each entry's value is present or valueless,
its generator, drift, the dependency written after it, an earlier value
stranded in a file no placement names, and its deadline.
Present means the file's structure holds the key; nothing is decrypted. Neither
flag changes the exit status, and the two are refused together.
";

/// `safix generate -h`.
pub const GENERATE: &str = "\
safix generate [--regenerate] [--yes] [--allow-disk-staging] [<user>] [<name>]
safix generate --tag <tag>... [--regenerate] [--yes] [--allow-disk-staging] [<user>]

Run <user>'s generators, in the dependency order the declarations compute, for
every declared secret with no value yet. --regenerate re-runs over values that
already exist, which is the rotation affordance.

With no <name>, every generator that has something to mint runs. Naming a secret
runs the one generator that writes it; naming either half of a multi-output
generator runs the generator that mints both, and both land in one commit.

A single argument that names a declared user selects that user and runs all of
their generators; anything else is read as a secret's name.

--tag runs every generator carrying the tag, in the same order; give it more
than once for any of several. A tag none of the person's generators carries is
refused rather than read as nothing to do. A tag takes a person and no name.

\u{2500}\u{2500} --regenerate cascades \u{2500}\u{2500}
Rotating a named generator also re-runs every generator that reads what it
writes, transitively, in the same dependency order. Otherwise a rotation would
leave values derived from the value it replaced, and nothing afterwards can tell
a hash of a retired password from a hash of the current one \u{2014} the tree records
no run that a value came from.

The set is listed before anything runs and confirmed, because each re-run
commits as it goes and declining afterwards takes nothing back out of history.
--yes answers that confirmation in advance. A generator nothing reads is not a
cascade and asks nothing. With --tag, the set is every tagged generator and
everything derived from one, confirmed once.

A generator of another person that reads a replaced value, through a grant or
as <owner>/<name>, is named after the run with the command that re-derives it,
and not run: its writes are its owner's, under its owner's identity.

\u{2500}\u{2500} what a generator script sees \u{2500}\u{2500}
A staging directory, with the script's working directory at its root:

  $out/<name>              write each declared output here
  $prompts/<name>          one answered prompt per file, when any are declared
  $in/<generator>/<name>   a dependency's plaintext, keyed by its producer
  $in/<owner>/<generator>/<name>
                           another person's public output, as <owner>/<name>

This is the interface clan's own generators are written against, so a script
written for either system runs under the other. Only the dependencies a
generator declares appear under $in \u{2014} clan places every file of the dependency
generator, which would hand a script depending on a keypair's public half the
private half as well.

Every declared output must exist when the script exits. A missing one refuses
the whole run and lists what $out did contain, and nothing is written until all
of them are present. Bytes are stored exactly as written: `echo` leaves a
trailing newline and `printf` does not, and nothing here removes one.

`runtimeInputs` is prepended to PATH, and inside the envelope below it is the
whole of what a script can run: name every tool, because the paths PATH
otherwise carries are not there.

An output declared `files.<name>.secret = false` is written to the repository in
the clear under public/, is given no creation rule, and is readable at
evaluation. That is what a public key or a fingerprint is for.

\u{2500}\u{2500} where the plaintext is \u{2500}\u{2500}
The staging directory is mode 0700 on a filesystem this command asks the kernel
about rather than infers from its name, and it is overwritten and removed
however the run ends \u{2014} on return, on error, on panic, and on interrupt or
terminate. There is no fallback to /tmp: on a host whose /tmp is disk-backed a
silent fallback would put plaintext in free blocks under a code path that looks
like it succeeded. Where no memory-backed filesystem is available the run
refuses, and --allow-disk-staging accepts a disk-backed one. SAFIX_STAGING_DIR
names the mount to use instead of the conventional ones \u{2014} it replaces them
rather than being tried first, so a mount you named and this rejects is a
refusal rather than a silent fall back to somewhere else \u{2014} and it is
verified like any one of them.

What that bounds, and what it does not. Overwriting a page of a memory-backed
filesystem does not reach a copy already written to swap or to a hibernation
image. A mode-0700 directory is readable by every process running as you for the
length of the run, where the pipe this replaced was readable by neither a third
process nor a shell.

What the directory no longer has to carry alone is the script. It runs inside a
sandbox, so a copy of $in/dep/name to somewhere this command does not look fails
rather than succeeding quietly.

\u{2500}\u{2500} the envelope \u{2500}\u{2500}
A script and its validation fragments run inside a sandbox: the staging root is
the only writable path, the nix store is read-only, and there is no network. The
envelope is clan's own \u{2014} bubblewrap on linux, sandbox-exec on darwin \u{2014} so a
fragment meets the same confinement under either system's default executor. A
validation fragment gets it with no writable path at all, because the staging
root has been shredded by the time a candidate is judged; the candidate still
arrives on standard input.

`network = true` on the generator re-shares the network and nothing else, for
the script and the validation alike. The filesystem confinement stays, so what
remains yours to get right is what a granted connection carries.

There is no --no-sandbox and nothing spelled otherwise. Where no backend runs,
this refuses before the first fragment and names what it looked for.

A pkcs12_keystore or reencoded_private_key generator reads the entries its
options name and runs openssl over them in the same sandbox, started without
nix: SAFIX_OPENSSL and, on linux, SAFIX_BWRAP name the programs. A PKCS#12 file
is written and never read in.

\u{2500}\u{2500} under --entry \u{2500}\u{2500}
The sandbox above resolves its own tools through nix shell, a flake-only
operation. Run under --entry with a script, a command or an x509_identity
generator to run and neither --nixpkgs nor SAFIX_NIXPKGS declared, this refuses
before the sandbox is probed, naming both remedies: drop --entry and run against
the declaring flake, or add --nixpkgs <flake-ref>. The other typed generators
need no sandbox and mint either way, and a user with nothing to mint is
unaffected.

Standard error and standard output both reach you, so diagnostics are free and
neither is a value.
";

pub const KEYGEN: &str = "\
safix keygen [--for-someone-else] [--hybrid|--classic] [<user>]
safix keygen --show
safix keygen --kind age [--hybrid|--classic]
safix keygen --kind pgp --uid <identity> [--expires <2y>]

Mint an age identity and append it to ${XDG_CONFIG_HOME:-$HOME/.config}/sops/age/keys.txt,
then print the public half and what to do with it. The private half is never
printed.

It appends and never truncates: sops tries every identity in that file, so a
second identity beside a first is a working state, and overwriting is how
someone loses the key to everything they hold.

Run it on your own machine, as yourself. Minting another person's identity here
means you hold their private key, which is the opposite of the independent
custody this package rests on, so it takes an explicit --for-someone-else.

An existing ssh key works instead: `ssh-to-age < ~/.ssh/id_ed25519.pub` prints
the age recipient for it, and safix.identity.sshKeyPaths names the private half.

The standalone --kind forms need no repository. Native age is the default key
profile, and an age identity is a hybrid post-quantum one unless --classic is
given. The kind is asked of age-keygen by name, -pq=true or -pq=false, because
its own default differs between versions (age 1.3 mints classic), and the
recipient it mints is read back: an identity of the other kind is refused,
naming both kinds, and nothing is appended. An identity file encrypted with a
passphrase is refused, and nothing is minted. The GnuPG profile uses an expiring Ed25519 certification primary and
cv25519 encryption subkey; pinentry handles the passphrase. Its protected
keyring is SAFIX_GNUPGHOME or $XDG_DATA_HOME/safix/gnupg (defaulting to
$HOME/.local/share/safix/gnupg). Existing compatible keys are not weakened or
replaced. Use identity backup with an independent recovery identity before
relying on a new key.
SAFIX_AGE_KEY_FILE overrides the managed age file. Key files use mode 0600;
private directories use 0700. Symlinked paths, repository paths and Nix-store
paths are refused.

\u{2500}\u{2500} --show \u{2500}\u{2500}
Prints the public recipient derived from the identity already minted on this
machine, and mints nothing: no identity, no line appended to keys.txt, no
write of any kind. Refused, naming plain keygen as the remedy, when no
identity has been minted here yet.

\u{2500}\u{2500} --hybrid \u{2500}\u{2500}
The default for an age identity. Mints a hybrid X25519 + ML-KEM-768 identity
with age-keygen -pq=true and appends it to the same file. Its recipient is
age1pq1 and 1952 more characters, about 2,000 in all, and each hybrid recipient
adds about 4.8 KB of metadata to every sops file wrapped to it, against about
0.57 KB for an X25519 one. Every reader needs sops 3.12.0 or later, or age
1.3.0 or later.

\u{2500}\u{2500} --classic \u{2500}\u{2500}
Mints a classic X25519 identity with age-keygen -pq=false instead. A raw age
file cannot be encrypted to hybrid and classic recipients at once, and a
machine's recipient and a hardware key's are always classic, so a person who
shares raw age files with machines, or holds a hardware recovery key, needs a
classic identity for those files.
";

/// `safix migrate -h`.
pub const MIGRATE: &str = "\
safix migrate <plan.json>
safix migrate --abandon <plan.json>
safix migrate plan --from <agenix|agenix-rekey|sops-nix> --out <directory>
    [--rules <file>] [--hosts <file>|--flake <directory>] [--sops-config <file>]
    [--subjects <file>] [--holder <user>] [--rename <source>=<name>]...
    [--source-identity <file>]... [--target-identity <file>]...

Execute a version-1 migration plan. Paths are relative to the plan's directory.
Each entry names source and destination {path, format, key}, public recipients,
and deployment metadata. Supported formats: yaml, json, dotenv, ini, binary,
and age. An empty key selects the whole document.

The plan names sourceIdentities, targetIdentities, receipt, deploymentOutput,
and deploymentTarget (declared, safix, sops-nix or agenix). Identities are
explicit: ageKeyFile, ageSshKeyPaths and gnupgHome. Ambient keys cannot satisfy
target verification. Every candidate must decrypt byte-identically before any
output is published. Existing outputs are refused. Sources are always retained.
Unsupported target deployment semantics are refused rather than dropped.
Templates use <safix:secret-name> references. Agenix cannot retain templates or
service hooks. An early-user entry is published as an ordinary agenix entry,
because agenix installs every secret before user creation. The agenix target
is written for agenix 0.18.0 or later. Native sops-nix needs whole binary files
for binary or intentional empty values, not Safix's keyed byte envelope.

\u{2500}\u{2500} interruption and recovery \u{2500}\u{2500}
Before the first output lands, the run writes a journal at <receipt>.journal
naming the plan by a digest of its bytes and directory, and records each
output as it is published: path, file identity and a digest of its bytes. The
journal is removed once the receipt is published, so a completed migration
leaves none.

Rerunning the same plan while its journal exists resumes that run rather than
refusing its outputs: each recorded output is re-verified \u{2014} identity, bytes,
and for ciphertext a fresh decryption through the target identities \u{2014} and
kept, the rest are published, and the journal is removed last. A journal
written for a different plan is refused, naming both plans. A recorded output
whose identity or bytes changed is refused by name and is neither removed nor
overwritten.

--abandon discards an interrupted run: it removes exactly the outputs the
journal records, still matching their records, plus the staging directories
the journal names, and then the journal. It refuses when there is no journal,
when the journal names another plan, and when any recorded output no longer
matches. Sources are retained on every path, abandonment included.

An interrupting signal between steps rolls the run back the way any other
recoverable error does and exits with the signal's own status.

\u{2500}\u{2500} declared entries \u{2500}\u{2500}
With deploymentTarget declared, each entry's destination is {user}: the value
lands in the entry that user holds under that name, as the workspace declares
it, and recipients must equal the entry's declared audience. Every value is
decrypted, written, and read back through the target identities, then all of
them are committed in one commit; any failure puts every file back. No journal
is written and there is nothing to abandon. An entry already holding the same
value is reported and left; one holding a different value is refused.

The passphrase of an encrypted ageKeyFile is asked for once, on the terminal;
the unlocked identity stays in memory for the run and is written to no file.

\u{2500}\u{2500} generating a plan \u{2500}\u{2500}
migrate plan reads agenix's rules file and the hosts' age.secrets, the
hosts' age.rekey and age.secrets, or the hosts' sops.secrets and the files
they name, and writes plan.json, declarations.nix and declarations.toml into
an existing directory. It reports any omitted templates or reason for withholding
the TOML file. Every public key must be named by the subjects file or be a host's own
key; one named twice becomes one subject, one named by nothing is refused.
The rules file is evaluated with restrict-eval under its repository; a hosts
file with nix's defaults; a flake in pure flake mode. Nothing is decrypted.
";

/// `safix identity -h`.
pub const IDENTITY: &str = "\
safix identity backup <age|pgp> <destination> --recipient <public-key>... [--age-key-file <recovery-key>] [--gnupg-home <recovery-keyring>] [--reason <text>]
safix identity restore <backup> [--age-key-file <recovery-key>] [--gnupg-home <recovery-keyring>]

Back up the local managed identity to an encrypted SOPS binary package, then
verify it with explicitly selected independent recovery identities. Public
GnuPG recipients use pgp:FULL_UPPERCASE_FINGERPRINT. A self-only backup is
refused: a key cannot be its own recovery path. No private key is printed or
passed as a command argument. Destinations must not already exist.

Restore validates every private primary and subkey before importing. Existing
age files and colliding GnuPG fingerprints or private keygrips are refused,
including private files absent from the public keyring. Backup refuses shared
recovery keygrips, unaccounted-for private files, hardware stubs and incomplete
primary-key exports.
Protect the recovery identity separately; safix does not escrow it for you.

A backup reads the private identity, so it is recorded in the access log, with
--reason <text> beside it, as get is. See `safix log`.
";

/// `safix log -h`.
pub const LOG: &str = "\
safix log [--name <name>] [--verb <verb>] [-n <count>] [--json]

Print the access log: one line per value safix began to reveal through get,
view, edit, run, env, the provider endpoint or identity backup, oldest first,
with when, which verb, how it was reached (named, preview or chosen), whose
entry, the outcome, the coding agent detected and the reason given. A refused
request is a line too. No value, and no digest of one, is ever recorded.

  --name <name>   only records naming this entry
  --verb <verb>   only records of this verb (identity-backup for a backup)
  -n <count>      only the newest <count> records
  --json          the stored lines byte for byte, each an access-log-record/1

The log is ${XDG_STATE_HOME:-$HOME/.local/state}/safix/access.jsonl, mode 0600
in a 0700 directory. At 1 MiB it is renamed to access.jsonl.1, replacing an
earlier one, so the newest records are kept. Entry names, holder names,
repository paths and reasons are recorded, and can themselves be sensitive.

A record is written before the value is decrypted. Where it cannot be written
the run is refused before anything is decrypted, unless your own config says
otherwise. ${XDG_CONFIG_HOME:-$HOME/.config}/safix/config.toml is the only place
that can turn the log off, move it, cap it, make it warn instead of refuse, or
lower the reason requirement:

  [access_log]
  enabled = true          # false writes no records
  path = \"/abs/path\"      # never inside the repository
  max_size = 1048576      # bytes, at least 4096
  on_failure = \"refuse\"   # or \"warn\"
  [reason]
  require = \"agents\"      # never, agents or always

A repository can raise the reason requirement (flake.safix.requireReason, or
[project] require_reason in safix.toml) and never lower it; no environment
variable lowers either setting.

This is a record for the cooperative case, not a control. You own the file and
can edit or delete it, and anything running as you can decrypt without safix
and leave no record. Coding-agent detection reads environment variables a caller
can unset; [reason] require = \"always\" does not depend on it.
";

/// `safix adduser -h`.
pub const ADDUSER: &str = "\
safix adduser <name> <recipient> [--host <hostname>]... [--yes]

Declare a person who holds nothing yet: write [users.<name>] in safix.toml
or safix/users/<name>.nix, regenerate .sops.yaml, commit the two and pass the
name and recipient to onboarding_hook or flake.safix.onboardingHook if set.

  --host H    passed through to the hook, repeatable. Refused when no hook is
              configured, because attaching an account on a host is a property
              of a consumer's module tree and safix has none.
  --yes       skip the confirmation.

<recipient> is theirs: a native age recipient (X25519 or hybrid post-quantum),
an SSH public key, or pgp:FULL_UPPERCASE_FINGERPRINT. Only its shape is
checked here; whether anyone holds the private half is not knowable from this
machine. An SSH key with a comment must be passed as one quoted argument.
A recipient that needs physical interaction is refused for this field:
activation decrypts non-interactively and a card needs a touch, so it belongs in
that person's recoveryRecipients instead, where it is additive.

\u{2500}\u{2500} what this does not do \u{2500}\u{2500}
Mint anything. Key creation is `keygen`, run by them on their own machine.
This command creates no password material and no secret value.

Give them anything to hold. The scaffold declares no secret, so no audience is
computed for them and the regenerated .sops.yaml carries their key as an anchor
with no creation rule yet. Their first secret is a name under `private` or
`carries`, then `safix fix` to write the rule, then `safix set`.

Anything about hosts, accounts, identifiers or groups. Those are one consumer's
module tree, reached through the hook and nowhere else. A hook receives:

    $1  the new person's name
    $2  their recipient
    $3\u{2026} every --host given, in order

and runs after the scaffold and the policy are committed, so whatever it writes
is its own to stage. Its absence is a supported configuration: onboarding
without a hook succeeds, having done less.
";

/// `safix enroll -h`.
pub const ENROLL: &str = "\
safix enroll [<user>] [--serial <n>] [--slot <n>] [--no-store-pin]
             [--mirror-to-store] [--store-database <path>]
             [--pin-policy <p>] [--touch-policy <p>] [--allow-disk-staging]
             [--trust-declared-recipients]
safix enroll [<user>] --plugin <name> [--identity <file>]
             [--recipient <age1...>] [--anchor <name>] [--allow-disk-staging]
             [--trust-declared-recipients]

Take one hardware key from a blank card to a proven recovery identity for
<user>, in one verb. A touch is the only thing you do.

Before selecting a card, inspect every governed file and refuse undeclared
recipients. Raw-age files require --trust-declared-recipients: their encrypted
roster is opaque, so this explicitly authorizes the declared roster instead.

What it does, in order:
  1. select the card. One connected is taken; two are refused naming both
     serials and --serial.
  2. check everything that can be checked without changing the card: the
     policies and slot, flake.safix.enrollHook, <user>'s declaration, that
     the card is not already enrolled for <user>, that age-plugin-yubikey is
     a 0.5 release, the card's own report and slot, the staging root, and
     custody's record for the serial. A refusal here changed nothing.
  3. provision PIV access only when the card itself reports its factory PIN
     and PUK: a generated PIN and a distinct PUK are committed to <user>'s
     own safix secret, named for the serial, as a pending record first; then
     a random management key is generated on the card under the PIN, the PUK
     and the PIN are changed, and the record is marked current. A run that
     stops in between is finished by the next run from that record. Any other
     card is not re-provisioned: its PIN comes from custody, or is asked for
     once, unechoed.
  4. generate an age identity in the first empty retired slot, named for the
     person and the serial, under a pseudo-terminal that supplies the PIN.
     THIS is where you touch the card.
  5. append the identity block to the same identity file `safix keygen`
     appends to. It holds no private key: the key is on the card.
  6. add the card's recipient to <user>'s recoveryRecipients, regenerate
     .sops.yaml, re-wrap every governed file, and commit.
  7. register the recipient with clan, through clan's own command, when
     flake.safix.bridge.clanFlake is set; then run flake.safix.enrollHook.
  8. prove it: open one governed file in <user>'s audience with the card's
     stub as the only identity reachable. An enrollment without this has no
     evidence beyond a public string having been copied correctly.

\u{2500}\u{2500} the flags \u{2500}\u{2500}
  --serial <n>          which card, required when two are connected
  --slot <n>            a retired slot, 1 to 20, instead of the first empty
                        one; on a card already enrolled, an additional identity
  --no-store-pin        refuse a card that would need new access rather than
                        hold its PIN and PUK in safix
  --mirror-to-store     also write them to the password store: the session's
                        secret service when it answers, with no prompt at all
  --store-database <p>  the kdbx to add the entry to when the service does not
                        answer, through keepassxc-cli with one password prompt
  --pin-policy <p>      never, once or always; default once
  --touch-policy <p>    always or cached; default cached; never is refused
  --allow-disk-staging  accept a disk-backed filesystem for the proof's
                        identity source, where no memory-backed one is found
  --trust-declared-recipients
                        authorize declared audiences for raw-age files; this
                        does not verify their previous recipient rosters

\u{2500}\u{2500} another plugin's key: --plugin \u{2500}\u{2500}
--plugin <name> enrolls the key of an age plugin the declarations name in
flake.safix.agePlugins (or [age_plugins] in safix.toml) instead of a card:
fido2-hmac, tpm, se, or any other. The plugin's own tool makes the identity,
so nothing is provisioned; steps 5 to 8 above run as they do for a card. The
identity comes from one of three places:
  --identity <file>     an identity file the plugin wrote; its one
                        AGE-PLUGIN-<NAME>-1 line is appended, and its recipient
                        is read from the comment that names it
  --recipient <age1...> a recipient whose plugin decrypts with its default
                        identity, the one age -j <name> uses; that identity is
                        appended
  neither               the plugin's declared generate arguments are run, with
                        your terminal on its input and its error; its output is
                        read here and printed nowhere
  --anchor <name>       the recovery anchor; default <plugin>-<8 characters of
                        the recipient>
The flake.safix.enrollHook gets the anchor where a card's run gives its serial.

\u{2500}\u{2500} everything here is additive \u{2500}\u{2500}
A recipient is appended, an identity block is appended, a name is declared.
Nothing is removed and nothing is replaced, on any path. A backup key is this
same verb run again: each card gets its own identity and its own recipient,
and neither run knows about the other. A card already enrolled for <user> is
refused, naming the commands that repeat only the proof. A re-wrap that
dropped a recipient a file had before the run is refused rather than
committed.

\u{2500}\u{2500} what is refused, and why \u{2500}\u{2500}
No OTP slot is written, under any flag. A programmed challenge-response slot
is what opens a password database, and the database has no record of the
secret it was built with, so writing that slot ends it permanently. Asking is
refused with that named.

touch-policy never is refused. The touch is the property a card is for.

A run with no terminal is refused before the card is touched: somebody has to
touch it and somebody has to be told when.

A PIN the card refuses ends the run after one attempt, which spends one of the
card's three retries.

The primary `recipient` stays software-only. Activation decrypts with nobody
present, so a card belongs in recoveryRecipients and `safix adduser` refuses
one for the other field.

\u{2500}\u{2500} where the PIN ends up, and what that is worth \u{2500}\u{2500}
In <user>'s own custody, encrypted to the recipients they already hold, before
the card takes it. The honest caveat: a PIN readable by the software identity
adds protection only once that identity is retired or absent. Custody is not
optional for a card safix provisions, because a card must never hold a PIN
nobody holds; --no-store-pin refuses such a card instead.

The password store is the optional second home and the reason it exists is
that a credential living only inside the thing it unlocks has a cycle in it.
The database opens by challenge-response with no PIV PIN involved, so the
card's PIN is reachable with the card in hand and no self-reference.
";

/// `safix group -h`.
///
/// The last paragraph is [`safix_core::delegation::BOUNDARY`] word for word, and a
/// test holds it to that string: it is the one sentence every delegation surface
/// carries, and a second wording of it here would be a second answer to what the
/// refusals are for.
pub const GROUP: &str = "\
safix group add|remove <group> <subject>

Edit one group's declared membership: one name inserted into or removed from the
`members` list in [groups.<group>] in TOML or in safix/groups/<group>.nix,
with .sops.yaml regenerated from the declarations that edit implies and the two
committed together.

It writes no value, encrypts nothing and re-wraps nothing. A membership change is
a reason to run `safix fix`, which is what re-wraps every file the group's
audience names, and the report says so.

\u{2500}\u{2500} what remove does not do \u{2500}\u{2500}
Take anything back. A subject that has been in a group has held the data key of
every file that group's audience names, so they have read every value in them,
and no re-wrap unreads it. Only minting a new value revokes.

`safix check` reports the shrink as the revocation it is, with rotation named as
the remedy. `safix fix` aligns the ciphertext with the policy now declared, which
is worth doing and is explicitly not that remedy.

\u{2500}\u{2500} what is refused \u{2500}\u{2500}
A group or a subject the declarations do not name, before anything is read: a
membership naming either is refused at the next evaluation, so writing one would
commit a tree that no longer resolves. An organization is refused as a member for
the same reason — a principal is not a member, and an audience wanting its
custody names the organization.

A `members` value this cannot read is refused rather than compounded. What it
reads is a list of names, written as one line or as one name per line; a value
computed elsewhere is a declaration to edit by hand.

A membership that would form a cycle among groups is refused at evaluation, with
every participant named. This verb parses what it writes and does not evaluate
the fleet, so that refusal arrives at the next build rather than here.

\u{2500}\u{2500} the delegation \u{2500}\u{2500}
Where a group is covered by an organization's silo declarations, only that
organization's managers may edit it, judged against the identity the resulting
commit will carry. A group no silo set names is covered by nobody and is editable
by whoever can commit, exactly as before.

These refusals bind the cooperative path and are not authorization. The tree is
the authorization: anyone who can commit can edit these declarations by hand,
evaluation refuses structure rather than people, and no delegation record places
a key in any audience. What they buy is that a scaffold and the identity it is
attributed to cannot disagree.
";

/// What a bare invocation says, and what `safix -h` prints.
///
/// The shell runtime's own general usage, word for word: this binary implements
/// every subcommand it lists.
pub const EDIT: &str = "\
safix edit [--allow-disk-staging] [--no-preview] [--reason <text>] [<user>] [<name>]

Open $VISUAL, or $EDITOR when that is unset, on <name>'s value. Neither set is a
refusal naming both: this command opens no editor of its own choosing, because
dropping you into one you did not pick with a secret in the buffer produces
either an accidental write or an accidental abandonment, and nothing here can
tell those apart.

The command is split on whitespace and run directly rather than through a shell,
so EDITOR=\"code --wait\" works. The staged file's path is an argument; the value
is not.

An entry that holds no value yet opens on an empty buffer, so this is an
authoring verb as well as an amending one.

\u{2500}\u{2500} what each outcome writes \u{2500}\u{2500}
  editor exits non-zero   nothing written, nothing committed
  buffer unchanged        nothing written, nothing committed
  buffer emptied          refused \u{2014} an empty value is what a truncated write
                          leaves behind
  buffer changed          written through the same path `safix set` writes
                          through, and committed

\u{2500}\u{2500} where the buffer is \u{2500}\u{2500}
Inside the same private staging directory `safix generate` uses: mode 0700 on a
filesystem verified to be memory-backed, removed however the run ends.
--allow-disk-staging accepts a disk-backed one where none is available.

What the editor leaves beside the buffer \u{2014} swap files, backups, undo history
\u{2014} goes with it, because what is removed is the directory and not the one file
this command made. vim and nvim, named bare or by a path ending in vim or nvim,
are opened with -n, so no swap file is created, and a --cmd autocommand that
switches off backups, swap and undo files and the history file for the staged
buffer, inserted before its path. Two cases remain: any other editor configured
to write undo history or backups to a directory of its own, and vim or nvim
configuration or plugins that write or send the buffer elsewhere, including an
autocommand that switches an option back on. Either has put plaintext where this
command does not look. That is the limit of the containment, and it is stated
here rather than left to be discovered.

A public output is refused: it is plaintext in the repository, and only the
generator declaring it writes it.

\u{2500}\u{2500} with no <name> \u{2500}\u{2500}
Every entry <user> holds is offered for selection, the way `safix view` offers
them and through the same code, less every public output \u{2014} a public value is
not editable, so it is not among the choices either. The editor is settled
before the list opens: a refusal after you have browsed and had values
decrypted for a preview is a refusal that wasted your time. The keys, the query
syntax, the colours and the remembered state are `safix view`'s, and
--no-preview suppresses the preview here too.

The three refusals are `safix view`'s: no terminal to choose on, naming both
remedies; the user holds nothing editable; and leaving without choosing, which
writes one line, safix::selection_cancelled, and leaves the terminal as it was
found.

--reason <text> is recorded in the access log as get's is, one record for the
value staged and one for each preview decryption. See `safix log`.
";

/// `safix bundle -h`.
pub const BUNDLE: &str = "\
safix bundle <name> --output DIR [--user [--machine NAME]]

Resolve safix.toml or a flake here and write a new directory containing the
manifest and encrypted documents for one machine or, with --user, one person.
Use --machine with --user for per-host and per-tag overrides.
Signed projects ask for approval at a terminal if the installation plan changes.
";

/// `safix deploy -h`.
pub const DEPLOY: &str = "\
safix deploy (<name>... | --all | --tag TAG) [--to ADDRESS]
             [--jobs N] [--keep-going] [--dry-run] [--json]
safix deploy <person> --user [--machine NAME] [--to ADDRESS] [--dry-run] [--json]

Use deploy_to (Nix: deployTo), or --to for one name. Automatic selection skips
pending machines, system configurations and machines without an address.
Preview offline with --dry-run. Review all changed plans before connecting.
The first reachable machine must succeed before the rest run (default: 4 at once).
--keep-going tries another first machine on connection failure and continues
after later failures. Interrupt to stop starting transfers and wait for running ones.
SSH can prompt for one target. For several, load keys into an SSH agent or
open shared connections first. Check safix host status if a reply is lost.
Unless using --user or root@host, the remote account needs sudo -n.
For signed projects, establish host trust on the receiving machine first.
";

/// `safix host -h`.
pub const HOST: &str = "\
safix host setup <name> [--from DIR [--trusted-roster DIGEST]]
                 [--user [--machine NAME]] [--generate-key] [--yes]
                 [--initrd-identity PATH --accept-unencrypted-identity]
                 [--rotate DIR [--allow-disk-staging]] [--allow-disk-store]
safix host setup|remove --user-store NAME [--yes]
safix host trust --from DIR [--trusted-roster DIGEST] [--user]
safix host trust --forget [--user]
safix host update [name] --from DIR [--user [--machine NAME]]
safix host rollback|status [--user]
safix host remove [--user] [--yes]

Register installation before services start, or at login with --user.
Setup checks the identity against a local bundle or clone with --from.
For signed projects compare signer fingerprints locally or pin the digest
from safix trust --show with --trusted-roster or SAFIX_TRUSTED_ROSTER.
Trust offers to install the bundle. Forgetting allows unsigned updates.
Update from a bundle or a built-in safix.toml checkout. Bundle flakes first.
Rollback exchanges the active and previous bundles.
Remove leaves a generated identity and does not stop consumers.
Use --rotate for a daily user rotation from a clone.
Only --allow-disk-staging permits rotation to stage plaintext on disk.
On macOS an administrator sets up the user's tmpfs with --user-store NAME.
On macOS --allow-disk-store explicitly selects disk for a user store.
An initrd identity is embedded in the boot images, not encrypted.
";

/// `safix upload -h`.
pub const UPLOAD: &str = "\
safix upload <machine> --directory DIR --identity PATH
safix upload <machine> --to ADDRESS [--identity PATH] [--force] [--allow-disk-staging]

Seed a machine's own ed25519 host key before its first activation, so the
audience already wrapped to its declared recipient can be decrypted from the
moment it boots. safix mints no machine identity: --identity PATH names a
private key the operator already holds, and the command refuses before
writing anything when its derived recipient does not match the machine's
declared one.

A host that mints its own identity at its first activation needs no upload:
declare it with flake.safix.machines.<machine>.pending instead, and declare the
recipient its refused installation prints.

\u{2500}\u{2500} --directory: a pre-seed tree, touching no network \u{2500}\u{2500}
Writes DIR/etc/ssh/ssh_host_ed25519_key at mode 0600 and
DIR/etc/ssh/ssh_host_ed25519_key.pub at mode 0644 \u{2014} the paths and modes a
fresh NixOS install's own sshd-keygen would produce \u{2014} for nixos-anywhere
--extra-files or for hand-copying onto installer media. Creates no other path
under DIR and makes no ssh connection.

\u{2500}\u{2500} --to: probe first, then no-op, write, or refuse \u{2500}\u{2500}
Reads the ed25519 host key ADDRESS currently presents, unauthenticated,
before writing anything:

  already the declared key     reports it and writes nothing, even with
                               --force and --identity both given
  no key presented             writes, given --identity; refused naming the
                               flag otherwise
  a different key presented    refused by default, naming both recipients;
                               --force together with --identity proceeds

A write streams a tarball built inside the same private staging root
generation and editing use \u{2014} files at mode 0400, directories at 0700, as
root \u{2014} and wipes the fixed destination before extracting into it. No value
is decrypted, encrypted or read on this path: what travels is the identity
material the operator supplied, once. Where no memory-backed filesystem is
available the write refuses before staging anything, and --allow-disk-staging
accepts a disk-backed root, where an unlink leaves the key's bytes in free
blocks. --directory stages nothing and refuses the flag.

\u{2500}\u{2500} what this does not cover \u{2500}\u{2500}
Provisioning a person's own first identity. A machine name is all this verb
parses, and a person's name is refused the way an undeclared machine is.

A systemd-credentials delivery path for the same material. It does not exist
yet; --directory's output is a plain filesystem tree.

Any deploy, switch or rebuild. Nothing here triggers one: the machine's own
next rebuild is what activates what was written here.
";

/// `safix completions -h`.
pub const COMPLETIONS: &str = "\
safix completions bash|zsh|fish|nushell
safix completions --candidates -- <word>...

Print the completion script for one shell, to load once or install where the
shell looks for completions:

  bash      source <(safix completions bash)
  zsh       safix completions zsh > \"${fpath[1]}/_safix\"
  fish      safix completions fish > ~/.config/fish/completions/safix.fish
  nushell   safix completions nushell | save -f ($nu.user-autoload-dirs | first | path join safix.nu)

A package built with nix installs all four, and there is nothing to set up.

The script is small and asks this command for every candidate:
--candidates takes the words of the line up to the cursor and prints what the
last one may be, one per line, as value or value<TAB>description; a line
:files asks the shell to add its own file completion. Verbs, flags, flag
values and targets come from the grammar the command parses with. User, entry,
mapping, machine, group and policy names come from the declarations, read the
way the verb would read them: a Tab evaluates only what Enter on the same line
would, with no terminal and no standard error.

Names a flake evaluation produced are kept under
$XDG_CACHE_HOME/safix/completion (or ~/.cache/safix/completion), in a
directory of mode 0700 and files of mode 0600 owned by you, until a tracked
file of the repository changes; names read through --entry are also dropped
after ten minutes. A cache another user owns or could write is ignored, and
one inside the repository or the vault is never written.
SAFIX_COMPLETION_CACHE=off evaluates on every Tab instead.

Ctrl-C during a Tab ends the evaluation it waits on in bash, zsh and fish.
nushell reads the keyboard itself while a completer runs, so its script sets
SAFIX_COMPLETION_DEADLINE, ten seconds unless you set it: an evaluation still
running then is killed and the Tab offers no names.

Only names, never values. A name is offered only when it matches
[A-Za-z0-9_][A-Za-z0-9_.@+-]*, so nothing offered can read as shell syntax or
as an option; any other name is typed by hand. The nushell script is checked
by calling its completer, not by inserting into a live line.

Candidate mode prints nothing on standard error and always exits 0, so a
broken declaration completes nothing rather than drawing over the line.
";

/// `safix provider -h`.
pub const PROVIDER: &str = "\
safix provider
safix provider register
safix provider allow|revoke <directory>

Bare, this is the endpoint secretspec starts for a manifest naming safix://
or safix://<holder>: it speaks secretspec.provider version 1 on standard input
and output, serves reads of the holder's entries in the repository holding the
manifest, and refuses every write. A person does not type it; with a terminal
on standard input it refuses.

  register          write the claim secretspec discovers the endpoint through:
                    safix.secretspec.json in your secretspec providers.d
                    directory, naming this executable and the variables the
                    endpoint reads. An identical claim is left as it is.
  allow <directory> add a repository root to your provider-roots list, the
                    only repositories the endpoint serves
  revoke <directory>
                    remove one

The list is $XDG_CONFIG_HOME/safix/provider-roots, or
~/.config/safix/provider-roots, and is refused unless it is a regular file you
own that nobody else can write. Every value served is recorded in your access
log, with the reason secretspec passes.
";

/// `safix install -h`.
pub const INSTALL: &str = "\
safix install <manifest> [--check-mode=off|manifest|document|signed]
                         [--ignore-passwd] [--dry-run] [--managed]
safix install --retire [--user]

Install a manifest using raw age or SOPS YAML, JSON, dotenv, INI or binary.
Decrypt with configured age, SSH or GnuPG identities, render templates in a
private generation, publish it, then run changed-value service hooks.
With --managed, record the files placed by the module for removal on disable.
With --retire, remove only recorded files that have not been replaced.

This is the verb an activation runs, not one an operator types. A NixOS
activation script and a home-manager activation entry each invoke it against a
manifest safix's own nix half built; nothing about a person's own workflow
reaches it, and the manifest is the whole input \u{2014} including whether this is a
user-scope install, which is a field of the manifest rather than a flag here.

\u{2500}\u{2500} --check-mode: how much of the manifest is verified \u{2500}\u{2500}
  off        the default: install, checking each step as far as it needs
  manifest   validate the schema, the version, every mode's octal parse and
             every owner and group, then stop. Opens no document at all
  document   everything manifest does, and additionally open each distinct
             document and verify that every declared key is in it
  signed     check the signatures against the build's verification plan
             on stdin and perform the document checks. Use - instead of a
             manifest to check public outputs alone

No check mode decrypts anything or needs a private key. The document
mode inspects public ciphertext structure. SOPS keeps mapping keys in the
clear; raw age supports only a whole document, whose header is inspected.
This build-time validation needs no identity. It does not prove that runtime
identities can decrypt the document.

\u{2500}\u{2500} --ignore-passwd \u{2500}\u{2500}
Skip every user, group and keys-group lookup and set ownership to 0. What a
check inside a nix build needs, where none of those users exist, and what a
dry activation gets too.

\u{2500}\u{2500} --dry-run \u{2500}\u{2500}
Validate, decrypt and render into private staging without publishing live or
external links, pruning generations or invoking service hooks. The candidate
is removed afterwards. NIXOS_ACTION=dry-activate implies this mode.
";

/// `safix schema -h`.
pub const SCHEMA: &str = "\
safix schema [<name>]

Print the JSON Schema a --json report, a migration file or safix.toml is
validated against, byte for byte as it is committed under schema/. With no
name, list every schema name, one per line. It reads nothing outside the
binary, so it needs no repository, no nix and no identity.
";

pub const SCAFFOLD: &str = "\
safix \u{2014} secrets by declaration name, with explicit migration and key custody.

  safix init     [--from <dotenv>] [...]            declare a project in safix.toml
  safix set      [<user>] <name>                    write a value you type
  safix set      --missing [<user>]                 every required entry without a value
  safix import   [--only <key>]... [<user>] <file>|-
                                                    bring a dotenv or JSON file into custody
  safix edit     [<user>] [<name>]                  author a value in your editor
  safix get      [<user>] <name>                    decrypt one key to stdout
  safix view     [<user>] [<name>]                  browse and read, with a preview
  safix run      --scope <s>|--only <n>...|--all [<user>] -- <command>
                                                    start a command with entries in its environment
  safix env      --scope <s>|--only <n>...|--all --format <f> [<user>]
                                                    print entries for another program to read
  safix credential aws|cargo|terraform --scope <s>|--only <n>...|--all
                                                    answer a tool's credential helper protocol
  safix list     [<user>]                           every name a user holds
  safix log      [--name <n>] [--verb <v>] [-n <c>] what was revealed, when and why
  safix generate [--regenerate] [--yes] [<user>] [<name>]
                                                    mint values from generators
  safix check    [<user>]                           report drift, change nothing
  safix sign     <file> | --adopt | --roster | --declarations | --new-roster  review and sign files, declarations or the roster
                 --machine NAME | --user PERSON [--machine NAME]  review an installation plan
  safix trust    [--show | --forget]                compare and remember signer fingerprints
  safix fix      [--yes]                            converge policy and ciphertext
  safix merge    [--ours <entry>...] [--theirs <entry>...] [--accept-recipients]  resolve encrypted Git conflicts
  safix merge    --ours-all [--accept-recipients] | --theirs-all [--accept-recipients] | --setup
  safix prune    [--yes]                            remove generated files no declaration names
  safix audit    [<target>] [<mapping>...]          report bridge or mirror drift
  safix sync     [<target>] [<mapping>...]          converge declared relationships
                 <target> is clan, keepassxc, pass, bitwarden, 1password or
                 another store; safix sync -h lists them
  safix keygen   [--kind age [--classic]|pgp] [...] create a protected local identity
  safix migrate [--abandon] <plan.json>            convert and verify before publishing
  safix migrate plan --from <tool> --out <dir> [...]
                                                    write a plan from another tool
  safix identity backup|restore [...]              verified independent recovery
  safix adduser  <name> <recipient> [...]           declare a person who holds none
  safix enroll   [<user>] [--serial <n>] [...]      a hardware key, proven
  safix group    add|remove <group> <subject>       edit a group's membership
  safix rotate   [--due] [--yes] [<user>] [<name>]  mint a new value for an aged one
  safix rotation set|unset <user> <name> [<policy>]
                                                    declare how long a value lives
  safix upload   <machine> --directory DIR | --to ADDRESS
                                                    seed a machine's host identity
  safix bundle   <name> --output DIR                write a ciphertext-only installation bundle
  safix deploy   <name>... | --all | --tag TAG     install bundles over SSH
  safix host     setup|trust|update|rollback|status|remove manage local installation at boot or login
  safix completions bash|zsh|fish|nushell
                                                    print a shell's completion script
  safix schema   [<name>]                           print a published JSON Schema
  safix provider [register | allow|revoke <directory>]
                                                    serve secretspec's safix:// provider
  safix install  <manifest> [--check-mode=...] [--dry-run]
                                                    what an activation runs

\u{2500}\u{2500} global options \u{2500}\u{2500}
  --entry <file>          evaluate <file> instead of the repository's flake
  --nixpkgs <flake-ref>   generate's sandbox resolves its tools against this
                          flake reference instead of the declaring one
  --profile <name>        read the names of a declaration file's <name>
                          profile rather than its default one
  --allow-older           accept and report older signed files for this run
  --accept-recipients     approve only a list of new recipients you just read

SAFIX_ENTRY, SAFIX_NIXPKGS and SAFIX_PROFILE set the same three, and the flag
wins when both a flag and its variable are given. An --entry ending in .toml
is a declaration file, resolved without nix; without --entry, a safix.toml at
the repository root is one. adduser, enroll, group and rotation edit TOML
or nix declarations. upload reads a machine from either form.
Every subcommand but generate
behaves identically under --entry as against a flake; generate is
the exception and, for a generator that runs in the sandbox, refuses under
--entry with neither --nixpkgs nor SAFIX_NIXPKGS set, naming both remedies.
Neither option changes where a run
stages or commits: that root is still the one git reports for the current
directory, or the one SAFIX_REPO_ROOT names instead.

SAFIX_VAULT_ROOT names a second, mutable working tree for a declared
flake.safix.vault: unset and unread when no vault is declared, and
required whenever one is \u{2014} every ciphertext write, public output and
generator definition record lands there instead of the declaration root.

<user> defaults to $USER when flake.safix.users declares them, and otherwise to
the sole declared holder when there is exactly one.

The file, the key inside it and the recipients all come from
flake.safix.lib.placements. A name no declaration covers is refused rather than
given a destination.

`safix <subcommand> -h` explains one of them.

\u{2500}\u{2500} narrowing an audience is not revocation \u{2500}\u{2500}
Removing someone from an audience stops future encryptions reaching them. It
takes nothing back: they have already read every value in every file they could
open, and only minting a new value revokes it. `safix fix` re-wraps each
governed file's data key to the audience now declared, which aligns ciphertext
with policy and is explicitly not revocation; a file it takes someone out of
also gets a new data key, so a value written into it afterwards is out of
their reach.

\u{2500}\u{2500} who may scaffold for whom \u{2500}\u{2500}
`flake.safix.organizations.<o>.managers` names the people who scaffold for an
organization, and a person's own `flake.safix.users.<u>.managedBy` consents to
that. Where both are declared, `safix enroll`, `safix group` and `safix rotation`
accept those managers and refuse anybody else, judged against the identity the
resulting commit will carry — there is no flag naming somebody else, because a
scaffold and its attribution must not be able to disagree.

Those refusals bind the cooperative path and are not authorization. The tree is
the authorization: anyone who can commit can edit these declarations by hand,
evaluation refuses structure rather than people, and no delegation record places a
key in any audience. A person no organization manages is scaffolded by whoever can
commit, exactly as before.

\u{2500}\u{2500} what sync's clan target is, and is not \u{2500}\u{2500}
`sync clan` moves values across the clan boundary, one declared mapping at a
time, each in its own declared direction. It is not a plaintext dump and
restore: clan's own `vars export` writes every machine's vars, secret ones
included, to plaintext on disk, and that tree outlives the migration that
justified it, on a disk \u{2014} the shape this command exists to avoid. There
is nothing here that writes one.

`safix audit` is the report over the same declarations: it compares both
sides of every mapping, on every target, and writes nothing. It is separate
from `check` because it needs what `check` refuses \u{2014} a decryption of the
safix side, and the other store's own password, session or credentials.

\u{2500}\u{2500} what sync's keepassxc target is, and how it differs from the clan target \u{2500}\u{2500}
`sync keepassxc` converges declared safix entries with entries in your
password database, which is where a credential a person types goes. Each
mapping declares its own mode \u{2014} one-way in either direction, two-way, or
backup \u{2014} so one run can push some entries and pull others. No mode deletes
anything on either side.

It is not a second bridge with a different far end. The clan target moves
values between two tools that both hold them for programs; this target ends
the drift between a value a program reads and the same value a person reads.
Its report is the same `audit`/`sync` verbs' own, over the second target,
rather than more rows in `check`.

\u{2500}\u{2500} what sync's bitwarden target is \u{2500}\u{2500}
`sync bitwarden` converges declared safix entries with items in the vault your
people read on a phone. Each mapping declares its own folder, item name, mode
and fields, so one run can push some items and pull others; no mode deletes an
item, a folder or a field.

The client is unlocked and never logged in: a client that is not logged in
refuses, naming logging in as your own act. The master password travels standard
input alone, and the session key the unlock returns travels the environment of
the children that need it and nothing else \u{2014} a deliberate narrowing, because
this client offers no third channel and an argument vector is the worse of the
two exposures. Exactly one refresh precedes the first read, and a failed one
refuses every mapping rather than comparing against a copy that may predate
another device's change.

An item is addressed by folder and name, never by the vault's own identifier, and
an address matching two items is refused rather than resolved. The two-way memory
is a hidden custom field of the mapped item itself, written in the same item
write as the value, so nothing is reserved and any item name is yours to declare.
Tags are refused at evaluation: this vault has no tag concept.

No check of this repository drives a real `bw`. The client cannot authenticate
without a network and a nix build has none, and that absence is recorded where
this target's checks live rather than left silent.

\u{2500}\u{2500} what sync's 1password target is \u{2500}\u{2500}
`sync 1password` converges declared safix entries with items in your 1Password
vaults \u{2014} the other place a person-read credential lives. Each mapping declares
its own vault, item, mode and fields, so one run can push some items and pull
others; no mode deletes an item, a field or a vault.

The value and all four fields travel standard input as one item payload, never
an argument vector. The two-way memory is a concealed field of the mapped item
itself, so nothing is reserved and any item name is yours to declare. The
session is the operator's: safix signs nothing in. A failure against the service
refuses its own mapping and does not end the run.

No check of this repository drives a real `op`. The package is unfree, there is
no self-hostable server, and every authentication path needs the network; each
of the three alone is sufficient, and none of them expires.

\u{2500}\u{2500} verbs retired, reserved, or narrower here than in clan \u{2500}\u{2500}
  export   retired permanently. clan's own vars export writes every machine's
           vars to plaintext on disk, which is the bulk dump safix's
           design refuses to build on either side of the boundary; sync clan
           moves one declared mapping at a time, encrypted, and always did.
           env prints a chosen selection to standard output for one program
           to read, and run hands one to a child process; neither writes a
           file a run leaves behind.
  import   built, and narrower than a bulk restore: it reads a dotenv or JSON
           source into memory and writes each key under the entry that
           delivers it, one commit per entry, never replacing a held value.
           Its inverse is run or env, not a file; export stays retired.
  upload   moves only a machine's own host identity, once, before that
           machine's first activation \u{2014} not clan's ongoing vars-delivery verb
           of the same name. No verb here delivers a secret's value to a
           machine on an ongoing basis: activation already does, through `safix install`
           reading the manifest safix's own nix half built, once a machine
           holds the identity this verb seeds.
";

/// `safix rotate -h`.
pub const ROTATE: &str = "\
safix rotate [--yes] [--allow-disk-staging] [<user>] <name>
safix rotate --due [--yes] [--allow-disk-staging] [<user>]
safix rotate --due --dry-run [--json] [<user>]

Mint a new value because the one there is too old. The named form rotates one
entry now; --due rotates everything past the deadline its rotation policy set.

The value travels exactly the path `safix generate` writes one on: the same
sandbox, the same pipe, the same per-generator commit, the same definition and
stamp records. What this verb adds is which generators run and why \u{2014} the
deadline, rather than the declaration.

\u{2500}\u{2500} the cascade \u{2500}\u{2500}
Every generator reading the rotated value re-runs, in the plan's own order, and
--due merges the cascades of everything due into one ordered set announced
before the first commit. Declining afterwards takes nothing back out of
history, which is why the question comes first; --yes answers it in advance and
is what the workstation timer passes.

\u{2500}\u{2500} what it will not mint \u{2500}\u{2500}
A value no generator declares. The named form refuses and names `safix set`,
because a verb that sometimes stops to ask a person for a value is a verb no
timer can run. --due lists every due typed entry with the `safix set` each one
needs and exits zero, because refusing over one would leave the values it could
mint unminted.

Nothing due is a quiet success: it says so and exits zero.

\u{2500}\u{2500} --dry-run \u{2500}\u{2500}
--due --dry-run lists what --due would do and does none of it: the entries past
their deadline, the generators that would run for each person in the order they
would run, and the typed entries with the `safix set` each needs. It mints,
stages and commits nothing, needs no identity, and exits zero. --json prints the
listing as one rotate-due/1 document. A named entry, --yes and
--allow-disk-staging are refused with it, and --json is refused without it.
";

/// `safix rotation -h`.
pub const ROTATION: &str = "\
safix rotation set <user> <name> <policy>
safix rotation unset <user> <name>

Set, replace or remove `rotation` on the profile entry in TOML or in
safix/users/<user>.nix, parsed before anything is staged and committed.

It writes no value, encrypts nothing and re-wraps nothing. A deadline places no
key in any audience, so the recipient policy the edit implies is the one already
committed.

\u{2500}\u{2500} what a policy is \u{2500}\u{2500}
`flake.safix.rotation.<policy>.every` declares an interval once \u{2014} a positive
whole number of hours, days or weeks, as <n>h, <n>d or <n>w \u{2014} and every entry
naming that policy is due an interval after its last recorded write. Shortening
the interval moves all of them at the next evaluation, with no entry edited.

An entry with a policy and no recorded write is due at once. That is the only
reading that cannot silently extend a value's life: a deadline that had not
started yet would let a policy applied to an old value wait out a whole interval
it never spent.

\u{2500}\u{2500} what is refused \u{2500}\u{2500}
An entry or a policy the declarations do not name, before anything is read: an
entry naming an undeclared policy is refused at the next evaluation, so writing
one would commit a tree that no longer resolves.

A declaration this cannot read is refused rather than compounded. What it edits
is the entry's own block, or a dotted declaration of one of its fields; a
declaration living elsewhere or computed rather than written is supported and is
edited by hand.

\u{2500}\u{2500} the delegation \u{2500}\u{2500}
Where an organization manages the person, only that organization's managers may
edit their entries, judged against the identity the resulting commit will carry.
A person no organization manages is scaffolded by whoever can commit.
";
