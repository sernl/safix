//! The refusal type.
//!
//! Every refusal is a variant carrying the values its message interpolates,
//! rather than a variant carrying a finished sentence. That is what lets a
//! program embedding this crate branch on a refusal instead of matching on its
//! prose, and it is why rendering lives in the command rather than here.
//!
//! The wording is not ours to choose freely. Each message below is the message
//! the retired shell runtime printed for the same refusal: its prose was the
//! oracle while both existed, and it is now the tested contract in its own
//! right. A [`Display`](std::fmt::Display) rendering here is everything that
//! runtime printed after `safix: `, including the blank lines and the indented
//! continuations, and it carries no trailing newline — the command's reporter
//! adds that.

mod code;
mod prose;

use std::io;

pub use code::Code;

use crate::declared::Declared;

use prose::unknown_tag;
use prose::{
    HOST_WITHOUT_HOOK, NO_TERMINAL, OTP_REFUSED, PCSCD_UNAVAILABLE, actor_undeclared,
    already_declared, bad_recipient, bad_user_name, bulleted, bulleted_remedy, card_pin_rejected,
    cards_ambiguous, drifted, generator_cycle, hardware_recipient, keygen_for_someone_else,
    no_declaration_file, no_entry_declaration, no_file_to_prove_with, no_generator,
    no_group_declaration, recipients_lost, scaffold_out_of_scope, unknown_subject,
    vault_commit_half_landed, vault_relocation_conflict, vault_relocation_unclaimed,
};

/// A refusal from the safix runtime.
///
/// The variant list grows as the runtime is ported; it is marked non-exhaustive
/// so that adding one is not a breaking change for a matching embedder. Every
/// variant carries a [`Code`], and the table assigning them has no wildcard
/// arm, so a variant added here without one does not compile.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Error {
    /// Removal or acceptance would lose track of an obligation.
    #[error("access change refused: {reason}")]
    RemovalRefused {
        /// What needs review before continuing.
        reason: String,
    },
    /// A statement, roster or trust anchor failed verification.
    #[error("signing refused: {reason}")]
    SigningRefused {
        /// The public failure and its remedy.
        reason: String,
    },

    /// A ciphertext format or cryptographic subprocess operation failed.
    #[error("{operation} failed for {path}: {cause}")]
    DocumentOperation {
        /// The operation, never secret content.
        operation: &'static str,
        /// The affected ciphertext path.
        path: String,
        /// A diagnostic that contains no plaintext.
        cause: String,
    },

    /// A migration cannot preserve its source or destination guarantees.
    #[error("migration refused: {reason}")]
    MigrationRefused {
        /// The violated migration precondition.
        reason: String,
    },

    /// A key operation cannot preserve private-key custody.
    #[error("key operation refused: {reason}")]
    KeyManagement {
        /// The violated custody precondition.
        reason: String,
    },

    /// A value could not be read from the stream it was being read from.
    ///
    /// Whatever had been read when the failure happened was zeroed before this
    /// was returned; no partial value survives the error.
    #[error("could not read the value")]
    SecretRead {
        /// The underlying failure from the stream.
        #[source]
        cause: io::Error,
    },

    /// Nothing here is a repository, so no path can be resolved against one.
    #[error("not inside a git repository")]
    NotInsideRepository,

    /// A Git repository with no declarations at its root.
    #[error(
        "no safix.toml or flake.nix in {root}. Start a project here with safix init, or change to your project's directory"
    )]
    ProjectMissing {
        /// The repository root that was searched.
        root: String,
    },

    /// The nix half could not be evaluated.
    #[error("could not evaluate {attribute} in {root}")]
    NixEvalFailed {
        /// The attribute as a consumer declares it.
        attribute: &'static str,
        /// The repository the evaluation was rooted at.
        root: String,
        /// The failure to run nix at all, when that is what happened. A nix
        /// that ran and refused has already said why on its own stderr.
        #[source]
        cause: Option<io::Error>,
    },

    /// The nix half evaluated to a shape this runtime does not read.
    ///
    /// Every schema this crate reads denies unknown fields, so a field added on
    /// the nix side reaches here rather than being dropped. It has no
    /// counterpart in the shell runtime, which reads the same JSON through `jq`
    /// expressions that select the fields they know and ignore the rest.
    #[error("{}", prose::nix_schema_mismatch(attribute, cause))]
    NixSchemaMismatch {
        /// The attribute as a consumer declares it.
        attribute: &'static str,
        /// What the deserializer objected to.
        cause: String,
    },

    /// The declarations name no such user.
    #[error(
        "'{user}' is not a declared user of {}.\n\nDeclared users:{}",
        .declarations.users(),
        bulleted(.declared)
    )]
    UnknownUser {
        /// The name that was asked for.
        user: String,
        /// Every user the declarations do name, in name order.
        declared: Vec<String>,
        /// Where the declarations are written.
        declarations: Declared,
    },

    /// This user holds no secret by that name.
    #[error("{}", prose::unknown_name(.declarations, user, name, held))]
    UnknownName {
        /// The user whose custody was asked about.
        user: String,
        /// The name that was asked for.
        name: String,
        /// Every name that user does hold, in name order.
        held: Vec<String>,
        /// Where the declarations are written.
        declarations: Declared,
    },

    /// The placement record carries no file, so there is nowhere to read or
    /// write.
    #[error("the declarations resolved no file for '{name}'")]
    NoFileForName {
        /// The name whose placement is incomplete.
        name: String,
    },

    /// The placement is outside the suffix every creation rule ends in.
    ///
    /// Every generated `path_regex` ends in a literal `\.yaml$`, so that a
    /// recipient sweep can never reach encrypted material safix did not place —
    /// whose original identities are gone and whose recipients are therefore
    /// unrecoverable once rewritten.
    #[error(
        "the declarations place '{name}' at {file}, which is not a *.yaml path; \
        every .sops.yaml creation rule ends in \\.yaml$, so no rule covers it"
    )]
    NotAYamlPath {
        /// The name whose placement is outside the suffix.
        name: String,
        /// Where the declarations placed it.
        file: String,
    },

    /// No user can be assumed, so one has to be named.
    #[error(
        "no default user: '{login}' is not declared in {}, and the declarations name {holders} \
        holders. Name one: safix <subcommand> <user> <name>",
        .declarations.users()
    )]
    NoDefaultUser {
        /// The login name this process is running under.
        login: String,
        /// How many declared users hold at least one secret.
        holders: usize,
        /// Where the declarations are written.
        declarations: Declared,
    },

    /// The file the name resolves to does not exist, so the name has no value.
    #[error(
        "{file} does not exist yet, so '{name}' has no value. Set one with: safix {verb} {user} {name}"
    )]
    NoValueYet {
        /// The file the declarations place the name in.
        file: String,
        /// The name that was asked for.
        name: String,
        /// The user whose custody it is in.
        user: String,
        /// The command that writes one: `set`, or `generate` for a public
        /// output, which only its generator writes.
        verb: &'static str,
    },

    /// A governed file's recipients could not be read.
    #[error("could not read the recipients of {file}")]
    RecipientsUnreadable {
        /// The file that was being inspected.
        file: String,
        /// What the reader objected to.
        #[source]
        cause: Box<Error>,
    },

    /// The bytes are not an age v1 header, binary or ASCII-armored.
    ///
    /// Raised by [`crate::age_header::stanzas`] and carried as the cause of
    /// [`Error::RecipientsUnreadable`], which names the file.
    #[error("the age header is not readable: {reason}")]
    AgeHeaderUnreadable {
        /// What the reader objected to.
        reason: &'static str,
    },

    /// The bytes are not a YAML document.
    #[error("the document is not readable as YAML: {cause}")]
    SopsDocumentUnreadable {
        /// What the parser objected to.
        cause: String,
    },

    /// A `sops.age` entry is not a mapping carrying a string `recipient`.
    #[error("a sops age stanza names no recipient")]
    SopsStanzaUnreadable,

    /// The sops binary could not be run.
    #[error("could not run {program}")]
    SopsUnavailable {
        /// The program that was reached for.
        program: String,
        /// The underlying failure.
        #[source]
        cause: io::Error,
    },

    /// sops was started with a pipe on its standard output and the pipe was
    /// not there to read.
    #[error("sops produced no readable output")]
    SopsPipeMissing,

    /// A key name could not be rendered as the JSON index sops extracts by.
    #[error("could not build the extraction index for '{key}': {cause}")]
    SopsKeyIndex {
        /// The key that was being indexed.
        key: String,
        /// What the serializer objected to.
        cause: String,
    },

    /// The clan binary could not be run.
    ///
    /// Raised before any mapping is transferred rather than at the mapping that
    /// needed it, because a partial run reports "unchanged" for every mapping
    /// it never reached.
    #[error("{}", prose::clan_unavailable(program))]
    ClanUnavailable {
        /// The program that was reached for.
        program: String,
        /// The underlying failure.
        #[source]
        cause: io::Error,
    },

    /// clan was started with a pipe that was not there to use.
    #[error("clan produced no usable pipe")]
    ClanPipeMissing,

    /// clan has no such var.
    ///
    /// The one thing evaluation could not check: the clan half of a mapping
    /// lives in another flake, so a typo in it is a sentence here rather than a
    /// refusal at build time.
    #[error("{}", prose::clan_var_unknown(mapping, machine, generator, file))]
    ClanVarUnknown {
        /// The mapping whose clan side does not resolve.
        mapping: String,
        /// The machine the mapping names.
        machine: String,
        /// The generator the mapping names.
        generator: String,
        /// The file the mapping names.
        file: String,
    },

    /// clan ran and refused, and this is what it said.
    ///
    /// clan's own message is carried verbatim rather than reworded: it is the
    /// authority on its own store, and a guess at what it meant would be a
    /// second, worse account of a failure it has already described.
    #[error("{}", prose::clan_command_failed(mapping, machine, var_id, output))]
    ClanCommandFailed {
        /// The mapping being transferred.
        mapping: String,
        /// The machine the mapping names.
        machine: String,
        /// The var id as clan's command line spells it.
        var_id: String,
        /// clan's own standard error, verbatim.
        output: String,
    },

    /// A verb was given a mapping name the declarations do not carry.
    #[error("{}", prose::unknown_mapping(mapping, &declared.join(", ")))]
    UnknownMapping {
        /// The name that was asked for.
        mapping: String,
        /// Every mapping that is declared.
        declared: Vec<String>,
    },

    /// A named mapping is declared with a direction the `--direction` filter
    /// given to `sync clan` or `audit clan` does not accept.
    ///
    /// Separate from [`Error::UnknownMapping`] because the mapping is declared
    /// and the operator has named it correctly: what does not match is the
    /// `--direction` filter, and the message can say so and name the mapping's
    /// actual direction.
    #[error("{}", prose::mapping_wrong_direction(mapping, actual, filter))]
    MappingWrongDirection {
        /// The mapping that was named.
        mapping: String,
        /// The direction it is actually declared with.
        actual: &'static str,
        /// The `--direction` value the run was filtered to.
        filter: &'static str,
    },

    /// A word `sync` or `audit` reads as a target keyword was given where a
    /// mapping name belongs.
    ///
    /// Evaluation refuses a declared mapping id spelled one of these six
    /// words, so a name reaching this far that still matches one cannot be a
    /// declared mapping under any target — it is the target-keyword role
    /// showing up a second time, after a target has already been named.
    #[error("{}", prose::reserved_mapping_word(word))]
    ReservedMappingWord {
        /// The word that was given.
        word: String,
    },

    /// A mapping name was given to `sync` or `audit` before any target was
    /// named.
    ///
    /// Refused rather than guessed: a mapping id may be declared under both
    /// `clan`'s and `keepassxc`'s namespaces without conflict, so guessing
    /// which one a bare name belongs to would be ambiguous exactly when it
    /// matters.
    #[error("{}", prose::mapping_name_needs_target(verb, name))]
    MappingNameNeedsTarget {
        /// Which verb was asked, `sync` or `audit`.
        verb: &'static str,
        /// The word that was read as an attempted mapping name.
        name: String,
    },

    /// `--direction` was given to a target other than `clan`.
    ///
    /// A keepassxc mapping declares a mode rather than a direction, and a mode
    /// narrows a run by being named rather than by a run-time flag — the same
    /// reason `bridge-surface` already gives for refusing `pull`/`push` as a
    /// mapping's declared direction applies a second time to the flag that
    /// mirrors it.
    #[error("{}", prose::direction_on_wrong_target(target))]
    DirectionOnWrongTarget {
        /// What `--direction` was given alongside, named the way the refusal
        /// reads.
        target: &'static str,
    },

    /// An export's source entry holds no value.
    ///
    /// The runtime sibling of a refusal evaluation cannot make. An entry
    /// declares where a value lives rather than that one is there, and the two
    /// are indistinguishable until something reads the file.
    #[error("{}", prose::source_has_no_value(mapping, user, name, file, minted_by.as_deref()))]
    SourceHasNoValue {
        /// The mapping being exported.
        mapping: String,
        /// The user whose entry it is.
        user: String,
        /// The entry's name.
        name: String,
        /// The file that would have held the value.
        file: String,
        /// The person whose generator mints the entry, when one does: `user`, or
        /// the owner who granted it to them.
        minted_by: Option<Box<str>>,
    },

    /// An export's source could not be decrypted by whoever is running.
    ///
    /// sops has already said why on its own standard error. What this adds is
    /// that the mapping was refused rather than transferred, and why that is
    /// the right answer: a value that cannot be read cannot be verified, and
    /// pushing an unverifiable value into another store is worse than not
    /// pushing it.
    #[error("{}", prose::source_unreadable(mapping, user, name, file))]
    SourceUnreadable {
        /// The mapping being exported.
        mapping: String,
        /// The user whose entry it is.
        user: String,
        /// The entry's name.
        name: String,
        /// The file holding it.
        file: String,
    },

    /// clan already considers the mapping's generator stale.
    ///
    /// Refused before the write rather than reported after it: clan's next
    /// routine generation replaces the value of a generator whose recorded
    /// validation no longer matches its definition, so exporting into one is
    /// writing a value that is already scheduled to be discarded.
    #[error("{}", prose::generator_definition_drifted(mapping, machine, generator))]
    GeneratorDefinitionDrifted {
        /// The mapping being exported.
        mapping: String,
        /// The machine the mapping names.
        machine: String,
        /// The generator whose recorded validation is stale.
        generator: String,
    },

    /// A transfer was asked for and no clan is declared to transfer with.
    #[error("{}", prose::no_clan_flake())]
    NoClanFlake,

    /// A file could not be read.
    #[error("could not read {path}")]
    FileUnreadable {
        /// The path that was being read.
        path: String,
        /// The underlying failure.
        #[source]
        cause: io::Error,
    },

    /// A persisted record cannot be interpreted by this release.
    #[error("unsupported {kind} record; upgrade safix to read a newer format")]
    RecordUnsupported {
        /// A fixed description, never a field from the record.
        kind: &'static str,
    },

    /// A host received a bundle with a different wire version.
    #[error("bundle version {found} is unsupported (expected {supported}); upgrade safix")]
    BundleVersionUnknown {
        /// The version on the wire.
        found: u32,
        /// The version accepted by this machine.
        supported: u32,
    },

    /// A stamp record exists and is not the line [`crate::stamps`] writes.
    ///
    /// A refusal rather than an absent answer: a record that will not parse
    /// still says a value was written before, so treating it as no record
    /// would mint a fresh `created` over a value that plainly has one.
    #[error("{}", prose::stamp_record_unparsable(path))]
    StampRecordUnparsable {
        /// The repository-relative path of the record.
        path: String,
    },

    /// The git binary could not be run.
    #[error("could not run {program}")]
    GitUnavailable {
        /// The program that was reached for.
        program: String,
        /// The underlying failure.
        #[source]
        cause: io::Error,
    },

    /// git ran and refused.
    #[error("git {arguments} failed")]
    GitCommandFailed {
        /// The arguments git was given.
        arguments: String,
    },

    /// git printed something that is not text.
    #[error("git printed output that is not text: {cause}")]
    GitOutputNotText {
        /// What the decoder objected to.
        cause: String,
    },

    /// The repository is part-way through an operation a commit would disturb.
    #[error(
        "the repository is mid-{state} ({marker}). Finish or abort it before setting a secret."
    )]
    MidOperation {
        /// The operation's name.
        state: &'static str,
        /// The path whose existence is the evidence.
        marker: String,
    },

    /// The target file has unmerged conflict entries.
    #[error("{file} has unmerged conflict entries. Run safix merge before reading or writing it.")]
    ConflictEntries {
        /// The repository-relative path.
        file: String,
    },

    /// Encrypted conflicts could not be resolved safely.
    #[error("{reason}")]
    Merge {
        /// Public paths, entry names and recovery instructions only.
        reason: String,
    },

    /// The target file has changes a commit here would sweep up.
    #[error(
        "{file} already has uncommitted changes; review and commit or discard them before retrying.\n{status}"
    )]
    UncommittedChanges {
        /// The repository-relative path.
        file: String,
        /// git's porcelain status for that path, as git printed it.
        status: String,
    },

    /// The stream carrying the value ended before the value did.
    #[error("no value read")]
    NoValueRead,

    /// The stream carrying the confirmation ended before it did.
    #[error("no confirmation read")]
    NoConfirmationRead,

    /// The operator entered nothing, or the stream carried nothing.
    ///
    /// Refused rather than stored, because a key holding the empty string is
    /// indistinguishable from the placeholder `set` creates a file with, and
    /// `check` reads that placeholder as "declared, no value yet". The refusal
    /// covers both sources deliberately: an empty pipe is the state a failed
    /// upstream command leaves behind, which is the mistake a script makes where
    /// an empty entry is the one a person makes.
    #[error("the value is empty; refusing to store it")]
    EmptyValue,

    /// The two entries do not match.
    #[error("the two entries differ; nothing was written")]
    EntriesDiffer,

    /// A file could not be written.
    #[error("could not write {path}")]
    FileUnwritable {
        /// The path that was being written.
        path: String,
        /// The underlying failure.
        #[source]
        cause: io::Error,
    },

    /// The declarations place a secret in a file they compute no audience for.
    ///
    /// Nothing to hold the candidate document's recipients to, so the drift gate
    /// cannot run — and a write that skipped the gate would be a write with no
    /// gate on it.
    #[error(
        "flake.safix.lib.audiences declares no audience for {file}, \
        so there is nothing to hold its recipients to"
    )]
    NoAudienceForFile {
        /// The repository-relative path.
        file: String,
    },

    /// The candidate document's recipients could not be read.
    #[error("could not read the recipients of the document prepared for {file}")]
    CandidateRecipientsUnreadable {
        /// The repository-relative path the document was prepared for.
        file: String,
        /// What the reader objected to.
        #[source]
        cause: Box<Error>,
    },

    /// The document about to be written names recipients the declarations do
    /// not.
    ///
    /// The reason this refusal exists at write time rather than being left to
    /// `check` and `fix` is in the message: `sops set` on an existing file takes
    /// the file's recipients from the file's own metadata, so a drifted file
    /// would wrap a value minted now for an audience that has since changed —
    /// and `set` commits what it writes.
    #[error("{}", drifted(.file, .extra, .missing))]
    RecipientDrift {
        /// The repository-relative path.
        file: String,
        /// Can open it and is not in its audience.
        extra: Vec<String>,
        /// Is in its audience and cannot open it.
        missing: Vec<String>,
    },

    /// No creation rule covers the path a new file would occupy.
    #[error(
        ".sops.yaml has no creation rule for {file}; run safix fix, review and commit the policy, then retry."
    )]
    NoCreationRule {
        /// The repository-relative path the file would occupy.
        file: String,
    },

    /// A bounded re-wrap could not be scheduled or could not be joined.
    ///
    /// About the executor rather than about sops: no re-wrap the operator asked
    /// for was refused, and a run that reaches this has converged over some
    /// prefix of the governed set and not over the rest.
    #[error("a governed file's re-wrap could not be run: {cause}")]
    RewrapUnschedulable {
        /// What the executor objected to.
        cause: String,
    },

    /// sops refused to create the file, for a reason of its own.
    ///
    /// The reason is sops's own text, carried rather than summarized: this is
    /// the one sops failure the runtime intercepts instead of letting through,
    /// and intercepting it must not cost the operator what sops said.
    #[error(
        "sops could not create {file}; check the recipients and run safix fix before retrying:\n{output}"
    )]
    SopsCreateFailed {
        /// The repository-relative path.
        file: String,
        /// What sops wrote to its standard error, less one trailing newline.
        output: String,
    },

    /// The run order handed to this runtime carries a cycle of generators.
    ///
    /// Raised before the first generator runs rather than at the one whose input
    /// is missing, because a run commits as it walks. It has no counterpart in
    /// the retired shell runtime and no fixture can produce it from
    /// `flake.safix.lib.generatorPlan`, which refuses a cycle at evaluation and
    /// leaves the generators inside one out of the order: the callers this
    /// reaches are a stand-in for nix and a program embedding this crate, for
    /// which the plan is a value rather than that refusal's postcondition.
    #[error("{}", generator_cycle(.user, .cycle))]
    GeneratorCycle {
        /// The user whose run order carries it.
        user: String,
        /// The generators participating, in the order they were walked, with the
        /// one the walk re-entered repeated at the end.
        cycle: Vec<String>,
    },

    /// The initrd credential cannot safely be sealed or opened.
    #[error("Boot identity refused. {reason}")]
    BootIdentity {
        /// How to restore the requested protection.
        reason: &'static str,
    },

    /// The service and its committed credentials could not safely advance.
    #[error("Service rotation stopped. {reason}")]
    ServiceRotation {
        /// What the operator needs to resolve before trying again.
        reason: String,
    },

    /// The name resolves to an entry nothing mints.
    #[error("{}", no_generator(.user, .name, .minted_by.as_deref()))]
    NoGenerator {
        /// The user whose custody it is in.
        user: String,
        /// The name that was asked for.
        name: String,
        /// The person whose generator mints it, where they granted it to
        /// `user` and `user` has none for it.
        minted_by: Option<String>,
    },

    /// `generate --tag` named a tag none of the person's generators carries.
    #[error("{}", unknown_tag(.user, .unknown, .carried))]
    UnknownTag {
        /// The person whose generators were searched.
        user: String,
        /// The tags named that none carries.
        unknown: Vec<String>,
        /// Every tag the person's generators do carry.
        carried: Vec<String>,
    },

    /// A delivery named an intermediary, which is never delivered.
    #[error(
        "'{name}' of {user}'s is intermediary, so it is never delivered: a generator or a \
        composed value reads it, and nothing else does.\n\nNothing was started. Read it once \
        with `safix get {user} {name}`, or drop `intermediary` from its declaration if a \
        process is meant to receive it."
    )]
    IntermediaryNotDelivered {
        /// The person who holds it.
        user: String,
        /// The entry that was named.
        name: String,
    },

    /// A generator reads a secret whose file does not exist.
    #[error(
        "the dependency '{name}' has no value yet, so $in/{producer}/{name} cannot be \
        written: {file} does not exist"
    )]
    DependencyHasNoValue {
        /// The declared name of the dependency.
        name: String,
        /// The generator whose output it is, which names its input directory.
        producer: String,
        /// The file the declarations place the dependency in.
        file: String,
    },

    /// The generator sandbox's tools resolve through a flake, and this run
    /// named neither one.
    ///
    /// Raised in [`crate::generate::run`], immediately after the empty-order
    /// return and before [`crate::sandbox::Envelope::probe`], because the
    /// sandbox's tools resolve through `nix shell`, a flake-only operation; a
    /// user with nothing to mint is unaffected by `--entry` exactly as before
    /// this refusal existed.
    #[error(
        "generate needs a flake or a declared nixpkgs reference.\n\
        \n\
        A generator's sandbox resolves its own tools through nix shell, which\n\
        is a flake-only operation. This run named --entry, which points at a\n\
        plain file rather than a flake, and named no --nixpkgs or\n\
        SAFIX_NIXPKGS for the sandbox to resolve its tools against instead.\n\
        \n\
        Drop --entry and run against the declaring flake, or add --nixpkgs\n\
        <flake-ref> (or SAFIX_NIXPKGS)."
    )]
    GenerateNeedsNixpkgs,

    /// A declaration-file fragment needs a command outside the sandbox's search path.
    #[error(
        "generator '{generator}' cannot use '{command}': {reason}.\n\
        Put the command in a system program directory on PATH before generating.\n\
        No generator ran."
    )]
    GeneratorCommandUnavailable {
        /// Which generator requested the command.
        generator: String,
        /// The command name, never its arguments.
        command: String,
        /// Why the command is unavailable.
        reason: &'static str,
    },

    /// The platform's sandbox backend is the one it should have and does not run.
    ///
    /// Raised by the probe, before the first fragment. There is deliberately no
    /// flag that converts this into an unsandboxed run: a generator holding
    /// plaintext with the caller's filesystem and network is the state the
    /// envelope exists to remove, and a switch that restores it is that state
    /// with a record of somebody having asked for it.
    #[error(
        "{backend} is not available, so no generator ran.\n\
        \n\
        A generator's script and its validation fragments run inside a sandbox:\n\
        only staging is writable on the host, and generators have no network\n\
        unless granted in the declaration.\n\
        \n\
        {supplied_by}\n\
        \n\
        There is no flag that runs a generator outside the envelope."
    )]
    SandboxUnavailable {
        /// The backend that was looked for, as the machine names it.
        backend: &'static str,
        /// Where that backend comes from, which is what makes the remedy
        /// different on the two platforms — see
        /// [`Backend::supplied_by`](crate::sandbox::Backend::supplied_by).
        supplied_by: &'static str,
    },

    /// The platform has no sandbox backend to look for at all.
    #[error(
        "{platform} has no sandbox backend, so no generator ran.\n\
        \n\
        The envelope a generator's fragments run inside is bubblewrap on linux\n\
        and /usr/bin/sandbox-exec on darwin, which is the pair clan's own\n\
        executor uses and the pair a fragment written for either system meets.\n\
        This platform has neither, and there is no flag that runs a generator\n\
        outside the envelope."
    )]
    SandboxUnsupported {
        /// The platform that has none, as the compiler names it.
        platform: &'static str,
    },

    /// No memory-backed filesystem could be found to stage plaintext on.
    ///
    /// Raised before anything is produced. There is deliberately no fallback to
    /// a conventional temporary directory: this fleet's is disk-backed, so a
    /// silent fallback would be the exact failure the rule prevents, occurring
    /// under a code path that looks like it succeeded.
    #[error(
        "no memory-backed filesystem is available to stage plaintext on; nothing ran.\n\
        \n\
        A generator's inputs and outputs are files, and safix places them in a\n\
        private directory on tmpfs so that no plaintext reaches a block device.\n\
        Tried:{}\n\
        Of those, disk-backed:{}\n\
        \n\
        Re-run with --allow-disk-staging to accept that plaintext will be\n\
        written to a disk-backed filesystem, where an unlink leaves the bytes\n\
        in free blocks. Set SAFIX_STAGING_DIR to name a tmpfs mount instead.\n\
        On macOS, mount a private tmpfs as described in\n\
        https://github.com/sernl/safix/blob/main/docs/guides/macs-without-nix.md#install-for-one-account",
        bulleted(.candidates),
        bulleted(.disk_backed)
    )]
    StagingNotMemoryBacked {
        /// Every location that was tried, in the order they were tried.
        candidates: Vec<String>,
        /// Those of them that answered, and answered disk-backed.
        disk_backed: Vec<String>,
    },

    /// The staging root, or something inside it, could not be created.
    #[error("could not stage plaintext at {path}")]
    StagingUnusable {
        /// The path that could not be created or written.
        path: String,
        /// What the filesystem objected to.
        #[source]
        cause: io::Error,
    },

    /// A generator exited without writing one of its declared outputs.
    ///
    /// The listing of what the output directory did contain is clan's, and is
    /// copied deliberately: a refusal naming only what is absent leaves the
    /// operator to guess between a script that wrote nothing, one that wrote
    /// somewhere else, and one that misspelled a name.
    #[error(
        "'{generator}' did not write a file for '{output}' at $out/{output}; \
        nothing was written.\n\
        \n\
        $out held:{}",
        bulleted(.produced)
    )]
    GeneratorOutputMissing {
        /// The generator that was run.
        generator: String,
        /// The declared output that is absent.
        output: String,
        /// Every name the output directory did hold, in name order.
        produced: Vec<String>,
    },

    /// The stream carrying a prompt's answer ended before the answer did.
    #[error("no value read for prompt '{name}'")]
    NoValueForPrompt {
        /// The prompt that went unanswered.
        name: String,
    },

    /// The operator answered a prompt with nothing.
    #[error("prompt '{name}' was answered with nothing; refusing to generate from an empty input")]
    PromptUnanswered {
        /// The prompt that was answered with nothing.
        name: String,
    },

    /// The generator script exited non-zero.
    #[error(
        "the generator for '{generator}' exited {status}; nothing was written. \
        Its diagnostics are above, on stderr."
    )]
    GeneratorFailed {
        /// The generator that failed.
        generator: String,
        /// What its script exited with.
        status: i32,
    },

    /// A generator produced an empty value for one of its outputs.
    #[error(
        "'{generator}' produced nothing for '{output}'; an empty value is the state a \
        truncated write leaves behind, so it is refused"
    )]
    GeneratorProducedNothing {
        /// The generator that produced it.
        generator: String,
        /// The output it produced nothing for.
        output: String,
    },

    /// The operating system's random source refused to supply bytes.
    ///
    /// There is no fallback source, so nothing was minted.
    #[error(
        "the operating system's random source failed ({cause}); nothing was minted, \
        and no weaker source is consulted"
    )]
    RandomnessUnavailable {
        /// What the source reported.
        cause: String,
    },

    /// A tool a typed generator drives could not be run, or refused.
    #[error(
        "the generator for '{generator}' could not mint: {tool} {outcome}; nothing was \
        written. {variable} names the {tool} to run instead."
    )]
    GeneratorToolFailed {
        /// The generator that was minting.
        generator: String,
        /// The tool, as its program name.
        tool: &'static str,
        /// The environment variable that overrides it.
        variable: &'static str,
        /// What happened: could not be started, or the status it exited with.
        outcome: String,
    },

    /// The halves of a typed keypair did not belong together.
    #[error(
        "the generator for '{generator}' minted a '{role}' that does not belong to its \
        private half; nothing was written"
    )]
    TypedGeneratorMismatch {
        /// The generator that minted the pair.
        generator: String,
        /// The role whose value did not match.
        role: String,
    },

    /// An entry a typed generator derives its value from is not what the
    /// option naming it takes.
    #[error(
        "the generator for '{generator}' cannot use '{entry}' as its {option}: {reason}.\n\
        Nothing was written."
    )]
    GeneratorSourceRefused {
        /// The generator that was minting.
        generator: String,
        /// The option that names the entry.
        option: &'static str,
        /// The entry it names.
        entry: String,
        /// What is wrong with it and what to do, quoting nothing it holds.
        reason: String,
    },

    /// A source of a typed generator is a PKCS#12 file.
    #[error(
        "the generator for '{generator}' cannot use '{entry}' as its {option}: it is a\n\
        PKCS#12 file, which safix writes and never reads in. Decoders of PKCS#12 files\n\
        made elsewhere have a poor security record, so opening one is left to you.\n\
        \n\
        OpenSSL extracts the PEM entries, over a pipe and asking for the password:\n\
        \n\
        \x20 openssl pkcs12 -in <file> -nocerts -noenc | safix set <user> <key entry>\n\
        \x20 openssl pkcs12 -in <file> -clcerts -nokeys | safix set <user> <certificate entry>\n\
        \x20 openssl pkcs12 -in <file> -cacerts -nokeys | safix set <user> <chain entry>\n\
        \n\
        Add -legacy for a file OpenSSL 3 refuses as using an old cipher. A keystore\n\
        safix generated is not a source either: name the entries it was made from.\n\
        Nothing was written."
    )]
    Pkcs12NotImported {
        /// The generator that was minting.
        generator: String,
        /// The option that names the entry.
        option: &'static str,
        /// The entry that holds the file.
        entry: String,
    },

    /// The entry's own validation refused a candidate value.
    ///
    /// The values are still only in this process's memory when this is raised,
    /// so nothing has to be undone.
    #[error(
        "the validation for '{generator}' rejected the candidate value for '{output}'; \
        nothing was written"
    )]
    ValidationRejected {
        /// The generator whose validation refused.
        generator: String,
        /// The output whose candidate value was refused.
        output: String,
    },

    /// The operator declined the cascade a rotation carries.
    #[error("declined; nothing was written. Pass --yes to answer this in advance.")]
    CascadeDeclined,

    /// The operator declined `safix prune`'s removal.
    #[error("declined; nothing was removed. Pass --yes to answer this in advance.")]
    PruneDeclined,

    /// Neither editor variable is set, so there is no editor to open.
    ///
    /// No fallback to a named program, and that absence is the decision rather
    /// than an omission. Dropping an operator who has never used it into `vi`,
    /// with a secret in the buffer, produces either an accidental write or an
    /// accidental abandonment — and safix cannot tell the two apart, so the
    /// value it stores would be one nobody chose.
    #[error(
        "neither $VISUAL nor $EDITOR is set, so there is no editor to open; \
        nothing was decrypted or staged.\n\
        \n\
        Set one of them and re-run. safix opens no editor of its own choosing: \
        a program you did not pick, holding your plaintext, can be left or \
        saved by accident and safix cannot tell which happened."
    )]
    NoEditor,

    /// A verb that takes a value was given a public output.
    ///
    /// A public output has no ciphertext, no key inside a document and no
    /// creation rule, so the encrypting write path would put the value in a
    /// document nothing reads and leave the plaintext as it was.
    #[error(
        "'{name}' is a public output: its value is plaintext at {path}, and only its \
        generator writes it. Nothing was changed.\n\
        \n\
        To mint it again, with everything else that generator writes:\n\
        \n\
        \x20   {generate}"
    )]
    PublicNotEditable {
        /// The output that was asked for.
        name: String,
        /// Where its plaintext is.
        path: String,
        /// The command that mints it.
        generate: String,
    },

    /// The editor exited non-zero, so its buffer is not a value.
    #[error(
        "the editor exited {status}; nothing was written and nothing was committed. \
        The staged buffer has been shredded."
    )]
    EditorFailed {
        /// What the editor exited with.
        status: i32,
    },

    /// `keygen` was asked to mint an identity for somebody else.
    #[error("{}", keygen_for_someone_else(.user))]
    KeygenForSomeoneElse {
        /// The user it was asked to mint for.
        user: String,
    },

    /// `age-keygen` could not be run, or refused.
    #[error("age-keygen failed; nothing was appended")]
    KeygenFailed,

    /// `age-keygen` ran and named no public key.
    #[error("age-keygen wrote no public key; check {file} before re-running")]
    KeygenNoPublicKey {
        /// The identity file it was appending to.
        file: String,
    },

    /// `age-keygen` minted a kind of identity other than the one asked for.
    ///
    /// Raised after the mint and before anything is appended, from the
    /// recipient the program printed, so a program that cannot honour the
    /// request is refused rather than its default kind accepted silently.
    #[error("{}", prose::keygen_kind_mismatch(program, requested, minted))]
    KeygenKindMismatch {
        /// The `age-keygen` that was run.
        program: String,
        /// The kind asked for: classic X25519 or hybrid post-quantum.
        requested: String,
        /// The kind its recipient shows it minted.
        minted: String,
    },

    /// `keygen --show` was asked and no identity has been minted on this
    /// machine yet.
    #[error("{}", prose::keygen_no_identity_yet(file))]
    KeygenNoIdentityYet {
        /// The identity file that holds no identity yet, so no public-key
        /// comment could be found in it.
        file: String,
    },

    /// The name is outside the alphabet a path and a `path_regex` are built
    /// from.
    #[error("{}", bad_user_name(.name, .pattern))]
    BadUserName {
        /// The name that was asked for.
        name: String,
        /// The pattern the nix half declares, unanchored.
        pattern: String,
    },

    /// The recipient needs a person present to decrypt with.
    #[error("{}", hardware_recipient(.recipient))]
    HardwareRecipient {
        /// The recipient that was given.
        recipient: String,
    },

    /// The recipient is not shaped like an age X25519 or hybrid
    /// post-quantum public key, or names an age plugin or hardware-key type
    /// safix does not enrol.
    #[error("{}", bad_recipient(.recipient))]
    BadRecipient {
        /// The recipient that was given.
        recipient: String,
    },

    /// The declarations already name this person.
    #[error("{}", already_declared(.user))]
    AlreadyDeclared {
        /// The name that was asked for.
        user: String,
    },

    /// The scaffold's path is occupied by something that declares nobody.
    #[error(
        "{file} already exists but declares no user; \
        resolve that by hand before scaffolding over it"
    )]
    ScaffoldExists {
        /// The repository-relative path the scaffold would occupy.
        file: String,
    },

    /// `--host` was given and no hook is configured to receive it.
    #[error("{HOST_WITHOUT_HOOK}")]
    HostWithoutHook,

    /// The scheduled job cannot safely invoke the requested notifier.
    #[error(
        "notify needs a JSON array of strings with an absolute program path first and no NUL bytes"
    )]
    InvalidNotification,

    /// The configured machine update could not safely proceed.
    #[error("cannot fetch machine update: {reason}")]
    MachineUpdate {
        /// Public diagnosis without a source URL, response body or credential.
        reason: &'static str,
    },

    /// A generated file does not parse, so nothing is staged.
    #[error("generated {path} does not parse; nothing was staged")]
    Unparsable {
        /// The path that was written and then read back.
        path: String,
    },

    /// The operator declined the scaffold.
    #[error("aborted; nothing was written")]
    ScaffoldDeclined,

    /// The policy could not be regenerated after the scaffold was written.
    ///
    /// Its own variant rather than [`Error::NixEvalFailed`] because what the
    /// operator needs to know is the state this leaves: one untracked file
    /// written, the policy untouched, and no commit.
    #[error(
        "could not evaluate flake.safix.lib.policyText in {root}; the scaffold is written \
        but .sops.yaml is untouched and nothing is committed"
    )]
    PolicyEvalAfterScaffold {
        /// The repository the evaluation was rooted at.
        root: String,
    },

    /// The consumer's onboarding hook exited non-zero.
    #[error(
        "the onboarding hook exited {status}. The scaffold and the policy are committed; \
        whatever the hook left behind is yours to review."
    )]
    HookFailed {
        /// What the hook exited with.
        status: i32,
    },

    /// The kernel's entropy pool could not be read, so no credential was minted.
    #[error("could not read {source}, so no PIN or PUK was generated")]
    EntropyUnreadable {
        /// The source that was being read.
        source: &'static str,
        /// The underlying failure.
        #[source]
        cause: io::Error,
    },

    /// The `ykman` binary could not be run.
    #[error("could not run {program}, so the card's access was not touched")]
    YkmanUnavailable {
        /// The program that was reached for.
        program: String,
        /// The underlying failure.
        #[source]
        cause: io::Error,
    },

    /// No smartcard service answered, so no reader could be asked.
    #[error("{PCSCD_UNAVAILABLE}")]
    PcscdUnavailable,

    /// No card is connected.
    #[error(
        "no card is connected. Insert the one you mean to enroll and re-run; nothing \
        was touched."
    )]
    NoCardConnected,

    /// More than one card is connected and none was named.
    #[error("{}", cards_ambiguous(.serials))]
    CardsAmbiguous {
        /// Every serial that answered, in the order they were listed.
        serials: Vec<String>,
    },

    /// `ykman` ran and refused, and this is what it said.
    ///
    /// The arguments are carried verbatim, because no argument vector
    /// enrollment builds carries a credential: a new PIN or PUK reaches `ykman`
    /// only through its own prompt, and the only values in an argument vector
    /// are the published factory defaults.
    #[error("ykman {arguments} failed:\n{output}")]
    CardCommandFailed {
        /// What `ykman` was given.
        arguments: String,
        /// `ykman`'s own standard error, verbatim.
        output: String,
    },

    /// The card refused the PIN, or a card tool asked for it again, and one
    /// attempt is all a run makes.
    #[error("{}", card_pin_rejected(.serial))]
    CardPinRejected {
        /// The card that refused it.
        serial: String,
    },

    /// An OTP slot was asked for.
    #[error("{OTP_REFUSED}")]
    OtpRefused,

    /// A card was asked for with no touch required.
    #[error(
        "touch-policy never is refused. The touch is the property a card is for, and an \
        identity generated without it is a smartcard emulating a file.\n\
        \n\
        The policies safix generates with are pin-policy once and touch-policy cached, \
        which is what this fleet's enrolled cards carry: one PIN entry per session, and \
        one touch cached for fifteen seconds."
    )]
    TouchPolicyNever,

    /// The run has no terminal, so nobody can be told to touch the card.
    #[error("{NO_TERMINAL}")]
    NoTerminal,

    /// A choice was needed and there is no terminal to offer it on.
    ///
    /// Not [`Error::NoTerminal`], which is enrollment's and whose prose is
    /// about touching a card: the two refusals describe the same missing
    /// device and have nothing in common past that.
    #[error("{}", prose::PICKER_NEEDS_TERMINAL)]
    PickerNeedsTerminal,

    /// A choice was needed and the user holds nothing to choose from.
    #[error("{}", prose::nothing_to_pick(user, .declarations))]
    NothingToPick {
        /// The user whose entries were looked for.
        user: String,
        /// Where the declarations are written.
        declarations: Declared,
    },

    /// The operator left the choice without making one.
    #[error("{}", prose::SELECTION_CANCELLED)]
    SelectionCancelled,

    /// A pseudo-terminal could not be opened, read or written.
    #[error("could not drive a pseudo-terminal, so the generator's PIN prompt was not reached")]
    PtyUnusable {
        /// What the kernel objected to.
        #[source]
        cause: io::Error,
    },

    /// A card tool could not be given a session whose terminal is the
    /// wrapper's, so it was not run.
    ///
    /// Not run rather than run in the operator's session, because there a
    /// tool that prompts on `/dev/tty` would ask the operator for a PIN this
    /// run generated and means to supply.
    #[error(
        "could not give the card tool a session of its own ({detail}), so it was not run: \
        its PIN prompt would have reached your terminal instead of safix"
    )]
    CardSessionUnavailable {
        /// What stopped it.
        detail: String,
    },

    /// The age plugin could not be run.
    #[error("could not run {program}, so no identity was generated")]
    PluginUnavailable {
        /// The program that was reached for.
        program: String,
        /// The underlying failure.
        #[source]
        cause: io::Error,
    },

    /// The age plugin ran and refused.
    ///
    /// Its own standard error crossed the terminal as it was written, so nothing
    /// of it is repeated here: what this adds is that the run stopped and that no
    /// identity was appended.
    #[error(
        "the age plugin exited {status}; nothing was appended and no recipient was added. \
        Its own message is above."
    )]
    PluginFailed {
        /// What the plugin exited with.
        status: i32,
    },

    /// The age plugin said nothing for the idle limit and was ended.
    #[error(
        "the age plugin said nothing for {seconds} seconds and was ended; nothing was \
        appended.\n\
        \n\
        A card that is not inserted, a reader another agent holds exclusively, or a \
        touch nobody made all look like this."
    )]
    PluginStalled {
        /// How long it was given.
        seconds: u64,
    },

    /// The age plugin ran, succeeded, and printed no identity block.
    #[error(
        "the age plugin succeeded and printed no identity block, so there is nothing to \
        append and no recipient to add"
    )]
    PluginNoIdentity,

    /// The card already has an identity enrolled for the person, so no second
    /// one is generated.
    #[error("{}", prose::card_already_enrolled(.serial, .user, .file, .proof))]
    CardAlreadyEnrolled {
        /// The card.
        serial: String,
        /// The person it is enrolled for.
        user: String,
        /// The declaration that names it.
        file: String,
        /// The commands that repeat only the proof.
        proof: String,
    },

    /// The age plugin is a release whose identity enrollment cannot record.
    #[error("{}", prose::plugin_unsupported(.program, .found, .supported))]
    PluginUnsupported {
        /// The program that was run.
        program: String,
        /// The version it reported, or what it printed instead of one.
        found: String,
        /// The releases enrollment reads.
        supported: String,
    },

    /// An enrollment option names a value the plugin does not accept.
    #[error(
        "{flag} {value} is not accepted; the accepted values are {accepted}. Nothing on the \
        card was changed."
    )]
    CardOptionInvalid {
        /// The option.
        flag: &'static str,
        /// What it was given.
        value: String,
        /// What it accepts.
        accepted: String,
    },

    /// The retired slot asked for already holds a key or a certificate.
    #[error("{}", prose::card_slot_occupied(.serial, *.slot))]
    CardSlotOccupied {
        /// The card.
        serial: String,
        /// The slot, numbered as the age plugin numbers it.
        slot: u8,
    },

    /// The retired slot holds a key without a certificate, which the plugin
    /// would overwrite and no safix run noted as its own.
    #[error("{}", prose::card_slot_holds_key(.serial, *.slot))]
    CardSlotHoldsKey {
        /// The card.
        serial: String,
        /// The slot, numbered as the age plugin numbers it.
        slot: u8,
    },

    /// The card's access would be changed and custody of the new credentials
    /// was declined.
    #[error("{}", prose::card_custody_declined(.serial))]
    CardCustodyDeclined {
        /// The card.
        serial: String,
    },

    /// The enrollment hook could not be read from the flake.
    #[error("{}", prose::enroll_hook_unreadable(.root))]
    EnrollHookUnreadable {
        /// The flake it was read from.
        root: String,
    },

    /// The custody record of a card is there and could not be read.
    #[error("{}", prose::card_record_unreadable(.name, .file, *.status))]
    CardRecordUnreadable {
        /// The entry the record is held under.
        name: String,
        /// The file holding it.
        file: String,
        /// What sops exited with, or zero when it decrypted something that is
        /// not a record.
        status: i32,
    },

    /// The person's custody record is not one this can extend.
    #[error("{}", no_declaration_file(.user, .file))]
    NoDeclarationFile {
        /// The person whose record was being edited.
        user: String,
        /// The path it was expected at.
        file: String,
    },

    /// A re-wrap dropped a recipient a file had before the run.
    #[error("{}", recipients_lost(.file, .lost))]
    RecipientsLost {
        /// The file that lost them.
        file: String,
        /// Every recipient that could open it before and cannot now.
        lost: Vec<String>,
    },

    /// The person's audience covers no file the proof could use.
    #[error("{}", no_file_to_prove_with(.user))]
    NoFileToProveWith {
        /// The person whose audience was searched.
        user: String,
    },

    /// A password-store command could not be run.
    #[error("could not run {program}, so the credentials were not mirrored")]
    StoreUnavailable {
        /// The program that was reached for.
        program: String,
        /// The underlying failure.
        #[source]
        cause: io::Error,
    },

    /// A store the credentials were being written to refused.
    #[error(
        "{transport} exited {status}, so the credentials are not there:\n{output}\n\
        \n\
        The card is enrolled and everything else is committed. This is a copy that \
        was not made, not a step that failed halfway."
    )]
    StoreMirrorFailed {
        /// Which store refused, in the words the report prints.
        transport: &'static str,
        /// What its command exited with.
        status: i32,
        /// Its own standard error, verbatim.
        output: String,
    },

    /// The mirror declares mappings and no database for them to reach.
    #[error("{}", prose::no_store_database(*.mappings))]
    NoStoreDatabase {
        /// How many mappings are declared.
        mappings: usize,
    },

    /// A mirror mapping name the declarations do not carry.
    #[error("{}", prose::unknown_sync_mapping(mapping, option, &declared.join(", ")))]
    UnknownSyncMapping {
        /// The name that was asked for.
        mapping: String,
        /// The option the target's mappings are declared under.
        option: &'static str,
        /// Every mapping that is declared.
        declared: Vec<String>,
    },

    /// The database needs a password and there is no terminal to ask on.
    #[error("{}", prose::store_locked(database))]
    StoreLocked {
        /// The database that was not opened.
        database: String,
    },

    /// The store's own command would not open the database.
    #[error("{}", prose::database_unreadable(database, output))]
    DatabaseUnreadable {
        /// The database that did not open.
        database: String,
        /// The command's own standard error, verbatim.
        output: String,
    },

    /// The store's own command was started with a pipe that was not there.
    #[error("the store's own command was started without the pipe its value travels")]
    StorePipeMissing,

    /// The store's own command refused over one entry.
    #[error("{}", prose::store_command_failed(entry, arguments, output))]
    StoreCommandFailed {
        /// The entry, or the group, it refused over.
        entry: String,
        /// The argument vector it was run with, which carries no value.
        arguments: String,
        /// Its own standard error, verbatim.
        output: String,
    },

    /// A value the store's own command cannot carry whole.
    #[error("{}", prose::value_spans_lines(entry))]
    ValueSpansLines {
        /// The entry it would have been written to.
        entry: String,
    },

    /// A declared field the target cannot carry at all.
    #[error("{}", prose::field_unsupported(target, field))]
    FieldUnsupported {
        /// The target that has no channel for it.
        target: &'static str,
        /// The field, as the declaration spells it.
        field: &'static str,
    },

    /// A declared field read out of another entry, on a field the target
    /// carries in an argument vector.
    #[error("{}", prose::field_source_in_argv(target, field, entry))]
    FieldSourceInArgv {
        /// The target whose channel for the field is an argument vector.
        target: &'static str,
        /// The field, as the declaration spells it.
        field: &'static str,
        /// The entry the value would have been read from, which is the
        /// declaration to edit.
        entry: String,
    },

    /// A mirror mapping whose safix side holds nothing to mirror.
    #[error("{}", prose::sync_source_empty(mapping, user, name, file, .minted_by.as_deref()))]
    SyncSourceEmpty {
        /// The mapping being converged.
        mapping: String,
        /// The person whose entry it names.
        user: String,
        /// The entry, as they hold it.
        name: String,
        /// The file that does not carry the key.
        file: String,
        /// The person whose generator mints the entry, when one does: `user`, or
        /// the owner who granted it to them.
        minted_by: Option<Box<str>>,
    },

    /// A mirror mapping whose database side holds no entry to read.
    #[error("{}", prose::store_entry_absent(mapping, entry, mode))]
    StoreEntryAbsent {
        /// The mapping being converged.
        mapping: String,
        /// The entry path the database holds nothing at.
        entry: String,
        /// The mapping's mode, which is what makes the database the source.
        mode: &'static str,
    },

    /// The `pass` store's own command could not be run at all.
    #[error("{}", prose::pass_unavailable(program))]
    PassUnavailable {
        /// The program that was reached for.
        program: String,
        /// The underlying failure.
        #[source]
        cause: io::Error,
    },

    /// The operator's own agent declined to decrypt one entry.
    ///
    /// Its own refusal rather than [`Error::StoreLocked`]'s, and the distinction
    /// is the remedy: `StoreLocked`'s prose is about a database password and a
    /// terminal safix could have asked on, and printing it at an operator whose
    /// gpg-agent declined would name a remedy safix does not own. Nothing here
    /// prompts for a passphrase, because the unlock belongs to that agent.
    ///
    /// Distinct from [`Error::PassEntryAbsent`] too: absence and a declined
    /// decrypt both exit non-zero, and conflating them would let a `backup`
    /// mapping write over an entry it merely could not read.
    #[error("{}", prose::pass_locked(entry, output))]
    PassLocked {
        /// The entry the decrypt was declined over.
        entry: String,
        /// gpg's own words, verbatim.
        output: String,
    },

    /// The `pass` store's own command refused over one entry.
    #[error("{}", prose::pass_command_failed(entry, arguments, output))]
    PassCommandFailed {
        /// The entry it refused over.
        entry: String,
        /// The argument vector it was run with, which carries no value.
        arguments: String,
        /// Its own standard error, verbatim.
        output: String,
    },

    /// The declared store root is not a store.
    #[error("{}", prose::no_pass_store(store, *.mappings))]
    NoPassStore {
        /// The store root, as the declaration names it and as the runtime
        /// expanded it.
        store: String,
        /// How many mappings are declared against it.
        mappings: usize,
    },

    /// A mapping whose store side holds no entry to read.
    #[error("{}", prose::pass_entry_absent(mapping, entry, mode))]
    PassEntryAbsent {
        /// The mapping being converged.
        mapping: String,
        /// The entry path the store holds nothing at.
        entry: String,
        /// The mapping's mode, which is what makes the store the source.
        mode: &'static str,
    },

    /// The vault's own client could not be run at all.
    #[error("{}", prose::bitwarden_unavailable(program))]
    BitwardenUnavailable {
        /// The program that was reached for.
        program: String,
        /// The underlying failure.
        #[source]
        cause: io::Error,
    },

    /// The client is not unlocked, and either cannot be or is not logged in.
    #[error("{}", prose::bitwarden_locked(state))]
    BitwardenLocked {
        /// What the client reported about itself: `"locked"` or
        /// `"unauthenticated"`. Two states rather than one word, because the
        /// remedies differ — one is a password on a terminal and the other is
        /// an operator logging a vault in, which safix never does.
        state: &'static str,
    },

    /// The client refused one invocation.
    #[error("{}", prose::bitwarden_command_failed(address, arguments, output))]
    BitwardenCommandFailed {
        /// The address it refused over, as folder and item name.
        address: String,
        /// The argument vector it was run with, which carries no value.
        arguments: String,
        /// Its own standard error, verbatim.
        output: String,
    },

    /// The declared server is not the one the unlocked client reached.
    #[error("{}", prose::bitwarden_server_mismatch(declared, reached))]
    BitwardenServerMismatch {
        /// The server the declaration names.
        declared: String,
        /// The server the client reports reaching.
        reached: String,
    },

    /// The client's normalised search would return the entire vault.
    #[error("{}", prose::bitwarden_blank_search(mapping))]
    BitwardenBlankSearch {
        /// The mapping with no searchable title.
        mapping: String,
    },

    /// One declared address matches more than one item, and nothing picks
    /// between them.
    #[error("{}", prose::bitwarden_item_ambiguous(mapping, address, *.matched))]
    BitwardenItemAmbiguous {
        /// The mapping being converged.
        mapping: String,
        /// The address it names, as folder and item name.
        address: String,
        /// How many items matched.
        matched: usize,
    },

    /// A pulling mapping whose vault side holds no item at its address.
    ///
    /// Distinct from [`Error::BitwardenItemEmpty`], where the item exists and
    /// holds no value: the remedy here is to create the item.
    #[error("{}", prose::bitwarden_item_absent(mapping, address, mode))]
    BitwardenItemAbsent {
        /// The mapping being converged.
        mapping: String,
        /// The address the vault holds nothing at.
        address: String,
        /// The mapping's mode, which is what makes the vault the source.
        mode: &'static str,
    },

    /// A pulling mapping whose vault side holds an item at its address with no
    /// value in it.
    ///
    /// Distinct from [`Error::BitwardenItemAbsent`], where there is no item:
    /// the remedy here is to give the existing item a value.
    #[error("{}", prose::bitwarden_item_empty(mapping, address, mode))]
    BitwardenItemEmpty {
        /// The mapping being converged.
        mapping: String,
        /// The address of the item that holds no value.
        address: String,
        /// The mapping's mode, which is what makes the vault the source.
        mode: &'static str,
    },

    /// The client's refresh of its own local copy failed, so nothing on this
    /// target can be compared.
    #[error("{}", prose::bitwarden_stale(output))]
    BitwardenStale {
        /// The client's own words about the failure, verbatim.
        output: String,
    },

    /// The 1Password command could not be run at all.
    ///
    /// The analogue of [`Error::StoreUnavailable`], and its own variant rather
    /// than a reuse: the remedy names this target's own program and the
    /// override that points at another one.
    #[error("{}", prose::onepassword_unavailable(program))]
    OnePasswordUnavailable {
        /// The program that was reached for.
        program: String,
        /// The underlying failure.
        #[source]
        cause: io::Error,
    },

    /// The session preflight did not answer, so no side of any mapping was
    /// read.
    ///
    /// Raised once per run, before the first read, which is what makes it a
    /// refusal that costs the operator nothing: safix's own side of no mapping
    /// has been decrypted when it is raised.
    #[error("{}", prose::onepassword_signed_out(account.as_deref(), output))]
    OnePasswordSignedOut {
        /// The account the declaration names, or none where it names none.
        account: Option<String>,
        /// The program's own standard error, verbatim — safix has no better
        /// sentence about somebody else's session than theirs.
        output: String,
    },

    /// The service has exhausted a request allowance.
    #[error("{}", prose::ONEPASSWORD_RATE_LIMITED)]
    OnePasswordRateLimited,

    /// An edit might discard a Login's passkey.
    #[error("{}", prose::onepassword_passkey_risk(mapping))]
    OnePasswordPasskeyRisk {
        /// The declaration that would cause the edit.
        mapping: String,
    },

    /// The program refused over one item.
    #[error("{}", prose::onepassword_command_failed(item, arguments, output))]
    OnePasswordCommandFailed {
        /// The item it refused over, as vault and title.
        item: String,
        /// The argument vector it was run with, which by construction carries
        /// no value and no field.
        arguments: String,
        /// Its own standard error, verbatim.
        output: String,
    },

    /// A pulling mapping whose vault holds no item under its title.
    ///
    /// Distinct from [`Error::OnePasswordItemEmpty`], where the item exists
    /// and holds no value: the remedy here is to create the item.
    #[error("{}", prose::onepassword_item_absent(mapping, vault, item, mode))]
    OnePasswordItemAbsent {
        /// The mapping being converged.
        mapping: String,
        /// The vault the item was looked for in.
        vault: String,
        /// The item the vault holds nothing under.
        item: String,
        /// The mapping's mode, which is what makes the far side the source.
        mode: &'static str,
    },

    /// A pulling mapping whose item exists and holds no value.
    ///
    /// Distinct from [`Error::OnePasswordItemAbsent`], where there is no item:
    /// the remedy here is to give the existing item a value.
    #[error("{}", prose::onepassword_item_empty(mapping, vault, item, mode))]
    OnePasswordItemEmpty {
        /// The mapping being converged.
        mapping: String,
        /// The vault the item is in.
        vault: String,
        /// The item that holds no value.
        item: String,
        /// The mapping's mode, which is what makes the far side the source.
        mode: &'static str,
    },

    /// The declared vault is not one this session can see.
    ///
    /// Distinct from [`Error::OnePasswordItemAbsent`] because the remedy is
    /// distinct: an absent item is written by a pushing mode, and a vault the
    /// session cannot reach is a permission a service account has to be given.
    #[error("{}", prose::onepassword_vault_absent(mapping, vault, output))]
    OnePasswordVaultAbsent {
        /// The mapping being converged.
        mapping: String,
        /// The vault the declaration names.
        vault: String,
        /// The program's own standard error, verbatim.
        output: String,
    },

    /// clan refused to register the recipient, both ways of asking.
    #[error(
        "clan would not register the card as {user}'s key:\n{output}\n\
        \n\
        The identity, the recipient and the re-wrap are committed on the safix side. \
        clan owns its own store, so the registration is clan's to accept and safix \
        writes nothing into it directly."
    )]
    ClanUserRegistrationFailed {
        /// The person the key was being registered for.
        user: String,
        /// clan's own standard error, verbatim.
        output: String,
    },

    /// The consumer's enrollment hook exited non-zero.
    #[error(
        "the enrollment hook exited {status}. The identity, the recipient and the policy \
        are committed; whatever the hook left behind is yours to review."
    )]
    EnrollHookFailed {
        /// What the hook exited with.
        status: i32,
    },

    /// A delegation check was reached and the commit's identity names no declared
    /// person.
    ///
    /// Its own refusal rather than an out-of-scope one, because the two have
    /// different remedies: this is a repository whose identity says nothing the
    /// declarations can match, and no edit to a `managers` list would change that.
    #[error("{}", actor_undeclared(.name, .email, .delegation, .declared))]
    ActorUndeclared {
        /// `user.name`, as this repository resolves it.
        name: String,
        /// `user.email`, as this repository resolves it.
        email: String,
        /// The delegation that asked who is acting.
        delegation: Box<crate::delegation::Refused>,
        /// Every person the declarations name, in name order.
        declared: Vec<String>,
    },

    /// The declarations name no such group.
    #[error(
        "'{group}' is not a declared group of flake.safix.groups.\n\nDeclared groups:{}",
        bulleted(.declared)
    )]
    UnknownGroup {
        /// The name that was asked for.
        group: String,
        /// Every group the declarations do name, in name order.
        declared: Vec<String>,
    },

    /// The declarations define no such rotation policy.
    #[error(
        "'{policy}' is not a declared policy of flake.safix.rotation, so nothing was \
        written.\n\nAn entry naming an undeclared policy is refused at the next \
        evaluation, which is why this refuses before it edits.\n\nDeclared \
        policies:{}",
        bulleted(.declared)
    )]
    UnknownRotationPolicy {
        /// The name that was asked for.
        policy: String,
        /// Every policy the declarations do define, in name order.
        declared: Vec<String>,
    },

    /// The entry's declaration is not at the path this verb edits, or is not
    /// written in a shape it can edit.
    #[error("{}", no_entry_declaration(.user, .name, .file))]
    NoEntryDeclaration {
        /// The user whose entry was being edited.
        user: String,
        /// The entry's name.
        name: String,
        /// The path it was expected at.
        file: String,
    },

    /// The declarations name no such subject.
    #[error("{}", unknown_subject(.subject, .declared))]
    UnknownSubject {
        /// The name that was asked for.
        subject: String,
        /// Every subject the declarations do name, in name order.
        declared: Vec<String>,
    },

    /// The group's declaration is not at the path this verb edits.
    #[error("{}", no_group_declaration(.group, .file))]
    NoGroupDeclaration {
        /// The group whose membership was being edited.
        group: String,
        /// The path it was expected at.
        file: String,
    },

    /// A declared person acting outside the delegation covering what they were
    /// about to edit.
    #[error("{}", scaffold_out_of_scope(.actor, .delegation, .managers))]
    ScaffoldOutOfScope {
        /// The declared person a commit made here would name.
        actor: String,
        /// The delegation that refused them.
        delegation: Box<crate::delegation::Refused>,
        /// Every manager the organizations it names declare, in name order.
        managers: Vec<String>,
    },

    /// clan's own `machines list` failed while searching for the machine
    /// that addresses a shared mapping.
    #[error("{}", prose::clan_machines_list_failed(output))]
    ClanMachinesListFailed {
        /// clan's own standard error, verbatim.
        output: String,
    },

    /// No machine in clan's own fleet resolves a shared mapping's generator.
    ///
    /// Raised only after every machine `Clan::machines` returned was tried
    /// and refused with clan's own "no such var", which is what tells "this
    /// machine does not see this generator" apart from a genuine failure.
    #[error("{}", prose::clan_address_unresolved(mapping, generator, file))]
    ClanAddressUnresolved {
        /// The mapping whose shared placement could not be addressed.
        mapping: String,
        /// The generator that was searched for.
        generator: String,
        /// The file that was searched for.
        file: String,
    },

    /// The named target is not a declared machine — because nothing names it,
    /// or because it names a person instead.
    ///
    /// One message for both: this verb targets machines only and carries no
    /// separate code path for a person's name, so a distinct wording for that
    /// case would be a second answer to a question this one already answers.
    #[error(
        "'{machine}' is not a declared machine of flake.safix.machines.\n\nDeclared machines:{}",
        bulleted(.declared)
    )]
    UnknownMachine {
        /// The name that was asked for.
        machine: String,
        /// Every machine the declarations do name, in name order.
        declared: Vec<String>,
    },

    /// The named machine is declared and names no recipient.
    #[error(
        "'{machine}' is a declared machine with no recipient, so there is nothing to check \
        supplied identity material against. Declare flake.safix.machines.{machine}.recipient{}.",
        if *.pending { " and remove its pending" } else { "" }
    )]
    MachineHasNoRecipient {
        /// The machine whose recipient is null.
        machine: String,
        /// Whether the machine is declared pending, which declaring its
        /// recipient ends.
        pending: bool,
    },

    /// A write was asked for and no `--identity` named material to write.
    #[error("--identity is required to write a host identity; nothing was written")]
    UploadNeedsIdentity,

    /// The key at `--identity` does not derive to the machine's declared
    /// recipient.
    #[error(
        "the identity at {path} derives to {supplied}, which is not {machine}'s declared \
        recipient {declared}. Seeding it would not match what {machine}'s audience is \
        already wrapped to."
    )]
    SuppliedIdentityMismatch {
        /// The machine being provisioned.
        machine: String,
        /// The `--identity` file that was read.
        path: String,
        /// The machine's declared recipient.
        declared: String,
        /// The recipient the supplied key derives to.
        supplied: String,
    },

    /// The target already presents an ed25519 host key, and it is neither
    /// absent nor the machine's declared recipient.
    #[error(
        "{machine} already presents an ed25519 host key, and its age form {presented} is \
        neither absent nor {machine}'s declared recipient {declared}. Seed it anyway with \
        --force and a matching --identity, or investigate before overriding a host that may \
        already be live."
    )]
    PresentedIdentityMismatch {
        /// The machine being provisioned.
        machine: String,
        /// The machine's declared recipient.
        declared: String,
        /// The recipient the presented key derives to.
        presented: String,
    },

    /// One of `upload`'s external tools — `ssh-keygen`, `ssh-to-age`,
    /// `ssh-keyscan`, `ssh` or `tar` — could not be run at all.
    #[error("could not run {program}")]
    UploadToolUnavailable {
        /// The program that was reached for.
        program: String,
        /// The underlying failure.
        #[source]
        cause: io::Error,
    },

    /// `ssh-to-age` was started without the pipe its input travels.
    #[error("ssh-to-age was started without the pipe its input travels")]
    UploadPipeMissing,

    /// One of `upload`'s external tools ran and refused.
    #[error("{program} exited refusing: {output}")]
    UploadToolFailed {
        /// The program that refused.
        program: String,
        /// Its own standard error, verbatim.
        output: String,
    },

    /// The fixed remote destination fails the path-depth safety the transport
    /// itself enforces.
    ///
    /// Unreachable while the destination is the constant this crate declares;
    /// carried as a real refusal rather than an assertion so that a future
    /// change narrowing the destination fails safely rather than by panicking
    /// mid-wipe.
    #[error(
        "{destination} is shallower than the wipe-then-extract transport allows; refusing \
        before touching it"
    )]
    UploadDestinationUnsafe {
        /// The destination that failed the check.
        destination: String,
    },

    /// clan's own `vars list` failed while enumerating one machine's vars for
    /// the audit's lingering report.
    ///
    /// Raised before any mapping is compared or any other machine is
    /// enumerated, the same way [`Self::ClanUnavailable`] already is: a
    /// lingering section that silently dropped one machine's contribution
    /// would read as complete while being partial.
    #[error("{}", prose::clan_machine_list_failed(machine, output))]
    ClanMachineListFailed {
        /// The machine whose vars could not be listed.
        machine: String,
        /// clan's own standard error, verbatim.
        output: String,
    },

    /// `flake.safix.lib.vaultDeclared` is true, but nothing named a working
    /// tree to write the vault into.
    #[error(
        "flake.safix.vault is declared, but SAFIX_VAULT_ROOT names no path. Set it to the \
        vault repository's working tree before running safix again."
    )]
    VaultDeclaredWithoutRoot,

    /// The checkout named by a declaration is absent or not populated.
    #[error("[vault] root {path} is not a checkout of its own. Fetch it first: {remedy}")]
    VaultUnfetched {
        /// The relative checkout name.
        path: String,
        /// How to populate it explicitly.
        remedy: String,
    },

    /// The vault write did not reach the declaration commit.
    #[error(
        "Could not confirm the vault commit. No declaration commit was attempted. Run git -C {path} status and git -C {path} log -1, resolve the git error and review any staged files before retrying."
    )]
    VaultCommitFailed {
        /// The shell-quoted checkout path relative to the declaration repository.
        path: String,
    },

    /// A vault commit exists but the outer gitlink could not be updated.
    #[error(
        "The vault commit {commit} succeeded, but recording it in the declaration repository failed. Check that the vault is still at {commit}, then run git commit -m 'chore(safix): record the vault commit' -- {path} in the declaration repository."
    )]
    VaultRecordFailed {
        /// The vault's new commit.
        commit: String,
        /// A shell-quoted literal pathspec.
        path: String,
    },

    /// `SAFIX_VAULT_ROOT` names a path, but nix declares no vault.
    ///
    /// A root named for a vault nix does not know about would silently do
    /// nothing: every vault-rooted write would land somewhere no consuming
    /// build ever reads from.
    #[error(
        "SAFIX_VAULT_ROOT names {path}, but flake.safix.vault is not declared. Declare \
        flake.safix.vault or unset SAFIX_VAULT_ROOT. A vault whose declaration was removed \
        without first running the rollback is recovered the same way: re-declare \
        flake.safix.vault and run `safix fix --vault-rollback` before removing it again."
    )]
    VaultRootWithoutDeclaration {
        /// The path `SAFIX_VAULT_ROOT` named.
        path: String,
    },

    /// The vault root could not be verified as a git repository at all.
    #[error(
        "{path} is not a git repository. flake.safix.vault.root (or SAFIX_VAULT_ROOT) must \
        name a git repository's working tree."
    )]
    VaultNotARepository {
        /// The path named as the vault root.
        path: String,
    },

    /// The vault root is inside a git repository, but is not that
    /// repository's own top level.
    #[error(
        "{named} is not a git repository's top level; git reports {found} as its top level \
        instead. flake.safix.vault.root (or SAFIX_VAULT_ROOT) must name the top level itself."
    )]
    VaultRootNotTopLevel {
        /// The path named as the vault root.
        named: String,
        /// The top level git found from it.
        found: String,
    },

    /// A vault-root commit landed, but the declaration-root commit that was
    /// to follow it then failed, the state committing the vault first allows.
    ///
    /// Re-running the same command is the remedy and repeats no work: the
    /// vault content the retry stages is unchanged from `HEAD`, so
    /// [`crate::git::commit_written_files`] reports nothing to commit there
    /// and only the declaration-root commit is attempted again.
    #[error("{}", vault_commit_half_landed(vault_commit, pending))]
    VaultCommitHalfLanded {
        /// The vault-root commit's abbreviated object name.
        vault_commit: String,
        /// The declaration-root paths still staged and uncommitted.
        pending: Vec<String>,
    },

    /// A source key would not decrypt while `fix` relocated it into or out
    /// of the vault during the readable-to-opaque migration.
    ///
    /// sops's own standard error is inherited by
    /// [`crate::sops::Sops::decrypt_key`] and has already said why; this
    /// names what was being moved. Nothing at the source was changed: the
    /// candidate this document was building is swept by the scratch guard,
    /// and the relocation is safe to re-run once the cause is fixed.
    #[error(
        "{file} did not decrypt under key {key} while relocating it; nothing there was \
        changed, and re-running fix completes it once the cause is fixed."
    )]
    VaultRelocationUnreadable {
        /// The repository-relative path being relocated.
        file: String,
        /// The key that failed to decrypt.
        key: String,
    },

    /// A document `fix` would move into or out of the vault holds values no
    /// declaration claims.
    ///
    /// A move writes each declared name under its other name, and nothing says
    /// what the other name of an undeclared value is. Raised before anything is
    /// written, for every such document at once.
    #[error("{}", vault_relocation_unclaimed(unclaimed))]
    VaultRelocationUnclaimed {
        /// `(document, key)` for each value, in document then key order.
        unclaimed: Vec<(String, String)>,
    },

    /// A name `fix` would move holds one value on each side of the vault.
    ///
    /// Which of the two is current is the operator's to say. Raised before
    /// anything is written, for every such name at once.
    #[error("{}", vault_relocation_conflict(differing))]
    VaultRelocationConflict {
        /// One line for each name: both places it is held at.
        differing: Vec<String>,
    },

    /// The installer manifest could not be read at all.
    ///
    /// An activation reaching this has been handed a path to something that
    /// is not there or is not readable by the user running it, which is a
    /// different failure from a manifest that is present and wrong — and the
    /// two are worth telling apart on a host where the activation is the only
    /// thing that ever names the file.
    #[error("could not read the installer manifest at {path}")]
    ManifestUnreadable {
        /// The path the manifest was expected at.
        path: String,
        /// The underlying failure.
        #[source]
        cause: io::Error,
    },

    /// The installer manifest is not the shape this runtime reads.
    ///
    /// The schema denies unknown fields, so a field the nix half emits and
    /// this half does not declare arrives here rather than being dropped:
    /// silently ignoring it is how a schema change becomes a wrong
    /// installation instead of a message.
    #[error("{path} is not an installer manifest this runtime reads: {cause}")]
    ManifestUnparsable {
        /// The path the manifest was read from.
        path: String,
        /// What the deserializer objected to.
        cause: String,
    },

    /// The manifest declares a schema version this binary does not know.
    ///
    /// Both numbers are named because the remedy differs by direction: a
    /// manifest newer than the binary is a stale activation package, and one
    /// older is a binary ahead of the modules that built it.
    #[error(
        "the installer manifest declares schema version {found}, and this safix reads version \
        {supported}; upgrade safix or use matching modules"
    )]
    ManifestVersionUnknown {
        /// The version the manifest declares.
        found: u32,
        /// The version this binary reads.
        supported: u32,
    },

    /// An entry's mode is not an octal file mode.
    #[error("{name}'s mode '{mode}' is not an octal file mode")]
    ManifestModeUnparsable {
        /// The entry's name.
        name: String,
        /// The mode as the manifest spells it.
        mode: String,
    },

    /// An entry names an owner this host does not declare.
    #[error("{name} names owner '{owner}', and this host declares no such user")]
    ManifestOwnerUnknown {
        /// The entry's name.
        name: String,
        /// The owner as the manifest spells it.
        owner: String,
    },

    /// An entry names a group this host does not declare.
    #[error("{name} names group '{group}', and this host declares no such group")]
    ManifestGroupUnknown {
        /// The entry's name.
        name: String,
        /// The group as the manifest spells it.
        group: String,
    },

    /// An entry names a key its document does not hold.
    ///
    /// The key path is `/`-nested, so this also covers a segment that resolves
    /// to something other than an object and a leaf that is not a scalar: in
    /// all three the declared path does not reach a value, which is the one
    /// thing the installer needs of it.
    #[error("{document} holds no value at key '{key}', which {name} names")]
    ManifestKeyMissing {
        /// The entry's name.
        name: String,
        /// The document the key was looked for in.
        document: String,
        /// The key path as the manifest spells it.
        key: String,
    },

    /// The configured age key file could not be read.
    ///
    /// Fatal, where an ssh key that does not convert is one line on standard
    /// error and a skip. The asymmetry is deliberate and is stated in both
    /// options' own descriptions: a key file named and unreadable is a
    /// configuration that cannot work, where a host with three ssh keys of
    /// which one is unconvertible still decrypts with the other two.
    #[error("could not read the age key file at {path}")]
    IdentityKeyFileUnreadable {
        /// The path the key file was named at.
        path: String,
        /// The underlying failure.
        #[source]
        cause: io::Error,
    },

    /// An ssh key could not be converted to an age identity.
    ///
    /// Returned by [`crate::install::ssh_to_age`] and, inside the installer's
    /// own identity assembly, printed as one line and skipped rather than
    /// propagated — see [`Error::IdentityKeyFileUnreadable`] for the other
    /// half of that asymmetry. It is a refusal value rather than a formatted
    /// string so that an embedder converting one key gets the same data the
    /// installer had.
    #[error("{path} did not convert to an age identity: {reason}")]
    InstallSshKeyUnconvertible {
        /// The ssh private key that was being converted.
        path: String,
        /// What the converter said or how it failed to run.
        reason: String,
    },

    /// sops ran and refused to decrypt a document the manifest names.
    ///
    /// sops's own standard error is inherited and has already said why; this
    /// names which document and what it exited with, because an activation
    /// decrypting several documents otherwise reports a status with nothing
    /// attached to it.
    #[error("sops exited {status} decrypting {document}")]
    InstallDecryptFailed {
        /// The document that did not decrypt.
        document: String,
        /// The status sops exited with.
        status: i32,
    },

    /// A decrypted document is not the JSON `sops --output-type json` promises.
    #[error("{document} decrypted to something this runtime does not read: {cause}")]
    InstallDocumentUnparsable {
        /// The document that was decrypted.
        document: String,
        /// What the deserializer objected to.
        cause: String,
    },

    /// The secret store's own filesystem could not be mounted.
    #[error("could not mount a {filesystem} at {path}")]
    InstallMountFailed {
        /// The mount point.
        path: String,
        /// The filesystem that was being mounted.
        filesystem: String,
        /// The underlying failure.
        #[source]
        cause: io::Error,
    },

    /// A user-mode manifest names `%r` and there is no runtime directory to
    /// expand it against.
    ///
    /// The store roots of a user-scope install are runtime-directory-relative,
    /// so this is a session without one rather than a misconfiguration of the
    /// profile: an activation run outside a login session is the usual cause.
    #[error(
        "{asked} names no runtime directory, so %r in a user-mode manifest has nothing to \
        expand to"
    )]
    InstallRuntimeDirUnknown {
        /// The variable or command that was asked for the runtime directory.
        ///
        /// Not spelled `source`: `thiserror` reads a field of that name as the
        /// refusal's underlying error, and this is the name of a lookup rather
        /// than a failure of one.
        asked: String,
    },

    /// The command a profile declared as the source of its ssh private key
    /// did not yield one that converts to an age identity.
    ///
    /// The reason never carries what the command printed: that is a private
    /// key, or the start of one.
    #[error("the ssh key command {program} did not yield an identity: {reason}")]
    InstallSshKeyCommandFailed {
        /// The program the command runs.
        program: String,
        /// How it failed.
        reason: String,
    },

    /// An entry delivered as a copy names a path on a filesystem that would
    /// keep its value less well than the store it is copied from.
    #[error(
        "'{name}' is delivered as a copy to {path}, which is on {filesystem}; a copy outside the \
        store must be on a filesystem that keeps it as the store does, so nothing was decrypted"
    )]
    InstallCopyDestinationUnsafe {
        /// The entry.
        name: String,
        /// Its declared path.
        path: String,
        /// What the path's filesystem is.
        filesystem: String,
    },

    /// An installation ran on a machine declared before its recipient is
    /// known, so there is nothing it could install.
    #[error("{}", prose::machine_pending(machine, *printed))]
    MachinePending {
        /// The machine.
        machine: String,
        /// Whether the host's recipient was printed ahead of this refusal.
        printed: bool,
    },

    /// A declaration file is not a TOML document.
    ///
    /// The message is the parser's own description and its position, never the
    /// text of the line: a line of `safix.toml` may carry a `default` value.
    #[error("{file} is not a TOML document: {message} (line {line}, column {column})")]
    DeclarationFileUnparsable {
        /// The declaration file, as the run named it.
        file: String,
        /// The line the parser stopped at, counted from one.
        line: usize,
        /// The column the parser stopped at, counted from one.
        column: usize,
        /// What the parser objected to.
        message: String,
    },

    /// A declaration file carries a field safix does not honour.
    #[error("{file}: `{field}` in {table} is not accepted: {reason}")]
    DeclarationFieldRefused {
        /// The declaration file, as the run named it.
        file: String,
        /// The table the field sits in, as TOML spells its path.
        table: String,
        /// The refused field.
        field: String,
        /// Why safix does not accept it.
        reason: String,
    },

    /// A declaration file breaks a rule of the declarations.
    #[error("{file}: {table}: {rule}")]
    DeclarationInvalid {
        /// The declaration file, as the run named it.
        file: String,
        /// The table the rule concerns, as TOML spells its path.
        table: String,
        /// The rule, and what broke it, naming keys and never values.
        rule: String,
    },

    /// Two keys of a declaration file reach one entry name or one variable.
    #[error(
        "{at}: `{first}` and `{second}` both reach the {what} '{name}'; one name is one entry, so \
        one of the two has to be renamed"
    )]
    DeclarationNameCollision {
        /// The declaration file and the table both keys sit in, as
        /// `<file>: <table>`.
        at: String,
        /// The first key, as written.
        first: String,
        /// The second key, as written.
        second: String,
        /// `entry name` or `variable`.
        what: &'static str,
        /// The name both reach.
        name: String,
    },

    /// A `safix.toml` sits below the repository root.
    #[error(
        "{found} is below the repository root {root}. A declaration file sits at the repository \
        root, where every path it declares, the recipient policy and every commit are; move it \
        there, or name it with --entry from the root"
    )]
    DeclarationNotAtRoot {
        /// The file that was found.
        found: String,
        /// The repository root.
        root: String,
    },

    /// An `extends` target of a declaration file cannot be followed.
    #[error("{file}: [project] extends names {target}, which {reason}")]
    DeclarationExtendsUnresolvable {
        /// The declaration file naming the target.
        file: String,
        /// The target, as written.
        target: String,
        /// Why it cannot be followed.
        reason: &'static str,
    },

    /// The selected profile is not declared.
    #[error(
        "'{profile}' is not a declared profile.\n\nDeclared profiles:{}",
        bulleted(.declared)
    )]
    UnknownProfile {
        /// The profile that was selected.
        profile: String,
        /// Every declared profile, in name order.
        declared: Vec<String>,
    },

    /// A verb needs nix and the declarations are a file resolved without it.
    #[error("safix {verb} needs nix: {reason}{remedy}")]
    NeedsNix {
        /// The verb that refused.
        verb: &'static str,
        /// Why it needs nix.
        reason: &'static str,
        /// What to do instead, starting with its own separator, or empty.
        remedy: String,
    },

    /// A delivering verb was given no selection, or more than one kind.
    #[error(
        "safix {verb} needs exactly one selection.\n\n\
        Name the entries to deliver with one of:\n  \
        --scope <scope>   the entries a declared scope lists\n  \
        --only <entry>    one entry, repeated for more\n  \
        --all             every entry the person holds"
    )]
    SelectionRequired {
        /// The verb that refused.
        verb: &'static str,
    },

    /// `--scope` named a scope the declarations do not declare.
    #[error(
        "'{scope}' is not a declared scope.\n\nDeclared scopes:{}",
        bulleted(.declared)
    )]
    UnknownScope {
        /// The scope that was named.
        scope: String,
        /// Every declared scope, in name order.
        declared: Vec<String>,
    },

    /// An entry would be delivered under a variable that is refused.
    #[error(
        "{entry} cannot be delivered as {variable}: {reason}.\n\n\
        Declare another name for it with variable = \"<NAME>\" in safix.toml."
    )]
    VariableRefused {
        /// The entry.
        entry: String,
        /// The variable it would have been delivered as.
        variable: String,
        /// Why that variable is refused.
        reason: &'static str,
    },

    /// Two selected entries would be delivered under one variable.
    #[error(
        "{variable} would carry more than one entry:{}\n\n\
        Declare another name for all but one with variable = \"<NAME>\" in safix.toml.",
        bulleted(.entries)
    )]
    VariableCollision {
        /// The variable they share.
        variable: String,
        /// Every entry reaching it, in name order.
        entries: Vec<String>,
    },

    /// Selected entries that must be delivered hold no value and no default.
    #[error(
        "these entries hold no value yet:{}{}{}",
        bulleted_remedy(.to_set, "safix set <user> <name>"),
        bulleted_remedy(.to_generate, "safix generate <user>"),
        prose::asked(.asked)
    )]
    ValueMissing {
        /// Entries a person stores a value for.
        to_set: Vec<String>,
        /// Entries a generator mints.
        to_generate: Vec<String>,
        /// What the stores a missing entry names were asked, each as
        /// `<entry>: <store> at <address>, …`; empty when none was.
        asked: Vec<String>,
    },

    /// A store an entry falls back on holds the item with no value in it.
    #[error("{}", prose::fallback_empty(entry, store, address))]
    FallbackEmpty {
        /// The entry.
        entry: String,
        /// The store's word.
        store: &'static str,
        /// The address that was read.
        address: String,
    },

    /// The repository names the host a store is reached at, and the operator's
    /// environment does not name the same one.
    #[error(
        "{}",
        prose::fallback_server_unconfirmed(entry, store, mapping, server, variable, *set)
    )]
    FallbackServerUnconfirmed {
        /// The entry.
        entry: String,
        /// The store's word.
        store: &'static str,
        /// The mapping the entry is read through.
        mapping: String,
        /// The declared host.
        server: String,
        /// The variable of the store's own client that would confirm it.
        variable: &'static str,
        /// Whether that variable names another host, rather than none.
        set: bool,
    },

    /// A store's client would read its own configuration from the repository.
    #[error(
        "{}",
        prose::fallback_config_in_repository(entry, store, mapping, origin, path)
    )]
    FallbackConfigInRepository {
        /// The entry.
        entry: String,
        /// The store's word.
        store: &'static str,
        /// The mapping the entry is read through.
        mapping: String,
        /// The variable, or the place, that leads the client there.
        origin: String,
        /// The configuration.
        path: String,
    },

    /// The secretspec provider was asked for an entry only a store may hold.
    #[error("{}", prose::fallback_not_served(entry))]
    FallbackNotServed {
        /// The entry.
        entry: String,
    },

    /// A verb other than `run` reached an entry asked for each run.
    #[error(
        "{name} is declared stored = false, so it holds no value{}: safix run asks for it \
        at the terminal each time, and nothing keeps it.\n\n\
        Deliver it with safix run --only {name} -- <command>, or drop stored = false from \
        its declaration to store one.",
        prose::read_by(.read_by.as_deref())
    )]
    EntryNotStored {
        /// The entry declared `stored = false`.
        name: String,
        /// The entry that was named, where it is one read from it.
        read_by: Option<String>,
    },

    /// `run` has entries to ask for and no terminal to ask on.
    #[error(
        "safix run asks for these entries at the terminal, and there is none:{}\n\n\
        Nothing was decrypted or started. Start it from a terminal; an entry that is \
        stored can instead be given a value beforehand with safix set.",
        bulleted(.entries)
    )]
    PromptNeedsTerminal {
        /// The entries, in the order they would be asked for.
        entries: Vec<String>,
    },

    /// A required entry asked for by `run` was answered with nothing.
    #[error("{entry} is required and was answered with nothing; nothing was decrypted or started")]
    AnswerEmpty {
        /// The entry.
        entry: String,
    },

    /// A presence group is not satisfied by the selection.
    #[error("{rule} of these entries must hold a value:{}", bulleted(.entries))]
    PresenceViolated {
        /// `at least one` or `exactly one`.
        rule: &'static str,
        /// The group's members, in name order.
        entries: Vec<String>,
    },

    /// A stored value is not in the encoding its declaration names.
    #[error("the value of {entry} is not valid {encoding}")]
    EncodingInvalid {
        /// The entry.
        entry: String,
        /// The declared encoding.
        encoding: String,
    },

    /// A declared field could not be selected out of a structured value.
    #[error("{pointer} selects no text value out of {entry}'s {format} document")]
    ExtractionFailed {
        /// The entry being delivered.
        entry: String,
        /// `json` or `ini`.
        format: String,
        /// The pointer naming the field.
        pointer: String,
    },

    /// A value cannot be delivered as the certificate or key it is declared
    /// to be converted to.
    #[error("{entry} cannot be delivered as {kind}: {problem}.\n\n{}", .problem.remedy())]
    KeyUnconvertible {
        /// The entry being delivered or installed.
        entry: String,
        /// The declared type.
        kind: &'static str,
        /// What the value holds instead, named from a fixed list.
        problem: crate::key_format::KeyProblem,
    },

    /// A composed value references a variable no entry of the profile carries
    /// or that holds no value, its references form a cycle, or its template
    /// does not parse.
    #[error("{entry} cannot be composed: {problem}")]
    CompositionUnresolved {
        /// The composed entry.
        entry: String,
        /// Which of those it is, naming the reference or what the template
        /// parser objected to.
        problem: String,
    },

    /// A value bound for the environment contains a NUL byte.
    #[error(
        "{entry} holds a NUL byte, which no environment variable can carry.\n\n\
        Declare as_path = true for it in safix.toml to deliver it as a file."
    )]
    ValueNotEnvironmentSafe {
        /// The entry.
        entry: String,
    },

    /// A value cannot be written in the format that was asked for.
    #[error("{entry} cannot be written as {format}: {reason}")]
    ValueNotRepresentable {
        /// The entry.
        entry: String,
        /// The format.
        format: &'static str,
        /// What the format cannot carry, and which formats can.
        reason: &'static str,
    },

    /// `env` was asked for an entry that is delivered as a file.
    #[error(
        "{entry} is delivered as a file, which only safix run can provide:\n\
        nothing would remove the file once safix env had returned."
    )]
    PathNotDeliverable {
        /// The entry.
        entry: String,
    },

    /// `env` was about to print values to a terminal.
    #[error(
        "safix env writes values, and its standard output is a terminal.\n\n\
        Pipe it, redirect it, or pass --allow-terminal to print them anyway;\n\
        safix view shows one value on a terminal."
    )]
    EnvToTerminal,

    /// `env --format gha` ran with no runner environment file.
    #[error("--format gha appends to the file GITHUB_ENV names, and GITHUB_ENV is unset or empty")]
    GithubEnvUnset,

    /// The command `run` was asked to start could not be started.
    #[error("could not start {command}: {reason}")]
    CommandUnavailable {
        /// The command word, as given.
        command: String,
        /// `not found` or `not executable`, or the operating system's answer.
        reason: String,
        /// The status `run` exits with: 127 or 126.
        status: i32,
    },

    /// An import source holds a construct its readers disagree on, or is not
    /// the shape the reader takes. Carries the line and key, never a value.
    #[error("{}", prose::import_source_unparsable(*.line, .key.as_deref(), .reason))]
    ImportSourceUnparsable {
        /// The line the refused construct starts on, for a dotenv source.
        line: Option<usize>,
        /// The key, where one was read before the refusal.
        key: Option<String>,
        /// What was refused, and the rewrite that every reader agrees on.
        reason: String,
    },

    /// An import source is not a regular file safix will read.
    #[error("{path} is not read as an import source: {reason}")]
    ImportSourceNotRegular {
        /// The path as given.
        path: String,
        /// What it is instead.
        reason: &'static str,
    },

    /// A source key cannot become an entry that `run` would deliver.
    #[error("{key}{}: {reason}", prose::on_line(*.line))]
    ImportKeyUnmappable {
        /// The key, as written.
        key: String,
        /// Its line in a dotenv source.
        line: Option<usize>,
        /// Why it cannot be declared or delivered.
        reason: &'static str,
    },

    /// Source keys that no declaration covers.
    #[error("{}", prose::import_undeclared(.keys, .remedy))]
    ImportUndeclared {
        /// Each key, with its line where the source has lines.
        keys: Vec<String>,
        /// The remedies that apply to these declarations.
        remedy: String,
    },

    /// A source key matches an entry whose value is derived, not stored.
    #[error(
        "{key} is delivered as {entry}, whose value is composed or extracted from other \
        entries rather than stored; import the entries it is made from instead"
    )]
    ImportEntryDerived {
        /// The source key.
        key: String,
        /// The entry it matched.
        entry: String,
    },

    /// `--declare` with declarations that are nix code.
    #[error(
        "--declare adds entries to safix.toml, and these declarations are nix code, which \
        safix does not edit.\n\nAdd the declarations the refusal without --declare prints, \
        or point the nix surface at a safix.toml with flake.safix.declarationFile."
    )]
    ImportDeclareNeedsFile,

    /// `--delete-source` with standard input as the source.
    #[error("--delete-source deletes a file, and the source is standard input")]
    ImportDeleteFromStream,

    /// Keys remain whose only copy may be the source.
    #[error("{}", prose::import_delete_unaccounted(file, keys))]
    ImportDeleteUnaccounted {
        /// The source file, which is kept.
        file: String,
        /// Each key not accounted for, with why.
        keys: Vec<String>,
    },

    /// A committed entry does not decrypt to the source's bytes.
    #[error(
        "{entry} in {file} does not decrypt to the value the source holds, so {source_file} \
        was kept"
    )]
    ImportVerificationFailed {
        /// The entry.
        entry: String,
        /// The file holding it.
        file: String,
        /// The source file, which is kept.
        source_file: String,
    },

    /// The source is not the file that was read.
    #[error("{file} changed after it was read, so it was kept")]
    ImportSourceChanged {
        /// The source file.
        file: String,
    },

    /// No confirmation to delete, and no `--yes`.
    #[error(
        "every key is in custody, and {file} was kept: deleting it needs a confirmation on a \
        terminal, or --yes"
    )]
    ImportDeleteUnconfirmed {
        /// The source file.
        file: String,
    },

    /// `init` found declarations already in place.
    #[error("{file} already declares this project's secrets; init writes nothing over it")]
    InitDeclarationsExist {
        /// The declaration file.
        file: String,
    },

    /// `set --missing` without a terminal to prompt on.
    #[error(
        "set --missing prompts for each value on a terminal, and standard input is not one.\n\n\
        safix import - reads several values from a stream, each under its own key."
    )]
    MissingNeedsTerminal,

    /// A value-revealing verb ran without the reason the settings require.
    #[error("safix {verb} needs a reason before it reveals a value: {required}.\n\n{remedy}")]
    ReasonRequired {
        /// The verb that refused.
        verb: &'static str,
        /// The setting that required the reason, and the agent variable that
        /// matched where detection fired.
        required: String,
        /// How to supply one.
        remedy: &'static str,
    },

    /// The reason given cannot be recorded as one.
    #[error(
        "the reason given {problem}. A reason is one line of printable text, at most 512 bytes; \
        it is recorded in the access log as given"
    )]
    ReasonUnusable {
        /// What is wrong with it, never the text itself.
        problem: &'static str,
    },

    /// The access log could not be appended to and the user config fails closed.
    #[error(
        "the access log {path} could not be written: {cause}.\n\nNothing was decrypted. Make the \
        log writable, or set on_failure = \"warn\" under [access_log] in {config} to reveal values \
        without a record when it cannot be written."
    )]
    AccessLogUnwritable {
        /// The log file.
        path: String,
        /// Why it could not be written.
        cause: String,
        /// The user config file that would carry the setting.
        config: String,
    },

    /// The user config cannot be used.
    #[error(
        "{path}: {problem}.\n\nThis file is the only place that can turn the access log off, move \
        it, or lower the reason requirement, so nothing is revealed until it is fixed or removed."
    )]
    UserConfigUnusable {
        /// The config file, or the path it names.
        path: String,
        /// What is wrong with it.
        problem: String,
    },

    /// `safix provider` was started with a terminal on standard input or
    /// standard output.
    #[error(
        "safix provider speaks the secretspec provider protocol on standard input and output, and \
        one of them is a terminal.\n\nsecretspec starts it. To let secretspec find it, run \
        `safix provider register`."
    )]
    ProviderOnTerminal,

    /// The repository a provider session would read is not on the user's
    /// provider-roots list.
    #[error(
        "{root} is not on your provider-roots list, so the secretspec provider does not serve \
        it.\n\nTo allow it:\n  safix provider allow {root}"
    )]
    ProviderRootNotAllowed {
        /// The repository root.
        root: String,
    },

    /// The provider-roots list cannot be trusted.
    #[error(
        "{path}: {problem}.\n\nThe provider-roots list decides which repositories secretspec may \
        read through safix, so it must be a regular file you own that nobody else can write, in \
        directories nobody else can write."
    )]
    ProviderRootsUnsafe {
        /// The file, or the ancestor that fails the rule.
        path: String,
        /// What is wrong with it.
        problem: String,
    },

    /// A provider claim for the `safix` scheme exists and says something else.
    #[error(
        "{path} already registers a provider for safix:// and it differs from this one.\n\n\
        Remove it or make it match, then run `safix provider register` again."
    )]
    ProviderClaimConflict {
        /// The existing claim file.
        path: String,
    },

    /// A path safix was about to read or write under a repository root passes
    /// through a symbolic link, a `.git` directory or a component that is not
    /// a plain name, or the root `SAFIX_REPO_ROOT` or `SAFIX_VAULT_ROOT` names is
    /// itself reached through a symbolic link.
    ///
    /// Raised by the path resolution every verb shares, before any subprocess
    /// touches the path and before any staging is created, so nothing is
    /// minted, encrypted, written or read.
    #[error(
        "{}",
        prose::storage_path_unwalkable(root, path, at, reason, *in_vault, resolved.as_deref())
    )]
    StoragePathUnwalkable {
        /// The root the path is relative to: the repository's, or the
        /// vault's, as it was named.
        root: String,
        /// The path as the declarations name it; the root itself when the
        /// root is what is reached through a link.
        path: String,
        /// The path up to and including the component that stopped the walk.
        at: String,
        /// What that component is.
        reason: &'static str,
        /// Whether `root` is a declared vault's rather than the repository's.
        in_vault: bool,
        /// What the named root resolves to, when the root itself is reached
        /// through a symbolic link; nothing otherwise.
        resolved: Option<String>,
    },

    /// A mapping of an entry another store moved for was not written, because
    /// another mapping of the same entry could not be read and its store may
    /// have moved too.
    #[error("{}", prose::sync_group_incomplete(mapping, unjudged))]
    SyncGroupIncomplete {
        /// The mapping that was not written.
        mapping: String,
        /// The mappings of the same entry that could not be read.
        unjudged: Vec<String>,
    },

    /// A preview cannot assume the result of a proposed clan import.
    #[error("{}", prose::sync_preview_depends_on_clan(mapping))]
    SyncPreviewDependsOnClan {
        /// The store mapping that reads the pending import.
        mapping: String,
    },

    /// A store would pull, conflicts, or failed to confirm a rotated copy.
    #[error("{}", prose::sync_copy_unconfirmed(mapping))]
    SyncCopyUnconfirmed {
        /// The affected mapping.
        mapping: String,
    },

    /// A mapping was not written because safix's own write path refused the
    /// value another mapping of the same entry pulled.
    #[error("{}", prose::sync_group_pull_refused(mapping, pulled_by))]
    SyncGroupPullRefused {
        /// The mapping that was not written.
        mapping: String,
        /// The mapping whose pull safix refused.
        pulled_by: String,
    },

    /// A two-way mapping's two sides differ, and the record of what they last
    /// agreed on cannot be read, so which side moved is unknown.
    #[error("{}", prose::sync_memory_unreadable(mapping, address, reason))]
    SyncMemoryUnreadable {
        /// The mapping that was not judged.
        mapping: String,
        /// Its address in the store.
        address: String,
        /// What is wrong with the record.
        reason: &'static str,
    },

    /// The values `run` was asked to mask, with their encoded forms, are more
    /// than the masking automaton holds.
    #[error(
        "the values to mask in the command's output, with their encoded forms, hold more \
        than {limit} bytes together; nothing was started.\n\n\
        Largest:{}\n\n\
        Declare these redact = false, leave them out of the selection, or run without \
        --redact.",
        prose::bulleted(.entries)
    )]
    RedactionTooLarge {
        /// The entries whose forms are largest, until what remains fits.
        entries: Vec<String>,
        /// The limit, in bytes.
        limit: usize,
    },

    /// A credential command's selection delivers none of the variables its
    /// protocol requires.
    #[error(
        "safix credential {protocol} answers with the entries the selection delivers as{}\n\n\
        and the selection delivers none of them. Declare the entry under that variable, \
        with `variable = \"…\"` if its key spells another, and select it.",
        prose::bulleted(.variables)
    )]
    CredentialVariableMissing {
        /// `aws`, `cargo` or `terraform`.
        protocol: &'static str,
        /// The variables it reads.
        variables: Vec<String>,
    },

    /// A credential command's standard output is a terminal.
    #[error(
        "safix credential {protocol} answers its tool on standard output, and standard \
        output is a terminal; nothing was decrypted.\n\n\
        Configure the tool to run it, or use safix get or safix view to read a value."
    )]
    CredentialToTerminal {
        /// `aws`, `cargo` or `terraform`.
        protocol: &'static str,
    },

    /// A tool asked a credential command to store or remove a credential.
    #[error(
        "{protocol} asked safix to {operation} a credential, and safix stores a value only \
        through safix set and removes none on a tool's request; nothing was written."
    )]
    CredentialWriteRefused {
        /// `terraform`.
        protocol: &'static str,
        /// `store` or `forget`.
        operation: &'static str,
    },

    /// An age plugin recipient whose plugin the declarations do not name.
    #[error("{}", prose::recipient_kind_undeclared(recipient, plugin, declared))]
    RecipientKindUndeclared {
        /// The recipient that was given.
        recipient: String,
        /// The plugin its type names, `age-plugin-<plugin>`.
        plugin: String,
        /// Every plugin the declarations do name.
        declared: Vec<String>,
    },

    /// An `ssh-rsa` recipient smaller than age and sops encrypt to.
    #[error("{}", prose::rsa_recipient_too_small(recipient, *bits))]
    RsaRecipientTooSmall {
        /// The recipient that was given.
        recipient: String,
        /// Its modulus size in bits.
        bits: usize,
    },

    /// A tagged recipient in a raw age file, under an age that writes the
    /// stanza form linking files to their recipient.
    #[error("{}", prose::tag_recipient_needs_age(path, found))]
    TagRecipientNeedsAge {
        /// The file being written.
        path: String,
        /// The version the age that would write it reported.
        found: String,
    },

    /// A tagged recipient in a SOPS file, under a sops that does not parse
    /// tagged recipients itself.
    #[error("{}", prose::tag_recipient_needs_sops(path, found))]
    TagRecipientNeedsSops {
        /// The file being written.
        path: String,
        /// The version the sops that would write it reported.
        found: String,
    },

    /// `safix enroll --plugin` named the card plugin, which the card ceremony
    /// enrolls.
    #[error("{}", prose::PLUGIN_IS_THE_CARD)]
    PluginIsTheCard,

    /// `safix enroll --plugin` has no identity to enroll: the plugin declares
    /// no generator, and no identity file or recipient was given.
    #[error("{}", prose::plugin_no_generator(plugin))]
    PluginNoGenerator {
        /// The declared plugin.
        plugin: String,
    },

    /// A declared plugin's generator exited non-zero or could not be run.
    #[error(
        "age-plugin-{plugin} {arguments} exited {status}; nothing was appended, declared or \
        re-wrapped"
    )]
    PluginGenerateFailed {
        /// The declared plugin.
        plugin: String,
        /// Its declared generator arguments, as one line.
        arguments: String,
        /// Its exit status, 127 when it could not be run.
        status: i32,
    },

    /// What a plugin's generator printed, or an identity file, holds no
    /// recipient this plugin can decrypt.
    #[error("{}", prose::plugin_identity_unreadable(plugin, origin))]
    PluginIdentityUnreadable {
        /// The declared plugin.
        plugin: String,
        /// Where the identity was read from: a path, or the generator.
        origin: String,
    },

    /// `safix enroll --plugin` would declare the key under an anchor that is
    /// not a name, or that the person's declaration already gives another
    /// recipient.
    #[error(
        "the recovery anchor {anchor} {reason} in {file}; nothing was appended, declared or \
        re-wrapped. Name another with --anchor <name>."
    )]
    PluginAnchorUnusable {
        /// The anchor.
        anchor: String,
        /// The person's declaration.
        file: String,
        /// What is wrong with it.
        reason: &'static str,
    },

    /// `safix enroll --plugin` was given a tagged recipient for a plugin
    /// release that cannot open the `p256tagv2` stanzas a tagged write
    /// produces.
    #[error("{}", prose::tag_recipient_plugin_unsupported(plugin, found, needed.as_deref()))]
    TagRecipientPluginUnsupported {
        /// The declared plugin.
        plugin: String,
        /// The version it reported, empty when it reported none.
        found: String,
        /// The first release known to decrypt `p256tagv2`, if any is.
        needed: Option<String>,
    },

    /// A store target's projected declaration does not carry the shape its
    /// nix module types it as.
    #[error("{}", prose::store_declaration_unreadable(option, mapping.as_deref(), cause))]
    StoreDeclarationUnreadable {
        /// The option the target is declared under.
        option: &'static str,
        /// The mapping whose store half did not read, or none for the target's
        /// own settings.
        mapping: Option<String>,
        /// What the deserializer objected to.
        cause: String,
    },

    /// `secret-tool` could not be run.
    #[error("{}", prose::secret_service_unavailable(program))]
    SecretServiceUnavailable {
        /// The program that was reached for.
        program: String,
        /// The underlying failure.
        #[source]
        cause: io::Error,
    },

    /// `secret-tool` ran and reached no Secret Service.
    #[error("{}", prose::secret_service_unreachable(output))]
    SecretServiceUnreachable {
        /// What `secret-tool` said, verbatim.
        output: String,
    },

    /// The collection holding a mapped item is locked.
    #[error("{}", prose::secret_service_locked(address, unlock, output))]
    SecretServiceLocked {
        /// The address, as `name=value` pairs.
        address: String,
        /// The command that asks the operator's keyring to unlock.
        unlock: String,
        /// What `secret-tool` said, verbatim.
        output: String,
    },

    /// A mapping's attributes match more than one item.
    #[error("{}", prose::secret_service_ambiguous(address, *items))]
    SecretServiceAmbiguous {
        /// The address, as `name=value` pairs.
        address: String,
        /// How many items it matched.
        items: usize,
    },

    /// A write would add a second item beside one carrying more attributes.
    #[error("{}", prose::secret_service_not_exact(address, extra))]
    SecretServiceNotExact {
        /// The address, as `name=value` pairs.
        address: String,
        /// The attributes the item carries that the mapping does not declare.
        extra: Vec<String>,
    },

    /// `secret-tool` refused over one address.
    #[error("{}", prose::secret_service_command_failed(address, arguments, output))]
    SecretServiceCommandFailed {
        /// The address it refused over.
        address: String,
        /// The argument vector it was run with, which carries no value.
        arguments: String,
        /// What it said, verbatim.
        output: String,
    },

    /// A mapping that pulls met no item, or an empty one.
    #[error("{}", prose::secret_service_item_absent(mapping, address, mode, *empty))]
    SecretServiceItemAbsent {
        /// The mapping's identifier.
        mapping: String,
        /// The address, as `name=value` pairs.
        address: String,
        /// The mapping's mode.
        mode: &'static str,
        /// Whether an item was there and held an empty value.
        empty: bool,
    },

    /// A password manager's own command could not be run at all.
    #[error("{}", prose::manager_unavailable(store, target, program, variable))]
    ManagerUnavailable {
        /// The store's name, as its vendor spells it.
        store: &'static str,
        /// The target word `sync` and `audit` name it by.
        target: &'static str,
        /// The program that was reached for.
        program: String,
        /// The variable that points safix at another program.
        variable: &'static str,
        /// The underlying failure.
        #[source]
        cause: io::Error,
    },

    /// A password manager's own command says nobody is signed in, so no side of
    /// any mapping was read.
    #[error("{}", prose::manager_signed_out(store, remedy, output))]
    ManagerSignedOut {
        /// The store's name, as its vendor spells it.
        store: &'static str,
        /// The command the operator runs to sign in, as its vendor documents it.
        remedy: String,
        /// The command's own words, verbatim.
        output: String,
    },

    /// A password manager's local copy could not be brought up to date with
    /// its service, so no side of any mapping was read.
    #[error("{}", prose::manager_refresh_failed(store, remedy, output))]
    ManagerRefreshFailed {
        /// The store's name, as its vendor spells it.
        store: &'static str,
        /// What the operator runs to repair the session.
        remedy: String,
        /// The command's own words, verbatim.
        output: String,
    },

    /// A mapping's address names more than one item, or an item other than
    /// the one declared.
    #[error("{}", prose::manager_item_ambiguous(store, address, why))]
    ManagerItemAmbiguous {
        /// The store's name, as its vendor spells it.
        store: &'static str,
        /// The address as the mapping declares it.
        address: String,
        /// What the store answered instead of one item.
        why: String,
    },

    /// A pulling mapping's store holds nothing to pull at its address.
    #[error("{}", prose::manager_item_absent(store, target, mapping, address, mode, *empty))]
    ManagerItemAbsent {
        /// The store's name, as its vendor spells it.
        store: &'static str,
        /// The target word, for the remedy's mode.
        target: &'static str,
        /// The mapping being converged.
        mapping: String,
        /// The address the store holds nothing at.
        address: String,
        /// The mapping's mode, which is what makes the store the source.
        mode: &'static str,
        /// Whether an item is there and holds no value, rather than no item.
        empty: bool,
    },

    /// A write a store can only make by deleting something, or cannot make at
    /// all through a channel that keeps the value private.
    #[error("{}", prose::manager_change_refused(store, address, why, instead))]
    ManagerChangeRefused {
        /// The store's name, as its vendor spells it.
        store: &'static str,
        /// The address the write was for.
        address: String,
        /// Why the store's own command cannot make this write safely.
        why: &'static str,
        /// What the operator does instead.
        instead: String,
    },

    /// A password manager's own command refused over one address.
    #[error("{}", prose::manager_command_failed(store, address, arguments, output))]
    ManagerCommandFailed {
        /// The store's name, as its vendor spells it.
        store: &'static str,
        /// The address it refused over.
        address: String,
        /// The argument vector it was run with, which carries no value.
        arguments: String,
        /// Its own words, verbatim.
        output: String,
    },

    /// A mapping declares a mode its store has no safe channel for.
    #[error("{}", prose::manager_mode_refused(store, mapping, mode, why))]
    ManagerModeRefused {
        /// The store's name, as its vendor spells it.
        store: &'static str,
        /// The mapping.
        mapping: String,
        /// The mode it declares.
        mode: String,
        /// Why the store cannot carry it.
        why: &'static str,
    },

    /// `SAFIX_IDENTITY_ORDER` is not a comma-separated list of identity kinds,
    /// each named once.
    ///
    /// Raised when the run's identities are read, before any child is offered
    /// one.
    #[error("{}", prose::identity_order_invalid(value, reason))]
    IdentityOrderInvalid {
        /// The value as it was set.
        value: String,
        /// What is wrong with it.
        reason: String,
    },

    /// The identity file is passphrase-encrypted and there is no terminal to
    /// read its passphrase from.
    #[error("{}", prose::identity_passphrase_needs_terminal(file))]
    IdentityPassphraseNeedsTerminal {
        /// The encrypted identity file.
        file: String,
    },

    /// age did not decrypt the passphrase-encrypted identity file with the
    /// passphrase typed, or what it decrypted holds no identity.
    #[error("{}", prose::identity_passphrase_rejected(file))]
    IdentityPassphraseRejected {
        /// The encrypted identity file.
        file: String,
    },

    /// No `age-plugin-batchpass` was found to decrypt a passphrase-encrypted
    /// identity file with.
    #[error("{}", prose::identity_passphrase_unsupported(program))]
    IdentityPassphraseUnsupported {
        /// The `age` beside which, or on whose `PATH`, the plugin was looked
        /// for.
        program: String,
    },

    /// safix was about to append an identity to an identity file that is
    /// passphrase-encrypted, which would corrupt it.
    #[error("{}", prose::identity_file_encrypted(file))]
    IdentityFileEncrypted {
        /// The encrypted identity file.
        file: String,
    },

    /// A raw age file's audience holds both hybrid post-quantum and classic
    /// recipients, which age cannot encrypt one file to; nothing was written.
    #[error("{}", prose::raw_age_recipients_mixed(file))]
    RawAgeRecipientsMixed {
        /// The raw age file.
        file: String,
    },

    /// A registered store target's own tool could not be run.
    #[error("{}", prose::store_tool_unavailable(target, program, variable))]
    StoreToolUnavailable {
        /// The target's word.
        target: &'static str,
        /// The program that was reached for.
        program: String,
        /// The variable that names another one.
        variable: &'static str,
        /// The underlying failure.
        #[source]
        cause: io::Error,
    },

    /// A store, a file or an item is in a state the operator has to change
    /// before safix can use it.
    #[error("{}", prose::store_unusable(target, place, reason, remedy))]
    StoreUnusable {
        /// The target's word.
        target: &'static str,
        /// What is unusable, as the declaration names it.
        place: String,
        /// Why, as a clause.
        reason: String,
        /// What the operator does about it, as sentences.
        remedy: String,
    },

    /// A mapping's address names more than one item.
    #[error("{}", prose::store_address_ambiguous(target, address, matches, remedy))]
    StoreAddressAmbiguous {
        /// The target's word.
        target: &'static str,
        /// The address.
        address: String,
        /// What it matched, as a clause.
        matches: String,
        /// How to tell them apart, as sentences.
        remedy: String,
    },

    /// A mapping that pulls met no item, or an empty one.
    #[error("{}", prose::store_item_absent(target, mapping, address, mode, *empty))]
    StoreItemAbsent {
        /// The target's word.
        target: &'static str,
        /// The mapping's identifier.
        mapping: String,
        /// The address.
        address: String,
        /// The mapping's mode.
        mode: &'static str,
        /// Whether an item was there and held an empty value.
        empty: bool,
    },

    /// A mapping declares a mode its target cannot honour.
    #[error("{}", prose::store_mode_refused(target, mapping, mode, reason))]
    StoreModeRefused {
        /// The target's word.
        target: &'static str,
        /// The mapping's identifier.
        mapping: String,
        /// The mode.
        mode: &'static str,
        /// Why not, as a clause.
        reason: String,
    },

    /// A write a target will not make, refused with the store as it was.
    #[error("{}", prose::store_write_refused(target, address, reason, remedy))]
    StoreWriteRefused {
        /// The target's word.
        target: &'static str,
        /// The address.
        address: String,
        /// Why not, as a clause.
        reason: String,
        /// What the operator does about it, as sentences.
        remedy: String,
    },

    /// What a store holds changed between this run's read and its write, and
    /// nothing was written.
    #[error("{}", prose::store_moved(target, address, reason))]
    StoreMoved {
        /// The target's word.
        target: &'static str,
        /// The address.
        address: String,
        /// What changed, as a clause.
        reason: String,
    },

    /// A write a store took that cannot be reported as the declared one: it
    /// replaced another writer's, or left something else than was asked.
    #[error("{}", prose::store_write_contested(target, address, reason, remedy))]
    StoreWriteContested {
        /// The target's word.
        target: &'static str,
        /// The address.
        address: String,
        /// What was found, as a clause.
        reason: String,
        /// What the operator does about it, as sentences.
        remedy: String,
    },

    /// A store did not give back the value just written to it.
    #[error("{}", prose::store_write_not_held(target, address))]
    StoreWriteNotHeld {
        /// The target's word.
        target: &'static str,
        /// The address.
        address: String,
    },

    /// A registered store target's own tool refused over one address.
    #[error("{}", prose::store_tool_failed(target, address, command, output))]
    StoreToolFailed {
        /// The target's word.
        target: &'static str,
        /// The address it refused over.
        address: String,
        /// The command line, which carries no value.
        command: String,
        /// What it said, verbatim.
        output: String,
    },

    /// A secret store's own client could not be run at all.
    #[error("{}", prose::secret_store_unavailable(target, program, variable))]
    SecretStoreUnavailable {
        /// The store target's word.
        target: &'static str,
        /// The program that was reached for.
        program: String,
        /// The variable that names another program.
        variable: &'static str,
        /// The underlying failure.
        #[source]
        cause: io::Error,
    },

    /// A secret store's client is not authenticated, so no side was read.
    #[error("{}", prose::secret_store_signed_out(target, remedy, output))]
    SecretStoreSignedOut {
        /// The store target's word.
        target: &'static str,
        /// The command the operator runs to authenticate.
        remedy: String,
        /// The client's own words, verbatim.
        output: String,
    },

    /// A secret store's client refused over one address.
    #[error(
        "{}",
        prose::secret_store_command_failed(target, address, arguments, output)
    )]
    SecretStoreCommandFailed {
        /// The store target's word.
        target: &'static str,
        /// The address it refused over.
        address: String,
        /// The argument vector it was run with, which carries no value.
        arguments: String,
        /// Its own standard error, verbatim.
        output: String,
    },

    /// A pulling mapping whose store side holds nothing to pull.
    #[error("{}", prose::secret_store_entry_absent(target, mapping, address, mode, *.empty))]
    SecretStoreEntryAbsent {
        /// The store target's word.
        target: &'static str,
        /// The mapping being converged.
        mapping: String,
        /// The address the store holds nothing at.
        address: String,
        /// The mapping's mode, which makes the store the source.
        mode: &'static str,
        /// Whether a secret is there without a value, rather than no secret.
        empty: bool,
    },

    /// A secret store answered in a shape safix does not read.
    #[error("{}", prose::secret_store_answer_unreadable(target, address, reason))]
    SecretStoreAnswerUnreadable {
        /// The store target's word.
        target: &'static str,
        /// The address the answer was about.
        address: String,
        /// What was wrong with it, never quoting a value.
        reason: String,
    },

    /// A value the store's text channel cannot carry.
    #[error("{}", prose::secret_store_value_not_text(target, address))]
    SecretStoreValueNotText {
        /// The store target's word.
        target: &'static str,
        /// The address that was not written.
        address: String,
    },

    /// The store's secret changed between this run's read and its write.
    #[error("{}", prose::secret_store_moved(target, address))]
    SecretStoreMoved {
        /// The store target's word.
        target: &'static str,
        /// The address that was not written.
        address: String,
    },

    /// A secret server is sealed, so no side was read.
    #[error("{}", prose::secret_store_sealed(target, remedy, output))]
    SecretStoreSealed {
        /// The store target's word.
        target: &'static str,
        /// The command the operator runs to unseal it.
        remedy: String,
        /// The client's own words, verbatim.
        output: String,
    },

    /// A value holding bytes the store's channel would change on the way.
    #[error(
        "{}",
        prose::secret_store_value_altered(target, address, channel, bytes)
    )]
    SecretStoreValueAltered {
        /// The store target's word.
        target: &'static str,
        /// The address that was not written.
        address: String,
        /// The channel, as the refusal names it.
        channel: &'static str,
        /// What the value holds that the channel changes.
        bytes: &'static str,
    },

    /// One declared address names more than one secret in the store.
    #[error("{}", prose::secret_store_address_ambiguous(target, address, *.matched))]
    SecretStoreAddressAmbiguous {
        /// The store target's word.
        target: &'static str,
        /// The declared address.
        address: String,
        /// How many secrets answer to it.
        matched: usize,
    },

    /// A value longer than the store keeps in one secret.
    #[error("{}", prose::secret_store_value_too_large(target, address, *.limit))]
    SecretStoreValueTooLarge {
        /// The store target's word.
        target: &'static str,
        /// The address that was not written.
        address: String,
        /// The most bytes the store keeps.
        limit: usize,
    },

    /// A write whose read-back did not answer with the value that was sent.
    #[error("{}", prose::secret_store_write_unverified(target, address))]
    SecretStoreWriteUnverified {
        /// The store target's word.
        target: &'static str,
        /// The address that was written.
        address: String,
    },

    /// A name exists in a store that never returns a value, so it can be
    /// neither compared nor replaced.
    #[error("{}", prose::secret_store_name_exists(target, address, remedy, *.raced))]
    SecretStoreNameExists {
        /// The store target's word.
        target: &'static str,
        /// The address that exists.
        address: String,
        /// The command the operator replaces the value with.
        remedy: String,
        /// Whether the store refused the create, the name having been absent
        /// when this run listed the store.
        raced: bool,
    },

    /// A store's client is older than the first version safix can use.
    #[error(
        "{}",
        prose::secret_store_client_too_old(target, program, variable, found, needed, reason)
    )]
    SecretStoreClientTooOld {
        /// The store target's word.
        target: &'static str,
        /// The program that was run.
        program: String,
        /// The variable that names another program.
        variable: &'static str,
        /// The version it printed.
        found: String,
        /// The first version that serves.
        needed: &'static str,
        /// What that version added.
        reason: &'static str,
    },

    /// A Worker's latest version is not the only one deployed, so a version
    /// built on it would carry what nobody has deployed.
    #[error(
        "{}",
        prose::worker_version_undeployed(address, version, deployed, deploy)
    )]
    WorkerVersionUndeployed {
        /// The address nothing was staged for.
        address: String,
        /// The latest version's id.
        version: String,
        /// Each deployed version, with its share of the traffic.
        deployed: Vec<String>,
        /// The command that deploys the latest version.
        deploy: String,
    },

    /// A Worker's secret exists only in a version nobody has deployed.
    #[error("{}", prose::worker_secret_staged(address, version, deploy))]
    WorkerSecretStaged {
        /// The address that is staged.
        address: String,
        /// The id of the version holding it.
        version: String,
        /// The command that deploys that version.
        deploy: String,
    },

    /// A Worker has a binding of another kind with a mapped secret's name.
    #[error("{}", prose::worker_binding_exists(address, kind, version))]
    WorkerBindingExists {
        /// The address that is taken.
        address: String,
        /// The binding's type, as Cloudflare spells it.
        kind: String,
        /// The id of the version holding it.
        version: String,
    },

    /// A staged version is not the one safix asked for.
    #[error("{}", prose::worker_stage_conflict(address, version, reason))]
    WorkerStageConflict {
        /// The address that was being staged.
        address: String,
        /// The id of the version not to deploy.
        version: String,
        /// What is wrong with it, as a clause.
        reason: String,
    },

    /// Whether a secret was staged as asked could not be established.
    #[error(
        "{}",
        prose::worker_stage_unconfirmed(address, version.as_deref(), reason)
    )]
    WorkerStageUnconfirmed {
        /// The address that was being staged.
        address: String,
        /// The id of the version made, where Cloudflare named one.
        version: Option<String>,
        /// What could not be read, as a clause.
        reason: String,
    },
}

/// The result type this crate returns.
pub type Result<T> = std::result::Result<T, Error>;

#[cfg(test)]
mod tests {

    #[test]
    fn under_a_declaration_file_a_refusal_names_its_tables() {
        let declarations = Declared::File(String::from("safix.toml"));
        let refusals = [
            Error::UnknownUser {
                user: "carol".into(),
                declared: vec!["alice".into()],
                declarations: declarations.clone(),
            },
            Error::UnknownName {
                user: "alice".into(),
                name: "token".into(),
                held: vec!["api_token".into()],
                declarations: declarations.clone(),
            },
            Error::NoDefaultUser {
                login: "zed".into(),
                holders: 2,
                declarations: declarations.clone(),
            },
            Error::NothingToPick {
                user: "alice".into(),
                declarations,
            },
        ];
        for refusal in refusals {
            let rendered = refusal.to_string();
            assert!(!rendered.contains("flake.safix"), "{rendered}");
            assert!(rendered.contains("safix.toml"), "{rendered}");
        }
    }
    use super::*;

    #[test]
    fn a_refusal_naming_a_list_ends_without_a_newline() {
        let refusal = Error::UnknownUser {
            user: "dave".into(),
            declared: vec!["alice".into(), "bob".into(), "carol".into()],
            declarations: Declared::Flake,
        };
        assert_eq!(
            refusal.to_string(),
            "'dave' is not a declared user of flake.safix.users.\n\nDeclared users:\n  - alice\n  - bob\n  - carol"
        );
    }

    #[test]
    fn a_refusal_naming_an_empty_list_ends_at_its_heading() {
        let refusal = Error::UnknownUser {
            user: "dave".into(),
            declared: Vec::new(),
            declarations: Declared::Flake,
        };
        assert!(refusal.to_string().ends_with("Declared users:"));
    }

    #[test]
    fn the_unknown_name_refusal_keeps_the_shell_s_literal_owner_placeholder() {
        let refusal = Error::UnknownName {
            user: "carol".into(),
            name: "api-token".into(),
            held: Vec::new(),
            declarations: Declared::Flake,
        };
        let rendered = refusal.to_string();
        assert!(rendered.contains("flake.safix.users.<owner>.sharedWith.carol.api-token"));
        assert!(rendered.contains("safix list"));
    }

    #[test]
    fn an_unwalkable_path_never_names_an_empty_component() {
        let unwalkable = |root: &str, path: &str, at: &str| {
            super::Error::StoragePathUnwalkable {
                root: root.into(),
                path: path.into(),
                at: at.into(),
                reason: "not a relative path of plain names",
                in_vault: false,
                resolved: None,
            }
            .to_string()
        };
        let rendered = [
            unwalkable("/repo", "/private/repo/safix.toml", ""),
            unwalkable(
                "/repo",
                "/private/repo/safix.toml",
                "/private/repo/safix.toml",
            ),
            unwalkable("/repo", "secrets//x.yaml", "secrets/"),
            unwalkable("", "", ""),
        ];
        for text in &rendered {
            assert!(!text.contains("through ,"), "{text}");
            assert!(!text.contains("  "), "{text}");
            assert!(!text.contains("Replace  "), "{text}");
            assert!(!text.contains("through /"), "{text}");
            assert!(!text.contains("Replace /"), "{text}");
        }
        assert!(rendered[3].starts_with("the empty path under the repository root the current"));
    }
}
