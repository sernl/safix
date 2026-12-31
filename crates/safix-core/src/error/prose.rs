//! The refusals whose message is a page rather than a sentence.
//!
//! Every function here renders one variant of [`Error`](super::Error), and each
//! is the text the retired shell runtime printed for the same refusal, less
//! the `safix: ` prefix the command's reporter adds and less the trailing
//! newline it adds after it. They live beside the enum rather than inside its
//! attributes because a fifteen-line format string is a fifteen-line format
//! string wherever it is written, and the variant list is easier to read as a
//! list.
//!
//! `safix` is spelled out rather than taken from the command: this is the
//! library, and the shell runtime spells its own `$PROG` into the same
//! sentences.

use crate::declared::Declared;
use crate::delegation::Refused;

/// An installation on a machine whose recipient nobody has declared yet.
pub(super) fn machine_pending(machine: &str, printed: bool) -> String {
    let first = if printed {
        format!(
            "In the repository that declares it, set flake.safix.machines.{machine}.recipient\n\
            to the recipient printed above, remove pending, run"
        )
    } else {
        format!(
            "No identity of this host could be read. Set safix.identity.generateKey, or place\n\
            the identity its profile names, and activate again to print its recipient. Then,\n\
            in the repository that declares it, set flake.safix.machines.{machine}.recipient\n\
            to that recipient, remove pending, run"
        )
    };
    format!(
        "'{machine}' is pending: no recipient is declared for it, so nothing is encrypted\n\
        to it and nothing was installed. The secret store is as it was.\n\
        \n\
        {first}\n\
        \n\
        \x20   safix fix\n\
        \n\
        and deploy this host again."
    )
}

/// The one-per-line bulleted continuation the shell writes with `sed 's/^/  - /'`.
///
/// Empty for an empty list, and leading rather than trailing with its newline,
/// so that a message ending in a list and a message ending in a heading with no
/// list under it both end without one.
pub(super) fn bulleted(items: &[String]) -> String {
    items
        .iter()
        .map(|item| format!("\n  - {item}"))
        .collect::<Vec<_>>()
        .concat()
}

/// A bulleted list under the command that supplies its values, or nothing for
/// an empty list.
pub(super) fn bulleted_remedy(items: &[String], remedy: &str) -> String {
    if items.is_empty() {
        return String::new();
    }
    format!("\n\nSupplied by {remedy}:{}", bulleted(items))
}

/// What the stores of the missing entries were asked, or nothing where no
/// store was.
pub(super) fn asked(answers: &[String]) -> String {
    if answers.is_empty() {
        return String::new();
    }
    format!(
        "\n\nThe stores their declarations fall back on hold no such item:{}",
        bulleted(answers)
    )
}

/// An item that is there and empty: not the absence that moves a delivery on
/// to the next store.
pub(super) fn fallback_empty(entry: &str, store: &str, address: &str) -> String {
    format!(
        "{entry} holds no value in safix, and the {store} item at '{address}' is there without a value.\n\
        Nothing was delivered, and no later store was asked: the item exists, so it is not one safix may pass over.\n\
        \n\
        Give the item a value, or delete it if a later store is the one that holds it."
    )
}

/// A host only the repository names, which would be sent the operator's session.
pub(super) fn fallback_server_unconfirmed(
    entry: &str,
    store: &str,
    mapping: &str,
    server: &str,
    variable: &str,
    set: bool,
) -> String {
    let said = if set {
        "names another server"
    } else {
        "is not set"
    };
    format!(
        "{entry} holds no value in safix, and this repository says to read it from {store} at '{server}'. {variable} {said}.\n\
        No store was contacted: your {store} session would go to a server the repository chose, and nothing outside it says that server is yours.\n\
        \n\
        If it is, export {variable} with that address and run this again. Otherwise store the value on purpose, with safix sync {store} {mapping}, which contacts that server too."
    )
}

/// A client that would be configured by a file the repository holds.
pub(super) fn fallback_config_in_repository(
    entry: &str,
    store: &str,
    mapping: &str,
    origin: &str,
    path: &str,
) -> String {
    format!(
        "{entry} holds no value in safix, and the {store} client would read its configuration from this repository: {origin} leads it to '{path}'.\n\
        No store was contacted: such a file decides which server is sent your session, and can name a program the client runs.\n\
        \n\
        Keep the client's configuration outside the repository, or store the value on purpose, with safix sync {store} {mapping}."
    )
}

/// The provider's refusal of an entry that rests on a store.
pub(super) fn fallback_not_served(entry: &str) -> String {
    format!(
        "{entry} holds no value in safix, and the secretspec provider reads no other store.\n\
        \n\
        Store it with safix sync or safix set, or run the command under safix run, which reads it \
        from the stores its declaration names."
    )
}

/// The declarations evaluated to a shape this runtime does not read, which is
/// what a command and a flake module of two releases look like to each other.
pub(super) fn nix_schema_mismatch(attribute: &str, cause: &str) -> String {
    format!(
        "{attribute} evaluated to a shape this runtime does not read: {cause}\n\
        \n\
        This command is safix {version}, and it reads the declarations of that release's\n\
        flake module alone. Where the flake pins another release, bring both to one:\n\
        point the safix input at the release this command is from and run\n\
        \n\
        \x20   nix flake update safix\n\
        \n\
        or install the command of the release the input pins.",
        version = env!("CARGO_PKG_VERSION"),
    )
}

/// The recipient-drift refusal, whose two lists are each present or absent.
pub(super) fn drifted(file: &str, extra: &[String], missing: &[String]) -> String {
    let mut message = format!("{file} is not encrypted to the audience declared for it.\n\n");
    if !extra.is_empty() {
        message.push_str("Can open it and is not in its audience:");
        message.push_str(&bulleted(extra));
        message.push_str("\n\n");
    }
    if !missing.is_empty() {
        message.push_str("Is in its audience and cannot open it:");
        message.push_str(&bulleted(missing));
        message.push_str("\n\n");
    }
    message.push_str(
        "Nothing was written. A value set now would be wrapped for the recipients\n\
        above rather than for the declared audience, and this command commits what\n\
        it writes, so a reader the audience no longer names would read a value\n\
        minted after their removal straight out of git history.\n\
        \n\
        Re-wrap the file to its declared audience, review the diff, then re-run:\n\
        \n\
        \x20   safix fix\n",
    );
    message.push_str("    git diff -- ");
    message.push_str(file);
    message
}

/// A name with nothing to mint it, or one another person's generator mints.
///
/// The second never names `safix set`: that would replace by hand a value its
/// owner's declaration says is minted.
pub(super) fn no_generator(user: &str, name: &str, minted_by: Option<&str>) -> String {
    if let Some(owner) = minted_by {
        return format!(
            "'{name}' is generated by {owner}, who granted it to {user}, so {user} has no\n\
            generator to run for it. Nothing was written.\n\
            \n\
            Its value is {owner}'s to mint, where it has none yet:\n\
            \n\
            \x20   safix generate {owner} {name}\n\
            \n\
            or to replace, with everything of {owner}'s derived from it:\n\
            \n\
            \x20   safix generate --regenerate {owner} {name}"
        );
    }
    format!(
        "'{name}' has no generator, so there is nothing to run.\n\
        \n\
        A generator is declared on the entry, beside its mode and its path:\n\
        \n\
        \x20   generator.script = \"openssl rand -base64 32\";\n\
        \x20   generator.runtimeInputs = [ \"openssl\" ];\n\
        \n\
        Only a value you are free to choose can have one. A credential some\n\
        server already knows is set by hand:\n\
        \n\
        \x20   safix set {user} {name}"
    )
}

/// A tag that selected nothing, which would otherwise be a run reporting no
/// generator over a rotation the operator believes happened.
pub(super) fn unknown_tag(user: &str, unknown: &[String], carried: &[String]) -> String {
    let named = unknown
        .iter()
        .map(|tag| format!("'{tag}'"))
        .collect::<Vec<_>>()
        .join(", ");
    let mut message = format!(
        "no generator of {user}'s carries the tag {named}, so nothing would run.\n\nNothing was \
         written."
    );
    if carried.is_empty() {
        message.push_str(
            " None of their generators carries a tag; a tag is declared in\n\
            generator.tags on the entry the generator is declared on.",
        );
    } else {
        message.push_str(" The tags their generators carry:");
        message.push_str(&bulleted(carried));
    }
    message
}

/// A run order carrying a cycle, which is an order no walk can start.
///
/// The path is spelled as the resolver spells its own — each generator quoted,
/// joined by arrows, closing on the name it re-enters — so an operator who has
/// seen one refusal reads the other without translating it.
pub(super) fn generator_cycle(user: &str, cycle: &[String]) -> String {
    let path = cycle
        .iter()
        .map(|node| format!("'{node}'"))
        .collect::<Vec<_>>()
        .join(" -> ");
    format!(
        "the run order for flake.safix.users.{user} carries a cycle of generators:\n\
        {path}. Nothing can run first, so nothing runs.\n\
        \n\
        Nothing was written. The order is flake.safix.lib.generatorPlan's and\n\
        this runtime derives none of its own: a cycle is refused at evaluation,\n\
        and the generators inside one are left out of the order rather than\n\
        placed in it. An order carrying one therefore did not come from that\n\
        refusal — a stand-in for nix, or a program that built the plan itself.\n\
        \n\
        Refused before the first generator rather than at the one that cannot\n\
        read its input, because this command commits each generator as it goes: a\n\
        cycle met part-way through a run has already committed values and cannot\n\
        finish, and a committed value is a distributed one."
    )
}

/// Minting an identity for somebody else, on this machine.
pub(super) fn keygen_for_someone_else(user: &str) -> String {
    format!(
        "'{user}' is not you, and this writes a private key into your own\n\
        identity file.\n\
        \n\
        An age identity is custody: everything encrypted to its public half is\n\
        readable by whoever holds this private half. Minting one for another\n\
        person on your machine means you hold their key, which is the opposite of\n\
        the independent custody this package is built on. They should run this\n\
        themselves and hand you the public half.\n\
        \n\
        If you have decided otherwise anyway, say so:\n\
        \n\
        \x20   safix keygen --for-someone-else {user}"
    )
}

/// `age-keygen` minted a kind of identity other than the one asked for.
pub(super) fn keygen_kind_mismatch(program: &str, requested: &str, minted: &str) -> String {
    format!(
        "age-keygen minted a {minted} identity;\n\
        a {requested} one was asked for, and nothing was appended.\n\
        \n\
        The age-keygen run was {program}.\n\
        \n\
        safix asks age-keygen for the kind by name, with -pq=true or -pq=false,\n\
        wherever it accepts them, and reads the recipient back before writing\n\
        anything. An age-keygen older than age 1.3.0 has no -pq and mints only\n\
        classic X25519 identities. Point SAFIX_AGE_KEYGEN at the age-keygen of\n\
        age 1.3.0 or later, which mints either kind on request."
    )
}

/// `--show` was asked and no identity has been minted on this machine yet.
pub(super) fn keygen_no_identity_yet(file: &str) -> String {
    format!(
        "{file} holds no identity yet, so there is no public recipient to\n\
        show.\n\
        \n\
        Mint one first:\n\
        \n\
        \x20   safix keygen"
    )
}

/// A name outside the alphabet a path and a `path_regex` are built from.
pub(super) fn bad_user_name(name: &str, pattern: &str) -> String {
    format!(
        "{name} is not a well-formed user name.\n\
        \n\
        A user name is interpolated into the path of the file their secrets are\n\
        placed in and into the path_regex of a .sops.yaml creation rule, so the\n\
        alphabet excludes everything that could act as a path separator or as a\n\
        regex metacharacter. A widened rule is how a sops updatekeys sweep\n\
        reaches a file it was never meant to touch.\n\
        \n\
        Names match {pattern}, anchored: lowercase letters and digits, then any of\n\
        those plus underscore and hyphen."
    )
}

/// A recipient nothing can decrypt to without a person present.
pub(super) fn hardware_recipient(recipient: &str) -> String {
    let shown: String = recipient.chars().take(20).collect();
    format!(
        "a recipient that needs a physical interaction cannot be the\n\
        primary one.\n\
        \n\
        Decrypting to {shown}...\n\
        needs a person present: a card's PIN and touch, a FIDO2 key's touch, a\n\
        Secure Enclave's fingerprint, or whatever the declared plugin asks for,\n\
        once per file. Activation decrypts non-interactively, so a profile or a\n\
        machine whose own recipient is such a key cannot activate at all — and\n\
        the failure lands at switch time on that machine, not here. A tagged\n\
        recipient (age1tag1, age1tagpq1) is a hardware-held key and counts as one;\n\
        a plugin counts as one unless its declaration says interactive = false.\n\
        \n\
        Such a key belongs in the same person's recoveryRecipients, which is\n\
        additive: every file their audience names is encrypted to it as well as\n\
        to recipient, so the key opens their files after the activation key is\n\
        lost and is needed at no other time.\n\
        \n\
        Pass their software recipient here, then enroll the key with\n\
        safix enroll (a YubiKey) or safix enroll --plugin <name>."
    )
}

/// A recipient of no shape safix encrypts to.
pub(super) fn bad_recipient(recipient: &str) -> String {
    format!(
        "{recipient} is not a well-formed recipient.\n\
        \n\
        safix encrypts to an age X25519 recipient (age1 and 58 bech32\n\
        characters), a hybrid post-quantum one (age1pq1 and 1952), a tagged\n\
        hardware one (age1tag1 or age1tagpq1), a declared age plugin's\n\
        (age1<plugin>1), an ssh-ed25519 or ssh-rsa public key, or a PGP\n\
        fingerprint (pgp: and 40 or 64 uppercase hex digits). Every age form is\n\
        bech32, checksum included (no 1, b, i or o after the type), so a\n\
        mistyped character is caught here. This checks the shape and nothing\n\
        else: whether anyone holds the private half is not knowable from here.\n\
        \n\
        They mint one with safix keygen on their own machine, or convert an\n\
        ed25519 ssh key they already hold:\n\
        \n\
        \x20   ssh-to-age -i ~/.ssh/id_ed25519.pub"
    )
}

/// Declaring somebody the declarations already name.
pub(super) fn already_declared(user: &str) -> String {
    format!(
        "{user} is already a declared user.\n\
        \n\
        Editing an existing person is not what this does.\n\
        \n\
        What they hold is safix list {user}; changing their recipient is an edit to\n\
        flake.safix.users.{user}.recipient followed by safix fix, which re-wraps every\n\
        file their audience names and is explicitly not revocation."
    )
}

/// `--host` with nothing configured to receive it.
pub(super) const HOST_WITHOUT_HOOK: &str = "\
--host was given and flake.safix.onboardingHook is unset.

safix scaffolds a person's custody declaration and regenerates the recipient
policy. Attaching an account on a host is not one of those: allocating an
identifier, writing a per-host account module and editing that host's imports
are all properties of one consumer's module tree, and safix has no way to know
its shape.

Set the hook, which receives the name, the recipient and every --host given,
and runs after the scaffolding is committed:

    flake.safix.onboardingHook = ''
      name=\"$1\"
      recipient=\"$2\"
      shift 2
      for host in \"$@\"; do ... ; done
    '';

Or drop --host: onboarding without it succeeds, having done less.";

/// clan is not there, and both verbs stop before touching anything.
pub(super) fn clan_unavailable(program: &str) -> String {
    format!(
        "could not run {program}, and clan is the authority on its own store.\n\
        \n\
        Nothing was transferred. safix does not read, write, encrypt or decrypt\n\
        a file clan placed: every value crosses that boundary through clan's own\n\
        command, in both directions, so a run without it does none of its\n\
        mappings rather than some of them. A run that did some would report the\n\
        rest as unchanged, which is a claim about a side it never looked at.\n\
        \n\
        Install clan, or name the one to use in SAFIX_CLAN."
    )
}

/// The clan half of a mapping names something clan does not have.
pub(super) fn clan_var_unknown(
    mapping: &str,
    machine: &str,
    generator: &str,
    file: &str,
) -> String {
    format!(
        "the mapping '{mapping}' names a var clan does not have.\n\
        \n\
        \x20   machine     {machine}\n\
        \x20   generator   {generator}\n\
        \x20   file        {file}\n\
        \n\
        Evaluation could not have caught this. The clan half of a mapping lives\n\
        in another flake, and the only thing that can answer whether it resolves\n\
        is clan itself.\n\
        \n\
        Check the three names against clan's own list:\n\
        \n\
        \x20   clan vars list {machine}"
    )
}

/// clan refused, and what it said is carried rather than reworded.
pub(super) fn clan_command_failed(
    mapping: &str,
    machine: &str,
    var_id: &str,
    output: &str,
) -> String {
    format!(
        "clan refused {machine} {var_id}, transferring the mapping '{mapping}'.\n\
        \n\
        clan said:\n\
        \n\
        {output}"
    )
}

/// A mapping name nothing declares.
pub(super) fn unknown_mapping(mapping: &str, declared: &str) -> String {
    if declared.is_empty() {
        return format!(
            "'{mapping}' is not a declared mapping, and no mapping is declared.\n\
            \n\
            A mapping is a declaration rather than an argument. Declare one under\n\
            flake.safix.bridge.mappings, naming both endpoints and a direction."
        );
    }
    format!(
        "'{mapping}' is not a declared mapping.\n\
        \n\
        Declared: {declared}"
    )
}

/// A mirror mapping name nothing declares.
///
/// Separate from [`unknown_mapping`] rather than sharing it, because the empty
/// case has to name the option the operator would declare one under and the two
/// surfaces have different ones.
pub(super) fn unknown_sync_mapping(mapping: &str, option: &str, declared: &str) -> String {
    if declared.is_empty() {
        return format!(
            "'{mapping}' is not a declared mapping, and no mapping is declared.\n\
            \n\
            A mapping is a declaration rather than an argument. Declare one under\n\
            {option}, naming both endpoints and a mode."
        );
    }
    format!(
        "'{mapping}' is not a declared mapping.\n\
        \n\
        Declared: {declared}"
    )
}

/// A named mapping is declared with a direction the `--direction` filter does
/// not accept.
pub(super) fn mapping_wrong_direction(mapping: &str, actual: &str, filter: &str) -> String {
    format!(
        "the mapping '{mapping}' is declared {actual}, not {filter}.\n\
        \n\
        --direction {filter} narrows the run to mappings declared with that\n\
        value; '{mapping}' is declared {actual} instead. Drop --direction to\n\
        act on it, or narrow to its own direction with --direction {actual}."
    )
}

/// A word `sync` and `audit` read as a target keyword was given where a
/// mapping name belongs.
pub(super) fn reserved_mapping_word(word: &str) -> String {
    format!(
        "'{word}' is a target keyword, not a mapping name.\n\
        \n\
        sync and audit read clan, keepassxc, pass, bitwarden and 1password as\n\
        target keywords, never as mapping names — no declared mapping may be\n\
        named any of them, or 'all'.\n\
        Name the mapping you meant, or drop it to act on every mapping of the\n\
        target already named."
    )
}

/// A mapping name was given to `sync` or `audit` before any target was named.
pub(super) fn mapping_name_needs_target(verb: &str, name: &str) -> String {
    format!(
        "'{name}' was read as a mapping name, and no target was named first.\n\
        \n\
        A mapping name may follow a target on {verb}, never stand alone: a\n\
        mapping id may be declared under more than one target's namespace, so\n\
        guessing which one a bare name belongs to would be ambiguous exactly\n\
        when it matters. Name a target first, one of clan, keepassxc, pass,\n\
        bitwarden or 1password:\n\
        \n\
        \x20   safix {verb} <target> {name}"
    )
}

/// `--direction` was given to a target other than `clan`.
pub(super) fn direction_on_wrong_target(target: &str) -> String {
    format!(
        "--direction is refused on {target}.\n\
        \n\
        Only the clan target accepts --direction, because a mapping on any other\n\
        target declares a mode rather than a direction, and a mode narrows a run by\n\
        being named rather than by a run-time flag. Drop --direction, or name\n\
        the clan target instead."
    )
}

/// An export whose source entry has nothing in it.
///
/// The remedy that leads is the one that applies: naming `safix set` first for
/// an entry a generator mints would be telling the operator to type a value the
/// declarations say is minted.
pub(super) fn source_has_no_value(
    mapping: &str,
    user: &str,
    name: &str,
    file: &str,
    minted_by: Option<&str>,
) -> String {
    let remedy = if let Some(owner) = minted_by.filter(|owner| *owner != user) {
        format!("\x20   safix generate {owner} {name}")
    } else if minted_by.is_some() {
        format!(
            "\x20   safix generate {user} {name}\n\
            \n\
            or, if this value is not to be minted after all, set it by hand:\n\
            \n\
            \x20   safix set {user} {name}"
        )
    } else {
        format!(
            "\x20   safix set {user} {name}\n\
            \n\
            or, if a generator should mint it, declare one and run:\n\
            \n\
            \x20   safix generate {user} {name}"
        )
    };
    format!(
        "the mapping '{mapping}' exports {name} for {user}, which holds no value yet.\n\
        \n\
        {file} holds no value for it. Evaluation could not have caught this: an\n\
        entry declares where a value lives, not that one is there, and the two\n\
        are the same declaration until something reads the file.\n\
        \n\
        Put a value there first:\n\
        \n\
        {remedy}"
    )
}

/// An export whose source the operator cannot open.
pub(super) fn source_unreadable(mapping: &str, user: &str, name: &str, file: &str) -> String {
    format!(
        "the mapping '{mapping}' exports {name} for {user}, and {file} did not\n\
        decrypt. sops has said why, above this.\n\
        \n\
        The mapping is refused rather than transferred. A value that cannot be\n\
        read cannot be verified, and pushing an unverifiable value into another\n\
        store is worse than not pushing it."
    )
}

/// An export into a generator clan already considers stale.
///
/// Both remedies are named because the second is the right one often enough to
/// belong here: a mapping whose clan-side generator keeps being edited is a
/// mapping declared in the wrong direction, and clan is the producer.
pub(super) fn generator_definition_drifted(
    mapping: &str,
    machine: &str,
    generator: &str,
) -> String {
    format!(
        "clan considers the generator '{generator}' on {machine} outdated, so exporting\n\
        the mapping '{mapping}' would write a value clan's next generation replaces.\n\
        \n\
        clan records a validation for each generator and regenerates when the\n\
        recorded one no longer matches the definition. That has already happened\n\
        here, so the next routine\n\
        \n\
        \x20   clan vars generate {machine}\n\
        \n\
        would discard whatever this export wrote, without saying so.\n\
        \n\
        Two ways out. Either bring clan's side back into agreement, by running\n\
        that generation now and accepting the value it mints; or declare this\n\
        mapping clan-to-safix instead, which is the right shape when clan's\n\
        generator is what produces the value.\n\
        \n\
        There is no option that exports anyway. safix has nowhere to record that\n\
        this var is externally supplied, so proceeding would be a silent loss\n\
        rather than an accepted risk."
    )
}

/// A transfer with no clan to transfer with.
pub(super) fn no_clan_flake() -> String {
    "no clan is declared, so there is nothing to transfer with.\n\
    \n\
    Set flake.safix.bridge.clanFlake to the clan this consumer bridges to. It is\n\
    declared once for the consumer rather than once per mapping."
        .to_owned()
}

/// An OTP slot was asked for, and no flag will ever accept the ask.
///
/// The one refusal in this package whose reason is a property of the machine it
/// runs on rather than of the declarations: the fleet's password database is
/// opened by a challenge-response secret on OTP slot 2 of both keys, and writing
/// that slot replaces the secret with one the database has never seen.
pub(super) const OTP_REFUSED: &str = "\
safix enroll does not write, reprogram or delete an OTP slot, under any flag.

A programmed challenge-response slot is what opens a password database, and the
database has no record of the secret it was built with. Writing that slot
replaces the factor and the database stops opening — permanently, for every copy
of it, with no recovery that does not already require what was in it.

The two applets are disjoint. safix drives PIV: a PIN, a PUK, a protected
management key and an age identity in a retired slot, none of which touches OTP.

Extending a challenge-response factor to a second card is a deliberate manual
act with the database's life at stake, and KeePassXC's own enrollment of one is
GUI-only. It is not automated here, and that is a decision rather than an
omission.";

/// Two cards and nothing to choose between them.
pub(super) fn cards_ambiguous(serials: &[String]) -> String {
    format!(
        "more than one card is connected, so there is nothing to enroll unambiguously.\n\
        \n\
        Connected:{}\n\
        \n\
        Name the one you mean:\n\
        \n\
        \x20   safix enroll --serial <serial> [<user>]\n\
        \n\
        Guessing is the one guess with a provisioning at the end of it: the card\n\
        that was not meant would have its PIN, PUK and management key replaced.",
        bulleted(serials)
    )
}

/// No smartcard service, so no reader answers.
pub(super) const PCSCD_UNAVAILABLE: &str = "\
no smartcard service answered, so no card can be reached.

A YubiKey's PIV applet is reached over PC/SC, and on this fleet that means
pcscd. Nothing was touched.

    services.pcscd.enable = true;

Then re-insert the card and re-run. A card held exclusively by another agent —
a running ssh-agent, a browser, a second enrollment — presents the same way, so
check for one before concluding the service is absent.";

/// A run with no terminal, refused before the card is touched.
pub(super) const NO_TERMINAL: &str = "\
enrollment needs a terminal, and there is none. Nothing was touched.

The card is generated with touch-policy cached, so somebody has to touch it, and
somebody has to be told when. Both of those need a terminal: the instruction goes
to standard error and the generator's own PIN prompt is answered on a
pseudo-terminal this run opens.

An enrollment that could run unattended would be one whose card was generated
with touch-policy never, which is a smartcard emulating a file. That is refused
separately, and for the same reason.";

/// A choice was needed and there is no terminal to offer it on.
///
/// Deliberately not [`NO_TERMINAL`]: that one is enrollment's, down to its
/// touch-policy paragraph, and printing it at an operator who asked to read a
/// secret would answer a question they did not ask.
pub(super) const PICKER_NEEDS_TERMINAL: &str = "\
choosing needs a terminal, and there is none to offer one on. Nothing was
decrypted.

A picker draws a list, reads single keystrokes, and redraws — so it needs
/dev/tty and it needs to put it in raw mode. Where either is unavailable there
is no reduced picker to fall back to: a list that cannot be moved through is a
list, which is safix list, and a prompt that reads a line is not what was asked
for. So this refuses rather than degrading.

Two ways on. Name the entry, which never needs a terminal and is what a
pipeline wants:

\x20   safix view <name>

Or see what is there first, and then name it:

\x20   safix list [<user>]";

/// A choice was needed and the user holds nothing to choose from.
pub(super) fn nothing_to_pick(user: &str, declarations: &Declared) -> String {
    format!(
        "{} holds no secret, so there is nothing to choose\n\
        from. Nothing was decrypted.\n\
        \n\
        This is a state of the declarations rather than of the session: the same\n\
        run on a terminal, with a preview, over a user who holds something would\n\
        have offered it. safix list {user} prints the same emptiness without\n\
        refusing.\n\
        \n\
        safix edit additionally offers nothing for a user who holds only public\n\
        outputs: a public output is refused for editing, so a choice that offered\n\
        one would be offering a refusal.",
        declarations.user(user)
    )
}

/// A name the user does not hold, with where a secret is declared under the
/// workspace's own declarations.
pub(super) fn unknown_name(
    declarations: &Declared,
    user: &str,
    name: &str,
    held: &[String],
) -> String {
    let holds = declarations.user(user);
    let places = match declarations {
        Declared::Flake => format!(
            "A secret is declared in exactly one of three places, and this resolves\n\
            the owning file from all three:\n\
            \n\
            \x20 1. flake.safix.catalogue.{name} — the shared catalogue — selected by\n\
            \x20    flake.safix.users.{user}.carries.{name}\n\
            \x20 2. flake.safix.users.{user}.private.{name} — this user's own entry\n\
            \x20 3. flake.safix.users.<owner>.sharedWith.{user}.{name} — granted from outside\n\
            \n\
            Declare it in one of them, then re-run. A name reaching a set only\n\
            through a perHost.<host> or perTag.<tag> add or force is refused here\n\
            too: placement is derived from those three sources alone, and the\n\
            per-host and per-tag scopes sit outside it deliberately, because they\n\
            adjust a secret for one machine rather than declare who holds it. One\n\
            file serves every host that resolves the secret, so a value set through\n\
            a single host's adjustment would apply everywhere that secret\n\
            resolves rather than only where the adjustment does."
        ),
        Declared::File(file) => format!(
            "A secret is declared under a [profiles.<profile>] table of {file}, and\n\
            {user} holds it when its `held_by`, `shared_with` or `carried_by` names\n\
            them, or when they are the only declared user. A verb takes the entry\n\
            name: `DATABASE_URL` is `database_url`, and a profile other than default\n\
            is selected with --profile rather than by its placement name.\n\
            \n\
            Declare it there, then re-run."
        ),
    };
    format!(
        "'{name}' is not a secret {holds} holds.\n\n{places}\n\nNames {holds} holds:{}",
        bulleted(held)
    )
}

/// The operator left the choice without making one.
///
/// The one refusal in this file that is not a sentence, and deliberately: every
/// other one describes something that went wrong and names the way out, where
/// leaving a picker is the operator doing exactly what they meant to do. The
/// paragraph this used to carry — the terminal is back, nothing was written,
/// nothing decrypted was kept — described the picker's own guarantees to
/// somebody who had just pressed escape and was reading their prompt again. So
/// what is left is the machine-readable name of the outcome and nothing else;
/// the guarantees are stated where they belong, in `README.md` and in
/// `safix view -h`.
pub(super) const SELECTION_CANCELLED: &str = "safix::selection_cancelled";

/// A PIN this run generated, or was given, that the card refused.
pub(super) fn card_pin_rejected(serial: &str) -> String {
    format!(
        "{serial} refused the PIN, or a card tool asked for it again. Nothing further\n\
        was attempted.\n\
        \n\
        One attempt, deliberately: a card allows three, and a refused PIN spends one\n\
        of them, so the counter is at two if it was full. A run that answered every\n\
        prompt would spend all three on the same wrong PIN and block the card.\n\
        \n\
        If safix provisioned this card, its PIN is the PIN= line of\n\
        card-{serial}-piv-access in the person's custody, or in the password store\n\
        beside it. If somebody else did, the PIN is theirs to supply.\n\
        \n\
        A blocked PIN is unblocked with the PUK; a blocked PUK leaves the PIV\n\
        applet resettable and every identity on it gone."
    )
}

/// A card that is already enrolled for the person.
pub(super) fn card_already_enrolled(serial: &str, user: &str, file: &str, proof: &str) -> String {
    format!(
        "{serial} is already enrolled for {user}: {file} declares it as\n\
        yubikey-{serial}. Nothing was generated and nothing on the card was changed.\n\
        \n\
        Running this verb again does not repeat the proof. To repeat only the proof,\n\
        open the file with the card's stub as the only identity:\n\
        \n\
        {proof}\n\
        \n\
        An additional identity on the same card is asked for with --slot <n>, naming\n\
        an empty retired slot; it is declared beside this one."
    )
}

/// An age plugin release whose identity enrollment cannot record.
pub(super) fn plugin_unsupported(program: &str, found: &str, supported: &str) -> String {
    format!(
        "{program} reported version {found}, and enrollment reads the identity of\n\
        age-plugin-yubikey {supported} only. Nothing on the card was changed.\n\
        \n\
        Enrollment parses what the plugin prints and answers what it asks, and only\n\
        the {supported} releases' output and prompts have been read against their\n\
        source, so another release is refused before the card is touched rather\n\
        than after a key is on it. Put a {supported} release first on PATH, or name\n\
        it in SAFIX_AGE_PLUGIN_YUBIKEY."
    )
}

/// A retired slot that already holds something.
pub(super) fn card_slot_occupied(serial: &str, slot: u8) -> String {
    format!(
        "retired slot {slot} on {serial} already holds a key and its certificate, so it\n\
        was not used. Nothing on the card was changed.\n\
        \n\
        safix never overwrites a slot. Name an empty one with --slot, or leave --slot\n\
        out and the first empty one is used.\n\
        \n\
        If an earlier safix run generated this key and stopped before recording it,\n\
        print its identity with\n\
        \n\
        \x20   age-plugin-yubikey --identity --serial {serial} --slot {slot}\n\
        \n\
        append that block to your identity file, and run this again: the block is\n\
        then used rather than a new key generated."
    )
}

/// A slot holding a key without a certificate, which no run noted.
pub(super) fn card_slot_holds_key(serial: &str, slot: u8) -> String {
    let piv = crate::enroll::card::piv_slot(slot);
    format!(
        "retired slot {slot} on {serial} holds a key with no certificate, so it was\n\
        not used. Nothing on the card was changed.\n\
        \n\
        The age plugin finds identities by their certificates and would generate over\n\
        this key, and no safix run noted it as its own. It may be another tool's.\n\
        Name another slot with --slot, or, if the key is yours to discard, delete it\n\
        (firmware 5.7 or later; the PIN is the card's):\n\
        \n\
        \x20   ykman --device {serial} piv keys delete {piv} -P <PIN>\n\
        \n\
        and run this again. On firmware before 5.3 no command without the PIN can\n\
        see such a key, so safix cannot tell that slot from an empty one."
    )
}

/// A card whose access would change while custody of it was declined.
pub(super) fn card_custody_declined(serial: &str) -> String {
    format!(
        "{serial} reports a factory PIN, so enrolling it means setting a new PIN and\n\
        PUK, and --no-store-pin declines the custody they would be held in. Nothing\n\
        on the card was changed.\n\
        \n\
        safix changes a card's access only after the new values are committed to the\n\
        person's custody, so that no moment exists at which the card holds a\n\
        credential nobody does. Drop --no-store-pin, or set the card's PIN and PUK\n\
        yourself first."
    )
}

/// An enrollment hook that could not be read.
pub(super) fn enroll_hook_unreadable(root: &str) -> String {
    format!(
        "flake.safix.enrollHook in {root} is declared and could not be evaluated, so\n\
        enrollment did not start. Nothing on the card was changed.\n\
        \n\
        It is read before the card is touched because the hook runs after the card\n\
        is enrolled. A flake that leaves it out runs no hook; one that declares it\n\
        has to evaluate to a string or to null. nix's own message is above."
    )
}

/// A card's custody record that is there and could not be read.
pub(super) fn card_record_unreadable(name: &str, file: &str, status: i32) -> String {
    if status == 0 {
        return format!(
            "{file} holds {name} in an unreadable card record. If a newer release wrote it, \
             upgrade safix before enrolling. Nothing on the card was changed."
        );
    }
    format!(
        "{file} holds {name} and it could not be read (sops exited {status}), so\n\
        enrollment did not start. Nothing on the card was changed.\n\
        \n\
        The record says what the card's access is, or what a stopped run was\n\
        changing it to, and enrollment reads it before deciding anything about the\n\
        card. Make it readable with the identity that opens your own custody, or\n\
        read it yourself with safix get, then re-run."
    )
}

/// A person with no custody record to add a recipient to.
pub(super) fn no_declaration_file(user: &str, file: &str) -> String {
    format!(
        "{file} is not a custody record this can extend, so {user}'s recovery\n\
        recipients were not touched.\n\
        \n\
        Enrollment adds a recipient to a record that already declares one. The\n\
        record is written by:\n\
        \n\
        \x20   safix adduser {user} <age-recipient>\n\
        \n\
        A record living somewhere else is supported — declarations merge, so where\n\
        one is written is not something safix knows — but the edit has to have a\n\
        file to make, so move it to that path or add the recipient by hand and\n\
        re-run for the rest of the ceremony."
    )
}

/// A re-wrap that took an existing reader's stanza away.
pub(super) fn recipients_lost(file: &str, lost: &[String]) -> String {
    format!(
        "{file} lost a recipient it had before this run, so nothing was committed.\n\
        \n\
        No longer able to open it:{}\n\
        \n\
        Enrollment is additive and only additive: it appends an identity, appends a\n\
        recipient and re-wraps every governed file to the policy those imply. A\n\
        recipient that disappeared in the re-wrap means the policy narrowed for a\n\
        reason this run did not ask for — most often a declaration edited between\n\
        the last `safix fix` and now.\n\
        \n\
        The card's identity and its recipient are written and are correct. Review\n\
        what changed, converge deliberately, then re-run:\n\
        \n\
        \x20   safix check\n\
        \x20   git diff",
        bulleted(lost)
    )
}

/// A mirror mapping whose safix side holds nothing to mirror.
///
/// Separate from [`source_has_no_value`] rather than sharing it: that one says
/// the mapping exports the entry, and this mapping does not export anything.
pub(super) fn sync_source_empty(
    mapping: &str,
    user: &str,
    name: &str,
    file: &str,
    minted_by: Option<&str>,
) -> String {
    let remedy = if let Some(owner) = minted_by {
        format!("\x20   safix generate {owner} {name}")
    } else {
        format!("\x20   safix set {user} {name}")
    };
    format!(
        "the mapping '{mapping}' mirrors {name} for {user} into the other store, and it holds\n\
        no value yet. Nothing was written.\n\
        \n\
        {file} holds no value for it. Evaluation could not have caught this: an\n\
        entry declares where a value lives, not that one is there.\n\
        \n\
        Give it a value, then re-run:\n\
        \n\
        {remedy}"
    )
}

/// A mirror mapping whose database side holds no entry to read.
pub(super) fn store_entry_absent(mapping: &str, entry: &str, mode: &str) -> String {
    format!(
        "the mapping '{mapping}' is {mode}, so the database is where its value comes\n\
        from, and the database holds no entry at '{entry}'. Nothing was written.\n\
        \n\
        safix does not author that entry, and this is the one place the asymmetry\n\
        shows: a value the operator types into their own database is theirs to\n\
        create, where a value safix mints is safix's. Create it, and the next run\n\
        converges safix onto it.\n\
        \n\
        If safix is the producer after all, the mapping is declared the wrong way\n\
        round: mode = \"safix-to-keepassxc\" makes the database follow safix."
    )
}

/// Mappings declared and no database for them to reach.
pub(super) fn no_store_database(mappings: usize) -> String {
    format!(
        "flake.safix.keepassxc declares {mappings} mapping(s) and no database, so there\n\
        is nothing for them to converge against.\n\
        \n\
        There is no default and there cannot be one: which database holds a\n\
        person's credentials is a fact about their machine. Name it as a string\n\
        rather than a nix path — a path is copied into the store when it is\n\
        interpolated, and the store is world-readable:\n\
        \n\
        \x20   flake.safix.keepassxc.database = \"/home/<you>/.keys/master.kdbx\";"
    )
}

/// A run with no terminal to ask for the database's password on.
pub(super) fn store_locked(database: &str) -> String {
    format!(
        "{database} needs its password and there is no terminal to ask on. Nothing\n\
        was read.\n\
        \n\
        The refusal is here rather than after the first mapping deliberately: a run\n\
        that prompted into the void would have decrypted safix's side of every\n\
        mapping first, and a run that treated the database as empty would report\n\
        every mapping as one-sided and, in backup mode, write.\n\
        \n\
        There is one way to provide the database, and it is the declared path plus\n\
        the password on a terminal. The session's secret service is not a second\n\
        way: the collection it publishes is KeePassXC's exposed group, so it cannot\n\
        address the group and path a mapping declares.\n\
        \n\
        Run this where you can type, or leave the mapping to a run that can."
    )
}

/// The store's own command would not open the database.
pub(super) fn database_unreadable(database: &str, output: &str) -> String {
    format!(
        "{database} did not open, so no mapping was judged and nothing was written.\n\
        \n\
        A wrong password and an unreadable file present the same way here, and the\n\
        store's own message below is what tells them apart.\n\
        \n\
        {output}"
    )
}

/// The store's own command refused over one entry.
pub(super) fn store_command_failed(entry: &str, arguments: &str, output: &str) -> String {
    format!(
        "the store's own command refused over the entry '{entry}'.\n\
        \n\
        It was run as:\n\
        \n\
        \x20   keepassxc-cli {arguments}\n\
        \n\
        No value is in that line: the database's password and the entry's both\n\
        travel standard input. The command said:\n\
        \n\
        {output}"
    )
}

/// A value the store's own command cannot carry whole.
pub(super) fn value_spans_lines(entry: &str) -> String {
    format!(
        "the value for '{entry}' carries a newline, and the store's own command reads\n\
        an entry's password as one line. Nothing was written.\n\
        \n\
        What would land is the bytes before the first newline, which is a mirror\n\
        that lies about what it holds — and the comparison that decides whether a\n\
        run has anything to do is byte-exact, so a value ending in a newline would\n\
        differ from the stored one on every run and rewrite the whole database each\n\
        time, forever.\n\
        \n\
        Nothing here strips the byte for you. `echo` appends a newline and `printf`\n\
        does not, so a value minted or typed with one is re-established without:\n\
        \n\
        \x20   printf '%s' \"$VALUE\" | safix set <user> <name>\n\
        \n\
        or, where a generator minted it, change the generator's last write to\n\
        `printf` and re-run `safix generate --regenerate <user> <name>`."
    )
}

/// A declared field the target cannot carry at all.
pub(super) fn field_unsupported(target: &str, field: &str) -> String {
    format!(
        "the mapping declares the field '{field}', and {target} cannot carry it. The\n\
        store's own command has no way to write that field, so nothing was written:\n\
        accepting the declaration would mean converging a mapping while doing less\n\
        than it says.\n\
        \n\
        Remove the field from the mapping, or move the mapping to a target whose\n\
        own command can write it."
    )
}

/// A declared field read out of another entry, on a field the target carries in
/// an argument vector.
pub(super) fn field_source_in_argv(target: &str, field: &str, entry: &str) -> String {
    format!(
        "the mapping sources the field '{field}' from the entry '{entry}', and {target}\n\
        carries that field in an argument vector. The entry's value is a secret, and a\n\
        secret value travels standard input or a pipe — never an argument vector, where\n\
        every process on the host can read it. Nothing was written.\n\
        \n\
        Either write the field as a literal in the declaration, which is evaluated into\n\
        the world-readable store and is therefore not a secret, or declare it on a\n\
        target whose channel for that field is a pipe."
    )
}

/// The store's own command could not be run at all.
pub(super) fn pass_unavailable(program: &str) -> String {
    format!(
        "could not run {program}, so no pass mapping was judged and nothing was\n\
        written on either side.\n\
        \n\
        safix reaches the store only through the store's own command; it never\n\
        reads or decrypts the files itself, because how a store encrypts an entry\n\
        is the whole of what the store is. Install it, or point safix at the one\n\
        you have:\n\
        \n\
        \x20   SAFIX_PASS=/path/to/pass safix sync pass"
    )
}

/// The operator's own agent declined to decrypt one entry.
pub(super) fn pass_locked(entry: &str, output: &str) -> String {
    format!(
        "the entry '{entry}' did not decrypt, so this mapping was not judged and\n\
        nothing was written for it.\n\
        \n\
        There is no safix option for this and there should not be: `pass` shells to\n\
        gpg, and the unlock belongs to your own agent — it may answer from its\n\
        cache, from a pinentry on a terminal this run does not have, or not at all.\n\
        safix does not interpose on that, because interposing would defeat a\n\
        hardware-backed key and would mean holding a passphrase safix has no use\n\
        for.\n\
        \n\
        This is not the absent-entry refusal: absence is answered from the store's\n\
        own listing of names, so a backup mapping never writes over an entry it\n\
        merely could not read.\n\
        \n\
        gpg said:\n\
        \n\
        {output}"
    )
}

/// The store's own command refused over one entry.
pub(super) fn pass_command_failed(entry: &str, arguments: &str, output: &str) -> String {
    format!(
        "the store's own command refused over the entry '{entry}'.\n\
        \n\
        It was run as:\n\
        \n\
        \x20   pass {arguments}\n\
        \n\
        No value and no field is in that line: the whole record body travels\n\
        standard input, and what the argument vector carries is the entry path.\n\
        The store's location is in the child's environment, which is a location\n\
        rather than a value. The command said:\n\
        \n\
        {output}"
    )
}

/// The declared store root is not a store.
pub(super) fn no_pass_store(store: &str, mappings: usize) -> String {
    format!(
        "{store} is not a pass store, so none of the {mappings} mapping(s) declared\n\
        against it was read and nothing was written.\n\
        \n\
        The refusal is here rather than after the first mapping deliberately: a run\n\
        that treated an absent store as an empty one would report every mapping as\n\
        one-sided and, in backup mode, write.\n\
        \n\
        A store is a directory carrying a .gpg-id, which is the store's own\n\
        declaration of who can read it. Either the location is wrong:\n\
        \n\
        \x20   flake.safix.pass.store = \"/home/<you>/.password-store\";\n\
        \n\
        or there is no store there yet, and creating one is yours rather than\n\
        safix's — writing a .gpg-id would be safix deciding who can read your\n\
        secrets:\n\
        \n\
        \x20   pass init <your-gpg-id>"
    )
}

/// A mapping whose store side holds no entry to read.
pub(super) fn pass_entry_absent(mapping: &str, entry: &str, mode: &str) -> String {
    format!(
        "the mapping '{mapping}' is {mode}, so the store is where its value comes\n\
        from, and the store holds no entry at '{entry}'. Nothing was written.\n\
        \n\
        safix does not author that entry, and this is the one place the asymmetry\n\
        shows: a value the operator puts in their own store is theirs to create,\n\
        where a value safix mints is safix's. Create it, and the next run converges\n\
        safix onto it.\n\
        \n\
        If safix is the producer after all, the mapping is declared the wrong way\n\
        round: mode = \"safix-to-pass\" makes the store follow safix."
    )
}

/// The vault's own client could not be run at all.
pub(super) fn bitwarden_unavailable(program: &str) -> String {
    format!(
        "could not run {program}, so no bitwarden mapping was judged and nothing was\n\
        written on either side.\n\
        \n\
        safix drives the vault through the client an operator already logged in\n\
        with; it speaks no vault protocol of its own. Install the client, or point\n\
        safix at the one you have:\n\
        \n\
        \x20   SAFIX_BW=/path/to/bw safix sync bitwarden"
    )
}

/// The client is locked, or not logged in at all.
pub(super) fn bitwarden_locked(state: &str) -> String {
    if state == "unauthenticated" {
        return String::from(
            "the vault's client is not logged in, so no side of any mapping was read and\n\
            nothing was written.\n\
            \n\
            safix unlocks a vault; it never logs one in. Logging in registers a device\n\
            against an account and is the operator's own act, exactly as creating the\n\
            vault is — a tool that did it for you would be authenticating as you\n\
            without being asked.\n\
            \n\
            Log in yourself, then re-run:\n\
            \n\
            \x20   bw login\n\
            \x20   safix sync bitwarden",
        );
    }
    String::from(
        "the vault's client is locked and there is no terminal to ask its master\n\
        password on. Nothing was read.\n\
        \n\
        The refusal is here rather than after the first mapping deliberately: a run\n\
        that prompted into the void would have decrypted safix's side of every\n\
        mapping first, and a run that treated a locked vault as an empty one would\n\
        report every mapping as one-sided and, in backup mode, write.\n\
        \n\
        Run this where you can type, or unlock the client first and let safix use\n\
        the session it finds:\n\
        \n\
        \x20   bw unlock",
    )
}

/// The client refused one invocation.
pub(super) fn bitwarden_command_failed(address: &str, arguments: &str, output: &str) -> String {
    format!(
        "the vault's own client refused over the item '{address}'.\n\
        \n\
        It was run as:\n\
        \n\
        \x20   bw {arguments}\n\
        \n\
        No value is in that line: the master password and every item payload travel\n\
        standard input. The client said:\n\
        \n\
        {output}"
    )
}

/// The declared server is not the one the unlocked client reached.
pub(super) fn bitwarden_server_mismatch(declared: &str, reached: &str) -> String {
    format!(
        "flake.safix.bitwarden.server declares {declared} and the unlocked client\n\
        reports reaching {reached}. Nothing was read and nothing was written.\n\
        \n\
        The refusal arrives before any side is read because a write against the\n\
        wrong vault is not correctable by a later run: the secret is in somebody\n\
        else's store the moment it lands, and removing it there does not unsend it.\n\
        \n\
        safix never repoints the client — which server it reaches is the operator's\n\
        own configuration. Either point the client at the declared server, or\n\
        declare the one it reaches:\n\
        \n\
        \x20   bw config server {declared}"
    )
}

/// The client's refresh of its own local copy failed.
pub(super) fn bitwarden_stale(output: &str) -> String {
    format!(
        "the vault's client could not refresh its local copy, so every bitwarden\n\
        mapping was refused: none was read, judged or written.\n\
        \n\
        The client's read commands answer from that local copy, and it may predate\n\
        another device's change. Comparing against it would report agreement that is\n\
        not there, and a backup mapping would write a value into an item that\n\
        already holds one — which is the exact outcome backup's non-overwriting rule\n\
        exists to prevent.\n\
        \n\
        The client said:\n\
        \n\
        {output}"
    )
}

/// One declared address matching more than one item.
pub(super) fn bitwarden_item_ambiguous(mapping: &str, address: &str, matched: usize) -> String {
    format!(
        "the mapping '{mapping}' addresses '{address}', and {matched} items in the vault\n\
        answer to it. Nothing was read and nothing was written for it.\n\
        \n\
        Nothing picks between them — not recency, not an identifier's order. A vault\n\
        legitimately holds two items with one name, and a mirror that chose would\n\
        converge a person's secret with whichever one happened to sort first.\n\
        \n\
        Rename one of the items, or move it to another folder, so that the declared\n\
        address names exactly one."
    )
}

/// A pulling mapping whose vault side holds no item at its address.
pub(super) fn bitwarden_item_absent(mapping: &str, address: &str, mode: &str) -> String {
    format!(
        "the mapping '{mapping}' is {mode}, so the vault is where its value comes from,\n\
        and the vault holds no item at '{address}'. Nothing was written.\n\
        \n\
        safix does not author that item, and this is the one place the asymmetry\n\
        shows: a value the operator types into their own vault is theirs to create,\n\
        where a value safix mints is safix's. Create it, and the next run converges\n\
        safix onto it.\n\
        \n\
        If safix is the producer after all, the mapping is declared the wrong way\n\
        round: mode = \"safix-to-bitwarden\" makes the vault follow safix."
    )
}

/// A pulling mapping whose vault side holds an item at its address with no
/// value in it.
pub(super) fn bitwarden_item_empty(mapping: &str, address: &str, mode: &str) -> String {
    format!(
        "the mapping '{mapping}' is {mode}, so the vault is where its value comes from,\n\
        and the item at '{address}' holds no value. Nothing was written.\n\
        \n\
        safix does not author that value: a value the operator types into their own\n\
        vault is theirs to set. Give the item its value, and the next run converges\n\
        safix onto it.\n\
        \n\
        If safix is the producer after all, the mapping is declared the wrong way\n\
        round: mode = \"safix-to-bitwarden\" makes the vault follow safix."
    )
}

/// The 1Password command could not be run at all.
pub(super) fn onepassword_unavailable(program: &str) -> String {
    format!(
        "could not run {program}, so no 1password mapping was judged and nothing was\n\
        written on either side.\n\
        \n\
        safix reaches the service only through its own command, under whatever\n\
        session the operator already established; it speaks no 1Password protocol\n\
        and signs nothing in. No check of this repository runs the real command\n\
        either — the package is unfree, there is no self-hostable server, and every\n\
        authentication path needs the network. Install it, or point safix at the one\n\
        you have:\n\
        \n\
        \x20   SAFIX_OP=/path/to/op safix sync 1password"
    )
}

/// The session preflight did not answer.
pub(super) fn onepassword_signed_out(account: Option<&str>, output: &str) -> String {
    let named = match account {
        Some(account) => format!("the declared account '{account}'"),
        None => String::from("the account the command resolves for itself"),
    };
    format!(
        "the 1Password command would not answer for {named}, so no side of any mapping\n\
        was read and nothing was written.\n\
        \n\
        The session is yours rather than safix's: safix never signs in, mints, holds\n\
        or prints a session token, and it never puts one in an argument vector. What\n\
        the child process inherits is whatever your own environment carries — a\n\
        service-account token in OP_SERVICE_ACCOUNT_TOKEN, or a session your own\n\
        `op signin` established in this shell.\n\
        \n\
        This refusal precedes the first read, which is why safix's own side of no\n\
        mapping has been decrypted.\n\
        \n\
        The command said:\n\
        \n\
        {output}"
    )
}

/// The 1Password command refused over one item.
pub(super) fn onepassword_command_failed(item: &str, arguments: &str, output: &str) -> String {
    format!(
        "the 1Password command refused over the item '{item}'. That mapping is refused\n\
        and the rest of the run went on, so the report is complete over the\n\
        declarations.\n\
        \n\
        It was run as:\n\
        \n\
        \x20   op {arguments}\n\
        \n\
        No value and no field is in that line, by construction: the whole item\n\
        travels standard input as one JSON object, and safix never spells a\n\
        field=value assignment — the service's own documentation says such a\n\
        statement is recorded in shell history and can be visible to other\n\
        processes. The command said:\n\
        \n\
        {output}"
    )
}

/// A pulling mapping whose vault holds no item under its title.
pub(super) fn onepassword_item_absent(
    mapping: &str,
    vault: &str,
    item: &str,
    mode: &str,
) -> String {
    format!(
        "the mapping '{mapping}' is {mode}, so the item is where its value comes from,\n\
        and the vault '{vault}' holds no item '{item}'. Nothing was written.\n\
        \n\
        safix does not author that item, and this is the one place the asymmetry\n\
        shows: a value the operator keeps in their own vault is theirs to create,\n\
        where a value safix mints is safix's. Create it, and the next run converges\n\
        safix onto it.\n\
        \n\
        If safix is the producer after all, the mapping is declared the wrong way\n\
        round: mode = \"safix-to-1password\" makes the item follow safix."
    )
}

/// A pulling mapping whose item exists and holds no value.
pub(super) fn onepassword_item_empty(mapping: &str, vault: &str, item: &str, mode: &str) -> String {
    format!(
        "the mapping '{mapping}' is {mode}, so the item is where its value comes from,\n\
        and the item '{item}' in the vault '{vault}' holds no value. Nothing was\n\
        written.\n\
        \n\
        safix does not author that value: a value the operator keeps in their own\n\
        vault is theirs to set. Give the item its value, and the next run converges\n\
        safix onto it.\n\
        \n\
        If safix is the producer after all, the mapping is declared the wrong way\n\
        round: mode = \"safix-to-1password\" makes the item follow safix."
    )
}

/// The declared vault is not one this session can see.
pub(super) fn onepassword_vault_absent(mapping: &str, vault: &str, output: &str) -> String {
    format!(
        "the mapping '{mapping}' names the vault '{vault}', and this session cannot see\n\
        a vault by that name. Nothing was read and nothing was written for it.\n\
        \n\
        This is not the absent-item refusal and its remedy is not the same one: an\n\
        item that is not there is written by a pushing mode, where a vault that is\n\
        not reachable is a permission. A service account reaches exactly the vaults\n\
        it was granted and cannot reach a built-in Private, Personal or Employee\n\
        vault at all, so grant it that vault or name one it already has.\n\
        \n\
        The command said:\n\
        \n\
        {output}"
    )
}

/// A person whose audience covers no file the proof could use.
pub(super) fn no_file_to_prove_with(user: &str) -> String {
    format!(
        "{user}'s audience covers no file that exists, so there is nothing for the\n\
        card to open and the proof cannot run.\n\
        \n\
        The card's identity and its recipient are written and are correct: the\n\
        enrollment is additive and complete except for the one claim it exists to\n\
        make. A canary encrypted for the occasion is deliberately not what runs\n\
        here — it would prove that a fresh file made from a fresh rule opens, which\n\
        is not the question.\n\
        \n\
        Give {user} a secret, then re-run this verb:\n\
        \n\
        \x20   safix set {user} <name>\n\
        \x20   safix enroll {user}"
    )
}

/// A name no declaration of any subject kind covers.
///
/// The list is every subject rather than every person, because a group's members
/// are subjects: a machine, a service and another group each belong in one, so a
/// list of people would read as a narrower rule than the option has.
pub(super) fn unknown_subject(subject: &str, declared: &[String]) -> String {
    format!(
        "'{subject}' is not a declared subject, so no membership may name it.\n\
        \n\
        A subject is what can hold a key and appear in an audience: a person of\n\
        flake.safix.users, a machine, a service, or another group. An organization is\n\
        not one — a principal is not a member, and an audience wanting its custody\n\
        names the organization.\n\
        \n\
        A membership naming an undeclared subject is refused at the next evaluation,\n\
        so nothing was written: an edit that wrote one would commit a tree that no\n\
        longer resolves.\n\
        \n\
        Declared subjects:{}",
        bulleted(declared)
    )
}

/// An entry declared somewhere this verb cannot edit, or in a shape it cannot.
pub(super) fn no_entry_declaration(user: &str, name: &str, file: &str) -> String {
    format!(
        "{file} does not declare '{name}' in a shape this can edit, so \n\
        flake.safix.users.{user}'s rotation policy was not touched.\n\
        \n\
        This edits one line as text: a `rotation = \"<policy>\";` inserted into the\n\
        entry's own block, or written beside a dotted declaration of one of its\n\
        fields, parsed before anything is staged.\n\
        \n\
        A declaration living somewhere else is supported, and so is an entry\n\
        computed rather than written: declarations merge, so where one is written is\n\
        not something safix knows. But the edit has to have a file to make, so move\n\
        the declaration to that path or write the policy by hand."
    )
}

/// A group declared somewhere this verb cannot edit.
pub(super) fn no_group_declaration(group: &str, file: &str) -> String {
    format!(
        "{file} is not a group declaration this can edit, so {group}'s membership\n\
        was not touched.\n\
        \n\
        This edits one `members` list as text: a line inserted or a line removed,\n\
        parsed before anything is staged. What it needs is that file, holding a\n\
        `members` list of names it can read — a list written by hand as one line or\n\
        as one name per line is both.\n\
        \n\
        A declaration living somewhere else is supported, and so is a `members` value\n\
        computed rather than written: declarations merge, so where one is written is\n\
        not something safix knows. But the edit has to have a file to make, so move\n\
        the declaration to that path or edit the membership by hand.\n\
        \n\
        A hand edit owes the same disclosure this verb prints: removing a subject\n\
        narrows every file the group's audience names and takes nothing back."
    )
}

/// A list of option paths, joined as every refusal here joins one.
fn joined(paths: &[String]) -> String {
    match paths.split_last() {
        Some((last, [])) => last.clone(),
        Some((last, rest)) => format!("{} or {last}", rest.join(", ")),
        None => String::from("nothing"),
    }
}

/// The organizations a delegation names, as their option paths.
fn organizations(named: &[String]) -> String {
    joined(
        &named
            .iter()
            .map(|organization| format!("flake.safix.organizations.{organization}"))
            .collect::<Vec<_>>(),
    )
}

/// Where those organizations declare their managers, which is where a name joins
/// them.
fn manager_sites(named: &[String]) -> String {
    joined(
        &named
            .iter()
            .map(|organization| format!("flake.safix.organizations.{organization}.managers"))
            .collect::<Vec<_>>(),
    )
}

/// The sentence both delegation refusals open the record with.
fn delegated_by(delegation: &Refused) -> String {
    format!(
        "{} is delegated to {} by {}.",
        delegation.through.subject(),
        organizations(&delegation.organizations),
        delegation.through.site()
    )
}

/// A commit identity no declaration corresponds to, met where a delegation asked
/// who is acting.
///
/// The boundary sentence is reached through [`crate::delegation::BOUNDARY`] rather
/// than written here, so that no surface can carry a second wording of it.
pub(super) fn actor_undeclared(
    name: &str,
    email: &str,
    delegation: &Refused,
    declared: &[String],
) -> String {
    format!(
        "a commit made here would be authored by '{name} <{email}>', and\n\
        flake.safix.users declares nobody of that name.\n\
        \n\
        {}\n\
        A delegated scaffold is judged against the identity its own commit will\n\
        carry, so this run stops before editing anything.\n\
        \n\
        That identity is user.name and user.email as this repository resolves them,\n\
        because the commit is the act: there is no flag naming somebody else, since a\n\
        flag would let the check and the attribution disagree. It is matched to a\n\
        declared person by name and by nothing else — no declaration maps a git\n\
        identity to a person, and taking one from an address's local part is how the\n\
        wrong name ends up in history.\n\
        \n\
        Declared people:{}\n\
        \n\
        Set the identity this repository commits under to a name the fleet declares,\n\
        or declare the person these commits already name:\n\
        \n\
        \x20   git config user.name <name>\n\
        \n\
        {}",
        delegated_by(delegation),
        bulleted(declared),
        crate::delegation::BOUNDARY
    )
}

/// A declared person acting outside the delegation covering what they were about
/// to edit.
pub(super) fn scaffold_out_of_scope(
    actor: &str,
    delegation: &Refused,
    managers: &[String],
) -> String {
    format!(
        "{}\n\
        {actor} is not among the managers named there, so nothing about it was\n\
        edited: the check ran before any file was written, and the identity it read\n\
        is the one a commit made here would carry.\n\
        \n\
        Declared managers:{}\n\
        \n\
        A manager runs this, or this name joins them — one line under\n\
        {}, committed first.\n\
        \n\
        {}",
        delegated_by(delegation),
        bulleted(managers),
        manager_sites(&delegation.organizations),
        crate::delegation::BOUNDARY
    )
}

/// clan refused to list its machines, addressing a shared mapping.
pub(super) fn clan_machines_list_failed(output: &str) -> String {
    format!(
        "clan refused to list its machines.\n\
        \n\
        clan said:\n\
        \n\
        {output}"
    )
}

/// No machine clan has resolves a shared mapping's generator.
pub(super) fn clan_address_unresolved(mapping: &str, generator: &str, file: &str) -> String {
    format!(
        "no machine in clan's own fleet resolves the mapping '{mapping}'.\n\
        \n\
        \x20   placement   shared\n\
        \x20   generator   {generator}\n\
        \x20   file        {file}\n\
        \n\
        The machine that addresses a shared var on clan's command line is\n\
        discovered by asking clan which machines it has and trying each in turn,\n\
        rather than declared, so there is no second field on the mapping to check\n\
        against clan's own list.\n\
        \n\
        Check the generator and file against every var of the clan, shared ones\n\
        under Shared:\n\
        \n\
        \x20   clan vars list\n\
        \n\
        clan releases up to 26.05 require a machine there, and list what that\n\
        machine sees:\n\
        \n\
        \x20   clan vars list <machine>"
    )
}

/// clan refused to list one machine's vars, enumerating them for the audit's
/// lingering report.
pub(super) fn clan_machine_list_failed(machine: &str, output: &str) -> String {
    format!(
        "clan refused to list {machine}'s vars.\n\
        \n\
        clan said:\n\
        \n\
        {output}"
    )
}

/// A vault-root commit landed with no matching declaration-root commit, the
/// state committing the vault first allows.
pub(super) fn vault_commit_half_landed(vault_commit: &str, pending: &[String]) -> String {
    format!(
        "the vault committed {vault_commit}, but the declaration-root commit that was\n\
        to follow it failed, so nothing there is committed yet.\n\
        \n\
        Still staged at the declaration root:{}\n\
        \n\
        The vault content is correct and already committed; re-running the same\n\
        command completes the operation and will not repeat the vault commit,\n\
        because the content it would stage there already matches HEAD.",
        bulleted(pending)
    )
}

/// Names holding one value at the declaration root and another in the vault.
pub(super) fn vault_relocation_conflict(differing: &[String]) -> String {
    format!(
        "these hold one value at the declaration root and another in the vault:{}\n\
        \n\
        Nothing was changed. Keep one of each pair: delete the other, a key with\n\
        sops unset and a file with git rm, commit, and run fix again.",
        bulleted(differing)
    )
}

/// Values no declaration claims, in documents a move would remove.
pub(super) fn vault_relocation_unclaimed(unclaimed: &[(String, String)]) -> String {
    let held: Vec<String> = unclaimed
        .iter()
        .map(|(file, key)| format!("{file}, under '{key}'"))
        .collect();
    format!(
        "no declaration claims these values, so moving the documents that hold them\n\
        would leave them behind:{}\n\
        \n\
        Nothing was changed. Declare each one, or delete it with sops unset, commit,\n\
        and run fix again.",
        bulleted(&held)
    )
}

/// A stamp record that exists and does not parse.
///
/// The remedy names both moves and says what each costs, because a record
/// this refusal is about is one somebody edited by hand: restoring it from
/// history keeps the dates, and removing it keeps none of them.
pub(super) fn stamp_record_unparsable(path: &str) -> String {
    format!(
        "{path} is not a stamp record this version of safix can read.\n\
        If a newer release wrote it, upgrade safix before changing it.\n\
        \n\
        A stamp record is one line: v1 created=<unix seconds> updated=<unix\n\
        seconds>. Restore it from git history to keep the dates it held, or\n\
        remove it — an entry with no record reads as having no dates, which is\n\
        what every value written before the record existed reads as."
    )
}

/// The clause naming the entry a refused one is read by.
pub(super) fn read_by(entry: Option<&str>) -> String {
    entry.map_or_else(String::new, |entry| {
        format!(", and {entry} is read from it")
    })
}

/// ` on line N`, or nothing for a source without lines.
pub(super) fn on_line(line: Option<usize>) -> String {
    line.map(|line| format!(" on line {line}"))
        .unwrap_or_default()
}

/// Where in an import source a refused construct is, and why.
pub(super) fn import_source_unparsable(
    line: Option<usize>,
    key: Option<&str>,
    reason: &str,
) -> String {
    let key = key.map(|key| format!(", key {key}")).unwrap_or_default();
    format!(
        "the import source cannot be read unambiguously{}{key}: {reason}",
        on_line(line)
    )
}

/// The undeclared keys, then what to do about them.
pub(super) fn import_undeclared(keys: &[String], remedy: &str) -> String {
    format!(
        "no declaration delivers these keys, so nothing was written:{}\n\n{remedy}",
        bulleted(keys)
    )
}

/// The keys whose only copy may still be the source.
pub(super) fn import_delete_unaccounted(file: &str, keys: &[String]) -> String {
    format!(
        "{file} was kept: these keys are not in custody with the bytes it holds{}",
        bulleted(keys)
    )
}

/// Where a walked path stopped, and what to change so it does not.
///
/// A name that is empty is never formatted bare: an empty path is called the
/// empty path, and a component that is empty, or is the whole path, is not
/// named as a component at all, so the sentence stays true whatever the walk
/// reported.
pub(super) fn storage_path_unwalkable(
    root: &str,
    path: &str,
    at: &str,
    reason: &str,
    in_vault: bool,
    resolved: Option<&str>,
) -> String {
    if let Some(resolved) = resolved {
        let (side, variable, otherwise) = if in_vault {
            ("vault", "SAFIX_VAULT_ROOT", "")
        } else {
            (
                "repository",
                "SAFIX_REPO_ROOT",
                ", or unset it and run safix inside the repository",
            )
        };
        return format!(
            "the {side} root {root} that {variable} names is reached through {at}, which is a \
            symbolic link, and resolves to {resolved}; safix did not open anything under it.\n\n\
            A link on the way to the {side} would carry every read and write wherever it \
            points, so safix does not follow one there. Set {variable} to {resolved}{otherwise}, \
            then re-run."
        );
    }
    let side = if in_vault { "vault" } else { "repository" };
    let root = if root.is_empty() {
        "the current directory"
    } else {
        root
    };
    let named = if path.is_empty() {
        "the empty path"
    } else {
        path
    };
    let component =
        !at.is_empty() && !at.starts_with('/') && !at.ends_with('/') && !at.contains("//");
    let through = if component && at != path {
        format!("passes through {at}, which is {reason}")
    } else {
        format!("is {reason}")
    };
    let remedy = if component {
        format!("Replace {at} with a plain directory or file, or correct")
    } else {
        "Correct".to_owned()
    };
    format!(
        "{named} under the {side} root {root} {through}; safix did not open it.\n\n\
        safix keeps values only in plain files and directories inside the repository, and \
        never inside .git, so a link planted in a repository you cloned cannot carry a value \
        outside it. {remedy} the declaration that names {named}, then re-run."
    )
}

/// A mapping of a group left unwritten because another of its mappings could
/// not be read.
pub(super) fn sync_group_incomplete(mapping: &str, unjudged: &[String]) -> String {
    format!(
        "the mapping '{mapping}' was not written: another store moved the value of\n\
        its safix entry, and {unread} of the same entry could not be read, so safix\n\
        cannot tell whether that store moved too. Nothing was written for the entry.\n\
        \n\
        Taking one store's change while another store is out of sight is how a\n\
        second change gets overwritten without anyone deciding it. Make {them}\n\
        readable and run sync again, or run sync naming only the mappings you mean\n\
        to converge.",
        unread = if unjudged.len() == 1 {
            format!("the mapping '{}'", unjudged.join(""))
        } else {
            format!("the mappings '{}'", unjudged.join("', '"))
        },
        them = if unjudged.len() == 1 { "it" } else { "them" },
    )
}

/// A mapping of a group left unwritten because safix refused the group's pull.
pub(super) fn sync_group_pull_refused(mapping: &str, pulled_by: &str) -> String {
    format!(
        "the mapping '{mapping}' was not written: it would have carried the value the\n\
        mapping '{pulled_by}' pulled into safix, and safix's own write path refused that\n\
        value, as the report says under '{pulled_by}'. A store is never given a value\n\
        safix did not take."
    )
}

/// A two-way mapping's recorded agreement is damaged or from another release.
pub(super) fn sync_memory_unreadable(mapping: &str, address: &str, reason: &str) -> String {
    format!(
        "for {mapping}, the record of what the two sides last agreed on, \
        kept in the store for {address}, cannot be read: {reason}. Nothing was written for it.\n\
        \n\
        If a newer release wrote the record, upgrade safix. Otherwise delete the record, \
        the item or field named safix-sync-state, and settle the two sides with one of the \
        one-way modes; the next two-way run that writes records a new agreement."
    )
}

/// A plugin recipient whose plugin is not declared.
pub(super) fn recipient_kind_undeclared(
    recipient: &str,
    plugin: &str,
    declared: &[String],
) -> String {
    let shown: String = recipient.chars().take(28).collect();
    format!(
        "{shown}... is a recipient of the age plugin {plugin}, which the declarations do\n\
        not name. Declared plugins: {}.\n\
        \n\
        Encrypting to it runs age-plugin-{plugin} from PATH with your identity, on\n\
        every write to every audience that names it, so the plugins a repository\n\
        encrypts to are declared rather than found. Declare it, saying whether\n\
        decrypting with it needs a person present:\n\
        \n\
        \x20   flake.safix.agePlugins.{plugin}.interactive = true;\n\
        \n\
        or, in safix.toml:\n\
        \n\
        \x20   [age_plugins.{plugin}]\n\
        \x20   interactive = true",
        declared.join(", ")
    )
}

/// An RSA recipient under the floor.
pub(super) fn rsa_recipient_too_small(recipient: &str, bits: usize) -> String {
    let shown: String = recipient.chars().take(28).collect();
    format!(
        "{shown}... is a {bits}-bit RSA key; age and sops encrypt only to RSA keys of {} bits\n\
        or more, and refuse this one when the file is written.\n\
        \n\
        Generate a larger host key (ssh-keygen -t rsa -b 4096), or use the host's\n\
        ed25519 key instead.",
        crate::recipient::RSA_MINIMUM_BITS
    )
}

/// A tagged recipient under an age that writes the linking stanza form.
pub(super) fn tag_recipient_needs_age(path: &str, found: &str) -> String {
    let found = if found.is_empty() {
        "a version it did not report".to_owned()
    } else {
        found.to_owned()
    };
    format!(
        "{path} would be written to a tagged recipient (age1tag1, age1tagpq1) by age\n\
        {found}, and safix writes those only with age {} or later; nothing was written.\n\
        \n\
        age before 1.4.0 writes a tagged recipient as a p256tag stanza, whose tag is\n\
        derived from the recipient, so anyone holding the files can tell which of them\n\
        were written to the same key. 1.4.0 writes p256tagv2, which does not link\n\
        them. The plugin that decrypts must read the second form too\n\
        (age-plugin-se 0.3.0 or later; age-plugin-tpm 1.0.1 does not).\n\
        \n\
        Point SAFIX_AGE at an age of 1.4.0 or later.",
        crate::recipient::format_version(crate::recipient::TAGGED_AGE_RELEASE)
    )
}

/// A tagged recipient under a sops that does not parse it itself.
pub(super) fn tag_recipient_needs_sops(path: &str, found: &str) -> String {
    let found = if found.is_empty() {
        "a version it did not report".to_owned()
    } else {
        found.to_owned()
    };
    format!(
        "{path} would be written to a tagged recipient (age1tag1, age1tagpq1) by sops\n\
        {found}, which needs a sops release after {}; nothing was written.\n\
        \n\
        sops parses tagged recipients itself from getsops/sops#2266, which landed after\n\
        {}. An earlier sops reaches one only through an age-plugin-tag it happens to\n\
        find on PATH, and writes whichever stanza form that plugin's age release\n\
        writes: before age 1.4.0, a p256tag stanza that links every file written to\n\
        the same key. This refusal lifts by itself when SAFIX_SOPS reports a later\n\
        release. Until then, keep tagged recipients to raw age files (format = \"age\"),\n\
        which safix writes with age 1.4.0 or later.",
        crate::recipient::format_version(crate::recipient::LAST_SOPS_WITHOUT_TAGS),
        crate::recipient::format_version(crate::recipient::LAST_SOPS_WITHOUT_TAGS),
    )
}

/// `--plugin yubikey`.
pub(super) const PLUGIN_IS_THE_CARD: &str = "\
yubikey is the card plugin, which safix enroll enrolls through its own ceremony:
it provisions the card's PIN and PUK into custody first, which a plugin's own
generator knows nothing of.

Run safix enroll without --plugin.";

/// A plugin with nothing to enroll from.
pub(super) fn plugin_no_generator(plugin: &str) -> String {
    format!(
        "the declared plugin {plugin} has no generator, and no identity was given.\n\
        \n\
        Pass the identity file age-plugin-{plugin} wrote with --identity <file>, or,\n\
        for a plugin whose default identity decrypts (age -j {plugin}), its recipient\n\
        with --recipient <age1...>. Or declare how the plugin generates one on\n\
        standard output:\n\
        \n\
        \x20   flake.safix.agePlugins.{plugin}.generate = [ \"--generate\" ];"
    )
}

/// Nothing usable came out of a plugin's generator or identity file.
pub(super) fn plugin_identity_unreadable(plugin: &str, source: &str) -> String {
    format!(
        "{source} holds no recipient age-plugin-{plugin} decrypts for: no age1{plugin}1,\n\
        age1tag1, age1tagpq1, X25519 or hybrid recipient on a comment line, or more\n\
        than one identity line for the plugin. Nothing was appended, declared or\n\
        re-wrapped."
    )
}

/// A tagged recipient for a plugin release that cannot open `p256tagv2`.
pub(super) fn tag_recipient_plugin_unsupported(
    plugin: &str,
    found: &str,
    needed: Option<&str>,
) -> String {
    let found = if found.is_empty() {
        "reports no version".to_owned()
    } else {
        format!("is {found}")
    };
    let needed = needed.map_or_else(
        || format!("No release of age-plugin-{plugin} is known to read it yet."),
        |needed| format!("age-plugin-{plugin} reads it from {needed}; install that release."),
    );
    format!(
        "age-plugin-{plugin} on PATH {found}, and it cannot open the files this tagged\n\
        recipient would be wrapped into. Nothing was appended, declared or re-wrapped.\n\
        \n\
        safix writes a tagged recipient only in the p256tagv2 stanza form (age 1.4.0 or\n\
        later, or a sops that parses tagged recipients itself), because the earlier\n\
        p256tag form lets anyone holding the files tell which were written to the same\n\
        key. {needed}\n\
        \n\
        Enroll the plugin's own recipient type instead, when it has one (age-plugin-tpm\n\
        --generate --tpm-recipient gives age1tpm1)."
    )
}

/// A store target's projected declaration that its own types do not read.
pub(super) fn store_declaration_unreadable(
    option: &str,
    mapping: Option<&str>,
    cause: &str,
) -> String {
    let what = mapping.map_or_else(
        || format!("{option} evaluated to settings"),
        |mapping| format!("{option}.{mapping} evaluated to a store half"),
    );
    format!(
        "{what} this runtime does not read: {cause}.\n\
        The nix module and this binary come from different safix versions; update\n\
        the flake input and the binary together."
    )
}

pub(super) fn secret_service_unavailable(program: &str) -> String {
    format!(
        "could not run {program}, so no secret-service mapping was judged and\n\
        nothing was written on either side.\n\
        \n\
        safix reaches the keyring only through libsecret's own command. Install\n\
        libsecret, or point safix at the secret-tool you have:\n\
        \n\
        \x20   SAFIX_SECRET_TOOL=/path/to/secret-tool safix sync secret-service"
    )
}

pub(super) fn secret_service_unreachable(output: &str) -> String {
    format!(
        "secret-tool reached no Secret Service, so no secret-service mapping was\n\
        judged and nothing was written on either side.\n\
        \n\
        The keyring is the one your desktop session's bus names in\n\
        DBUS_SESSION_BUS_ADDRESS. Run this from a session whose keyring is running\n\
        (GNOME Keyring, KeePassXC with Secret Service integration, or oo7).\n\
        \n\
        secret-tool said:\n\
        \n\
        {output}"
    )
}

pub(super) fn secret_service_locked(address: &str, unlock: &str, output: &str) -> String {
    format!(
        "the keyring holding '{address}' is locked, so this mapping was not judged\n\
        and nothing was written for it.\n\
        \n\
        safix never unlocks a keyring and never holds its password. Unlock it\n\
        from your desktop's keyring window, or ask it to prompt you:\n\
        \n\
        \x20   {unlock}\n\
        \n\
        then run safix again.\n\
        \n\
        secret-tool said:\n\
        \n\
        {output}"
    )
}

pub(super) fn secret_service_ambiguous(address: &str, items: usize) -> String {
    format!(
        "the attributes '{address}' match {items} items in the keyring, so this\n\
        mapping was not judged and nothing was written for it.\n\
        \n\
        The Secret Service matches every item carrying at least the given\n\
        attributes. Declare the attribute that tells the item apart; this lists\n\
        every match with its attributes:\n\
        \n\
        \x20   secret-tool search --all {}",
        address.replace('=', " ")
    )
}

pub(super) fn secret_service_not_exact(address: &str, extra: &[String]) -> String {
    format!(
        "the item at '{address}' also carries the attributes {}, so nothing was\n\
        written for this mapping.\n\
        \n\
        secret-tool updates an item only when its attributes equal the given\n\
        ones; over this item it would add a second item instead, and the next\n\
        run would find two. Declare the item's full attribute set in the\n\
        mapping.",
        extra.join(", ")
    )
}

pub(super) fn secret_service_command_failed(
    address: &str,
    arguments: &str,
    output: &str,
) -> String {
    format!(
        "secret-tool refused over '{address}', so nothing more was written for this\n\
        mapping.\n\
        \n\
        It was run as: secret-tool {arguments}\n\
        \n\
        It said:\n\
        \n\
        {output}"
    )
}

pub(super) fn secret_service_item_absent(
    mapping: &str,
    address: &str,
    mode: &str,
    empty: bool,
) -> String {
    let held = if empty {
        "holds an empty value"
    } else {
        "is not in the keyring"
    };
    format!(
        "mapping '{mapping}' ({mode}) takes its value from '{address}', which\n\
        {held}, so nothing was written for it.\n\
        \n\
        Store the value in the keyring first, or change the mapping's mode to one\n\
        that writes the keyring from safix."
    )
}

/// A password manager's own command could not be run at all.
pub(super) fn manager_unavailable(
    store: &str,
    target: &str,
    program: &str,
    variable: &str,
) -> String {
    format!(
        "could not run {program}, so no {target} mapping was judged and nothing was\n\
        written on either side.\n\
        \n\
        safix reaches {store} through the command the operator already signed in\n\
        with; it speaks no protocol of its own. Install it, or point safix at the one\n\
        you have:\n\
        \n\
        \x20   {variable}=/path/to/{program} safix sync {target}"
    )
}

/// Nobody is signed in to a password manager.
pub(super) fn manager_signed_out(store: &str, remedy: &str, output: &str) -> String {
    format!(
        "{store} says nobody is signed in, so no side of any mapping was read and\n\
        nothing was written.\n\
        \n\
        Signing in is yours rather than safix's: safix never signs in, never asks for\n\
        a master password and never holds a session. Sign in yourself, then run sync\n\
        again:\n\
        \n\
        \x20   {remedy}\n\
        \n\
        The command said:\n\
        \n\
        {output}"
    )
}

/// A password manager could not refresh its local copy.
pub(super) fn manager_refresh_failed(store: &str, remedy: &str, output: &str) -> String {
    format!(
        "{store} could not bring its local copy up to date, so no side of any mapping\n\
        was read and nothing was written: a comparison against a stale copy would\n\
        report agreement the service no longer holds, and a write against it could\n\
        overwrite a change made elsewhere.\n\
        \n\
        Repair the session, then run sync again:\n\
        \n\
        \x20   {remedy}\n\
        \n\
        The command said:\n\
        \n\
        {output}"
    )
}

/// An address names more than one item.
pub(super) fn manager_item_ambiguous(store: &str, address: &str, why: &str) -> String {
    format!(
        "the {store} address '{address}' does not name exactly one item: {why}.\n\
        That mapping is refused and nothing was written for it; safix never picks one\n\
        of several items. Rename the items in {store} so the address names one, or\n\
        declare the address of the one that is meant."
    )
}

/// A pulling mapping's store holds nothing at its address.
pub(super) fn manager_item_absent(
    store: &str,
    target: &str,
    mapping: &str,
    address: &str,
    mode: &str,
    empty: bool,
) -> String {
    let found = if empty {
        format!("the item '{address}' holds no value")
    } else {
        format!("{store} holds no item at '{address}'")
    };
    format!(
        "the mapping '{mapping}' is {mode}, so {store} is where its value comes from,\n\
        and {found}. Nothing was written.\n\
        \n\
        Give the item its value in {store}, and the next run converges safix onto it.\n\
        If safix is the producer after all, the mapping is declared the wrong way\n\
        round: mode = \"safix-to-{target}\" makes {store} follow safix."
    )
}

/// A write a store cannot make without deleting, or without exposing the value.
pub(super) fn manager_change_refused(
    store: &str,
    address: &str,
    why: &str,
    instead: &str,
) -> String {
    format!(
        "safix did not write '{address}' in {store}: {why}. Nothing was written and\n\
        nothing was deleted.\n\
        \n\
        {instead}"
    )
}

/// A password manager's command refused over one address.
pub(super) fn manager_command_failed(
    store: &str,
    address: &str,
    arguments: &str,
    output: &str,
) -> String {
    format!(
        "the {store} command refused over '{address}'. That mapping is refused and the\n\
        rest of the run went on.\n\
        \n\
        It was run as (no value travels an argument vector):\n\
        \n\
        \x20   {arguments}\n\
        \n\
        It said:\n\
        \n\
        {output}"
    )
}

/// A mapping declares a mode its store has no safe channel for.
pub(super) fn manager_mode_refused(store: &str, mapping: &str, mode: &str, why: &str) -> String {
    format!(
        "the mapping '{mapping}' is {mode}, and {store} cannot carry that mode: {why}.\n\
        No mapping was read and nothing was written. Declare a mode {store} can carry."
    )
}

/// `SAFIX_IDENTITY_ORDER` is not an order of identity kinds.
pub(super) fn identity_order_invalid(value: &str, reason: &str) -> String {
    format!(
        "SAFIX_IDENTITY_ORDER is '{value}', which is not an order of identity kinds: \
        {reason}.\n\
        \n\
        Name the kinds to offer, separated by commas and each at most once, from file, \
        plugin, ssh and pgp, as in SAFIX_IDENTITY_ORDER=file,plugin. A kind left out is \
        not offered, so SAFIX_IDENTITY_ORDER=plugin offers the hardware key alone."
    )
}

/// The identity file is passphrase-encrypted and no terminal can be asked.
pub(super) fn identity_passphrase_needs_terminal(file: &str) -> String {
    format!(
        "{file} is encrypted with a passphrase, and there is no terminal to ask for it \
        on, so nothing was decrypted.\n\
        \n\
        safix reads the passphrase only from a terminal, without echo, and keeps it and \
        the identities it unlocks in memory for one run. Run this at a terminal, or point \
        SAFIX_AGE_KEY_FILE at an identity file that is not encrypted for a run with no \
        terminal."
    )
}

/// age did not decrypt the encrypted identity file with the passphrase.
pub(super) fn identity_passphrase_rejected(file: &str) -> String {
    format!(
        "{file} did not decrypt to an age identity with the passphrase typed, so nothing \
        was decrypted.\n\
        \n\
        Either the passphrase was wrong, or the file is encrypted to a recipient rather \
        than with a passphrase, as `age -p` encrypts one. Run again and type the \
        passphrase the file was encrypted with."
    )
}

/// No `age-plugin-batchpass` was found.
pub(super) fn identity_passphrase_unsupported(program: &str) -> String {
    format!(
        "the identity file is encrypted with a passphrase, and no age-plugin-batchpass \
        was found beside {program} or on PATH to decrypt it with.\n\
        \n\
        safix hands the passphrase to that plugin, which age ships from release 1.3.1 \
        on, rather than to age's own prompt. Point SAFIX_AGE at the age of a release \
        that ships it."
    )
}

/// An identity was about to be appended to a passphrase-encrypted file.
pub(super) fn identity_file_encrypted(file: &str) -> String {
    format!(
        "{file} is encrypted with a passphrase, and safix appends identities to an \
        identity file in the clear, so nothing was appended.\n\
        \n\
        Point SAFIX_AGE_KEY_FILE at a plain identity file for the identity being added, \
        or decrypt the file, add the identity and encrypt it again with age -p yourself."
    )
}

/// A raw age audience mixes hybrid and classic recipients.
pub(super) fn raw_age_recipients_mixed(file: &str) -> String {
    format!(
        "{file} is a raw age file, and its audience holds both hybrid post-quantum (age1pq1…) \
        and classic recipients, which age cannot encrypt one file to, so nothing was written.\n\
        \n\
        A machine's recipient, an SSH key and a hardware key are always classic, so a person \
        with a hybrid identity cannot share a raw age file with them. Either give that person \
        a classic identity: safix keygen --kind age --classic, and declare its recipient for \
        them; or keep the value in a SOPS format, which wraps the data key to each recipient \
        separately and may mix the two."
    )
}

pub(super) fn store_tool_unavailable(target: &str, program: &str, variable: &str) -> String {
    format!(
        "could not run {program}, so no {target} mapping was judged and nothing was\n\
        written on either side.\n\
        \n\
        safix reaches this store only through its own command. Install it, or point\n\
        safix at the one you have:\n\
        \n\
        \x20   {variable}=/path/to/{} safix sync {target}",
        std::path::Path::new(program)
            .file_name()
            .map_or_else(|| program.into(), std::ffi::OsStr::to_string_lossy)
    )
}

pub(super) fn store_unusable(target: &str, place: &str, reason: &str, remedy: &str) -> String {
    format!(
        "{target} cannot use '{place}': {reason}.\n\
        Nothing was written for it.\n\
        \n\
        {remedy}"
    )
}

pub(super) fn store_address_ambiguous(
    target: &str,
    address: &str,
    matches: &str,
    remedy: &str,
) -> String {
    format!(
        "'{address}' names more than one {target} item: {matches}.\n\
        The mapping was not judged and nothing was written for it.\n\
        \n\
        {remedy}"
    )
}

pub(super) fn store_item_absent(
    target: &str,
    mapping: &str,
    address: &str,
    mode: &str,
    empty: bool,
) -> String {
    let held = if empty {
        "holds an empty value"
    } else {
        "is not there"
    };
    format!(
        "mapping '{mapping}' ({mode}) takes its value from '{address}', which\n\
        {held}, so nothing was written for it.\n\
        \n\
        Store the value there first with {target}'s own tool, or change the mapping's\n\
        mode to one that writes the store from safix."
    )
}

pub(super) fn store_mode_refused(target: &str, mapping: &str, mode: &str, reason: &str) -> String {
    format!(
        "mapping '{mapping}' is {mode}, which the {target} target cannot honour:\n\
        {reason}.\n\
        \n\
        Nothing was read and nothing was written. Evaluation refuses this declaration\n\
        too; change the mapping's mode, or complete the declaration."
    )
}

pub(super) fn store_write_refused(
    target: &str,
    address: &str,
    reason: &str,
    remedy: &str,
) -> String {
    format!(
        "nothing was written to {target} at '{address}': {reason}.\n\
        \n\
        {remedy}"
    )
}

pub(super) fn store_moved(target: &str, address: &str, reason: &str) -> String {
    format!(
        "nothing was written to {target} at '{address}': {reason}.\n\
        \n\
        safix writes only on top of what this run read, and sends no second write over\n\
        another writer's. Run safix sync {target} again: it compares against what is\n\
        there now."
    )
}

pub(super) fn store_write_contested(
    target: &str,
    address: &str,
    reason: &str,
    remedy: &str,
) -> String {
    format!(
        "safix wrote to {target} at '{address}', and {reason}.\n\
        \n\
        The mapping is not reported as converged. safix writes nothing more there and\n\
        takes nothing back.\n\
        \n\
        {remedy}"
    )
}

pub(super) fn store_write_not_held(target: &str, address: &str) -> String {
    format!(
        "{target} did not give back the value safix wrote to '{address}', so the\n\
        mapping is not reported as converged.\n\
        \n\
        Look at the item with the store's own tool before running safix again."
    )
}

pub(super) fn store_tool_failed(
    target: &str,
    address: &str,
    command: &str,
    output: &str,
) -> String {
    format!(
        "{target}'s own command refused over '{address}', so nothing more was written\n\
        for this mapping.\n\
        \n\
        It was run as: {command}\n\
        \n\
        It said:\n\
        \n\
        {output}"
    )
}

/// A secret store's own client could not be run at all.
pub(super) fn secret_store_unavailable(target: &str, program: &str, variable: &str) -> String {
    format!(
        "could not run {program}, so no {target} mapping was judged and nothing was\n\
        written on either side.\n\
        \n\
        safix reaches the store only through the client you already authenticated;\n\
        it speaks no store protocol of its own. Install the client, or point safix at\n\
        the one you have:\n\
        \n\
        \x20   {variable}=/path/to/client safix sync {target}"
    )
}

/// A secret store's client is not authenticated.
pub(super) fn secret_store_signed_out(target: &str, remedy: &str, output: &str) -> String {
    format!(
        "the {target} client is not authenticated, so no {target} mapping was read\n\
        and nothing was written.\n\
        \n\
        Authenticating is yours rather than safix's: safix never logs in and never\n\
        holds the store's credential. Authenticate the client the way you normally\n\
        do, for example:\n\
        \n\
        \x20   {remedy}\n\
        \n\
        and run sync again. The client said:\n\
        \n\
        {output}"
    )
}

/// A secret store's client refused over one address.
pub(super) fn secret_store_command_failed(
    target: &str,
    address: &str,
    arguments: &str,
    output: &str,
) -> String {
    format!(
        "the {target} client refused over '{address}'.\n\
        \n\
        It was run with the arguments:\n\
        \n\
        \x20   {arguments}\n\
        \n\
        No value is in that line: a value travels the client's standard input. The\n\
        client said:\n\
        \n\
        {output}"
    )
}

/// A pulling mapping whose store side holds nothing to pull.
pub(super) fn secret_store_entry_absent(
    target: &str,
    mapping: &str,
    address: &str,
    mode: &str,
    empty: bool,
) -> String {
    let held = if empty {
        format!("the secret at '{address}' holds no value")
    } else {
        format!("the store holds no secret at '{address}'")
    };
    format!(
        "the mapping '{mapping}' is {mode}, so the store is where its value comes\n\
        from, and {held}. Nothing was written.\n\
        \n\
        Put the value in the store, and the next run converges safix onto it. If\n\
        safix is the producer after all, declare mode = \"safix-to-{target}\", which\n\
        makes the store follow safix."
    )
}

/// A secret store answered in a shape safix does not read.
pub(super) fn secret_store_answer_unreadable(target: &str, address: &str, reason: &str) -> String {
    format!(
        "the {target} client's answer about '{address}' is not one safix reads, so\n\
        this mapping was refused and nothing was written for it: {reason}."
    )
}

/// A value the store's text channel cannot carry.
pub(super) fn secret_store_value_not_text(target: &str, address: &str) -> String {
    format!(
        "the value for '{address}' is not UTF-8 text, and {target} stores a secret's\n\
        value as text, so nothing was written for it.\n\
        \n\
        safix will not re-encode it: a value that came back from the store in another\n\
        encoding would differ from safix's on every run. Keep this entry out of the\n\
        store, or store an encoding of it in safix (base64, for example) and decode\n\
        it where it is used."
    )
}

/// The store's secret changed between this run's read and its write.
pub(super) fn secret_store_moved(target: &str, address: &str) -> String {
    format!(
        "the secret at '{address}' in {target} changed after this run read it, so the\n\
        write was refused and nothing was written for this mapping.\n\
        \n\
        safix writes only on top of the version it compared against. Run sync again:\n\
        the next run compares against the new version."
    )
}

/// One declared address names more than one secret in the store.
pub(super) fn secret_store_address_ambiguous(
    target: &str,
    address: &str,
    matched: usize,
) -> String {
    format!(
        "the address '{address}' names {matched} secrets in {target}, so this mapping\n\
        was refused and nothing was read or written for it.\n\
        \n\
        safix does not pick one: which secret a sync wrote would depend on the order\n\
        the store listed them in. Give the mapping an address that names one secret."
    )
}

/// A secret server is sealed.
pub(super) fn secret_store_sealed(target: &str, remedy: &str, output: &str) -> String {
    format!(
        "the {target} server is sealed, so no {target} mapping was read and nothing\n\
        was written.\n\
        \n\
        Unsealing is the operator's rather than safix's: safix never holds an unseal\n\
        key. Unseal the server the way you normally do, for example:\n\
        \n\
        \x20   {remedy}\n\
        \n\
        and run sync again. The client said:\n\
        \n\
        {output}"
    )
}

/// A value holding bytes the store's channel would change.
pub(super) fn secret_store_value_altered(
    target: &str,
    address: &str,
    channel: &str,
    bytes: &str,
) -> String {
    format!(
        "the value for '{address}' holds {bytes}, which {channel} would change on\n\
        the way to {target}, so nothing was sent and nothing was written for it.\n\
        \n\
        safix sends a value only where the store receives it exactly: a value that\n\
        arrived changed would differ from safix's on every run. Keep this entry out of\n\
        the store, or store an encoding of it in safix (base64, for example) and decode\n\
        it where it is used."
    )
}

/// A value longer than the store keeps in one secret.
pub(super) fn secret_store_value_too_large(target: &str, address: &str, limit: usize) -> String {
    format!(
        "the value for '{address}' is longer than {limit} bytes, the most {target}\n\
        keeps in one secret, so nothing was sent and nothing was written for it.\n\
        \n\
        Keep this entry out of the store, or split it into entries that fit."
    )
}

/// A write whose read-back did not answer with the value that was sent.
pub(super) fn secret_store_write_unverified(target: &str, address: &str) -> String {
    format!(
        "the {target} client reported the write to '{address}' as done, and reading it\n\
        back did not return the value that was sent.\n\
        \n\
        Either the store changed the value on the way or another writer wrote to it in\n\
        between. safix deletes nothing and does not write again on its own, so the\n\
        store may hold something other than safix's value now. Look at the secret in\n\
        the store before anything uses it, then run sync again once you know which\n\
        value is right. The version this write superseded is still in the store."
    )
}

/// A name that exists in a store that never returns a value.
pub(super) fn secret_store_name_exists(
    target: &str,
    address: &str,
    remedy: &str,
    raced: bool,
) -> String {
    let raced = if raced {
        "It was not there when this run listed the store: another writer created it\n\
         since, and the store refused safix's create and kept theirs.\n\n"
    } else {
        ""
    };
    format!(
        "'{address}' exists in {target}, which never returns a stored value, so safix\n\
        cannot compare it with its own and wrote nothing for it.\n\
        \n\
        {raced}\
        safix creates a name {target} does not have and replaces none. To replace the\n\
        value yourself, overwriting whatever is there now:\n\
        \n\
        \x20   {remedy}"
    )
}

/// A Worker whose latest version is not the only one deployed.
pub(super) fn worker_version_undeployed(
    address: &str,
    version: &str,
    deployed: &[String],
    deploy: &str,
) -> String {
    let deployed = if deployed.is_empty() {
        String::from("nothing")
    } else {
        deployed.join(", ")
    };
    format!(
        "the Worker's latest version is not the only one deployed, so nothing was\n\
        staged for '{address}'.\n\
        \n\
        Latest:    {version}\n\
        Deployed:  {deployed}\n\
        \n\
        A staged version is built on the latest one. Deploying it would also deploy\n\
        whatever the latest holds that is not in service now. Finish that rollout, or\n\
        deploy the latest version if it is the one you want:\n\
        \n\
        \x20   {deploy}\n\
        \n\
        and run sync again."
    )
}

/// A Worker's secret that only an undeployed version holds.
pub(super) fn worker_secret_staged(address: &str, version: &str, deploy: &str) -> String {
    format!(
        "'{address}' is staged in version {version}\n\
        and in no deployed version. Cloudflare never returns a stored value, so safix\n\
        cannot compare it with its own and wrote nothing for it.\n\
        \n\
        If that version is one you want in service, with everything else it holds:\n\
        \n\
        \x20   {deploy}"
    )
}

/// A binding of another kind under a mapped secret's name.
pub(super) fn worker_binding_exists(address: &str, kind: &str, version: &str) -> String {
    format!(
        "version {version} of the Worker has a binding\n\
        of type {kind} where '{address}' would be, so safix wrote nothing\n\
        for it: a secret of that name would replace the binding.\n\
        \n\
        Give the mapping another name, or remove the binding from the Worker's\n\
        configuration and deploy it, and run sync again."
    )
}

/// A staged version that is not the one safix asked for.
pub(super) fn worker_stage_conflict(address: &str, version: &str, reason: &str) -> String {
    format!(
        "do not deploy version {version}, which safix made\n\
        for '{address}':\n\
        {reason}.\n\
        \n\
        safix deployed nothing, and changed no version that was there before. It\n\
        deletes nothing either, so the version stays until you remove it. Look at what\n\
        the Worker's versions hold, for example with wrangler versions list, and run\n\
        sync again once the one you want is deployed."
    )
}

/// A stage whose result could not be established.
pub(super) fn worker_stage_unconfirmed(
    address: &str,
    version: Option<&str>,
    reason: &str,
) -> String {
    let made = version.map_or_else(
        || {
            String::from(
                "A version holding the secret may have been made. Do not deploy a version of\n\
                 this Worker you did not upload before you have looked at it.",
            )
        },
        |version| {
            format!(
                "Cloudflare says it made version {version}.\n\
                 Do not deploy it before you have looked at it."
            )
        },
    );
    format!(
        "safix cannot say whether '{address}'\n\
        was staged as asked: {reason}.\n\
        \n\
        {made}\n\
        \n\
        safix deployed nothing, and changed no version that was there before. Run\n\
        safix audit cloudflare-worker in a few minutes: it says whether the name is in\n\
        the deployed version, in a staged one or in neither."
    )
}

/// A client older than the first version safix can use.
pub(super) fn secret_store_client_too_old(
    target: &str,
    program: &str,
    variable: &str,
    found: &str,
    needed: &str,
    reason: &str,
) -> String {
    format!(
        "the {target} target needs {program} {needed} or later, and this one answered\n\
        '{found}':\n\
        {reason}.\n\
        \n\
        Nothing was read or written. Point safix at a newer one:\n\
        \n\
        \x20   {variable}=/path/to/client safix sync {target}"
    )
}
