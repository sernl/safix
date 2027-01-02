//! Enrolling a hardware key, against a card surface that records what it saw.
//!
//! # What is asserted here, and what cannot be
//!
//! Everything `safix enroll` does: which argument vectors reach `ykman` and that
//! no credential is in any of them or in any environment, on any path; that the
//! generated PUK is distinct from the generated PIN and that both travelled a
//! hidden prompt; that the management key is generated on the card and named
//! nowhere; that each prompted drive is answered a bounded number of times; that
//! the identity block lands where `keygen` appends and the recipient lands in
//! `recoveryRecipients`; that the edit moves the regenerated policy and the commit
//! is exactly the ceremony's own paths; that clan is reached through clan's command
//! and the hook receives three arguments; that the credentials travel standard
//! input; and that the proof's identity source holds one line with no ambient
//! identity reachable from it.
//!
//! What cannot be asserted without a card is the other side of two of those
//! boundaries. `ykman`'s arguments and prompts meaning to `ykman` what safix
//! thinks they mean, and an `age1yubikey1…` recipient being one real sops can wrap
//! a data key to, both need the hardware and the plugin: wrapping to a plugin
//! recipient runs the plugin, and the plugin runs the card. So the fixture's nix
//! half projects a recovery recipient into the policy's anchors, where the claim
//! that the edit moved the policy lives, and not into its creation rules, where
//! the wrap would be attempted — and no file in these tests carries the card's
//! stanza. The proof therefore does not pass here, and that is the observation
//! rather than a gap: a proof that passed with no card and a software identity
//! ambient would mean the isolation had failed, which is exactly what
//! [`the_proof_is_isolated_from_every_ambient_identity`] reads.
//!
//! The proof machinery's passing path is asserted separately and hardware-free,
//! by [`the_proof_opens_a_file_with_the_isolated_source_alone`], which drives it
//! against real sops with a real identity standing where the card's stub goes.
//! Together the two say: the isolation is what decides the outcome.
//!
//! # Why nothing here runs the real tools
//!
//! The two cards this fleet has hold the master identities for everything it
//! owns, and the password database that opens them is guarded by a
//! challenge-response secret on an OTP slot whose loss is total. A suite that
//! drove the real `ykman` would be one argument away from an irreversible loss,
//! and one that drove a real `keepassxc-cli` or the session's secret service
//! would write into the operator's own store. Both are refused by construction:
//! see the head of `tests/support/card-stubs.rs`.

// A test's failure is the point; see the note at the head of `harness/mod.rs`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::too_many_lines
)]

mod harness;

#[cfg(target_os = "linux")]
use harness::Run;
use harness::{ALICE_FILE, Fixture, safix};
use safix_core::enroll::{custody, proof};

/// The serial the fixture's one card answers with.
const SERIAL: &str = "12345678";

/// A second card, for the backup-key run.
const BACKUP: &str = "87654321";

/// The recipient the stubbed generator prints for the first card.
///
/// Synthetic: the `age1yubikey1` prefix is the part the test depends on — it is what
/// makes the captured block a card's rather than a software key's — and nothing
/// here encrypts to it, for the reason the module head gives.
const CARD: &str = "age1yubikey1qfixture000000000000000000000000000000000000000000000000";

/// The backup card's recipient.
const BACKUP_CARD: &str = "age1yubikey1qbackup0000000000000000000000000000000000000000000000000";

/// The PIN safix generated, read out of the prompt `ykman` was answered on.
///
/// Not a literal: safix generates it, so no test can know it in advance. What the
/// stub recorded when it prompted for it is the only place it is observable — and
/// that is the point rather than an inconvenience, because it means the value
/// exists nowhere a test could have read it from a process listing.
fn generated_pin(fixture: &Fixture) -> String {
    let recorded = fixture.card_recorded("pin");
    let line = recorded.lines().next().unwrap_or_default();
    line.rsplit("-> ").next().unwrap_or_default().to_owned()
}

/// The generated PUK, read the same way.
fn generated_puk(fixture: &Fixture) -> String {
    let recorded = fixture.card_recorded("puk");
    let line = recorded.lines().next().unwrap_or_default();
    line.rsplit("-> ").next().unwrap_or_default().to_owned()
}

/// Refuse a credential that appears in any argument vector or any environment,
/// on any path the run took.
///
/// The unconditional half of the spec's custody requirement, and it is asserted
/// over every invocation the whole ceremony made rather than over the store's
/// alone: `ykman` is where a PIN used to travel as an option, so a reading scoped
/// to the stores would have passed over exactly the channel that mattered.
fn refuse_credentials_on_public_channels(fixture: &Fixture, values: &[&str]) {
    for value in values {
        assert!(
            !value.is_empty(),
            "an empty value would make this assertion vacuous"
        );
        for (channel, recorded) in [
            ("an argument vector", fixture.card_recorded("argv")),
            ("an environment", fixture.card_recorded("environ")),
        ] {
            assert!(!recorded.contains(value), "a credential reached {channel}");
        }
    }
}

/// The environment one enrollment run needs, with the card's own switches.
fn card_env(fixture: &Fixture, serials: &str, recipient: &str) -> Vec<(String, String)> {
    let mut environment = fixture.card_env();
    environment.push(("SAFIX_CARD_STUB_SERIALS".to_owned(), serials.to_owned()));
    environment.push(("SAFIX_CARD_STUB_RECIPIENT".to_owned(), recipient.to_owned()));
    // No expected PIN: safix is what generated it, so the stub accepts the first
    // answer. The one-attempt claim is drilled by a run that names one safix
    // cannot have generated.
    environment
}

fn as_pairs(environment: &[(String, String)]) -> Vec<(&str, &str)> {
    environment
        .iter()
        .map(|(name, value)| (name.as_str(), value.as_str()))
        .collect()
}

#[test]
fn raw_age_requires_declared_custody_authority_before_touching_the_card() {
    let mut fixture = Fixture::new();
    fixture.seed_declarations();
    let relative = "secrets/native.age";
    let recipient = fixture.alice.clone();
    fixture.set_audience(relative, &["alice"], &[&recipient]);
    let plaintext = fixture.scratch_dir("native-source").join("plain");
    std::fs::write(&plaintext, b"native enrollment fixture").unwrap();
    std::fs::create_dir_all(fixture.repo.join("secrets")).unwrap();
    let encrypted = harness::confined("age")
        .args(["--encrypt", "-r", &recipient, "-o"])
        .arg(fixture.repo.join(relative))
        .arg(&plaintext)
        .status()
        .unwrap();
    assert!(encrypted.success());
    let before = std::fs::read(fixture.repo.join(relative)).unwrap();
    let environment = card_env(&fixture, SERIAL, CARD);
    let refused = fixture.run_on_terminal(
        &["enroll", "alice", "--no-store-pin"],
        "",
        &as_pairs(&environment),
    );
    assert_eq!(refused.code, Some(1), "{}", refused.stderr);
    assert_eq!(
        fixture.card_recorded("argv"),
        "",
        "the refusal came after touching the card"
    );
    assert_eq!(std::fs::read(fixture.repo.join(relative)).unwrap(), before);
    assert!(refused.stderr.contains("--trust-declared-recipients"));
}

/// The whole ceremony over one factory-fresh card, end to end.
#[test]
fn enrollment_provisions_generates_wires_and_commits_once() {
    let mut fixture = Fixture::new();
    fixture.seed_declarations();
    fixture.seed_card_custody(SERIAL);
    fixture
        .set("alice", "mail-password", "before-the-card")
        .expect_success("giving alice something to hold");
    let head = fixture.head();

    let environment = card_env(&fixture, SERIAL, CARD);
    let run = fixture.run_on_terminal(&["enroll", "alice"], "", &as_pairs(&environment));

    // The proof cannot pass with no card, and the report says so rather than
    // claiming the enrollment finished.
    assert_eq!(run.code, Some(1), "an outstanding proof is not a success");
    run.says("INCOMPLETE");
    run.says("Nothing has been undone");

    // ── the card's access ──
    let pin = generated_pin(&fixture);
    let puk = generated_puk(&fixture);
    assert_eq!(pin.len(), 8, "the generated PIN is not eight digits: {pin}");
    assert_eq!(puk.len(), 8, "the generated PUK is not eight digits: {puk}");
    assert_ne!(pin, puk, "the PUK collapsed into the PIN");
    assert_ne!(pin, "123456", "the factory PIN was left in force");
    assert!(
        fixture.card_recorded("puk").contains("12345678 ->"),
        "the PUK was not changed from the factory one"
    );
    assert!(
        fixture.card_recorded("pin").contains("123456 ->"),
        "the PIN was not changed from the factory one"
    );
    assert_eq!(
        fixture.card_recorded("management-key").trim(),
        format!("{SERIAL} protected"),
        "the management key was not generated on the card under the PIN"
    );
    assert!(
        !fixture.card_recorded("argv").contains("--management-key"),
        "a management key was named, so one was chosen off the card"
    );

    // ── every credential travelled a prompt, and no public channel ──
    // The unconditional reading, over every invocation the ceremony made. What
    // makes it possible is that ykman's credential options are omitted: four
    // prompts answered on a pseudo-terminal, and an argument vector that carries
    // nothing but the serial and the published factory constants.
    refuse_credentials_on_public_channels(&fixture, &[&pin, &puk]);
    assert_eq!(
        fixture.card_recorded("ykman-prompt").lines().count(),
        4,
        "the four ykman prompts were not the channel the credentials travelled: \
         two for the PUK and its confirmation, two for the PIN and its \
         confirmation"
    );
    let argv = fixture.card_recorded("argv");
    for names_a_credential in ["-n", "--new-pin", "--new-puk", "--pin"] {
        assert!(
            !argv
                .split_whitespace()
                .any(|word| word == names_a_credential),
            "{names_a_credential} appeared in an argument vector: {argv}"
        );
    }

    // ── the OTP applet, never ──
    assert!(
        !argv.contains(" otp"),
        "an argument vector named the OTP applet: {argv}"
    );

    // ── the one interactive step ──
    assert_eq!(
        fixture.card_recorded("pin-attempt").lines().count(),
        1,
        "the generator was answered more than once"
    );
    assert_eq!(
        fixture.card_recorded("pin-attempt").trim(),
        pin,
        "the generator was answered with something other than the PIN safix set"
    );
    assert_eq!(
        fixture.card_recorded("streams").trim(),
        "stdin=terminal stdout=pipe stderr=terminal",
        "the generator's streams were not the split its prompt and its block need"
    );
    run.says("Please touch the YubiKey");

    // ── the identity ──
    let identity = fixture.card_identity();
    assert!(
        identity.contains("AGE-PLUGIN-YUBIKEY-1"),
        "the identity file holds no stub: {identity}"
    );
    assert!(
        !identity.contains("AGE-SECRET-KEY"),
        "a private key reached the identity file"
    );
    assert!(
        identity.contains(&format!("#    Recipient: {CARD}")),
        "the block's own recipient comment is missing"
    );

    // ── the wiring ──
    let declaration = fixture.read("safix/users/alice.nix");
    harness::remove_written(
        &declaration,
        "alice",
        "bob",
        &format!("users.bob = {{ recipient = \"{}\"; }};", fixture.bob),
    );
    assert!(
        declaration.contains("recoveryRecipients = {")
            && declaration.contains(&format!("\"yubikey-{SERIAL}\".key = \"{CARD}\";")),
        "the card is not an anchor in alice's recoveryRecipients: {declaration}"
    );
    assert!(
        declaration.contains(&format!("recipient = \"{}\";", fixture.alice)),
        "the primary recipient was disturbed"
    );
    assert!(
        declaration.contains(&format!("{} = {{ }};", custody::secret_name(SERIAL))),
        "the credentials' own name was not declared"
    );

    assert_ne!(fixture.head(), head, "nothing was committed");
    let subject = fixture.subject("HEAD");
    assert!(
        subject.contains(&format!(
            "enroll {SERIAL} as a recovery recipient for alice"
        )),
        "the ceremony's commit is not the last one: {subject}"
    );
    let ceremony = fixture.paths_in("HEAD");
    assert_eq!(
        ceremony,
        vec![".sops.yaml".to_owned(), "safix/users/alice.nix".to_owned()],
        "the ceremony's commit is not the record it edited and the policy that saw it"
    );

    // The policy moved because the edit moved it: the card is an anchor in the
    // regenerated document, which is only true if the edited record was staged
    // before the evaluation read it — an evaluation reads the files git tracks, so
    // regenerating first writes the policy of the declarations as they stood
    // without the card.
    let policy = fixture.read(".sops.yaml");
    assert!(
        policy.contains(CARD),
        "the regenerated policy does not carry the card just enrolled: {policy}"
    );
    assert!(
        policy.contains(&fixture.alice),
        "the regenerated policy dropped the software recipient"
    );
    assert_eq!(
        fixture.status(),
        "",
        "the ceremony left the tree dirty: {}",
        fixture.status()
    );

    // ── custody before the card ──
    // Declared, held pending, updated after the PUK, marked current, the slot
    // noted before the plugin runs and the note cleared once the identity is
    // appended: six commits, all before the ceremony's own, so each change to
    // the card came after custody held what it was changed to.
    assert_eq!(
        [
            fixture.subject("HEAD~6"),
            fixture.subject("HEAD~5"),
            fixture.subject("HEAD~4"),
            fixture.subject("HEAD~3"),
            fixture.subject("HEAD~2"),
            fixture.subject("HEAD~1"),
        ],
        [
            format!("feat(safix): declare custody of {SERIAL}'s PIV access for alice"),
            format!("chore(safix): hold the PIV access for {SERIAL} before the card takes it"),
            format!("chore(safix): record that {SERIAL} took its new PUK"),
            format!("chore(safix): store the PIV access for {SERIAL} in alice's custody"),
            format!("chore(safix): note that {SERIAL} is generating in retired slot 1"),
            format!("chore(safix): record that {SERIAL}'s identity is in the identity file"),
        ],
        "custody was not written before each change to the card"
    );
    let name = custody::secret_name(SERIAL);
    let pending = fixture.git(&["show", &format!("HEAD~3:{ALICE_FILE}")]);
    assert!(
        pending.contains(&name),
        "the pending record is not in the commit that precedes the card"
    );
    let stored = fixture.value(ALICE_FILE, &name);
    assert_eq!(
        stored,
        format!("PIN={pin}\nPUK={puk}\nSTATE=current\nAPPLIED=puk pin"),
        "the stored credentials are not the ones that were set"
    );

    // ── nothing reached standard output unbidden ──
    assert!(
        run.stdout.is_empty(),
        "the run wrote to standard output: {:?}",
        String::from_utf8_lossy(&run.stdout)
    );
    assert!(
        !run.stderr.contains(&pin),
        "the PIN was echoed to the operator's terminal"
    );
    assert!(
        !run.stderr.contains(&puk),
        "the PUK was echoed to the operator's terminal"
    );
}

/// A second card is a second enrollment, and neither knows about the other.
#[test]
fn a_backup_card_sits_beside_the_first_and_changes_nothing_about_it() {
    let mut fixture = Fixture::new();
    fixture.seed_declarations();
    fixture.seed_card_custody(SERIAL);
    fixture.seed_card_custody(BACKUP);
    fixture
        .set("alice", "mail-password", "before-the-cards")
        .expect_success("giving alice something to hold");

    let first = card_env(&fixture, SERIAL, CARD);
    fixture.run_on_terminal(
        &["enroll", "alice", "--serial", SERIAL],
        "",
        &as_pairs(&first),
    );
    let after_first = fixture.read("safix/users/alice.nix");
    let identity_after_first = fixture.card_identity();

    let second = card_env(&fixture, &format!("{SERIAL} {BACKUP}"), BACKUP_CARD);
    fixture.run_on_terminal(
        &["enroll", "alice", "--serial", BACKUP],
        "",
        &as_pairs(&second),
    );

    let after_second = fixture.read("safix/users/alice.nix");
    assert!(
        after_second.contains(&format!("\"{CARD}\"")),
        "the first card was dropped: {after_second}"
    );
    assert!(
        after_second.contains(&format!("\"{BACKUP_CARD}\"")),
        "the second card was not added: {after_second}"
    );
    assert_eq!(
        after_second.matches("recoveryRecipients").count(),
        1,
        "a second set was written instead of the first being extended"
    );
    // Every line the first run left is still there: the second card is one
    // inserted anchor line inside the existing set, not a rewrite of anything
    // the first run wrote.
    assert!(
        after_first
            .lines()
            .filter(|line| !line.trim().is_empty())
            .filter(|line| !line.contains("recoveryRecipients"))
            .all(|line| after_second.contains(line.trim())),
        "the second enrollment rewrote a line the first had written"
    );

    let identity = fixture.card_identity();
    assert!(
        identity.starts_with(&identity_after_first),
        "the second identity block did not append: {identity}"
    );
    assert_eq!(
        identity.matches("AGE-PLUGIN-YUBIKEY-1").count(),
        2,
        "the two cards do not have two stubs: {identity}"
    );
}

/// Every refusal the card surface produces, each leaving the tree alone.
#[test]
fn the_card_refusals_each_have_their_own_code_and_leave_the_tree_alone() {
    let fixture = Fixture::new();
    fixture.seed_declarations();
    let head = fixture.head();
    let mut codes = Vec::new();

    // Two cards and nothing to choose between them.
    let two = card_env(&fixture, &format!("{SERIAL} {BACKUP}"), CARD);
    let refused = fixture.run_on_terminal(&["enroll", "alice"], "", &as_pairs(&two));
    refused.says(SERIAL);
    refused.says(BACKUP);
    refused.says("--serial");
    codes.push(refusal_code(
        &fixture,
        &["enroll", "alice"],
        &as_pairs(&two),
    ));

    // No smartcard service.
    let mut absent = card_env(&fixture, SERIAL, CARD);
    absent.push(("SAFIX_CARD_STUB_NO_PCSCD".to_owned(), "yes".to_owned()));
    let refused = fixture.run_on_terminal(&["enroll", "alice"], "", &as_pairs(&absent));
    refused.says("services.pcscd.enable");
    codes.push(refusal_code(
        &fixture,
        &["enroll", "alice"],
        &as_pairs(&absent),
    ));

    // No card at all.
    let none = card_env(&fixture, "", CARD);
    fixture
        .run_on_terminal(&["enroll", "alice"], "", &as_pairs(&none))
        .says("no card is connected");
    codes.push(refusal_code(
        &fixture,
        &["enroll", "alice"],
        &as_pairs(&none),
    ));

    // A touch nobody has to make.
    let touchless = card_env(&fixture, SERIAL, CARD);
    let refused = fixture.run_on_terminal(
        &["enroll", "alice", "--touch-policy", "never"],
        "",
        &as_pairs(&touchless),
    );
    refused.says("smartcard emulating a file");
    codes.push(refusal_code(
        &fixture,
        &["enroll", "alice", "--touch-policy", "never"],
        &as_pairs(&touchless),
    ));

    // An OTP slot, refused with the hazard named rather than as an unknown
    // option. Every spelling somebody would reach for gets the same refusal.
    for asked in ["--otp", "--otp-slot", "--challenge-response"] {
        let refused =
            fixture.run_on_terminal(&["enroll", "alice", asked], "", &as_pairs(&touchless));
        refused.says("does not write, reprogram or delete an OTP slot");
        refused.says("the database stops opening");
    }
    codes.push(refusal_code(
        &fixture,
        &["enroll", "alice", "--otp-slot"],
        &as_pairs(&touchless),
    ));

    // A run with no terminal, refused before the card is touched. This one goes
    // through the ordinary runner, which gives it pipes. The card is shown not to
    // have been reached by the spool not growing, because the runs above have
    // already written to it.
    let before = fixture.card_recorded("argv");
    fixture
        .run_env(&["enroll", "alice"], None, &as_pairs(&touchless))
        .expect_refusal("enrollment with no terminal")
        .says("enrollment needs a terminal");
    assert_eq!(
        fixture.card_recorded("argv"),
        before,
        "the card was reached before the terminal was checked"
    );

    assert_eq!(
        codes,
        vec![
            "cards_ambiguous",
            "pcscd_unavailable",
            "no_card_connected",
            "touch_policy_never",
            "otp_refused",
        ],
        "two refusals about the card share one code"
    );
    assert_eq!(fixture.head(), head, "a refusal committed something");
    assert_eq!(
        fixture.read("safix/users/alice.nix").matches(CARD).count(),
        0,
        "a refusal left a recipient behind"
    );
}

/// A card already provisioned is not re-provisioned, and its PIN is asked for.
#[test]
fn a_provisioned_card_keeps_its_access_and_the_pin_is_asked_for_once() {
    let fixture = Fixture::new();
    fixture.seed_declarations();

    let mut environment = card_env(&fixture, SERIAL, CARD);
    environment.push(("SAFIX_CARD_STUB_STATE".to_owned(), "provisioned".to_owned()));
    // The PIN the operator types, which the stub is told to expect: this is the
    // one run where safix generated nothing and the PIN comes from a person.
    environment.push((
        "SAFIX_CARD_STUB_EXPECTED_PIN".to_owned(),
        "87654321".to_owned(),
    ));

    let run = fixture.run_on_terminal(
        &["enroll", "alice", "--no-store-pin"],
        "87654321\n",
        &as_pairs(&environment),
    );
    run.says("is already provisioned, so nothing about its access is changed");

    // Nothing about the card's access was touched: the three drives that would
    // change it recorded nothing at all.
    for untouched in ["pin", "puk", "management-key"] {
        assert_eq!(
            fixture.card_recorded(untouched),
            "",
            "a provisioned card had its {untouched} changed"
        );
    }
    assert_eq!(
        fixture.card_recorded("state-asked").trim(),
        SERIAL,
        "the card's state was not probed"
    );

    // The PIN the operator typed is what answered the generator, once.
    assert_eq!(
        fixture.card_recorded("pin-attempt").trim(),
        "87654321",
        "the generator was answered with something else"
    );
    assert!(
        fixture.card_identity().contains("AGE-PLUGIN-YUBIKEY-1"),
        "no identity was generated on a card that was ready for one"
    );
    assert!(
        !run.stderr.contains("87654321\n87654321"),
        "the PIN was echoed back to the terminal it was typed on"
    );
}

/// A person whose custody record is not there to extend.
#[test]
fn a_person_with_no_custody_record_is_refused_before_the_recipient_is_wired() {
    let fixture = Fixture::new();
    fixture.seed_declarations();
    fixture.git(&["rm", "-q", "--", "safix/users/bob.nix"]);
    fixture.git(&["commit", "-q", "-m", "fixture: bob's record is elsewhere"]);
    let head = fixture.head();

    let environment = card_env(&fixture, SERIAL, CARD);
    let refused = fixture.run_on_terminal(&["enroll", "bob"], "", &as_pairs(&environment));
    refused.says("safix/users/bob.nix");
    refused.says("safix adduser bob");
    assert_eq!(fixture.head(), head, "the refusal committed something");

    // Refused before the card: the record is read in the checks that precede
    // any change, so nothing was provisioned and nothing was generated.
    assert_eq!(
        fixture.card_identity(),
        "",
        "an identity was generated for a person with no record to wire it into"
    );
    for untouched in ["pin", "puk", "management-key", "pin-attempt"] {
        assert_eq!(
            fixture.card_recorded(untouched),
            "",
            "the card was changed before the record was found missing: {untouched}"
        );
    }
}

/// A PIN the card refuses costs one retry and not three.
#[test]
fn a_rejected_pin_aborts_after_one_attempt() {
    let fixture = Fixture::new();
    fixture.seed_declarations();
    let head = fixture.head();

    // A card somebody else provisioned, whose PIN the operator mistypes. Plugin
    // 0.5.1 ends on a refused PIN rather than asking again, and the run maps
    // that ending to its own code. The graphical reporter is selected because
    // that is where a code is rendered.
    let mut wrong = card_env(&fixture, SERIAL, CARD);
    wrong.push(("SAFIX_CARD_STUB_STATE".to_owned(), "provisioned".to_owned()));
    wrong.push((
        "SAFIX_CARD_STUB_EXPECTED_PIN".to_owned(),
        "87654321".to_owned(),
    ));
    wrong.push(("SAFIX_ERROR_FORMAT".to_owned(), String::new()));

    let refused = fixture.run_on_terminal(
        &["enroll", "alice", "--no-store-pin"],
        "000000\n",
        &as_pairs(&wrong),
    );
    assert_eq!(
        refused.refusal_code(),
        "card_pin_rejected",
        "the plugin's refusal of the PIN was not recognised"
    );
    assert_eq!(
        fixture.card_recorded("pin-attempt").lines().count(),
        1,
        "more than one attempt was made"
    );
    assert_eq!(fixture.head(), head, "a rejected PIN committed something");
    assert!(
        !fixture.read("safix/users/alice.nix").contains(CARD),
        "a rejected PIN still wired the recipient"
    );
}

/// The proof's identity source holds one line, and nothing ambient is reachable.
#[test]
fn the_proof_is_isolated_from_every_ambient_identity() {
    let mut fixture = Fixture::new();
    fixture.seed_declarations();
    fixture.seed_card_custody(SERIAL);
    fixture
        .set("alice", "mail-password", "a-value-the-card-would-open")
        .expect_success("giving alice something to hold");

    let spool = fixture.scratch_dir("sops-spy");
    let sops = harness::real_sops();
    let mut environment = card_env(&fixture, SERIAL, CARD);
    environment.push(("SAFIX_SOPS".to_owned(), harness::shim().to_owned()));
    environment.push(("SAFIX_SHIM_ROLE".to_owned(), "spy".to_owned()));
    environment.push(("SAFIX_SHIM_SOPS".to_owned(), sops));
    environment.push((
        "SAFIX_SHIM_SPY".to_owned(),
        spool.to_string_lossy().into_owned(),
    ));

    let run = fixture.run_on_terminal(&["enroll", "alice"], "", &as_pairs(&environment));
    assert_eq!(run.code, Some(1), "the proof passed with no card present");
    run.says("INCOMPLETE");

    // The decrypt that ran as the proof, out of what sops was handed. The last
    // invocation is the proof's: everything before it is the re-wrap and the
    // credentials' write.
    let environ = std::fs::read_to_string(spool.join("environ")).unwrap();
    let named: Vec<&str> = environ
        .lines()
        .filter(|line| line.starts_with("SOPS_AGE_KEY_FILE="))
        .collect();
    assert!(
        !named.is_empty(),
        "no invocation was given an identity file at all"
    );
    let isolated = named
        .iter()
        .filter_map(|line| line.strip_prefix("SOPS_AGE_KEY_FILE="))
        .find(|path| !path.contains("age-key.txt"))
        .expect("no invocation was given an identity file of the proof's own");

    // The fixture's own key file is ambient in every run's environment and is what
    // opens this file. The proof was handed a different one, holding exactly the
    // card's stub, so a passing proof could not have used the software key.
    //
    // Read out of what the spy recorded rather than off the disk: the source is
    // built inside the run's staging root and swept when the run ends, which is
    // the point of it — an identity file that outlived the decrypt it was made
    // for would be a file nobody removed.
    let recorded = std::fs::read_to_string(spool.join("identity-files")).unwrap();
    let source = recorded
        .split(isolated)
        .nth(1)
        .expect("the spy recorded no contents for the proof's identity file")
        .trim();
    assert_eq!(
        source.lines().count(),
        1,
        "the proof's identity source holds more than the card's stub: {source}"
    );
    assert!(
        source.starts_with("AGE-PLUGIN-YUBIKEY-1"),
        "the one line is not the card's stub: {source}"
    );
    assert!(
        !environ
            .lines()
            .any(|line| line.starts_with("SOPS_AGE_KEY=") || line.starts_with("SOPS_AGE_KEY_CMD=")),
        "another way of finding an identity was left reachable"
    );

    // The additive wiring is in place even though the proof is outstanding.
    assert!(
        fixture.read("safix/users/alice.nix").contains(CARD),
        "a failed proof took the recipient back out"
    );
    assert!(
        fixture.card_identity().contains("AGE-PLUGIN-YUBIKEY-1"),
        "a failed proof took the identity block back out"
    );
}

/// The proof machinery opens a file with the isolated source and with nothing
/// else — asserted against real sops, with a software identity standing where the
/// card's stub goes.
///
/// This is the passing half of the proof's claim, and it is a separate test for
/// the reason the module head gives: wrapping a data key to an `age1yubikey1…`
/// recipient runs the plugin, and the plugin runs the card. What stands in for the
/// card here is an ordinary age identity, which exercises every part of the
/// mechanism except the applet: the isolated file is written, `SOPS_AGE_KEY_FILE`
/// names it, every other identity variable is cleared, and the outcome is decided
/// by whether that one identity opens the file.
#[test]
fn the_proof_opens_a_file_with_the_isolated_source_alone() {
    let fixture = Fixture::new();
    let workspace = safix_core::Workspace::at(
        fixture.repo.clone(),
        fixture.repo.clone(),
        safix_core::git::Git::from_environment(),
        safix_core::nix::Nix::from_environment(),
        safix_core::sops::Sops::from_environment(),
    );

    // One file encrypted to the stand-in alone, so the fixture's own key — which
    // every run of this suite has ambient — cannot be what opens it.
    let stand_in = fixture.scratch_dir("stand-in").join("identity.txt");
    harness::mint_identity(&stand_in);
    let recipient = harness::recipient_of(&stand_in);
    fixture.encrypt_to(
        ALICE_FILE,
        &[&recipient],
        "mail-password: opened-by-the-stand-in\n",
    );

    let raw = "native-proof.age";
    let plain = fixture.scratch_dir("native-proof").join("plain");
    std::fs::write(&plain, b"proof\0\xff").unwrap();
    assert!(
        harness::confined("age")
            .args(["--encrypt", "-r", &recipient, "-o"])
            .arg(fixture.repo.join(raw))
            .arg(&plain)
            .status()
            .unwrap()
            .success()
    );

    let identity = std::fs::read_to_string(&stand_in).unwrap();
    let stub =
        proof::stub_of(&identity).expect("an identity file has a line that is not a comment");

    let directory = fixture.scratch_dir("proof-source");
    let source = proof::write_isolated_source(&directory, &stub).expect("it can be written");
    assert_eq!(
        std::fs::read_to_string(&source).unwrap().lines().count(),
        1,
        "the isolated source holds more than one identity"
    );

    // The control: an isolated source holding an identity the file was not
    // encrypted to does not open it, which is what makes the assertion above a
    // statement about the identity rather than about sops being lenient.
    let stranger = fixture.scratch_dir("stranger").join("identity.txt");
    harness::mint_identity(&stranger);
    let stranger_stub =
        proof::stub_of(&std::fs::read_to_string(&stranger).unwrap()).expect("it has an identity");
    let other =
        proof::write_isolated_source(&fixture.scratch_dir("proof-other"), &stranger_stub).unwrap();
    for relative in [ALICE_FILE, raw] {
        assert_eq!(
            proof::decrypt_with(&workspace, &source, relative).unwrap(),
            proof::Outcome::Proven {
                file: relative.to_owned()
            }
        );
        assert!(
            matches!(
                proof::decrypt_with(&workspace, &other, relative),
                Ok(proof::Outcome::Refused { .. })
            ),
            "a non-recipient opened {relative}"
        );
    }
}

/// clan learns about the recipient from its own command, and the hook gets three
/// arguments after the commit has landed.
#[test]
fn clan_and_the_hook_receive_the_enrollment_after_it_is_committed() {
    let mut fixture = Fixture::new();
    fixture.seed_declarations();
    fixture.seed_card_custody(SERIAL);
    let repository = fixture.repo.clone();
    fixture.clan_flake_is(&repository);
    fixture.set_enroll_hook(Some(
        "{\n  printf 'user=%s\\n' \"$1\"\n  printf 'serial=%s\\n' \"$2\"\n  \
         printf 'recipient=%s\\n' \"$3\"\n} >enroll-hook-log.txt\n",
    ));

    let mut environment = card_env(&fixture, SERIAL, CARD);
    environment.extend(fixture.clan_env());

    let run = fixture.run_on_terminal(&["enroll", "alice"], "", &as_pairs(&environment));
    assert_eq!(run.code, Some(1), "the proof passed with no card present");

    let registered = fixture.clan_recorded("argv");
    assert!(
        registered.contains("secrets users add --flake"),
        "clan was not asked to register the key through its own command: {registered}"
    );
    assert!(
        registered.contains(&format!("--age-key {CARD}")),
        "clan was not handed the card's recipient: {registered}"
    );
    assert_eq!(
        fixture.clan_recorded("registered").trim(),
        format!("add alice {CARD}"),
        "clan did not accept the registration it was asked for"
    );

    let log = fixture.read("enroll-hook-log.txt");
    assert_eq!(
        log,
        format!("user=alice\nserial={SERIAL}\nrecipient={CARD}\n"),
        "the hook was not given the person, the serial and the recipient"
    );
    assert!(
        !fixture
            .paths_in("HEAD")
            .contains(&"enroll-hook-log.txt".to_owned()),
        "the hook's output was swept into safix's own commit"
    );
    assert!(
        fixture.status().contains("enroll-hook-log.txt"),
        "the hook's output was not left uncommitted"
    );
}

/// A hookless run succeeds at that step, having done less, and says so.
#[test]
fn a_run_with_no_hook_and_no_clan_says_what_it_did_not_do() {
    let mut fixture = Fixture::new();
    fixture.seed_declarations();
    fixture.seed_card_custody(SERIAL);
    let environment = card_env(&fixture, SERIAL, CARD);
    let run = fixture.run_on_terminal(&["enroll", "alice"], "", &as_pairs(&environment));
    run.says("no clan is declared, so nothing was registered with one");
    run.says("flake.safix.enrollHook is unset, so nothing further ran");
}

/// A flake that does not declare `enrollHook` at all enrolls as one that sets
/// it to null, which is what a plain flake written from the tutorial is.
///
/// Drill: reading the hook as `safix.enrollHook` directly again, without the
/// parent and `or null`, turns this red with `enroll_hook_unreadable`.
#[test]
fn a_flake_without_an_enroll_hook_enrolls_as_one_with_it_unset() {
    let mut fixture = Fixture::new();
    fixture.seed_declarations();
    fixture.seed_card_custody(SERIAL);
    std::fs::remove_file(fixture.work.join("enroll-hook.json")).unwrap();
    let environment = card_env(&fixture, SERIAL, CARD);
    let run = fixture.run_on_terminal(&["enroll", "alice"], "", &as_pairs(&environment));
    assert_eq!(run.code, Some(1), "{}", run.combined());
    run.says("flake.safix.enrollHook is unset, so nothing further ran");
    assert!(fixture.read("safix/users/alice.nix").contains(CARD));
}

/// The credentials reach a store on standard input, round-trip, and never argv.
#[test]
fn the_mirrored_credentials_travel_standard_input_and_round_trip() {
    let mut fixture = Fixture::new();
    fixture.seed_declarations();
    fixture.seed_card_custody(SERIAL);
    fixture
        .set("alice", "mail-password", "before-the-card")
        .expect_success("giving alice something to hold");

    let environment = card_env(&fixture, SERIAL, CARD);
    fixture.run_on_terminal(
        &["enroll", "alice", "--mirror-to-store"],
        "",
        &as_pairs(&environment),
    );

    let pin = generated_pin(&fixture);
    let puk = generated_puk(&fixture);
    let expected = format!("PIN={pin}\nPUK={puk}");

    let entry = custody::entry_name(SERIAL);
    let held = fixture
        .card_holds(&format!("service-{entry}"))
        .expect("the secret service holds no entry for the card");
    assert_eq!(
        held, expected,
        "the credentials that reached the service are not the ones that were set"
    );
    assert!(
        !held.ends_with('\n'),
        "a newline nobody put there is part of the stored credential"
    );

    let recorded = fixture.card_recorded("service-entry");
    assert!(
        recorded.contains(&entry),
        "the entry was not filed under the serial: {recorded}"
    );
    // Unconditional and over every invocation, not just the store's: what the
    // credential travelled here is standard input, and what it travelled at the
    // card was a prompt, so no argument vector and no environment on any path
    // carries one.
    assert!(
        fixture
            .card_recorded("argv")
            .lines()
            .any(|line| line.starts_with("store ")),
        "the service was never asked to store"
    );
    assert!(
        fixture
            .card_recorded("environ")
            .lines()
            .any(|line| line.starts_with("[store ")),
        "the store's environment was not recorded"
    );
    refuse_credentials_on_public_channels(&fixture, &[&pin, &puk]);
}

/// A `ykman` drive that asks past its bound is not answered further.
///
/// The bounded-answer discipline at the card boundary, where the flag-driven
/// provisioning this replaced had no such question to ask. The stub is made to
/// prompt once more than the drive needs; a run that answered whatever it was
/// asked would sail past it and, on a real card, would be a run that submitted a
/// value nobody chose.
#[test]
fn a_ykman_drive_that_asks_past_its_bound_stops_the_run() {
    let mut fixture = Fixture::new();
    fixture.seed_declarations();
    fixture.seed_card_custody(SERIAL);
    let head = fixture.head();

    let mut environment = card_env(&fixture, SERIAL, CARD);
    environment.push((
        "SAFIX_CARD_STUB_EXTRA_PROMPT".to_owned(),
        "change-puk".to_owned(),
    ));

    let refused = fixture.run_on_terminal(&["enroll", "alice"], "", &as_pairs(&environment));
    refused.says("refused the PIN");
    refused.says("One attempt, deliberately");

    // Two prompts answered, not three: the new PUK, its confirmation, and then
    // nothing for the one the stub added.
    assert_eq!(
        fixture.card_recorded("ykman-prompt").lines().count(),
        2,
        "the run answered a prompt past the bound"
    );
    assert_eq!(
        fixture.card_recorded("pin"),
        "",
        "the run went on to the next drive after a drive that asked too much"
    );
    // Custody already held what the card was being given: the declaration and
    // the pending record, and nothing past them.
    assert_eq!(
        fixture
            .git(&["rev-list", "--count", &format!("{head}..HEAD")])
            .trim(),
        "2",
        "the aborted run committed something besides custody's pending record"
    );
    assert!(
        fixture
            .value(ALICE_FILE, &custody::secret_name(SERIAL))
            .contains("STATE=pending"),
        "the aborted run left no pending record"
    );
    assert!(
        !fixture.read("safix/users/alice.nix").contains(CARD),
        "the aborted run still wired a recipient"
    );
}

/// A card tool that is slow to restore its terminal is not judged to have
/// asked again.
///
/// After each hidden read the stub holds the echo off for three polling
/// intervals before restoring it, which is what a starved tool, or one that
/// restores the terminal through a subprocess, looks like from the wrapper's
/// side. Every prompt of the ceremony still gets exactly one answer, and the
/// run reaches the same outstanding-proof report a prompt-paced stub reaches.
#[test]
fn a_card_tool_slow_to_restore_its_terminal_is_not_judged_to_have_asked_again() {
    let mut fixture = Fixture::new();
    fixture.seed_declarations();
    fixture.seed_card_custody(SERIAL);

    let mut environment = card_env(&fixture, SERIAL, CARD);
    environment.push(("SAFIX_CARD_STUB_SLOW_READ_MS".to_owned(), "60".to_owned()));

    let run = fixture.run_on_terminal(&["enroll", "alice"], "", &as_pairs(&environment));
    assert_eq!(run.code, Some(1), "an outstanding proof is not a success");
    assert_eq!(
        fixture.card_recorded("ykman-prompt").lines().count(),
        4,
        "the four ykman prompts were not each answered exactly once"
    );
    assert_eq!(
        fixture.card_recorded("pin-attempt").lines().count(),
        1,
        "the generator's PIN was not answered exactly once"
    );
}

/// A run that leads its own session, with no controlling terminal, drives
/// every card tool to the end.
///
/// That is how a service manager, a CI runner or `setsid` starts a program, and
/// it is the one arrangement in which a terminal the run opens can become its
/// controlling terminal. The wrapper's pseudo-terminal must not: closing it at
/// the end of the first drive would hang the run up, which ends it with 129
/// between one drive and the next — on a real card, after its PIN was changed
/// and before that PIN was kept anywhere. The run ends as the shared-session
/// one does, with the proof outstanding because no card is here to make it.
///
/// Drill: opening the wrapper's slave without `NOCTTY` turns this red with 129.
#[test]
#[cfg(target_os = "linux")]
fn a_run_leading_its_own_session_drives_every_card_tool_to_the_end() {
    let mut fixture = Fixture::new();
    fixture.seed_declarations();
    fixture.seed_card_custody(SERIAL);

    let environment = card_env(&fixture, SERIAL, CARD);
    let run = fixture.run_leading_a_session(&["enroll", "alice"], "", &as_pairs(&environment));
    assert_eq!(
        run.code,
        Some(1),
        "a run leading its own session did not end at the outstanding proof\n{}",
        run.combined()
    );
    assert_eq!(
        fixture.card_recorded("ykman-prompt").lines().count(),
        4,
        "the four ykman prompts were not each answered exactly once"
    );
    assert_eq!(
        fixture.card_recorded("pin-attempt").lines().count(),
        1,
        "the generator's PIN was not answered exactly once"
    );
}

/// What the operator types on their own terminal during a run whose card tools
/// prompt on `/dev/tty`: a line no card tool may ever read.
#[cfg(target_os = "linux")]
const OPERATOR_TYPED: &str = "CANARY-typed-on-the-operators-terminal";

/// Every card tool prompting on `/dev/tty`, as `ykman` does through Python's
/// `getpass`, with the operator's terminal holding a line of its own.
#[cfg(target_os = "linux")]
fn prompting_on_dev_tty(fixture: &mut Fixture) -> Vec<(String, String)> {
    fixture.seed_declarations();
    fixture.seed_card_custody(SERIAL);
    let mut environment = card_env(fixture, SERIAL, CARD);
    environment.push(("SAFIX_CARD_STUB_PROMPT_ON_TTY".to_owned(), "1".to_owned()));
    environment
}

/// The generated PIN reached every card tool through the wrapper, and nothing
/// the operator typed reached any of them.
#[cfg(target_os = "linux")]
fn answered_through_the_wrapper(fixture: &Fixture, run: &Run) {
    assert_eq!(
        run.code,
        Some(1),
        "the run did not end at the outstanding proof\n{}",
        run.combined()
    );
    let prompts = fixture.card_recorded("ykman-prompt");
    assert_eq!(
        prompts.lines().count(),
        4,
        "the four ykman prompts were not each answered exactly once\n{prompts}"
    );
    let attempts = fixture.card_recorded("pin-attempt");
    assert_eq!(
        attempts.lines().count(),
        1,
        "the generator's PIN was not answered exactly once"
    );
    assert!(
        !prompts.contains(OPERATOR_TYPED) && !attempts.contains(OPERATOR_TYPED),
        "a card tool read the operator's terminal"
    );
}

/// A card tool that prompts on `/dev/tty` is answered by the wrapper when the
/// run's own session is controlled by the operator's terminal.
///
/// The tool leads a session of its own whose controlling terminal is the
/// wrapper's, so its `/dev/tty` is that and not the operator's. Spawned into
/// the run's session instead, it would prompt the operator's terminal for a
/// PIN the run generated, read what the operator typed as that PIN, and never
/// receive the generated one.
///
/// Drill: spawning the tool directly rather than through the session leader
/// turns this red, the tool reading the operator's line.
#[test]
#[cfg(target_os = "linux")]
fn a_card_tool_prompting_on_dev_tty_is_answered_by_the_wrapper_and_not_the_operator() {
    let mut fixture = Fixture::new();
    let environment = prompting_on_dev_tty(&mut fixture);
    let run = fixture.run_with_a_controlling_terminal(
        &["enroll", "alice"],
        &format!("{OPERATOR_TYPED}\n"),
        &as_pairs(&environment),
    );
    answered_through_the_wrapper(&fixture, &run);
}

/// The same with no controlling terminal on the run's side: the tool's
/// `/dev/tty` is still the wrapper's, because the session leader made it so.
#[test]
#[cfg(target_os = "linux")]
fn a_card_tool_prompting_on_dev_tty_is_answered_when_the_run_has_no_terminal_of_its_own() {
    let mut fixture = Fixture::new();
    let environment = prompting_on_dev_tty(&mut fixture);
    let run = fixture.run_leading_a_session(
        &["enroll", "alice"],
        &format!("{OPERATOR_TYPED}\n"),
        &as_pairs(&environment),
    );
    answered_through_the_wrapper(&fixture, &run);
}

/// The session leader refuses, and runs nothing, when its standard input is not
/// a terminal it could make its session's own.
///
/// Fail closed: a tool it ran anyway would be in a session with no terminal
/// the wrapper controls, which is the arrangement the leader exists to prevent.
#[test]
fn the_card_session_leader_runs_nothing_without_a_terminal() {
    let fixture = Fixture::new();
    let witness = fixture.scratch("leader-ran");
    let touch = std::env::var_os("PATH")
        .and_then(|path| {
            std::env::split_paths(&path)
                .map(|directory| directory.join("touch"))
                .find(|candidate| candidate.is_file())
        })
        .expect("no touch on the path");
    let output = harness::confined(safix())
        .arg("__card-session")
        .arg("--")
        .arg(&touch)
        .arg(&witness)
        .stdin(std::process::Stdio::null())
        .output()
        .expect("the binary cannot be run");
    let stderr = String::from_utf8_lossy(&output.stderr);

    assert_eq!(output.status.code(), Some(125), "{stderr}");
    assert!(
        stderr.starts_with("safix card session: could not make standard input"),
        "{stderr}"
    );
    assert!(
        !witness.exists(),
        "the leader ran its program without a terminal"
    );
}

/// The card as the stub keeps it: `pin=` and `puk=` once changed,
/// `key-protected`, and `slot-<n>` per occupied retired slot.
fn card_state(fixture: &Fixture) -> String {
    fixture.card_recorded(&format!("card-{SERIAL}"))
}

/// The value after `prefix` on the first line that starts with it.
fn line_of<'a>(text: &'a str, prefix: &str) -> Option<&'a str> {
    text.lines().find_map(|line| line.strip_prefix(prefix))
}

/// Nothing about the card's access changed and nothing was generated on it.
fn card_untouched(fixture: &Fixture, why: &str) {
    for untouched in ["pin", "puk", "management-key", "pin-attempt"] {
        assert_eq!(
            fixture.card_recorded(untouched),
            "",
            "{why}: the card's {untouched} was reached"
        );
    }
    assert_eq!(
        fixture.card_identity(),
        "",
        "{why}: an identity was appended"
    );
}

/// Every check that can be made without changing the card refuses before the
/// card is changed, each under its own code.
///
/// Drill: moving `identity::require_supported` after `ykman.apply` in the run
/// turns the plugin case red, the card's PIN changed under a plugin that
/// cannot record its identity.
#[test]
fn every_check_before_the_card_refuses_with_its_own_code_and_changes_nothing() {
    let mut fixture = Fixture::new();
    fixture.seed_declarations();
    fixture.seed_card_custody(SERIAL);
    let head = fixture.head();
    let base = card_env(&fixture, SERIAL, CARD);
    let with = |name: &str, value: &str| {
        let mut environment = base.clone();
        environment.push((name.to_owned(), value.to_owned()));
        environment
    };
    let mut codes = Vec::new();

    codes.push(refusal_code(
        &fixture,
        &["enroll", "alice", "--pin-policy", "sometimes"],
        &as_pairs(&base),
    ));
    card_untouched(&fixture, "an invalid policy");

    let later = with("SAFIX_CARD_STUB_PLUGIN_VERSION", "0.6.0");
    fixture
        .run_on_terminal(&["enroll", "alice"], "", &as_pairs(&later))
        .says("reported version 0.6.0");
    codes.push(refusal_code(
        &fixture,
        &["enroll", "alice"],
        &as_pairs(&later),
    ));
    card_untouched(&fixture, "an unsupported plugin");

    std::fs::create_dir_all(fixture.card_spool()).unwrap();
    std::fs::write(
        fixture.card_spool().join(format!("card-{SERIAL}")),
        "slot-3\n",
    )
    .unwrap();
    codes.push(refusal_code(
        &fixture,
        &["enroll", "alice", "--slot", "3"],
        &as_pairs(&base),
    ));
    card_untouched(&fixture, "an occupied slot");
    std::fs::remove_file(fixture.card_spool().join(format!("card-{SERIAL}"))).unwrap();

    codes.push(refusal_code(
        &fixture,
        &["enroll", "alice", "--no-store-pin"],
        &as_pairs(&base),
    ));
    card_untouched(&fixture, "custody declined");

    // A hook that is declared and does not evaluate is still refused.
    std::fs::write(
        fixture.work.join("enroll-hook.json"),
        "!attribute 'missing' in selection path",
    )
    .unwrap();
    codes.push(refusal_code(
        &fixture,
        &["enroll", "alice"],
        &as_pairs(&base),
    ));
    card_untouched(&fixture, "an unreadable hook");

    assert_eq!(
        codes,
        vec![
            "card_option_invalid",
            "plugin_unsupported",
            "card_slot_occupied",
            "card_custody_declined",
            "enroll_hook_unreadable",
        ],
        "a check before the card did not refuse under its own code"
    );
    assert_eq!(
        fixture.head(),
        head,
        "a refusal before the card committed something"
    );
}

/// A card already enrolled for the person is refused before anything is
/// generated, and the refusal names the commands that repeat only the proof.
///
/// Drill: dropping the anchor check from the run's checks turns this red, a
/// second identity generated on the card and appended for the same serial.
#[test]
fn a_card_already_enrolled_is_refused_and_told_how_to_repeat_the_proof() {
    let mut fixture = Fixture::new();
    fixture.seed_declarations();
    fixture.seed_card_custody(SERIAL);
    fixture
        .set("alice", "mail-password", "before-the-card")
        .expect_success("giving alice something to hold");
    let environment = card_env(&fixture, SERIAL, CARD);
    fixture.run_on_terminal(&["enroll", "alice"], "", &as_pairs(&environment));
    let head = fixture.head();
    let identity = fixture.card_identity();

    let again = fixture.run_on_terminal(&["enroll", "alice"], "", &as_pairs(&environment));
    again.says(&format!("{SERIAL} is already enrolled for alice"));
    again.says("SOPS_AGE_KEY_FILE=card-only.txt sops -d");
    again.says(&format!(
        "AGE-PLUGIN-YUBIKEY-1{}",
        SERIAL.trim_start_matches('0')
    ));
    assert_eq!(
        refusal_code(&fixture, &["enroll", "alice"], &as_pairs(&environment)),
        "card_already_enrolled"
    );
    assert_eq!(
        fixture.head(),
        head,
        "the refused re-run committed something"
    );
    assert_eq!(
        fixture.card_identity(),
        identity,
        "the re-run appended an identity"
    );
    assert_eq!(
        fixture.card_recorded("pin-attempt").lines().count(),
        1,
        "the re-run reached the generator"
    );

    // `--slot` is how a second identity on the same card is asked for, and it
    // takes its PIN from custody rather than asking.
    let mut additional = card_env(&fixture, SERIAL, BACKUP_CARD);
    additional.retain(|(name, _)| name != "SAFIX_CARD_STUB_RECIPIENT");
    additional.push((
        "SAFIX_CARD_STUB_RECIPIENT".to_owned(),
        BACKUP_CARD.to_owned(),
    ));
    let run = fixture.run_on_terminal(
        &["enroll", "alice", "--slot", "2"],
        "",
        &as_pairs(&additional),
    );
    assert_eq!(run.code, Some(1), "{}", run.combined());
    assert!(
        fixture.read("safix/users/alice.nix").contains(&format!(
            "\"yubikey-{SERIAL}-slot-2\".key = \"{BACKUP_CARD}\";"
        )),
        "the additional identity was not declared beside the first"
    );
    assert_eq!(fixture.card_recorded("pin").lines().count(), 1);
}

/// A run killed after each change the card takes leaves custody holding what
/// the card holds, and the next run finishes from that record without
/// generating again.
///
/// Drill: making `plan_custody` generate new credentials whatever the record
/// says turns this red at `change-puk`: the resumed run holds a PUK the card
/// never took. Dropping the note written before the plugin runs turns it red
/// at `generate`: the resumed run generates a second key in slot 2.
#[test]
fn a_run_killed_after_each_card_change_is_finished_from_custody() {
    for step in [
        "change-management-key",
        "change-puk",
        "change-pin",
        "generate",
    ] {
        let mut fixture = Fixture::new();
        fixture.seed_declarations();
        fixture.seed_card_custody(SERIAL);
        fixture
            .set("alice", "mail-password", "before-the-card")
            .expect_success("giving alice something to hold");
        let name = custody::secret_name(SERIAL);

        let mut killed = card_env(&fixture, SERIAL, CARD);
        killed.push(("SAFIX_CARD_STUB_DIE_AFTER".to_owned(), step.to_owned()));
        let run = fixture.run_on_terminal(&["enroll", "alice"], "", &as_pairs(&killed));
        assert_ne!(run.code, Some(0), "{step}: the killed run reported success");

        let held = fixture.value(ALICE_FILE, &name);
        let held_pin = line_of(&held, "PIN=").unwrap().to_owned();
        let held_puk = line_of(&held, "PUK=").unwrap().to_owned();
        let card = card_state(&fixture);
        for (key, value) in [("pin=", &held_pin), ("puk=", &held_puk)] {
            if let Some(on_card) = line_of(&card, key) {
                assert_eq!(
                    on_card, value,
                    "{step}: the card holds a {key} custody does not"
                );
            }
        }
        let expected = if step == "generate" {
            "STATE=current\nAPPLIED=puk pin\nGENERATING=1"
        } else {
            "STATE=pending"
        };
        assert!(held.contains(expected), "{step}: the record is {held:?}");

        let environment = card_env(&fixture, SERIAL, CARD);
        let resumed = fixture.run_on_terminal(&["enroll", "alice"], "", &as_pairs(&environment));
        assert_eq!(
            resumed.code,
            Some(1),
            "{step}: the resumed run did not reach the outstanding proof\n{}",
            resumed.combined()
        );
        let after = fixture.value(ALICE_FILE, &name);
        assert_eq!(
            line_of(&after, "PIN="),
            Some(held_pin.as_str()),
            "{step}: a new PIN was generated"
        );
        assert_eq!(
            line_of(&after, "PUK="),
            Some(held_puk.as_str()),
            "{step}: a new PUK was generated"
        );
        assert!(after.contains("STATE=current"), "{step}: {after:?}");
        let card = card_state(&fixture);
        assert_eq!(line_of(&card, "pin="), Some(held_pin.as_str()), "{step}");
        assert_eq!(line_of(&card, "puk="), Some(held_puk.as_str()), "{step}");
        for (drive, times) in [("pin", 1), ("puk", 1), ("management-key", 1)] {
            assert_eq!(
                fixture.card_recorded(drive).lines().count(),
                times,
                "{step}: the {drive} drive ran again"
            );
        }
        assert_eq!(
            fixture.card_recorded("pin-attempt").lines().last(),
            Some(held_pin.as_str()),
            "{step}: the generator was not answered with the PIN custody holds"
        );
        assert!(
            fixture.read("safix/users/alice.nix").contains(CARD),
            "{step}: the resumed run did not wire the card"
        );
        if step == "generate" {
            // The key the killed run generated is read back from its slot.
            assert!(
                card.contains("slot-1") && !card.contains("slot-2"),
                "{step}: {card}"
            );
            assert_eq!(
                fixture.card_recorded("identity-read").trim(),
                format!("{SERIAL} 1"),
                "{step}"
            );
            assert_eq!(
                fixture.card_recorded("pin-attempt").lines().count(),
                1,
                "{step}: the generator ran again"
            );
            assert!(!after.contains("GENERATING="), "{step}: {after:?}");
            assert!(
                std::fs::read_to_string(fixture.card_identity_file())
                    .unwrap()
                    .contains(&format!("Serial: {SERIAL}, Slot: 1")),
                "{step}: the recovered identity is not in the identity file"
            );
        }
    }
}

/// A card that reports no default is never given a guessed credential: its PIN
/// comes from custody when custody holds one, and otherwise from one prompt.
///
/// Drill: deriving the steps from the management key line alone, as the probe
/// before this did, turns the first case red: the factory PIN and PUK are
/// submitted to a card that reports neither.
#[test]
fn a_card_reporting_no_defaults_is_never_given_a_guessed_credential() {
    // Firmware before 5.3 reports no defaults, and custody holds nothing.
    let fixture = Fixture::new();
    fixture.seed_declarations();
    let mut legacy = card_env(&fixture, SERIAL, CARD);
    legacy.push(("SAFIX_CARD_STUB_STATE".to_owned(), "legacy".to_owned()));
    legacy.push((
        "SAFIX_CARD_STUB_EXPECTED_PIN".to_owned(),
        "87654321".to_owned(),
    ));
    let run = fixture.run_on_terminal(&["enroll", "alice"], "87654321\n", &as_pairs(&legacy));
    assert_eq!(run.code, Some(1), "{}", run.combined());
    run.says("is already provisioned, so nothing about its access is changed");
    for untouched in ["pin", "puk", "management-key"] {
        assert_eq!(
            fixture.card_recorded(untouched),
            "",
            "{untouched} was changed"
        );
    }
    assert_eq!(fixture.card_recorded("pin-attempt").trim(), "87654321");

    // A card provisioned by an earlier release, whose record carries no state:
    // the PIN is custody's, and nothing is asked.
    let mut fixture = Fixture::new();
    fixture.seed_declarations();
    fixture.seed_card_custody(SERIAL);
    fixture
        .set(
            "alice",
            &custody::secret_name(SERIAL),
            "PIN=11112222\nPUK=33334444",
        )
        .expect_success("an earlier release's record");
    let mut provisioned = card_env(&fixture, SERIAL, CARD);
    provisioned.push(("SAFIX_CARD_STUB_STATE".to_owned(), "provisioned".to_owned()));
    provisioned.push((
        "SAFIX_CARD_STUB_EXPECTED_PIN".to_owned(),
        "11112222".to_owned(),
    ));
    let run = fixture.run_on_terminal(&["enroll", "alice"], "", &as_pairs(&provisioned));
    assert_eq!(run.code, Some(1), "{}", run.combined());
    run.says("the PIN is the one alice's custody holds");
    for untouched in ["pin", "puk", "management-key"] {
        assert_eq!(
            fixture.card_recorded(untouched),
            "",
            "{untouched} was changed"
        );
    }
    assert_eq!(fixture.card_recorded("pin-attempt").trim(), "11112222");
}

/// A block a stopped run appended but never wired is used, not doubled.
///
/// Drill: dropping `reuse` from the run's checks turns this red, the generator
/// reached for a card whose identity is already in the file.
#[test]
fn an_identity_appended_but_never_wired_is_used_rather_than_generated_again() {
    let mut fixture = Fixture::new();
    fixture.seed_declarations();
    fixture.seed_card_custody(SERIAL);
    fixture
        .set(
            "alice",
            &custody::secret_name(SERIAL),
            "PIN=11112222\nPUK=33334444\nSTATE=current\nAPPLIED=puk pin",
        )
        .expect_success("a current record");
    std::fs::create_dir_all(fixture.card_spool()).unwrap();
    std::fs::write(
        fixture.card_spool().join(format!("card-{SERIAL}")),
        "pin=11112222\npuk=33334444\nkey-protected\nslot-1\n",
    )
    .unwrap();
    std::fs::write(
        fixture.card_identity_file(),
        format!(
            "#       Serial: {SERIAL}, Slot: 1\n#         Name: safix alice {SERIAL}\n\
             #      Created: Mon, 17 Aug 2026 00:00:00 +0000\n#   PIN policy: once\n\
             # Touch policy: cached\n#    Recipient: {CARD}\nAGE-PLUGIN-YUBIKEY-1{}\n",
            SERIAL.trim_start_matches('0')
        ),
    )
    .unwrap();
    std::fs::set_permissions(
        fixture.card_identity_file(),
        std::os::unix::fs::PermissionsExt::from_mode(0o600),
    )
    .unwrap();

    let environment = card_env(&fixture, SERIAL, CARD);
    let run = fixture.run_on_terminal(&["enroll", "alice"], "", &as_pairs(&environment));
    assert_eq!(run.code, Some(1), "{}", run.combined());
    run.says("It is used rather than a second one generated");
    assert_eq!(
        fixture.card_recorded("pin-attempt"),
        "",
        "the generator ran"
    );
    assert_eq!(
        fixture
            .card_identity()
            .matches("AGE-PLUGIN-YUBIKEY-1")
            .count(),
        1,
        "the block was appended twice"
    );
    assert!(fixture.read("safix/users/alice.nix").contains(CARD));
}

/// The graphical code of one refusal, which is where a code is rendered.
///
/// The harness sets the plain reporter for every run; emptying that variable
/// selects the graphical one, because only its own value selects the plain one.
fn refusal_code(fixture: &Fixture, arguments: &[&str], extra: &[(&str, &str)]) -> String {
    let mut with_graphical: Vec<(&str, &str)> = extra.to_vec();
    with_graphical.push(("SAFIX_ERROR_FORMAT", ""));
    fixture
        .run_on_terminal(arguments, "", &with_graphical)
        .refusal_code()
}

/// A card whose PIN custody does not hold keeps its generation note in the
/// state directory: mode 0600, the serial and the slot and nothing else, and a
/// run killed after the key was made is finished from it by reading the slot
/// back rather than generating again.
///
/// Drill: writing no local note for such a card turns this red at the note's
/// path, and the resumed run generates a second key in slot 2.
#[test]
fn a_card_without_custody_keeps_its_generation_note_in_the_state_directory() {
    use std::os::unix::fs::PermissionsExt as _;

    let fixture = Fixture::new();
    fixture.seed_declarations();
    let mut environment = card_env(&fixture, SERIAL, CARD);
    environment.push(("SAFIX_CARD_STUB_STATE".to_owned(), "provisioned".to_owned()));
    environment.push((
        "SAFIX_CARD_STUB_EXPECTED_PIN".to_owned(),
        "87654321".to_owned(),
    ));
    let mut killed = environment.clone();
    killed.push((
        "SAFIX_CARD_STUB_DIE_AFTER".to_owned(),
        "generate".to_owned(),
    ));

    let run = fixture.run_on_terminal(
        &["enroll", "alice", "--no-store-pin"],
        "87654321\n",
        &as_pairs(&killed),
    );
    assert_ne!(run.code, Some(0), "the killed run reported success");
    let path = fixture.work.join(".local/state/safix/enroll").join(SERIAL);
    assert_eq!(
        std::fs::read_to_string(&path).unwrap(),
        format!("SERIAL={SERIAL}\nSLOT=1\n")
    );
    assert_eq!(
        std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );

    let resumed = fixture.run_on_terminal(
        &["enroll", "alice", "--no-store-pin"],
        "87654321\n",
        &as_pairs(&environment),
    );
    assert_eq!(resumed.code, Some(1), "{}", resumed.combined());
    resumed.says("Reading its identity from the card rather than generating another");
    assert_eq!(
        fixture.card_recorded("identity-read").trim(),
        format!("{SERIAL} 1")
    );
    assert_eq!(fixture.card_recorded("pin-attempt").lines().count(), 1);
    assert!(!card_state(&fixture).contains("slot-2"));
    assert!(!path.exists(), "the note outlived the append");
    assert!(fixture.read("safix/users/alice.nix").contains(CARD));
}

/// A key the card holds without a certificate is generated over only when a
/// stopped run noted its slot; any other such key is left alone, and a named
/// slot holding one is refused before the card changes.
///
/// Drill: dropping the key probe from slot choice turns this red: the run
/// generates over the foreign key in slot 1.
#[test]
fn a_key_without_its_certificate_is_replaced_only_when_a_run_noted_it() {
    // A run killed between the key and its certificate.
    let mut fixture = Fixture::new();
    fixture.seed_declarations();
    fixture.seed_card_custody(SERIAL);
    let name = custody::secret_name(SERIAL);
    let environment = card_env(&fixture, SERIAL, CARD);
    let mut killed = environment.clone();
    killed.push((
        "SAFIX_CARD_STUB_DIE_AFTER".to_owned(),
        "generate-key".to_owned(),
    ));
    let run = fixture.run_on_terminal(&["enroll", "alice"], "", &as_pairs(&killed));
    assert_ne!(run.code, Some(0));
    let card = card_state(&fixture);
    assert!(card.contains("key-1") && !card.contains("slot-1"), "{card}");
    assert!(fixture.value(ALICE_FILE, &name).contains("GENERATING=1"));

    let resumed = fixture.run_on_terminal(&["enroll", "alice"], "", &as_pairs(&environment));
    assert_eq!(resumed.code, Some(1), "{}", resumed.combined());
    resumed.says("was noted by a run that stopped before the card held its certificate");
    let card = card_state(&fixture);
    assert!(
        card.contains("slot-1") && !card.contains("slot-2"),
        "{card}"
    );
    assert!(!fixture.value(ALICE_FILE, &name).contains("GENERATING="));

    // A key nobody noted: refused when named, skipped when not.
    let mut fixture = Fixture::new();
    fixture.seed_declarations();
    fixture.seed_card_custody(SERIAL);
    let environment = card_env(&fixture, SERIAL, CARD);
    std::fs::create_dir_all(fixture.card_spool()).unwrap();
    std::fs::write(
        fixture.card_spool().join(format!("card-{SERIAL}")),
        "key-1\n",
    )
    .unwrap();
    let mut graphical = as_pairs(&environment);
    graphical.push(("SAFIX_ERROR_FORMAT", ""));
    let refused = fixture.run_on_terminal(&["enroll", "alice", "--slot", "1"], "", &graphical);
    assert_eq!(refused.refusal_code(), "card_slot_holds_key");
    refused.says("piv keys delete 82 -P <PIN>");
    card_untouched(&fixture, "a named slot holding a key");
    assert_eq!(card_state(&fixture), "key-1\n");

    let run = fixture.run_on_terminal(&["enroll", "alice"], "", &as_pairs(&environment));
    assert_eq!(run.code, Some(1), "{}", run.combined());
    run.says("retired slot 1 on 12345678 holds a key with no certificate, which is left alone");
    let card = card_state(&fixture);
    assert!(
        card.contains("key-1") && card.contains("slot-2") && !card.contains("slot-1"),
        "{card}"
    );
}
