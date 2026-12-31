//! Build a valid document around an editable fragment. The expected document
//! comes from the same framing bytes, not from the editor's spans.

use proptest::prelude::*;

use super::{Change, splice};
use crate::declaration::{Edit, Removal};
use crate::declaration_file::{Declarations, parse, resolve};
use crate::group::Act;

const PROJECT: &str = "[project]\nname='demo'\nrevision='1.0'\n";
const POLICIES: &str = "[rotation.daily]\nevery='1d'\n[rotation.weekly]\nevery='7d'\n";
const USERS: &str = "[users.alice]\nrecipient='age1alice'\n[users.bob]\nrecipient='age1bob'\n\
                     [users.carol]\nrecipient='age1carol'\n[users.dave]\nrecipient='age1dave'\n";

fn checked(before: &str, after: &str, change: Change<'_>) {
    let original = parse(before).unwrap();
    resolve(&Declarations::from_file(original.clone()).unwrap()).unwrap();
    let mut expected = original;
    change.check(&mut expected, after).unwrap();
    resolve(&Declarations::from_file(parse(after).unwrap()).unwrap()).unwrap();
}

fn inserted(edit: Edit) -> String {
    let Edit::Inserted(edited) = edit else {
        unreachable!("the new name was absent")
    };
    edited
}

fn group_spelling() -> impl Strategy<Value = &'static str> {
    prop::sample::select(vec![
        "[groups.\"ops\"] # day\nmembers=[@]",
        "groups={ops={members=[@]}}",
        "groups . 'ops' . \"members\" = [@]",
        "[groups]\nops.members=[@]",
        "[groups.ops]\nmembers=[@]\n[groups.ops-extra]\nmembers=['bob']",
    ])
}

fn bob() -> impl Strategy<Value = &'static str> {
    prop::sample::select(vec![
        "'bob'",
        "\"bob\"",
        "\"b\\u006fb\"",
        "\"\\U00000062ob\"",
        "'''bob'''",
        "\"\"\"bob\"\"\"",
        "\"\"\"\nbob\"\"\"",
    ])
}

fn rotation_spelling() -> impl Strategy<Value = (&'static str, &'static str)> {
    prop::sample::select(vec![
        (
            "[profiles.default]\nTOKEN.rotation=@ # note\nEXTRA={}",
            "[profiles.default]\nTOKEN = {} # note\nEXTRA={}",
        ),
        (
            "[profiles.default]\nTOKEN={rotation=@}",
            "[profiles.default]\nTOKEN={}",
        ),
        (
            "[profiles.default.TOKEN]\nrotation=@ # note\n[profiles.default.EXTRA]",
            "[profiles.default.TOKEN]\n # note\n[profiles.default.EXTRA]",
        ),
        (
            "profiles.default={TOKEN.rotation=@, EXTRA={}}",
            "profiles.default={TOKEN = {}, EXTRA={}}",
        ),
        (
            "profiles={default.TOKEN.held_by='alice', default.TOKEN.rotation=@, default.EXTRA={}}",
            "profiles={default.TOKEN.held_by='alice', default.EXTRA={}}",
        ),
        (
            "[profiles.default]\n\"T\\u004fKEN\" . rotation=@ # note\nTOKEN.description='label'",
            "[profiles.default]\n # note\nTOKEN.description='label'",
        ),
        (
            "profiles.default.TOKEN.rotation=@\nprofiles.default.EXTRA={}",
            "profiles.default.TOKEN = {}\nprofiles.default.EXTRA={}",
        ),
        (
            "[profiles.default]\nTOKEN={ rotation=@, description='two, words' }",
            "[profiles.default]\nTOKEN={  description='two, words' }",
        ),
        (
            "profiles={ default.'TOKEN' . \"rotation\" = @ }",
            "profiles={ default.'TOKEN' = {} }",
        ),
    ])
}

proptest! {
    #[test]
    fn membership_changes_only_the_requested_names(
        form in group_spelling(),
        spelling in prop::collection::vec(prop_oneof![bob(), Just("'alice'")], 0..12),
        mandatory in bob(),
        note in "[a-z ,]{0,24}",
        trailing in prop::sample::select(vec!["", ",", ", # keep, commas\n"]),
        nl in prop::sample::select(vec!["\n", "\r\n"]),
        add in any::<bool>(),
    ) {
        let body = |members: &[&str]| {
            let array = format!("{}{trailing}", members.join(", "));
            format!("{} # {note}\n{PROJECT}{USERS}[profiles.default]\nTOKEN={{held_by='alice',shared_with=['ops']}}\n", form.replace('@', &array)).replace('\n', nl)
        };
        let mut names = vec!["'carol'", mandatory];
        names.extend(spelling);
        names.push("'carol'");
        let before = body(&names);
        let (after, change) = if add {
            let edited = inserted(splice::add_member(&before, "ops", "dave").unwrap());
            names.push("'dave'");
            (edited, Change::Membership(Act::Add, "ops", "dave"))
        } else {
            let Removal::Removed(edited) = splice::remove_member(&before, "ops", "bob").unwrap() else {
                unreachable!("the list always contains bob")
            };
            names.retain(|name| matches!(*name, "'carol'" | "'alice'"));
            (edited, Change::Membership(Act::Remove, "ops", "bob"))
        };
        prop_assert_eq!(&after, &body(&names));
        checked(&before, &after, change);
    }

    #[test]
    fn rotation_keeps_the_entry_and_its_neighbours(
        (form, unset) in rotation_spelling(),
        quote in prop::sample::select(vec!["'", "\"", "'''", "\"\"\""]),
        nl in prop::sample::select(vec!["\n", "\r\n"]),
        set in any::<bool>(),
    ) {
        let body = |token: &str| format!("{token} # keep\n{PROJECT}[users.alice]\nrecipient='age1alice'\n{POLICIES}").replace('\n', nl);
        let before = body(&form.replace('@', &format!("{quote}daily{quote}")));
        let policy = set.then_some("weekly");
        let after = splice::rotation(&before, "default", "TOKEN", policy).unwrap().unwrap();
        let expected = if set {
            body(&form.replace('@', &format!("{quote}weekly{quote}")))
        } else {
            body(unset)
        };
        prop_assert_eq!(&after, &expected);
        checked(&before, &after, Change::Rotation("token", policy));
    }

    #[test]
    fn adding_a_record_is_a_single_insertion(
        users in prop::sample::select(vec!["[users.alice]\nrecipient='age1alice'", "users={ alice={recipient='age1alice'} }", "users.alice.recipient='age1alice'"]),
        name in "new-[a-z]{1,9}",
        nl in prop::sample::select(vec!["\n", "\r\n"]),
        action in 0..3u8,
    ) {
        let before = format!("{users} # keep\n{PROJECT}[profiles.default]\nTOKEN={{held_by='alice'}}\n").replace('\n', nl);
        let (after, change) = match action {
            0 => (splice::add_user(&before, &name, "age1new").unwrap(), Change::User(&name, "age1new")),
            1 => (inserted(splice::add_recipient(&before, "alice", &name, "age1new").unwrap()), Change::Recovery("alice", &name, "age1new")),
            _ => (inserted(splice::custody(&before, "alice", "default", &name).unwrap()), Change::Custody("alice", &name)),
        };
        let common = before.bytes().zip(after.bytes()).take_while(|(a, b)| a == b).count();
        prop_assert!(after.ends_with(before.get(common..).unwrap()));
        if nl == "\r\n" {
            prop_assert!(!after.replace(nl, "").contains('\n'));
        }
        checked(&before, &after, change);
    }
}
