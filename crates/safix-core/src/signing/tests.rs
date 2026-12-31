use super::*;
use std::process::Command;

#[test]
fn signature_binds_path_bytes_absence_and_directory_authority() -> Result<()> {
    let home = ssh::Directory::new()?;
    let key = home.0.join("id");
    let status = Command::new("ssh-keygen")
        .env("HOME", &home.0)
        .args(["-q", "-t", "ed25519", "-N", "", "-f"])
        .arg(&key)
        .status()
        .unwrap();
    assert!(status.success());
    let public = std::fs::read_to_string(key.with_extension("pub")).unwrap();
    let mut signers = Signers::from([(
        "alice".into(),
        Signer {
            key: public.trim().into(),
            directories: None,
        },
    )]);
    let author = Author::probe(&key, &signers)?;
    let repository = repository_id()?;
    let target = MachineTarget {
        scope: MachineScope::System,
        machine: "web".into(),
        subject: "web".into(),
    };
    let plan = b"normalized plan";
    let machine = MachinePlan::new(&repository, &target, plan, &author, &[])?;
    let signed_plan = machine.sign(&author, &signers)?;
    MachinePlan::verify(&signed_plan, &repository, &signers, &target, plan)?;
    assert!(MachinePlan::verify(&signed_plan, &repository, &signers, &target, b"altered").is_err());
    let user = MachineTarget {
        scope: MachineScope::User,
        ..target.clone()
    };
    assert!(MachinePlan::verify(&signed_plan, &repository, &signers, &user, plan).is_err());
    let invalid = MachineTarget {
        subject: "alice".into(),
        ..target
    };
    assert!(MachinePlan::new(&repository, &invalid, plan, &author, &[]).is_err());
    let path = "secrets/002544ae.yaml";
    let directory = "encrypted/users/private";
    let bytes = b"ciphertext";
    let mut record = Statement::new(&repository, path, &author, &[])?;
    record.cover(path, Some(bytes));
    record.cover("records/stamp", None);
    let signed = record.sign(&author, &signers, directory)?;
    assert!(!String::from_utf8_lossy(&signed).contains("private"));
    let checked = verify_file(&signed, &repository, &signers, path, bytes, directory)?;
    checked.verify_members([path, "records/stamp"])?;
    assert!(checked.verify_members([path]).is_err());
    assert!(
        checked
            .verify_members([path, "records/stamp", "unrelated"])
            .is_err()
    );
    assert_eq!(checked.serial, 1);
    assert!(
        checked
            .verify_bytes("records/stamp", Some(b"added"))
            .is_err()
    );
    assert!(verify_file(&signed, &repository, &signers, path, b"changed", directory).is_err());
    assert!(
        verify_file(
            &signed,
            &repository,
            &signers,
            "elsewhere",
            bytes,
            directory
        )
        .is_err()
    );
    assert!(verify_file(&signed, &repository_id()?, &signers, path, bytes, directory).is_err());
    let mut changed = signed.clone();
    changed.insert(1, b' ');
    assert!(Statement::parse(&changed).is_err());
    signers.get_mut("alice").unwrap().directories = Some(BTreeSet::from([directory.into()]));
    verify_file(&signed, &repository, &signers, path, bytes, directory)?;
    let other = "encrypted/users/private2";
    let mut verifier = Verifier::new(&signers);
    Statement::verify_with(&signed, &repository, &mut verifier, path, directory)?;
    assert!(Statement::verify_with(&signed, &repository, &mut verifier, path, other).is_err());
    assert!(verify_file(&signed, &repository, &signers, path, bytes, other).is_err());
    assert!(record.sign(&author, &signers, other).is_err());
    signers.get_mut("alice").unwrap().directories = Some(BTreeSet::new());
    assert!(record.sign(&author, &signers, directory).is_err());
    Ok(())
}

#[test]
fn allowed_signer_is_one_principal_and_one_key() {
    for name in ["*", "bob,alice", "!bob", "bob\nroot", "bob cert-authority"] {
        assert!(!ssh::principal(name));
    }
    for key in [
        "ssh-dss AAAA",
        "ssh-rsa AAAA",
        "cert-authority ssh-ed25519 AAAA",
        "ssh-ed25519 AAAA\nroot ssh-rsa AAAA",
    ] {
        assert!(fingerprint(key).is_err());
    }
}
