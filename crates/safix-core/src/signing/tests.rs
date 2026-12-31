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
            directories: BTreeSet::new(),
        },
    )]);
    let author = Author::probe(&key, &signers)?;
    let repository = repository_id()?;
    let path = "encrypted/users/alice/data.yaml";
    let bytes = b"ciphertext";
    let mut record = Statement::new(&repository, path, &author, &[])?;
    record.cover(path, Some(bytes));
    record.cover("records/stamp", None);
    let signed = record.sign(&author, &signers)?;
    let checked = verify_file(&signed, &repository, &signers, path, bytes)?;
    assert_eq!(checked.serial, 1);
    assert!(
        checked
            .verify_bytes("records/stamp", Some(b"added"))
            .is_err()
    );
    assert!(verify_file(&signed, &repository, &signers, path, b"changed").is_err());
    assert!(verify_file(&signed, &repository, &signers, "elsewhere", bytes).is_err());
    assert!(verify_file(&signed, &repository_id()?, &signers, path, bytes).is_err());
    let mut changed = signed.clone();
    changed.insert(1, b' ');
    assert!(Statement::parse(&changed).is_err());
    signers
        .get_mut("alice")
        .unwrap()
        .directories
        .insert("encrypted/users/ali".into());
    assert!(verify_file(&signed, &repository, &signers, path, bytes).is_err());
    assert!(record.sign(&author, &signers).is_err());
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
