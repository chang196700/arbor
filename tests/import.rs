mod common;
use anyhow::Result;
use arbor::{
    authority::{Admin, Authority, Edit, ManagedImport},
    client::primary_bundle,
    openpgp::{
        Cert, Profile, cert::CertBuilder, serialize::SerializeInto, types::ReasonForRevocation,
    },
    pgp::{self, Usage},
    protocol::Custody,
    publication::{Destination, Settings},
    util::*,
};
use common::*;
use std::fs;

fn fixture(version: u8) -> Result<Cert> {
    Ok(CertBuilder::new()
        .set_profile(if version == 4 {
            Profile::RFC4880
        } else {
            Profile::RFC9580
        })?
        .add_userid("Test <test@example.org>")
        .add_userid("New <new@example.org>")
        .add_signing_subkey()
        .add_authentication_subkey()
        .add_transport_encryption_subkey()
        .set_password(Some("primary".into()))
        .generate()?
        .0)
}
fn backup(cert: &Cert, usage: Usage, pass: &str) -> Result<ManagedImport> {
    let key = cert
        .keys()
        .subkeys()
        .secret()
        .find(|k| pgp::existing_usage(cert, &k.key().fingerprint().to_hex()).ok() == Some(usage))
        .unwrap()
        .key()
        .clone();
    Ok(ManagedImport {
        sub: key.fingerprint().to_hex(),
        usage,
        ciphertext: pgp::secret_packet(pgp::unlock(key, "primary")?, pass)?,
    })
}
fn merge(auth: &Authority, cert: &Cert, managed: Vec<ManagedImport>) -> Result<serde_json::Value> {
    auth.admin(Admin::Merge {
        expected: cert.fingerprint().to_hex(),
        bundle: pgp::public_bytes(&cert.clone().strip_secret_key_material())?,
        pass: None,
        auto: true,
        managed,
    })
}

#[test]
fn additive_import_preserves_local_edits_policy_grants_and_revocations() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let home = dir.path().join("signer");
    let a = Authority::open(&home)?;
    let cert = fixture(4)?;
    let root = cert.fingerprint().to_hex();
    let minimal = cert
        .clone()
        .retain_subkeys(|_| false)
        .retain_userids(|uid| uid.userid().value() == b"Test <test@example.org>");
    let bundle = primary_bundle(&minimal.as_tsk().to_vec()?, &root)?;
    let init = |managed| {
        a.admin(Admin::Merge {
            expected: root.clone(),
            bundle: Blob(bundle.clone()),
            pass: Some("primary".to_string().into()),
            auto: false,
            managed,
        })
    };
    assert!(init(vec![backup(&cert, Usage::A, "escrow")?]).is_err());
    let path = home.join("keys").join(&root);
    assert!(!path.exists());
    assert!(
        a.admin(Admin::Info)?["roots"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert_eq!(init(vec![])?["status"], "imported");
    let disk = fs::read(&path)?;
    unlock(&a, &root)?;
    a.admin(Admin::Edit {
        root: root.clone(),
        changes: Edit {
            label: Some("keep".into()),
            self_rotate: Some(true),
            add_uid: vec!["Only here <local@example.org>".into()],
            ..Default::default()
        },
    })?;
    a.admin(Admin::Target {
        root: root.clone(),
        name: "site".into(),
        settings: Settings {
            destination: Destination::Wkd,
            uids: vec!["Test <test@example.org>".into()],
        },
    })?;
    let show = || a.admin(Admin::Show { root: root.clone() });
    let before = show()?;
    let mut invalid = backup(&cert, Usage::A, "escrow")?;
    invalid.usage = Usage::E;
    assert!(merge(&a, &cert, vec![backup(&cert, Usage::S, "escrow")?, invalid]).is_err());
    assert_eq!(show()?, before);
    let added = merge(&a, &cert, vec![backup(&cert, Usage::S, "escrow")?])?;
    assert_eq!(added["status"], "merged");
    assert_eq!(added["revision"], before["revision"].as_u64().unwrap() + 1);
    assert_eq!(added["unlocked"], true);
    let s = added["managed_added"][0].as_str().unwrap();
    let info = a.admin(Admin::Info)?;
    assert_eq!(info["roots"][0]["auto"], false);
    assert_eq!(info["roots"][0]["self_rotate"], true);
    assert_eq!(show()?["label"], "keep");
    assert_eq!(show()?["uids"].as_array().unwrap().len(), 3);
    assert_eq!(show()?["targets"][0]["desired"], added["revision"]);
    assert_eq!(a.job(a.jobs()?[0].clone())?.copies.len(), 1);
    let d = device(&a, &dir.path().join("device"), &root)?;
    d.enroll(Some(invite(&a, &root, None)?))?;
    let grant = |allow| {
        a.admin(Admin::Grant {
            root: root.clone(),
            sub: s.into(),
            device: d.device(),
            allow,
        })
    };
    assert!(d.download(s, "escrow").is_err());
    grant(true)?;
    let with_grant = show()?;
    let replay = merge(
        &a,
        &cert,
        vec![backup(&cert, Usage::S, "must not replace")?],
    )?;
    assert_eq!(replay["status"], "unchanged");
    assert_eq!(replay["managed_kept"][0], s);
    assert_eq!(show()?, with_grant);
    assert_eq!(init(vec![])?["status"], "unchanged");
    assert_eq!(fs::read(&path)?, disk);
    assert!(d.download(s, "must not replace").is_err());
    assert_eq!(d.download(s, "escrow")?, 1);
    assert!(d.upload(s, "unsolicited").is_err());
    let mut pair = pgp::unlock(
        cert.primary_key().key().clone().parts_into_secret()?,
        "primary",
    )?
    .into_keypair()?;
    let revoked = pgp::revoke(
        &cert.clone().strip_secret_key_material(),
        &mut pair,
        s,
        ReasonForRevocation::KeyCompromised,
    )?;
    assert_eq!(merge(&a, &revoked, vec![])?["status"], "merged");
    assert_eq!(show()?["subjects"][0]["revoked"], 1);
    assert_eq!(show()?["grants"], serde_json::json!([]));
    assert!(grant(true).is_err());
    assert!(d.download(s, "escrow").is_err());
    assert_eq!(merge(&a, &cert, vec![])?["status"], "unchanged");
    assert!(pgp::revoked(&a.certificate(&root)?.0, s)?);
    a.admin(Admin::Delete { root: root.clone() })?;
    assert!(merge(&a, &cert, vec![]).is_err());
    Ok(())
}

#[test]
fn managed_subkeys_are_independent_and_survive_database_upgrade() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let home = dir.path().join("signer");
    let a = Authority::open(&home)?;
    let cert = fixture(6)?;
    let root = cert.fingerprint().to_hex();
    let managed = [Usage::A, Usage::S, Usage::E]
        .map(|usage| backup(&cert, usage, "escrow"))
        .into_iter()
        .collect::<Result<Vec<_>>>()?;
    let ids = managed.iter().map(|k| k.sub.clone()).collect::<Vec<_>>();
    let result = a.admin(Admin::Merge {
        expected: root.clone(),
        bundle: Blob(primary_bundle(&cert.as_tsk().to_vec()?, &root)?),
        pass: Some("primary".to_owned().into()),
        auto: false,
        managed,
    })?;
    assert_eq!(result["managed_added"], serde_json::json!(ids));
    let local = dir.path().join("d");
    let d = device(&a, &local, &root)?;
    d.enroll(Some(invite(&a, &root, None)?))?;
    for (id, usage) in ids.iter().zip([Usage::A, Usage::S, Usage::E]) {
        a.admin(Admin::Assign {
            root: root.clone(),
            device: d.device(),
            sub: id.clone(),
            usage,
            custody: Custody::Managed,
        })?;
        assert!(d.download(id, "escrow").is_err());
        a.admin(Admin::Grant {
            root: root.clone(),
            device: d.device(),
            sub: id.clone(),
            allow: true,
        })?;
        assert_eq!(d.download(id, "escrow")?, 1);
        pgp::test_subkey(&cert, &d.local_key(id)?, usage)?;
    }
    assert_eq!(d.upload(&ids[0], "new escrow")?, 2);
    let old = a.admin(Admin::Show { root: root.clone() })?;
    drop(d);
    drop(a);
    let db = rusqlite::Connection::open(home.join("arbor.sqlite3"))?;
    db.execute_batch("PRAGMA foreign_keys=OFF;
        CREATE TABLE old_subjects(root TEXT NOT NULL REFERENCES roots,fp TEXT NOT NULL,owner TEXT NOT NULL,usage TEXT NOT NULL,custody TEXT NOT NULL,frozen TEXT,revoked INTEGER NOT NULL DEFAULT 0,PRIMARY KEY(root,fp),FOREIGN KEY(root,owner) REFERENCES devices(root,id));
        INSERT INTO old_subjects SELECT * FROM subjects;
        DROP TABLE subjects;
        ALTER TABLE old_subjects RENAME TO subjects;
        PRAGMA user_version=2;")?;
    drop(db);
    let a = Authority::open(&home)?;
    assert_eq!(old, a.admin(Admin::Show { root: root.clone() })?);
    let d = arbor::client::Client::open(&local, "device passphrase".to_owned().into(), &a)?;
    assert_eq!(d.download(&ids[0], "new escrow")?, 2);
    assert_eq!(merge(&a, &cert, vec![])?["status"], "unchanged");
    Ok(())
}

#[test]
fn offline_selection_and_file_import_keep_passwords_and_personal_keys_local() -> Result<()> {
    use arbor::admin::operations::Operation;
    use clap::Parser;
    #[derive(Parser)]
    struct Args {
        #[command(subcommand)]
        operation: Operation,
    }
    let tmp = tempfile::tempdir()?;
    let cert = fixture(4)?;
    let fp = cert.fingerprint().to_hex();
    let backup = tmp.path().join("source.pgp");
    let pass = tmp.path().join("primary.pass");
    let escrow = tmp.path().join("escrow.pass");
    write_new(&backup, &cert.as_tsk().to_vec()?)?;
    write_new(&pass, b"primary")?;
    write_new(&escrow, b"escrow separate")?;
    let args = |extra: &[&str]| -> Result<Operation> {
        Ok(Args::try_parse_from(
            [
                &[
                    "ops",
                    "import",
                    "--primary",
                    &fp,
                    "--file",
                    backup.to_str().unwrap(),
                ][..],
                extra,
            ]
            .concat(),
        )?
        .operation)
    };
    let dry = args(&["--managed", "s,a", "--dry-run"])?
        .execute(None, true, |_| panic!("offline import made a request"))?;
    assert_eq!(dry["selected"], 2);
    let server = Authority::open(&tmp.path().join("server"))?;
    let send = |cmd: Admin| -> Result<serde_json::Value> {
        if let Admin::Merge {
            bundle,
            managed,
            pass,
            ..
        } = &cmd
        {
            use arbor::openpgp::parse::Parse;
            let cert = Cert::from_bytes(&bundle.0)?;
            assert!(cert.keys().subkeys().secret().next().is_none());
            assert_eq!(cert.primary_key().key().has_secret(), pass.is_some());
            let rpc = serde_json::to_string(&cmd)?;
            assert!(!rpc.contains("escrow separate"));
            for key in managed {
                let enc = pgp::parse_secret(&key.ciphertext)?;
                assert!(pgp::unlock(enc.clone(), "primary").is_err());
                assert!(pgp::unlock(enc, "escrow separate").is_ok());
            }
        }
        server.admin(cmd)
    };
    let wrap = escrow.to_str().unwrap();
    assert!(
        args(&[
            "--managed",
            "s",
            "--escrow-pass-file",
            pass.to_str().unwrap()
        ])?
        .execute(Some(&pass), true, send)
        .is_err()
    );
    assert!(
        server.admin(Admin::Info)?["roots"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    let first = args(&["--managed", "a,s", "--escrow-pass-file", wrap])?.execute(
        Some(&pass),
        true,
        send,
    )?;
    assert_eq!(first["managed_added"].as_array().unwrap().len(), 2);
    let second =
        args(&["--managed", "--escrow-pass-file", wrap])?.execute(Some(&pass), true, send)?;
    assert_eq!(second["managed_added"].as_array().unwrap().len(), 1);
    assert_eq!(second["managed_kept"].as_array().unwrap().len(), 2);
    assert_eq!(second["revision"], first["revision"]);
    assert_eq!(
        args(&["--managed"])?.execute(None, true, send)?["status"],
        "unchanged"
    );
    assert_eq!(fs::read(backup)?, cert.as_tsk().to_vec()?);
    Ok(())
}
