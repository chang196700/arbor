mod common;
use anyhow::Result;
use arbor::{
    authority::{Admin, Authority, Edit},
    openpgp::{Packet, parse::Parse, types::RevocationStatus},
    pgp::{self, Algorithm as A, Usage, management},
    protocol::{Change, Custody},
    publication::{Delivery, Destination, Settings},
    util::*,
};
use common::*;
use std::fs;

#[test]
fn upgraded_v1_preserves_service_identity_certificates_and_access() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let home = tmp.path().join("server");
    let client = tmp.path().join("client");
    let authority = Authority::open(&home)?;
    let service = authority.service().to_owned();
    let root = root(&authority, 4, false)?;
    let device = device(&authority, &client, &root)?;
    device.enroll(Some(invite(&authority, &root, None)?))?;
    let original = authority.admin(Admin::Export { root: root.clone() })?;
    drop(device);
    drop(authority);
    // Reconstruct the version 1 schema around real enrollment records.
    let db = rusqlite::Connection::open(home.join("arbor.sqlite3"))?;
    db.execute_batch(
        "DROP VIEW pending_targets;
         DROP TABLE root_metadata;
         DROP TABLE audit_administrators;
         DROP TABLE admin_nonces;
         DROP TABLE administrators;
         DROP TABLE pending_key_removal;
         CREATE VIEW pending_targets AS
           SELECT * FROM targets WHERE root NOT IN (SELECT root FROM review_roots)
             AND last_error IS NOT 'needs-review'
             AND (verified_config<>config OR (verified<>desired AND json_array_length(settings,'$.uids')>0));
         PRAGMA user_version=1;"
    )?;
    drop(db);
    let authority = Authority::open(&home)?;
    assert_eq!(authority.service(), service);
    assert_eq!(
        authority.admin(Admin::Export { root: root.clone() })?,
        original
    );
    let device =
        arbor::client::Client::open(&client, "device passphrase".to_owned().into(), &authority)?;
    unlock(&authority, &root)?;
    let key = device.start(Usage::S, A::Curve25519, Custody::Local, Change::Issue, None)?;
    device.submit(&key.id)?;
    let db = rusqlite::Connection::open(home.join("arbor.sqlite3"))?;
    assert_eq!(
        db.query_row("PRAGMA user_version", [], |row| row.get::<_, u32>(0))?,
        3
    );
    assert!(!db.prepare("PRAGMA foreign_key_check")?.exists([])?);
    assert_eq!(
        authority.admin(Admin::Administrators)?["administrators"],
        serde_json::json!([])
    );
    Ok(())
}

#[test]
fn immediate_restore_finishes_wkd_withdrawal_without_republishing() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let auth = Authority::open(&tmp.path().join("server"))?;
    let root = root(&auth, 4, false)?;
    let configure = || {
        auth.admin(Admin::Target {
            root: root.clone(),
            name: "site".into(),
            settings: Settings {
                destination: Destination::Wkd,
                uids: vec!["Test <arbor@example.org>".into()],
            },
        })
    };
    configure()?;
    auth.receipt(auth.jobs()?[0].clone(), Delivery::Verified)?;
    auth.admin(Admin::Delete { root: root.clone() })?;
    let old = auth.jobs()?[0].clone();
    auth.admin(Admin::Restore { root: root.clone() })?;
    assert!(auth.job(old).is_err());
    let job = auth.jobs()?[0].clone();
    auth.receipt(job.clone(), Delivery::Failed)?;
    let retry = auth.job(job.clone())?;
    assert!(retry.copies.is_empty() && retry.remove.len() == 1);
    auth.receipt(job, Delivery::Verified)?;
    assert!(auth.jobs()?.is_empty());
    unlock(&auth, &root)?;
    auth.admin(Admin::Edit {
        root: root.clone(),
        changes: Edit {
            add_uid: vec!["Other".into()],
            ..Default::default()
        },
    })?;
    assert!(auth.jobs()?.is_empty());
    configure()?;
    assert_eq!(auth.job(auth.jobs()?[0].clone())?.copies.len(), 1);
    Ok(())
}

#[test]
fn client_generated_primaries_have_encrypted_backups_and_matching_revocations() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let auth = Authority::open(&tmp.path().join("signer"))?;
    for (version, algorithm) in [
        (4, A::Curve25519),
        (4, A::P256),
        (6, A::Curve25519),
        (6, A::P256),
        (6, A::Mldsa65),
        (6, A::Mldsa87),
        (6, A::Slhdsa128s),
        (6, A::Slhdsa128f),
        (6, A::Slhdsa256s),
    ] {
        let created = management::create(
            version,
            algorithm,
            &["Arbor <a@example.org>".to_owned()],
            86400,
            "backup",
        )?;
        let (cert, _) = pgp::import(&created.secret, "backup")?;
        assert_eq!(cert.fingerprint().to_hex(), created.fingerprint);
        assert_eq!(cert.primary_key().key().version(), version);
        assert!(cert.keys().subkeys().next().is_none());
        let public = Blob(created.public);
        assert!(!pgp::parse_cert(&public)?.is_tsk());
        let protected = arbor::openpgp::Cert::from_bytes(&created.secret)?
            .primary_key()
            .key()
            .clone()
            .parts_into_secret()?;
        let upload = pgp::PrimaryUpload::new(auth.service(), &public, protected, &"backup".into())?;
        let result = auth.admin(Admin::Merge {
            expected: created.fingerprint.clone(),
            bundle: public,
            primary: Some(upload),
            auto: false,
            managed: vec![],
        })?;
        assert_eq!(result["unlocked"], false);
        assert!(pgp::import(&created.secret, "wrong").is_err());
        let revocation = Packet::from_bytes(&created.revocation)?;
        let revoked = cert.insert_packets(revocation)?.0;
        assert!(matches!(
            revoked.revocation_status(&pgp::policy(), None),
            RevocationStatus::Revoked(_)
        ));
    }
    assert!(management::create(4, A::Mlkem768, &["Wrong".into()], 0, "test").is_err());
    assert!(management::create(4, A::Mldsa65, &["Wrong".into()], 0, "test").is_err());
    Ok(())
}

#[test]
fn partial_edits_keep_policy_and_produce_verifiable_openpgp_signatures() -> Result<()> {
    for version in [4, 6] {
        let tmp = tempfile::tempdir()?;
        let auth = Authority::open(&tmp.path().join("signer"))?;
        let root = root(&auth, version, false)?;
        let edit = |changes| {
            auth.admin(Admin::Edit {
                root: root.clone(),
                changes,
            })
        };
        let show = || auth.admin(Admin::Show { root: root.clone() });
        edit(Edit {
            label: Some("work".into()),
            self_rotate: Some(true),
            ..Default::default()
        })?;
        assert_eq!(show()?["label"], "work");
        let add = Edit {
            label: Some("new".into()),
            add_uid: vec!["Extra <more@example.org>".into()],
            ..Default::default()
        };
        assert!(edit(add.clone()).is_err());
        assert_eq!(show()?["label"], "work");
        assert!(
            edit(Edit {
                window: Some(9_999_999),
                ..Default::default()
            })
            .is_err()
        );
        unlock(&auth, &root)?;
        edit(add)?;
        assert_eq!(show()?["revision"], 2);
        assert_eq!(show()?["uids"].as_array().unwrap().len(), 3);
        std::thread::sleep(std::time::Duration::from_millis(1050));
        let before = now() + 86400;
        edit(Edit {
            expires_in: Some(86400),
            window: Some(500),
            ..Default::default()
        })?;
        let updated = show()?;
        let expiry = updated["primary_expires"].as_u64().unwrap();
        assert!(expiry >= before && expiry <= now() + 86400);
        let info = auth.admin(Admin::Info)?;
        assert_eq!(info["roots"][0]["self_rotate"], true);
        assert_eq!(info["roots"][0]["lifetime"], 7776000);
        assert_eq!(info["roots"][0]["window"], 500);
        std::thread::sleep(std::time::Duration::from_millis(1050));
        edit(Edit {
            revoke_uid: vec!["Private <private@example.org>".into()],
            ..Default::default()
        })?;
        assert_eq!(show()?["revoked_uids"][0], "Private <private@example.org>");
        assert!(
            edit(Edit {
                revoke_uid: vec![
                    "Test <arbor@example.org>".into(),
                    "Extra <more@example.org>".into()
                ],
                ..Default::default()
            })
            .is_err()
        );
        assert_eq!(show()?["revision"], 4);
        pgp::live(&auth.certificate(&root)?.0)?;
    }
    Ok(())
}

#[test]
fn disable_restore_and_purge_are_isolated_and_survive_restart() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let home = tmp.path().join("server");
    let auth = Authority::open(&home)?;
    let other = root(&auth, 6, false)?;
    let root = root(&auth, 4, true)?;
    let a = device(&auth, &tmp.path().join("a"), &root)?;
    let b = device(&auth, &tmp.path().join("b"), &root)?;
    a.enroll(Some(invite(&auth, &root, None)?))?;
    let old_invite = invite(&auth, &root, None)?;
    unlock(&auth, &root)?;
    let create = a.start(
        Usage::E,
        A::Curve25519,
        Custody::Managed,
        Change::Issue,
        None,
    )?;
    let key = a.submit(&create.id)?.sub;
    a.upload(&key, "escrow passphrase")?;
    let settings = Settings {
        destination: Destination::Wkd,
        uids: vec!["Test <arbor@example.org>".into()],
    };
    auth.admin(Admin::Target {
        root: root.clone(),
        name: "site".into(),
        settings: settings.clone(),
    })?;
    let stale = auth.jobs()?[0].clone();
    let purge = || Admin::Purge {
        root: root.clone(),
        confirm: root.clone(),
    };
    let remove = || Admin::Delete { root: root.clone() };
    assert!(auth.admin(purge()).is_err());
    assert_eq!(auth.admin(remove())?["recoverable"], true);
    assert!(a.refresh().is_err());
    assert!(b.enroll(Some(old_invite.clone())).is_err());
    assert!(unlock(&auth, &root).is_err());
    assert!(invite(&auth, &root, None).is_err());
    assert!(
        auth.admin(Admin::Target {
            root: root.clone(),
            name: "site".into(),
            settings
        })
        .is_err()
    );
    assert!(auth.job(stale).is_err());
    let cleanup = auth.jobs()?[0].clone();
    let op = auth.job(cleanup.clone())?;
    assert!(op.copies.is_empty());
    assert_eq!(op.remove.len(), 1);
    assert!(auth.admin(purge()).is_err());
    auth.receipt(cleanup, Delivery::Verified)?;
    assert!(auth.jobs()?.is_empty());
    drop(a);
    drop(b);
    drop(auth);
    let auth = Authority::open(&home)?;
    let one = auth.admin(Admin::Show { root: root.clone() })?;
    assert!(!one["deleted_at"].is_null());
    assert!(home.join("keys").join(&root).is_file());
    assert!(unlock(&auth, &root).is_err());
    assert_eq!(
        auth.admin(Admin::Restore { root: root.clone() })?["unlocked"],
        false
    );
    assert!(auth.jobs()?.is_empty());
    let b = device(&auth, &tmp.path().join("other"), &root)?;
    assert!(b.enroll(Some(old_invite)).is_err());
    let a = arbor::client::Client::open(
        &tmp.path().join("a"),
        "device passphrase".to_owned().into(),
        &auth,
    )?;
    assert_eq!(a.refresh()?.keys[0].sub, key);
    assert_eq!(a.refresh()?.keys[0].version, 1);
    assert!(auth.admin(purge()).is_err());
    auth.admin(remove())?;
    assert!(
        auth.admin(Admin::Purge {
            root: root.clone(),
            confirm: other.clone()
        })
        .is_err()
    );
    auth.admin(purge())?;
    assert!(auth.certificate(&root).is_err());
    assert!(!home.join("keys").join(&root).exists());
    assert!(auth.certificate(&other).is_ok());
    assert_eq!(
        auth.admin(Admin::Info)?["roots"].as_array().unwrap().len(),
        1
    );
    let db = rusqlite::Connection::open(home.join("arbor.sqlite3"))?;
    for table in [
        "devices",
        "subjects",
        "invites",
        "grants",
        "escrow",
        "operations",
        "targets",
        "root_metadata",
        "pending_key_removal",
    ] {
        assert_eq!(
            db.query_row(
                &format!("SELECT count(*) FROM {table} WHERE root=?"),
                [&root],
                |r| r.get::<_, usize>(0)
            )?,
            0
        );
    }
    // Simulate a process crash just after SQLite committed a deletion.
    let orphan = home.join("keys").join(&root);
    fs::write(&orphan, b"encrypted orphan")?;
    db.execute("INSERT INTO pending_key_removal(root) VALUES(?)", [&root])?;
    drop(db);
    drop(a);
    drop(b);
    drop(auth);
    let _reopened = Authority::open(&home)?;
    assert!(!orphan.exists());
    Ok(())
}
