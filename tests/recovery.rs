mod common;
use anyhow::Result;
use arbor::{
    authority::{Admin, Authority, Permissions, Reason},
    pgp::{self, Algorithm, Usage},
    protocol::{Change, Custody},
    publication::{Delivery, Destination, Settings},
    util::*,
};
use common::*;
use std::fs;

#[test]
fn rollback_never_reactivates_grants_or_publications() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path();
    let home = dir.join("origin");
    let backup = dir.join("backup");
    let server = Authority::open(&home)?;
    let root = root(&server, 4, true)?;
    unlock(&server, &root)?;
    let owner = device(&server, &dir.join("owner"), &root)?;
    let reader = device(&server, &dir.join("reader"), &root)?;
    let reader_id = reader.device();
    owner.enroll(Some(invite(&server, &root, None)?))?;
    reader.enroll(Some(invite(&server, &root, None)?))?;
    let op = owner.start(
        Usage::E,
        Algorithm::Curve25519,
        Custody::Managed,
        Change::Issue,
        None,
    )?;
    let managed = owner.submit(&op.id)?.sub;
    owner.upload(&managed, "example escrow phrase")?;
    server.admin(Admin::Grant {
        root: root.clone(),
        device: reader_id.clone(),
        sub: managed.clone(),
        allow: true,
    })?;
    let op = owner.start(
        Usage::S,
        Algorithm::Curve25519,
        Custody::Local,
        Change::Issue,
        None,
    )?;
    let signed = owner.submit(&op.id)?.sub;
    let token = invite(&server, &root, None)?;
    let target = || Admin::Target {
        root: root.clone(),
        name: "wkd".into(),
        settings: Settings {
            destination: Destination::Wkd,
            uids: vec!["Test <arbor@example.org>".into()],
        },
    };
    server.admin(target())?;
    let job = server.jobs()?.pop().unwrap();
    let trusted = server.admin(Admin::Show { root: root.clone() })?;
    let checksum = trusted["escrow"][0]["checksum"]
        .as_str()
        .unwrap()
        .to_owned();
    drop(owner);
    drop(reader);
    drop(server);
    // Simulate an offline backup before revocation and device disable.
    private_dir(&backup.join("keys"))?;
    fs::copy(home.join("arbor.sqlite3"), backup.join("arbor.sqlite3"))?;
    fs::copy(
        home.join("keys").join(&root),
        backup.join("keys").join(&root),
    )?;
    let source = Authority::open(&home)?;
    unlock(&source, &root)?;
    source.admin(Admin::Revoke {
        root: root.clone(),
        sub: signed.clone(),
        reason: Reason::Compromised,
    })?;
    source.admin(Admin::Disable {
        root: root.clone(),
        device: reader_id.clone(),
    })?;
    let (latest, revision) = source.certificate(&root)?;
    let server = Authority::open(&backup)?;
    server.admin(Admin::Recovery { resume: false })?;
    assert!(server.jobs().is_err());
    server.admin(Admin::Recovery { resume: true })?;
    assert!(unlock(&server, &root).is_err());
    assert!(server.jobs()?.is_empty());
    server.admin(Admin::Reconcile {
        root: root.clone(),
        certificate: pgp::public_bytes(&latest)?,
        revision,
    })?;
    assert!(server.receipt(job, Delivery::Verified).is_err());
    assert!(server.jobs()?.is_empty());
    let old = arbor::client::Client::open(
        &dir.join("reader"),
        "device passphrase".to_owned().into(),
        &server,
    )?;
    assert!(old.refresh().is_err());
    let newcomer = device(&server, &dir.join("new"), &root)?;
    assert!(newcomer.enroll(Some(token)).is_err());
    assert!(!newcomer.enroll(None)?);
    server.admin(Admin::Approve {
        root: root.clone(),
        device: newcomer.device(),
        permissions: Permissions::default(),
    })?;
    let grant = || Admin::Grant {
        root: root.clone(),
        device: newcomer.device(),
        sub: managed.clone(),
        allow: true,
    };
    assert!(server.admin(grant()).is_err());
    assert!(
        server
            .admin(Admin::ReviewEscrow {
                root: root.clone(),
                sub: managed.clone(),
                version: 1,
                checksum: "wrong".into()
            })
            .is_err()
    );
    server.admin(Admin::ReviewEscrow {
        root: root.clone(),
        sub: managed.clone(),
        version: 1,
        checksum,
    })?;
    server.admin(grant())?;
    assert_eq!(newcomer.download(&managed, "example escrow phrase")?, 1);
    assert!(pgp::revoked(
        &pgp::parse_cert(&newcomer.load()?.certificate)?,
        &signed
    )?);
    server.admin(target())?;
    assert_eq!(server.jobs()?.len(), 1);
    assert!(server.jobs()?[0].revision > revision);
    Ok(())
}
