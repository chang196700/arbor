mod common;
use anyhow::Result;
use arbor::{
    authority::{Admin, Authority, Permissions, Reason},
    pgp::{self, Algorithm as A, Usage as U},
    protocol::{Action, Change, Custody as C, Reply},
    util::*,
};
use common::*;

#[test]
fn lifecycle() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let path = temp.path();
    let auth = Authority::open(&path.join("server"))?;
    let root = root(&auth, 4, false)?;
    let a = device(&auth, &path.join("a"), &root)?;
    let b = device(&auth, &path.join("b"), &root)?;
    let token = invite(&auth, &root, Some(a.device()))?;
    assert!(b.enroll(Some(token.clone())).is_err());
    assert!(a.enroll(Some(token.clone()))?);
    assert!(b.enroll(Some(token)).is_err());
    assert!(!b.enroll(None)?);
    assert!(b.refresh().is_err());
    auth.admin(Admin::Approve {
        root: root.clone(),
        device: b.device(),
        permissions: Permissions::default(),
    })?;
    let sign = a.start(U::S, A::Curve25519, C::Local, Change::Issue, None)?;
    assert!(a.submit(&sign.id).is_err());
    unlock(&auth, &root)?;
    let issued = a.submit(&sign.id)?;
    assert_eq!(issued.revision, Some(2));
    let again = a.call(
        a.load()?.authorization,
        Action::Prepare {
            intent: sign.clone(),
        },
    )?;
    assert!(matches!(again, Reply::Completed { revision: 2, .. }));
    assert_eq!(auth.certificate(&root)?.1, 2);
    let denied = b.start(U::S, A::Curve25519, C::Local, Change::Issue, None)?;
    assert!(b.submit(&denied.id).is_err());
    let auth_key = a.start(U::A, A::P256, C::Local, Change::Issue, None)?;
    a.submit(&auth_key.id)?;
    let rotate = a.start(
        U::S,
        A::P256,
        C::Local,
        Change::Rotate {
            old: issued.sub.clone(),
        },
        None,
    )?;
    assert_eq!(a.submit(&rotate.id)?.status, "pending-approval");
    auth.admin(Admin::Decide {
        root: root.clone(),
        device: a.device(),
        id: rotate.id.clone(),
        approve: true,
    })?;
    let outcome = a.submit(&rotate.id)?;
    assert_eq!(outcome.revision, Some(5));
    assert!(pgp::revoked(&auth.certificate(&root)?.0, &issued.sub)?);
    let mut shared = vec![];
    for algo in [A::Curve25519, A::Mlkem768] {
        let request = a.start(U::E, algo, C::Managed, Change::Issue, None)?;
        let sub = a.submit(&request.id)?.sub;
        assert_eq!(a.upload(&sub, "user only")?, 1);
        shared.push(sub);
    }
    let sub = shared[0].clone();
    let (ch, expected) =
        pgp::challenge::seal(&pgp::find(&auth.certificate(&root)?.0, &sub)?, b"history")?;
    assert!(
        b.call(
            b.refresh()?.authorization,
            Action::Download { sub: sub.clone() }
        )
        .is_err()
    );
    auth.admin(Admin::Grant {
        root: root.clone(),
        device: b.device(),
        sub: sub.clone(),
        allow: true,
    })?;
    assert!(b.download(&sub, "wrong").is_err());
    assert!(b.download(&shared[1], "user only").is_err());
    assert_eq!(b.download(&sub, "user only")?, 1);
    assert_eq!(
        digest(pgp::challenge::answer(
            &b.local_key(&sub)?,
            &ch,
            b"history"
        )?),
        expected
    );
    assert_eq!(a.upload(&sub, "new escrow password")?, 2);
    assert!(b.download(&sub, "user only").is_err());
    assert_eq!(b.download(&sub, "new escrow password")?, 2);
    auth.admin(Admin::Grant {
        root: root.clone(),
        device: b.device(),
        sub: sub.clone(),
        allow: false,
    })?;
    assert!(b.download(&sub, "new escrow password").is_err());
    auth.admin(Admin::Lock { root: root.clone() })?;
    let result = auth.admin(Admin::Revoke {
        root: root.clone(),
        sub: sub.clone(),
        reason: Reason::Compromised,
    })?;
    assert_eq!(result["revoked"], false);
    assert!(a.upload(&sub, "blocked").is_err());
    unlock(&auth, &root)?;
    assert!(pgp::revoked(&auth.certificate(&root)?.0, &sub)?);
    auth.admin(Admin::Disable {
        root: root.clone(),
        device: b.device(),
    })?;
    assert!(b.refresh().is_err());
    assert_eq!(a.refresh()?.revision, 8);
    Ok(())
}

#[test]
fn renew_and_self_rotate() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let path = temp.path();
    let auth = Authority::open(&path.join("server"))?;
    let root = root(&auth, 6, true)?;
    auth.admin(Admin::Policy {
        root: root.clone(),
        auto: true,
        self_rotate: true,
        lifetime: 60,
        window: 59,
    })?;
    let a = device(&auth, &path.join("a"), &root)?;
    a.enroll(Some(invite(&auth, &root, None)?))?;
    unlock(&auth, &root)?;
    let req = a.start(U::E, A::Mlkem1024, C::Local, Change::Issue, None)?;
    let issued = a.submit(&req.id)?;
    let renewal = a.begin_renewal(&issued.sub)?;
    std::thread::sleep(std::time::Duration::from_millis(1100));
    let renewed = a.submit(&renewal.id)?;
    assert_eq!(renewed.sub, issued.sub);
    assert!(renewed.expires > issued.expires);
    let next = a.start(
        U::E,
        A::Curve25519,
        C::Local,
        Change::Rotate {
            old: issued.sub.clone(),
        },
        None,
    )?;
    let rotated = a.submit(&next.id)?;
    assert_eq!(rotated.revision, Some(5));
    assert!(pgp::revoked(&auth.certificate(&root)?.0, &issued.sub)?);
    Ok(())
}

#[test]
fn expiring_primary_caps_renewal_without_creating_pending_work() -> Result<()> {
    use arbor::openpgp::{cert::CertBuilder, serialize::SerializeInto};
    use std::time::Duration;

    let tmp = tempfile::tempdir()?;
    let auth = Authority::open(&tmp.path().join("server"))?;
    let (primary, _) = CertBuilder::new()
        .add_userid("Short-lived <short@example.org>")
        .set_validity_period(Duration::from_secs(86_400))
        .set_password(Some("primary".into()))
        .generate()?;
    let root = primary.fingerprint().to_hex();
    auth.admin(Admin::Import {
        expected: root.clone(),
        secret: Blob(primary.as_tsk().to_vec()?),
        pass: "primary".to_owned().into(),
        auto: false,
    })?;
    let client = device(&auth, &tmp.path().join("device"), &root)?;
    client.enroll(Some(invite(&auth, &root, None)?))?;
    unlock(&auth, &root)?;
    let mut intent = client.start(U::S, A::Curve25519, C::Local, Change::Issue, None)?;
    let issued = client.submit(&intent.id)?;
    let expected = "primary key expiration prevents renewal";
    let tick = client.tick(false)?;
    assert!(tick.renewed.is_empty());
    assert_eq!(tick.attention.len(), 1);
    assert!(
        tick.attention[0]["reason"]
            .as_str()
            .unwrap()
            .contains(expected)
    );
    assert!(
        client
            .renewal(&issued.sub)
            .err()
            .unwrap()
            .to_string()
            .contains(expected)
    );
    assert!(client.pending_operations()?.is_empty());
    // An older client may still send a renewal request.
    intent.change = Change::Renew;
    intent.id = uuid()?;
    let err = client
        .call(client.load()?.authorization, Action::Prepare { intent })
        .err()
        .unwrap();
    assert!(err.to_string().contains(expected));
    assert_eq!(auth.certificate(&root)?.1, 2);
    Ok(())
}

#[test]
fn independent_credentials() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let path = temp.path();
    let server = path.join("server");
    let auth = Authority::open(&server)?;
    let x = root(&auth, 4, true)?;
    let y = root(&auth, 6, true)?;
    drop(auth);
    write_atomic(&path.join(&x), b"primary", false)?;
    write_atomic(&path.join(&y), b"incorrect", false)?;
    let auth = Authority::open(&server)?;
    assert_eq!(auth.auto_unlock(path)?, vec![y.clone()]);
    let info = auth.admin(Admin::Info)?;
    for item in info["roots"].as_array().unwrap() {
        assert_eq!(item["unlocked"], item["primary"] == x);
    }
    let a = device(&auth, &path.join("a"), &x)?;
    let token = invite(&auth, &x, None)?;
    auth.admin(Admin::Recovery { resume: false })?;
    assert!(auth.auto_unlock(path).is_err());
    assert!(a.enroll(Some(token.clone())).is_err());
    auth.admin(Admin::Recovery { resume: true })?;
    assert!(a.enroll(Some(token)).is_err());
    Ok(())
}
