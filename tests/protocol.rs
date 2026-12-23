mod common;
use anyhow::{Result, bail};
use arbor::{
    authority::{Admin, Authority, Reason},
    client::{Client, Remote},
    pgp::{self, Algorithm, Usage},
    protocol::*,
    util::*,
};
use common::*;
use std::cell::Cell;

/// The gateway can reorder, drop or corrupt frames. It cannot sign as a device.
struct DropCompleted<'a> {
    server: &'a Authority,
    armed: Cell<bool>,
}
impl Remote for DropCompleted<'_> {
    fn send(&self, e: Envelope) -> Result<Reply> {
        let reply = self.server.handle(e)?;
        if matches!(reply, Reply::Completed { .. }) && self.armed.replace(false) {
            bail!("simulated disconnect");
        }
        Ok(reply)
    }
}

#[test]
fn interrupted_rotation_and_policy_change() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let dir = temp.path();
    let server = Authority::open(&dir.join("server"))?;
    let root = root(&server, 6, false)?;
    server.admin(Admin::Policy {
        root: root.clone(),
        auto: false,
        self_rotate: true,
        lifetime: 7200,
        window: 1800,
    })?;
    unlock(&server, &root)?;
    let a = device(&server, &dir.join("device"), &root)?;
    a.enroll(Some(invite(&server, &root, None)?))?;
    let op = a.start(
        Usage::A,
        Algorithm::Curve25519,
        Custody::Local,
        Change::Issue,
        None,
    )?;
    let old = a.submit(&op.id)?.sub;
    let op = a.start(
        Usage::A,
        Algorithm::P256,
        Custody::Local,
        Change::Rotate { old: old.clone() },
        None,
    )?;
    let unreliable = Client::open(
        &a.dir,
        "device passphrase".to_owned().into(),
        DropCompleted {
            server: &server,
            armed: Cell::new(true),
        },
    )?;
    assert!(unreliable.submit(&op.id).is_err());
    let (overlap, revision) = server.certificate(&root)?;
    assert_eq!(revision, 3);
    assert_eq!(overlap.keys().subkeys().count(), 2);
    assert!(!pgp::revoked(&overlap, &old)?);
    server.admin(Admin::Policy {
        root: root.clone(),
        auto: false,
        self_rotate: false,
        lifetime: 7200,
        window: 1800,
    })?;
    unlock(&server, &root)?;
    assert!(a.submit(&op.id).is_err());
    assert_eq!(server.certificate(&root)?.1, 3);
    server.admin(Admin::Decide {
        root: root.clone(),
        device: a.device(),
        id: op.id.clone(),
        approve: true,
    })?;
    let confirmed = a.submit(&op.id)?;
    assert_eq!(confirmed.revision, Some(4));
    assert!(pgp::revoked(&server.certificate(&root)?.0, &old)?);
    let reply = a.call(
        a.load()?.authorization,
        Action::ConfirmRotation {
            id: op.id,
            sub: confirmed.sub,
        },
    )?;
    assert!(matches!(
        reply,
        Reply::Completed {
            needs_confirmation: false,
            ..
        }
    ));
    assert_eq!(server.certificate(&root)?.1, 4);
    Ok(())
}

#[test]
fn revoked_replacement_cannot_retire_the_old_key() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let server = Authority::open(&temp.path().join("server"))?;
    let root = root(&server, 4, false)?;
    server.admin(Admin::Policy {
        root: root.clone(),
        auto: false,
        self_rotate: true,
        lifetime: 7200,
        window: 1800,
    })?;
    unlock(&server, &root)?;
    let a = device(&server, &temp.path().join("device"), &root)?;
    a.enroll(Some(invite(&server, &root, None)?))?;
    let op = a.start(
        Usage::S,
        Algorithm::Curve25519,
        Custody::Local,
        Change::Issue,
        None,
    )?;
    let old = a.submit(&op.id)?.sub;
    let rotate = || {
        a.start(
            Usage::S,
            Algorithm::P256,
            Custody::Local,
            Change::Rotate { old: old.clone() },
            None,
        )
    };
    let op = rotate()?;
    let new = pgp::parse_public(&op.public)?.fingerprint().to_hex();
    let unreliable = Client::open(
        &a.dir,
        "device passphrase".to_owned().into(),
        DropCompleted {
            server: &server,
            armed: Cell::new(true),
        },
    )?;
    assert!(unreliable.submit(&op.id).is_err());
    server.admin(Admin::Revoke {
        root: root.clone(),
        sub: new.clone(),
        reason: Reason::Compromised,
    })?;
    assert!(a.submit(&op.id).is_err());
    assert!(
        a.call(
            a.load()?.authorization,
            Action::ConfirmRotation {
                id: op.id,
                sub: new
            }
        )
        .is_err()
    );
    assert!(!pgp::revoked(&server.certificate(&root)?.0, &old)?);
    let next = rotate()?;
    assert_eq!(a.submit(&next.id)?.revision, Some(6));
    assert!(pgp::revoked(&server.certificate(&root)?.0, &old)?);
    Ok(())
}

#[test]
fn proof_scope_replay_and_late_completion() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let server = Authority::open(&temp.path().join("server"))?;
    let root = root(&server, 6, false)?;
    server.admin(Admin::Policy {
        root: root.clone(),
        auto: false,
        self_rotate: true,
        lifetime: 120,
        window: 119,
    })?;
    unlock(&server, &root)?;
    let identity = pgp::generate(6, Usage::S, Algorithm::Curve25519)?;
    let request = |auth, action| Envelope::new(&identity, server.service(), &root, auth, action);
    let token = invite(&server, &root, None)?;
    let enrollment = request(
        0,
        Action::Enroll {
            invitation: Some(token),
        },
    )?;
    let replay = serde_json::from_slice(&serde_json::to_vec(&enrollment)?)?;
    let Reply::Active { state } = server.handle(enrollment)? else {
        bail!("not enrolled")
    };
    assert!(server.handle(replay).is_err());
    let auth = state.authorization;
    let cert = pgp::parse_cert(&state.certificate)?;
    let mut changed = request(auth, Action::Status)?;
    changed.body.0.push(b' ');
    assert!(server.handle(changed).is_err());
    let wrong_service = Envelope::new(&identity, &uuid()?, &root, 0, Action::Status)?;
    assert!(server.handle(wrong_service).is_err());
    let send = |action| server.handle(request(auth, action)?);
    let make = |key: &pgp::SecretSub, change: Change| -> Result<Intent> {
        Ok(Intent {
            id: uuid()?,
            usage: Usage::S,
            custody: Custody::Local,
            change,
            public: pgp::sub_packet(key.parts_as_public())?,
        })
    };
    assert!(
        send(Action::Prepare {
            intent: make(&identity, Change::Issue)?
        })
        .is_err()
    );
    let key = pgp::generate(6, Usage::S, Algorithm::Curve25519)?;
    let intent = make(&key, Change::Issue)?;
    let prepare = |op: &Intent| -> Result<Ticket> {
        let Reply::Challenge { data } = send(Action::Prepare { intent: op.clone() })? else {
            bail!("expected challenge")
        };
        Ok(data.ticket)
    };
    let first = prepare(&intent)?;
    let second = prepare(&intent)?;
    let complete = |t: &Ticket, proof, old| {
        send(Action::Complete {
            id: t.intent.id.clone(),
            nonce: t.nonce.clone(),
            proof,
            old,
        })
    };
    let proof = |key, t: &Ticket, old| -> Result<Proof> {
        Ok(Proof::Signed(pgp::sign_proof(
            &cert,
            key,
            &t.proof_bytes(old)?,
        )?))
    };
    assert!(complete(&first, proof(&key, &first, false)?, None).is_err());
    assert!(complete(&second, proof(&key, &first, false)?, None).is_err());
    assert!(complete(&second, proof(&key, &second, true)?, None).is_err());
    complete(&second, proof(&key, &second, false)?, None)?;
    assert!(complete(&second, proof(&key, &second, false)?, None).is_err());
    let replacement = pgp::generate(6, Usage::S, Algorithm::P256)?;
    let swap = make(
        &replacement,
        Change::Rotate {
            old: second.sub.clone(),
        },
    )?;
    let t = prepare(&swap)?;
    assert!(t.require_old);
    assert!(complete(&t, proof(&replacement, &t, false)?, None).is_err());
    assert!(
        complete(
            &t,
            proof(&replacement, &t, false)?,
            Some(proof(&replacement, &t, true)?)
        )
        .is_err()
    );
    let conflict = make(
        &replacement,
        Change::Rotate {
            old: second.sub.clone(),
        },
    )?;
    assert!(prepare(&conflict).is_err());
    std::thread::sleep(std::time::Duration::from_millis(1100));
    let renewal = prepare(&make(&key, Change::Renew)?)?;
    server.admin(Admin::Revoke {
        root: root.clone(),
        sub: second.sub.clone(),
        reason: Reason::Compromised,
    })?;
    assert!(complete(&renewal, proof(&key, &renewal, false)?, None).is_err());
    assert!(
        complete(
            &t,
            proof(&replacement, &t, false)?,
            Some(proof(&key, &t, true)?)
        )
        .is_err()
    );
    assert_eq!(server.certificate(&root)?.1, 3);
    Ok(())
}
