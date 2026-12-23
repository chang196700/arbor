mod common;
use anyhow::{Result, bail};
use arbor::{
    authority::{Admin, Authority},
    client::{primary_bundle, subkey_bundle},
    openpgp::{Cert, Packet, Profile, cert::CertBuilder, parse::Parse, serialize::SerializeInto},
    pgp::{self, Algorithm, Usage},
    protocol::*,
    util::*,
};
use common::*;

#[test]
fn separate_primary_and_single_subkey() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let dir = temp.path();
    let (cert, _) = CertBuilder::new()
        .set_profile(Profile::RFC4880)?
        .add_userid("Test <arbor@example.org>")
        .add_signing_subkey()
        .add_transport_encryption_subkey()
        .set_password(Some("original".into()))
        .generate()?;
    let root = cert.fingerprint().to_hex();
    let full = cert.as_tsk().to_vec()?;
    let sub = cert
        .keys()
        .subkeys()
        .find(|k| k.key().pk_algo().for_encryption())
        .unwrap()
        .key()
        .fingerprint()
        .to_hex();
    let primary = primary_bundle(&full, &root)?;
    let selected = subkey_bundle(&full, &root, &sub)?;
    let a = Cert::from_bytes(&primary)?;
    assert_eq!(a.keys().secret().count(), 1);
    assert!(a.primary_key().key().has_secret());
    let b = Cert::from_bytes(&selected)?;
    assert_eq!(b.keys().secret().count(), 1);
    assert!(!b.primary_key().key().has_secret());
    assert_eq!(
        b.keys()
            .subkeys()
            .secret()
            .next()
            .unwrap()
            .key()
            .fingerprint()
            .to_hex(),
        sub
    );
    let server = Authority::open(&dir.join("server"))?;
    let import = |bytes: Vec<u8>| {
        server.admin(Admin::Import {
            expected: root.clone(),
            secret: Blob(bytes),
            pass: "original".to_owned().into(),
            auto: false,
        })
    };
    assert!(import(full.clone()).is_err());
    assert!(import(selected.clone()).is_err());
    assert!(import(cert.to_vec()?).is_err());
    assert!(!dir.join("server/keys").join(&root).exists());
    import(primary.clone())?;
    assert_eq!(import(primary)?["status"], "unchanged");
    let d = device(&server, &dir.join("d"), &root)?;
    d.enroll(Some(invite(&server, &root, None)?))?;
    server.admin(Admin::Assign {
        root: root.clone(),
        sub: sub.clone(),
        device: d.device(),
        usage: Usage::E,
        custody: Custody::Managed,
    })?;
    assert!(d.import_existing(&sub, &full, "original").is_err());
    d.import_existing(&sub, &selected, "original")?;
    d.upload(&sub, "personal escrow password")?;
    server.admin(Admin::Grant {
        root: root.clone(),
        device: d.device(),
        sub: sub.clone(),
        allow: true,
    })?;
    let auth = d.refresh()?.authorization;
    let stage = |ciphertext| {
        d.call(
            auth,
            Action::Stage {
                sub: sub.clone(),
                ciphertext,
                base: 1,
            },
        )
    };
    let sk = d.local_key(&sub)?;
    let unprotected = Blob(Packet::SecretSubkey(sk.clone()).to_vec()?);
    assert!(stage(unprotected).is_err());
    let another = pgp::secret_packet(pgp::generate(4, Usage::E, Algorithm::P256)?, "example")?;
    assert!(stage(another).is_err());
    let mut packet = pgp::secret_packet(sk, "replacement")?;
    assert!(stage(Blob(packet.0[..packet.0.len() - 1].to_vec())).is_err());
    let expected = digest(&packet.0);
    *packet.0.last_mut().unwrap() ^= 1;
    let Reply::Cipher {
        ciphertext,
        version,
        ..
    } = stage(packet)?
    else {
        bail!("no stage")
    };
    assert_eq!(version, 2);
    assert!(pgp::unlock(pgp::parse_secret(&ciphertext)?, "replacement").is_err());
    assert!(
        d.call(
            auth,
            Action::ConfirmUpload {
                sub: sub.clone(),
                checksum: expected,
                version
            }
        )
        .is_err()
    );
    assert_eq!(d.download(&sub, "personal escrow password")?, 1);
    let audit = server.admin(Admin::Audit { root })?.to_string();
    for secret in ["original", "personal escrow password", "replacement"] {
        assert!(!audit.contains(secret));
    }
    Ok(())
}

#[test]
fn card_protocol_v4_simulated() -> Result<()> {
    // A software keypair stands in for a v4 decryption slot here. Actual
    // PC/SC, PIN and touch behavior require a physical reader.
    let temp = tempfile::tempdir()?;
    let dir = temp.path();
    let server = Authority::open(&dir.join("server"))?;
    let fp = root(&server, 4, false)?;
    unlock(&server, &fp)?;
    let d = device(&server, &dir.join("device"), &fp)?;
    d.enroll(Some(invite(&server, &fp, None)?))?;
    let key = pgp::generate(4, Usage::E, Algorithm::Curve25519)?;
    let sub = key.fingerprint().to_hex();
    let op = d.start(
        Usage::E,
        Algorithm::Curve25519,
        Custody::Card,
        Change::Issue,
        Some(key.parts_as_public().clone()),
    )?;
    let auth = d.load()?.authorization;
    let Reply::Challenge { data } = d.call(auth, Action::Prepare { intent: op })? else {
        bail!("no challenge")
    };
    let ticket = data.ticket;
    let encrypted = data.encrypted.unwrap();
    let context = ticket.proof_bytes(false)?;
    let answer = pgp::challenge::answer(&key, &encrypted, &context)?;
    let other = pgp::generate(4, Usage::E, Algorithm::Curve25519)?;
    assert!(pgp::challenge::answer(&other, &encrypted, &context).is_err());
    let mut bad = encrypted.clone();
    *bad.0.last_mut().unwrap() ^= 1;
    assert!(pgp::challenge::answer(&key, &bad, &context).is_err());
    let finish = || {
        d.call(
            auth,
            Action::Complete {
                id: ticket.intent.id.clone(),
                nonce: ticket.nonce.clone(),
                proof: Proof::Decrypted(answer.clone()),
                old: None,
            },
        )
    };
    assert!(matches!(finish()?, Reply::Completed { .. }));
    assert!(finish().is_err());
    assert!(d.local_key(&sub).is_err());
    assert!(d.upload(&sub, "example").is_err());
    assert!(
        server
            .admin(Admin::Grant {
                root: fp,
                device: d.device(),
                sub,
                allow: true
            })
            .is_err()
    );
    let v6 = pgp::generate(6, Usage::E, Algorithm::Curve25519)?;
    assert!(
        d.start(
            Usage::E,
            Algorithm::Curve25519,
            Custody::Card,
            Change::Issue,
            Some(v6.parts_as_public().clone())
        )
        .is_err()
    );
    Ok(())
}
