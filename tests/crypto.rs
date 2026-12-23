use anyhow::Result;
use arbor::{
    openpgp::{
        Cert, Profile, cert::CertBuilder, serialize::SerializeInto, types::ReasonForRevocation,
    },
    pgp::*,
    util::*,
};

fn make(v: u8) -> Result<(Cert, Primary)> {
    let (cert, _) = CertBuilder::new()
        .set_profile(if v == 4 {
            Profile::RFC4880
        } else {
            Profile::RFC9580
        })?
        .add_userid("Test <arbor@example.org>")
        .generate()?;
    let sk = cert.primary_key().key().clone().parts_into_secret()?;
    Ok((cert.strip_secret_key_material(), sk))
}

fn exercise(v: u8, u: Usage, a: Algorithm) -> Result<()> {
    let (cert, primary) = make(v)?;
    let mut signer = prove_primary(&cert, &primary)?;
    let sub = generate(v, u, a)?;
    let fp = sub.fingerprint().to_hex();
    let pubkey = parse_public(&sub_packet(sub.parts_as_public())?)?;
    let proof = if u == Usage::E {
        let (ch, expected) = challenge::seal(&pubkey, b"operation")?;
        let answer = challenge::answer(&sub, &ch, b"operation")?;
        assert_eq!(digest(answer), expected);
        assert!(challenge::answer(&sub, &ch, b"other").is_err());
        None
    } else {
        let proof = sign_proof(&cert, &sub, b"operation")?;
        assert!(verify_proof(&cert, &pubkey, &proof, b"other").is_err());
        assert!(bind(&cert, &mut signer, &pubkey, u, now() + 1000, None).is_err());
        Some(verify_proof(&cert, &pubkey, &proof, b"operation")?)
    };
    let exp = now() + 3600;
    let cert = bind(&cert, &mut signer, &pubkey, u, exp, proof)?;
    let cert = parse_cert(&public_bytes(&cert)?)?;
    verify_binding(&cert, &fp, u, Some(exp))?;
    let cert = revoke(&cert, &mut signer, &fp, ReasonForRevocation::KeyCompromised)?;
    assert!(revoked(&cert, &fp)?);
    assert!(verify_binding(&cert, &fp, u, None).is_err());
    Ok(())
}

#[test]
fn classic() -> Result<()> {
    for v in [4, 6] {
        for a in [Algorithm::Curve25519, Algorithm::P256] {
            for u in [Usage::E, Usage::S, Usage::A] {
                eprintln!("v{v} {u:?} {a:?}");
                exercise(v, u, a)?;
            }
        }
    }
    Ok(())
}

#[test]
fn rfc9980() -> Result<()> {
    use Algorithm::*;
    for (u, a) in [
        (Usage::E, Mlkem768),
        (Usage::E, Mlkem1024),
        (Usage::S, Mldsa65),
        (Usage::A, Mldsa87),
        (Usage::S, Slhdsa128s),
        (Usage::S, Slhdsa128f),
        (Usage::A, Slhdsa256s),
    ] {
        eprintln!("{u:?} {a:?}");
        exercise(6, u, a)?;
        if a == Mlkem768 {
            exercise(4, u, a)?
        } else {
            assert!(generate(4, u, a).is_err());
        }
    }
    Ok(())
}

#[test]
fn secrets() -> Result<()> {
    for v in [4, 6] {
        let sk = generate(v, Usage::E, Algorithm::Curve25519)?;
        let packet = secret_packet(sk.clone(), "independent passphrase")?;
        assert!(parse_public(&packet).is_err());
        let protected = parse_secret(&packet)?;
        assert!(unlock(protected.clone(), "bad").is_err());
        let secret = unlock(protected, "independent passphrase")?;
        assert_eq!(secret.fingerprint(), sk.fingerprint());
        challenge::test_secret(&secret)?;
        let (old, _) = CertBuilder::new()
            .set_profile(if v == 4 {
                Profile::RFC4880
            } else {
                Profile::RFC9580
            })?
            .add_userid("test@example.org")
            .set_password(Some("primary".into()))
            .generate()?;
        let (public, primary) = import(&old.as_tsk().to_vec()?, "primary")?;
        assert!(!public.is_tsk());
        prove_primary(&public, &unlock(primary, "primary")?)?;
    }
    Ok(())
}
