use anyhow::Result;
use arbor::{
    openpgp::{
        Cert, Packet, Profile,
        cert::{CertBuilder, CipherSuite},
        packet::{UserID, signature::SignatureBuilder},
        parse::Parse,
        serialize::SerializeInto,
        types::{HashAlgorithm, KeyFlags, ReasonForRevocation, SignatureType},
    },
    pgp::*,
    util::*,
};
use std::time::Duration;

#[test]
fn existing_rsa_only() -> Result<()> {
    for suite in [CipherSuite::RSA3k, CipherSuite::RSA4k] {
        let (c, _) = CertBuilder::new()
            .set_profile(Profile::RFC4880)?
            .set_cipher_suite(suite)
            .set_creation_time(at(now() - 60))
            .add_userid("RSA <rsa@example.org>")
            .add_subkey(Usage::S.flags(), Duration::from_secs(3600), None)
            .add_subkey(Usage::A.flags(), Duration::from_secs(3600), None)
            .add_subkey(Usage::E.flags(), Duration::from_secs(3600), None)
            .generate()?;
        let mut public = c.clone().strip_secret_key_material();
        let mut primary =
            prove_primary(&public, &c.primary_key().key().clone().parts_into_secret()?)?;
        for k in c.keys().subkeys().secret() {
            let key = k.key();
            let usage =
                Usage::from_flags(&k.self_signatures().next().unwrap().key_flags().unwrap())?;
            let pubkey = key.parts_as_public();
            let fp = key.fingerprint().to_hex();
            check_algorithm(pubkey, usage, true)?;
            assert!(check_algorithm(pubkey, usage, false).is_err());
            let back = if usage == Usage::E {
                let packet = secret_packet(key.clone(), "rsa test")?;
                challenge::test_secret(&unlock(parse_secret(&packet)?, "rsa test")?)?;
                None
            } else {
                let proof = sign_proof(&public, key, b"renewal")?;
                Some(verify_proof(&public, pubkey, &proof, b"renewal")?)
            };
            let end = now() + 7200;
            public = bind(&public, &mut primary, pubkey, usage, end, back)?;
            verify_binding(&public, &fp, usage, Some(end))?;
            public = revoke(&public, &mut primary, &fp, ReasonForRevocation::KeyRetired)?;
            assert!(revoked(&public, &fp)?);
        }
    }
    Ok(())
}

fn pqc_root(a: Algorithm) -> Result<(Cert, Primary)> {
    let sk: Primary = generate(6, Usage::S, a)?.role_into_primary();
    let pk = sk.parts_as_public();
    let mut pair = sk.clone().into_keypair()?;
    let uid = UserID::from("PQC <test@example.org>");
    let direct = SignatureBuilder::new(SignatureType::DirectKey)
        .set_hash_algo(HashAlgorithm::SHA512)
        .set_key_flags(KeyFlags::empty().set_certification())?
        .sign_direct_key(&mut pair, pk)?;
    let binding = SignatureBuilder::new(SignatureType::PositiveCertification)
        .set_hash_algo(HashAlgorithm::SHA512)
        .sign_userid_binding(&mut pair, pk, &uid)?;
    let cert = Cert::from_packets(
        [
            Packet::SecretKey(protect(sk, "test")?),
            Packet::Signature(direct),
            Packet::UserID(uid),
            Packet::Signature(binding),
        ]
        .into_iter(),
    )?;
    let (public, stored) = import(&cert.as_tsk().to_vec()?, "test")?;
    Ok((public, unlock(stored, "test")?))
}

#[test]
fn pqc_primaries() -> Result<()> {
    use Algorithm::*;
    for a in [Mldsa65, Mldsa87, Slhdsa128s, Slhdsa128f, Slhdsa256s] {
        let (mut c, primary) = pqc_root(a)?;
        let mut signer = prove_primary(&c, &primary)?;
        for usage in [Usage::S, Usage::A] {
            let k = generate(6, usage, a)?;
            let fp = k.fingerprint().to_hex();
            let rounds = if a == Slhdsa256s { 3 } else { 1 };
            for i in 1..=rounds {
                if i != 1 {
                    std::thread::sleep(Duration::from_millis(1050));
                }
                let sig = verify_proof(
                    &c,
                    k.parts_as_public(),
                    &sign_proof(&c, &k, b"proof")?,
                    b"proof",
                )?;
                let end = now() + 3600 * i;
                c = bind(&c, &mut signer, k.parts_as_public(), usage, end, Some(sig))?;
                c = parse_cert(&public_bytes(&c)?)?;
                verify_binding(&c, &fp, usage, Some(end))?;
            }
            c = revoke(&c, &mut signer, &fp, ReasonForRevocation::KeyCompromised)?;
        }
        let copies = arbor::publication::Settings {
            destination: arbor::publication::Destination::Wkd,
            uids: vec!["PQC <test@example.org>".into()],
        }
        .project(&c)?;
        eprintln!(
            "{a:?} final public certificate size {} bytes",
            copies[0].certificate.0.len()
        );
    }
    Ok(())
}

#[test]
#[ignore = "set ARBOR_IETF_SAMPLES to Sequoia's tests/data/pqc/ietf directory"]
fn ietf_samples() -> Result<()> {
    let dir = std::path::PathBuf::from(std::env::var("ARBOR_IETF_SAMPLES")?);
    let mut algorithms = std::collections::BTreeSet::new();
    for label in [
        "v4-eddsa",
        "v6-eddsa",
        "v6-mldsa-65",
        "v6-mldsa-87",
        "v6-slhdsa-128s",
        "v6-slhdsa-128f",
        "v6-slhdsa-256s",
    ] {
        let sample = Cert::from_file(dir.join(format!("{label}-sample-sk.pgp")))?;
        let cert = Cert::from_file(dir.join(format!("{label}-sample-pk.pgp")))?;
        assert!(sample.is_tsk() && !cert.is_tsk());
        assert_eq!(sample.fingerprint(), cert.fingerprint());
        live(&cert)?;
        let pk = sample.primary_key().key().clone().parts_into_secret()?;
        algorithms.insert(u8::from(pk.pk_algo()));
        prove_primary(&cert, &pk)?;
        for k in sample.keys().subkeys().secret() {
            algorithms.insert(u8::from(k.key().pk_algo()));
            if k.key().pk_algo().for_encryption() {
                check_algorithm(k.key().parts_as_public(), Usage::E, true)?;
                challenge::test_secret(k.key())?;
            }
        }
    }
    eprintln!("IETF fixture algorithms {algorithms:?}");
    for number in 30..=36 {
        assert!(algorithms.contains(&number), "absent algorithm {number}");
    }
    Ok(())
}
