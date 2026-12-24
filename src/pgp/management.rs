//! Create a certification-only primary in the client. Certificate mutations
//! happen at the signer, which alone has access to the unlocked primary.
use super::*;
use crate::authority::Edit;
use crate::openpgp::{
    Profile,
    cert::{CertBuilder, CertRevocationBuilder, CipherSuite, UserIDRevocationBuilder},
    crypto::Signer,
    packet::UserID,
};
use std::collections::HashSet;

fn validate_ids(ids: &[String]) -> Result<()> {
    let mut seen = HashSet::new();
    ensure!(ids.len() <= 64, "too many User IDs");
    for id in ids {
        ensure!(
            !id.trim().is_empty()
                && id.len() <= 1024
                && !id.chars().any(char::is_control)
                && seen.insert(id),
            "invalid or duplicate User ID"
        );
    }
    Ok(())
}

pub struct Created {
    pub fingerprint: String,
    pub secret: Vec<u8>,
    pub public: Vec<u8>,
    pub revocation: Vec<u8>,
}

pub fn create(
    version: u8,
    algorithm: Algorithm,
    ids: &[String],
    seconds: u64,
    pass: &str,
) -> Result<Created> {
    ensure!(!pass.is_empty(), "empty password");
    create_with(version, algorithm, ids, seconds, &Password::from(pass))
}

pub(crate) fn create_with(
    version: u8,
    algorithm: Algorithm,
    ids: &[String],
    seconds: u64,
    pass: &Password,
) -> Result<Created> {
    validate_ids(ids)?;
    ensure!(!ids.is_empty(), "provide at least one User ID");
    ensure!(seconds <= u32::MAX as u64, "invalid validity period");
    let validity = (seconds > 0).then(|| Duration::from_secs(seconds));
    let profile = match version {
        4 => Profile::RFC4880,
        6 => Profile::RFC9580,
        _ => bail!("expected key version 4 or 6"),
    };
    let suite = match algorithm {
        Algorithm::Curve25519 => Some(CipherSuite::Cv25519),
        Algorithm::P256 => Some(CipherSuite::P256),
        Algorithm::Mldsa65 if version == 6 => Some(CipherSuite::MLDSA65_Ed25519),
        Algorithm::Mldsa87 if version == 6 => Some(CipherSuite::MLDSA87_Ed448),
        Algorithm::Slhdsa128s | Algorithm::Slhdsa128f | Algorithm::Slhdsa256s if version == 6 => {
            None
        }
        _ => bail!("unsupported primary algorithm for v{version}"),
    };
    let (cert, revocation) = if let Some(suite) = suite {
        let mut builder = CertBuilder::new()
            .set_profile(profile)?
            .set_cipher_suite(suite)
            .set_primary_key_flags(KeyFlags::empty().set_certification())
            .set_validity_period(validity);
        for id in ids {
            builder = builder.add_userid(id.as_str());
        }
        builder.generate()?
    } else {
        // Sequoia exposes SLH-DSA via its packet API, not CipherSuite.
        let key: Primary = generate(6, Usage::S, algorithm)?.role_into_primary();
        let mut pair = key.clone().into_keypair()?;
        let direct = SignatureBuilder::new(SignatureType::DirectKey)
            .set_hash_algo(HashAlgorithm::SHA512)
            .set_key_flags(KeyFlags::empty().set_certification())?
            .set_key_validity_period(validity)?
            .sign_direct_key(&mut pair, key.parts_as_public())?;
        let mut packets = vec![Packet::SecretKey(key.clone()), Packet::Signature(direct)];
        for (i, id) in ids.iter().enumerate() {
            let uid = UserID::from(id.as_str());
            let sig = SignatureBuilder::new(SignatureType::PositiveCertification)
                .set_hash_algo(HashAlgorithm::SHA512)
                .set_primary_userid(i == 0)?
                .sign_userid_binding(&mut pair, key.parts_as_public(), &uid)?;
            packets.extend([Packet::UserID(uid), Packet::Signature(sig)]);
        }
        let cert = Cert::from_packets(packets.into_iter())?;
        let rev = CertRevocationBuilder::new().build(&mut pair, &cert, HashAlgorithm::SHA512)?;
        (cert, rev)
    };
    let sk = cert.primary_key().key().clone().parts_into_secret()?;
    let public = cert.strip_secret_key_material();
    live(&public)?;
    ensure!(
        public.primary_key().key().version() == version && public.keys().subkeys().next().is_none(),
        "unexpected generated key"
    );
    let protected = Packet::SecretKey(protect_with(sk, pass)?);
    let secret = public
        .clone()
        .insert_packets(protected)?
        .0
        .as_tsk()
        .to_vec()?;
    let fingerprint = public.fingerprint().to_hex();
    Ok(Created {
        secret: crate::client::primary_bundle(&secret, &fingerprint)?,
        fingerprint,
        public: public_bytes(&public)?.0,
        revocation: Packet::Signature(revocation).to_vec()?,
    })
}

pub(crate) fn edit_certificate(
    original: &Cert,
    signer: &mut dyn Signer,
    changes: &Edit,
) -> Result<Cert> {
    validate_ids(&changes.add_uid)?;
    validate_ids(&changes.revoke_uid)?;
    let p = policy();
    let mut cert = original.clone();
    let previous = cert
        .with_policy(&p, None)?
        .primary_key()
        .key_expiration_time();
    let expiry = match changes.expires_in {
        None => previous,
        Some(0) => None,
        Some(seconds) => {
            let end = now()
                .checked_add(seconds)
                .context("invalid expiration time")?;
            ensure!(
                end <= u32::MAX as u64,
                "expiration exceeds OpenPGP timestamp range"
            );
            Some(at(end))
        }
    };
    if previous != expiry {
        let signatures = cert.set_expiration_time(&p, None, signer, expiry)?;
        cert = cert.insert_packets(signatures)?.0;
    }
    let key = cert.primary_key().key();
    let validity = expiry
        .map(|end| end.duration_since(key.creation_time()))
        .transpose()?;
    let mut packets = Vec::new();
    for id in &changes.add_uid {
        let uid = UserID::from(id.as_str());
        ensure!(
            !cert.userids().any(|u| u.userid() == &uid),
            "User ID already present"
        );
        let mut builder = SignatureBuilder::new(SignatureType::PositiveCertification)
            .set_hash_algo(HashAlgorithm::SHA512)
            .set_primary_userid(false)?;
        if key.version() == 4 {
            let flags = cert
                .with_policy(&p, None)?
                .primary_key()
                .key_flags()
                .unwrap_or_else(|| KeyFlags::empty().set_certification());
            builder = builder
                .set_key_flags(flags)?
                .set_key_validity_period(validity)?;
        }
        let sig = uid.bind(signer, &cert, builder)?;
        packets.extend([Packet::UserID(uid), Packet::Signature(sig)]);
    }
    for id in &changes.revoke_uid {
        let u = cert
            .with_policy(&p, None)?
            .userids()
            .find(|u| {
                u.userid().value() == id.as_bytes()
                    && matches!(u.revocation_status(), RevocationStatus::NotAsFarAsWeKnow)
            })
            .context("no such active User ID")?;
        let sig = UserIDRevocationBuilder::new()
            .set_reason_for_revocation(ReasonForRevocation::UIDRetired, b"User ID retired")?
            .build(signer, &cert, u.userid(), HashAlgorithm::SHA512)?;
        packets.push(Packet::Signature(sig));
    }
    cert = cert.insert_packets(packets)?.0;
    live(&cert)?;
    let valid = cert.with_policy(&p, None)?;
    ensure!(
        valid.primary_key().key_expiration_time() == expiry,
        "conflicting expiration signature; retry after the previous signature second"
    );
    let active: HashSet<_> = valid
        .userids()
        .filter(|u| matches!(u.revocation_status(), RevocationStatus::NotAsFarAsWeKnow))
        .map(|u| u.userid().value().to_vec())
        .collect();
    ensure!(
        changes.revoke_uid.is_empty() || !active.is_empty(),
        "keep at least one active User ID"
    );
    ensure!(
        changes
            .add_uid
            .iter()
            .all(|id| active.contains(id.as_bytes()))
            && changes
                .revoke_uid
                .iter()
                .all(|id| !active.contains(id.as_bytes())),
        "User ID signature conflict"
    );
    crate::client::sync::verify_merged(original, &cert, false)?;
    Ok(cert)
}
