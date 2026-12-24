//! No networking or database access. Secret key material is never part of a public
//! binding request. Only encrypted tag 7 packets can enter the escrow path.
use crate::openpgp::{
    self as pgp, Cert, Packet,
    crypto::{KeyPair, Password, S2K, mpi::PublicKey},
    packet::{
        Key, Signature,
        key::*,
        signature::{SignatureBuilder, subpacket::SubpacketTag},
    },
    parse::Parse,
    policy::{Argon2Limit, StandardPolicy},
    serialize::SerializeInto,
    types::{
        AEADAlgorithm, Curve, HashAlgorithm, KeyFlags, ReasonForRevocation, RevocationStatus,
        SignatureType, SymmetricAlgorithm,
    },
};
use crate::util::{Blob, now};
use anyhow::{Context, Result, bail, ensure};
use pgp::cert::amalgamation::{ValidAmalgamation, ValidateAmalgamation};
use serde::{Deserialize, Serialize};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub mod challenge;
pub mod compat;
pub mod management;
mod primary;
pub use primary::PrimaryUpload;
pub type PublicSub = Key<PublicParts, SubordinateRole>;
pub type SecretSub = Key<SecretParts, SubordinateRole>;
pub type Primary = Key<SecretParts, PrimaryRole>;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, clap::ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum Usage {
    S,
    A,
    E,
}

impl Usage {
    pub fn flags(self) -> KeyFlags {
        match self {
            Usage::S => KeyFlags::empty().set_signing(),
            Usage::A => KeyFlags::empty().set_authentication(),
            Usage::E => KeyFlags::empty()
                .set_transport_encryption()
                .set_storage_encryption(),
        }
    }
    pub fn from_flags(flags: &KeyFlags) -> Result<Self> {
        for usage in [Usage::S, Usage::A, Usage::E] {
            if flags == &usage.flags() {
                return Ok(usage);
            }
        }
        if flags == &KeyFlags::empty().set_transport_encryption()
            || flags == &KeyFlags::empty().set_storage_encryption()
        {
            return Ok(Usage::E);
        }
        bail!("expected a single supported subkey usage")
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, clap::ValueEnum)]
#[serde(rename_all = "kebab-case")]
pub enum Algorithm {
    #[value(name = "25519")]
    Curve25519,
    P256,
    Mlkem768,
    Mlkem1024,
    Mldsa65,
    Mldsa87,
    Slhdsa128s,
    Slhdsa128f,
    Slhdsa256s,
}

pub fn generate(version: u8, usage: Usage, algo: Algorithm) -> Result<SecretSub> {
    use Algorithm::*;
    let signing = usage != Usage::E;
    let key: SecretSub = match (version, algo, signing) {
        (4, Curve25519, true) => Key4::generate_ecc(true, Curve::Ed25519)?.into(),
        (4, Curve25519, false) => Key4::generate_ecc(false, Curve::Cv25519)?.into(),
        (4, P256, _) => Key4::generate_ecc(signing, Curve::NistP256)?.into(),
        (4, Mlkem768, false) => Key4::generate_mlkem768_x25519()?.into(),
        (6, Curve25519, true) => Key6::generate_ed25519()?.into(),
        (6, Curve25519, false) => Key6::generate_x25519()?.into(),
        (6, P256, _) => Key6::generate_ecc(signing, Curve::NistP256)?.into(),
        (6, Mlkem768, false) => Key6::generate_mlkem768_x25519()?.into(),
        (6, Mlkem1024, false) => Key6::generate_mlkem1024_x448()?.into(),
        (6, Mldsa65, true) => Key6::generate_mldsa65_ed25519()?.into(),
        (6, Mldsa87, true) => Key6::generate_mldsa87_ed448()?.into(),
        (6, Slhdsa128s, true) => Key6::generate_slhdsa128s()?.into(),
        (6, Slhdsa128f, true) => Key6::generate_slhdsa128f()?.into(),
        (6, Slhdsa256s, true) => Key6::generate_slhdsa256s()?.into(),
        _ => bail!("algorithm {algo:?} is not permitted for v{version} {usage:?}"),
    };
    check_algorithm(key.parts_as_public(), usage, false)?;
    Ok(key)
}

pub fn check_algorithm<R: KeyRole>(
    key: &Key<PublicParts, R>,
    usage: Usage,
    existing: bool,
) -> Result<()> {
    use PublicKey::*;
    let v = key.version();
    let ok = match (key.mpis(), usage != Usage::E) {
        (RSA { n, .. }, _) => existing && matches!(n.bits(), 3072 | 4096),
        (
            ECDSA {
                curve: Curve::NistP256,
                ..
            },
            true,
        )
        | (
            ECDH {
                curve: Curve::NistP256,
                ..
            },
            false,
        ) => true,
        (
            EdDSA {
                curve: Curve::Ed25519,
                ..
            },
            true,
        )
        | (
            ECDH {
                curve: Curve::Cv25519,
                ..
            },
            false,
        ) => v == 4,
        (Ed25519 { .. }, true) | (X25519 { .. }, false) => v == 6 || existing,
        (MLKEM768_X25519 { .. }, false) => true,
        (MLKEM1024_X448 { .. }, false)
        | (
            MLDSA65_Ed25519 { .. }
            | MLDSA87_Ed448 { .. }
            | SLHDSA128s { .. }
            | SLHDSA128f { .. }
            | SLHDSA256s { .. },
            true,
        ) => v == 6,
        _ => false,
    };
    ensure!(
        ok && matches!(v, 4 | 6) && key.pk_algo().is_supported(),
        "unsupported key algorithm, version or usage"
    );
    Ok(())
}

pub fn describe<R: KeyRole>(key: &Key<PublicParts, R>) -> String {
    match key.mpis() {
        PublicKey::RSA { n, .. } => format!("RSA-{}", n.bits()),
        PublicKey::ECDSA { curve, .. }
        | PublicKey::ECDH { curve, .. }
        | PublicKey::EdDSA { curve, .. } => format!("{:?} {curve:?}", key.pk_algo()),
        _ => format!("{:?}", key.pk_algo()),
    }
}

pub fn policy() -> StandardPolicy<'static> {
    let mut p = StandardPolicy::new();
    p.limit_argon2(Argon2Limit::new(None, 8, 8, 19));
    p
}

pub fn live(cert: &Cert) -> Result<()> {
    let p = policy();
    let vc = cert.with_policy(&p, None)?;
    vc.alive()?;
    if cert.primary_key().key().version() == 6 {
        vc.direct_key_signature()
            .context("v6 primary requires a valid direct key signature")?;
    }
    ensure!(
        matches!(vc.revocation_status(), RevocationStatus::NotAsFarAsWeKnow),
        "primary key revoked or revocation status uncertain"
    );
    check_algorithm(cert.primary_key().key(), Usage::S, true)
}

pub fn public_bytes(cert: &Cert) -> Result<Blob> {
    ensure!(!cert.is_tsk(), "secret key in public certificate");
    Ok(Blob(compat::ordered_public(cert)?))
}

pub fn parse_cert(b: &Blob) -> Result<Cert> {
    let cert = Cert::from_bytes(&b.0)?;
    ensure!(!cert.is_tsk(), "secret key in public certificate");
    compat::no_opaque_secrets(&cert)?;
    Ok(cert)
}

pub fn sub_packet(key: &PublicSub) -> Result<Blob> {
    Ok(Blob(Packet::PublicSubkey(key.clone()).to_vec()?))
}

fn single(blob: &Blob) -> Result<Packet> {
    ensure!(blob.0.len() <= 131072, "packet too large");
    ensure!(
        matches!(blob.0.first(), Some(0xc2 | 0xc5 | 0xc7 | 0xce)),
        "unexpected OpenPGP packet header"
    );
    let pkt = Packet::from_bytes(&blob.0)?;
    ensure!(
        pkt.to_vec()? == blob.0,
        "expected a single canonical packet"
    );
    Ok(pkt)
}

pub fn parse_public(blob: &Blob) -> Result<PublicSub> {
    match single(blob)? {
        Packet::PublicSubkey(key) => Ok(key),
        _ => bail!("only public subkey packets accepted"),
    }
}

pub fn parse_secret(blob: &Blob) -> Result<SecretSub> {
    let Packet::SecretSubkey(key) = single(blob)? else {
        bail!("expected an encrypted secret subkey")
    };
    check_protection(&key)?;
    Ok(key)
}

fn check_protection<R: KeyRole>(key: &Key<SecretParts, R>) -> Result<()> {
    if let SecretKeyMaterial::Encrypted(e) = key.secret() {
        ensure!(
            e.aead_algo() == Some(AEADAlgorithm::OCB)
                && e.algo() == SymmetricAlgorithm::AES256
                && matches!(
                    e.s2k(),
                    S2K::Argon2 {
                        t: 3,
                        p: 1,
                        m: 16,
                        ..
                    }
                ),
            "unsupported private key protection"
        );
        return Ok(());
    }
    bail!("unprotected secret key")
}

pub fn protect<R: KeyRole>(key: Key<SecretParts, R>, pass: &str) -> Result<Key<SecretParts, R>> {
    ensure!(!pass.is_empty(), "empty password");
    protect_with(key, &Password::from(pass))
}

pub(crate) fn protect_with<R: KeyRole>(
    key: Key<SecretParts, R>,
    pass: &Password,
) -> Result<Key<SecretParts, R>> {
    let (pk, s) = key.take_secret();
    let s = s.encrypt_with(
        &pk,
        S2K::argon2(3, 1, 16)?,
        SymmetricAlgorithm::AES256,
        Some(AEADAlgorithm::OCB),
        pass,
    )?;
    Ok(pk.add_secret(s).0)
}

pub fn unlock<R: KeyRole>(key: Key<SecretParts, R>, pass: &str) -> Result<Key<SecretParts, R>> {
    unlock_with(key, &Password::from(pass))
}

pub(crate) fn unlock_with<R: KeyRole>(
    key: Key<SecretParts, R>,
    pass: &Password,
) -> Result<Key<SecretParts, R>> {
    let (pk, s) = key.take_secret();
    let s = s
        .decrypt_with_policy(&pk, pass, &policy())
        .context("private key unlock failed")?;
    Ok(pk.add_secret(s).0)
}

pub fn secret_packet(key: SecretSub, pass: &str) -> Result<Blob> {
    Ok(Blob(Packet::SecretSubkey(protect(key, pass)?).to_vec()?))
}

pub fn import(input: &[u8], pass: &str) -> Result<(Cert, Primary)> {
    let cert = Cert::from_bytes(input)?;
    compat::no_opaque_secrets(&cert)?;
    ensure!(
        !cert.keys().subkeys().any(|k| k.key().has_secret()),
        "remove secret subkeys before primary import"
    );
    live(&cert)?;
    let sk = cert
        .primary_key()
        .key()
        .clone()
        .parts_into_secret()
        .context("missing primary secret")?;
    ensure!(
        matches!(sk.secret(), SecretKeyMaterial::Encrypted(_)),
        "primary must be passphrase protected"
    );
    let public = cert.strip_secret_key_material();
    let clear = unlock(sk, pass)?;
    prove_primary(&public, &clear)?;
    Ok((public, protect(clear, pass)?))
}

pub fn prove_primary(cert: &Cert, sk: &Primary) -> Result<KeyPair> {
    ensure!(
        cert.fingerprint() == sk.fingerprint(),
        "primary fingerprint mismatch"
    );
    let mut pair = sk.clone().into_keypair()?;
    let msg = format!("Arbor primary self-test v1 {}", crate::util::uuid()?);
    let sig = signer(SignatureType::Binary).sign_message(&mut pair, msg.as_bytes())?;
    sig.verify_message(cert.primary_key().key(), msg.as_bytes())?;
    Ok(pair)
}

fn signer(typ: SignatureType) -> SignatureBuilder {
    SignatureBuilder::new(typ).set_hash_algo(HashAlgorithm::SHA512)
}

fn sig_bytes(sig: Signature) -> Result<Blob> {
    Ok(Blob(Packet::Signature(sig).to_vec()?))
}
pub(crate) fn parse_sig(bytes: &Blob) -> Result<Signature> {
    match single(bytes)? {
        Packet::Signature(s) => Ok(s),
        _ => bail!("expected a signature"),
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignProof {
    pub back: Blob,
    pub possession: Blob,
}

pub fn sign_proof(cert: &Cert, key: &SecretSub, request: &[u8]) -> Result<SignProof> {
    let mut pair = key.clone().into_keypair()?;
    let back = signer(SignatureType::PrimaryKeyBinding).sign_primary_key_binding(
        &mut pair,
        cert.primary_key().key(),
        key,
    )?;
    let sig = signer(SignatureType::Binary).sign_message(&mut pair, request)?;
    Ok(SignProof {
        back: sig_bytes(back)?,
        possession: sig_bytes(sig)?,
    })
}

pub fn verify_proof(
    cert: &Cert,
    sub: &PublicSub,
    proof: &SignProof,
    request: &[u8],
) -> Result<Signature> {
    let back = parse_sig(&proof.back)?;
    let sig = parse_sig(&proof.possession)?;
    ensure!(
        back.typ() == SignatureType::PrimaryKeyBinding,
        "invalid reverse signature type"
    );
    for s in [&back, &sig] {
        ensure!(
            s.version() == sub.version() && s.hash_algo() == HashAlgorithm::SHA512,
            "unexpected proof signature parameters"
        );
        ensure!(
            s.issuer_fingerprints().eq([&sub.fingerprint()])
                && s.issuers().all(|i| i == &sub.keyid()),
            "issuer mismatch"
        );
        ensure!(
            s.notation_data()
                .all(|n| n.name() == "salt@notations.sequoia-pgp.org" && n.value().len() == 32)
                && s.notation_data().count() <= 1,
            "unexpected notation"
        );
        let created = s
            .signature_creation_time()
            .context("signature missing timestamp")?;
        ensure!(
            SystemTime::now()
                .duration_since(created)
                .is_ok_and(|dt| dt.as_secs() <= 600),
            "proof timestamp out of range"
        );
        for p in s.hashed_area().iter().chain(s.unhashed_area().iter()) {
            ensure!(
                matches!(
                    p.tag(),
                    SubpacketTag::SignatureCreationTime
                        | SubpacketTag::Issuer
                        | SubpacketTag::IssuerFingerprint
                        | SubpacketTag::NotationData
                ),
                "unexpected proof metadata"
            );
        }
    }
    ensure!(sig.typ() == SignatureType::Binary, "invalid proof type");
    sig.verify_message(sub, request)?;
    back.verify_primary_key_binding(cert.primary_key().key(), sub)?;
    Ok(back)
}

pub fn timestamp(t: SystemTime) -> Result<u64> {
    Ok(t.duration_since(UNIX_EPOCH)?.as_secs())
}
pub fn at(t: u64) -> SystemTime {
    UNIX_EPOCH + Duration::from_secs(t)
}

pub fn bind(
    cert: &Cert,
    primary: &mut dyn pgp::crypto::Signer,
    key: &PublicSub,
    usage: Usage,
    expiry: u64,
    back: Option<Signature>,
) -> Result<Cert> {
    ensure!(!cert.is_tsk(), "expected a public certificate for binding");
    live(cert)?;
    let pk = cert.primary_key().key();
    ensure!(
        pk.version() == key.version() && pk.fingerprint() != key.fingerprint(),
        "invalid subkey version or fingerprint"
    );
    let previous = cert
        .keys()
        .subkeys()
        .find(|k| k.key().fingerprint() == key.fingerprint());
    check_algorithm(key, usage, previous.is_some())?;
    let p = policy();
    let valid = cert.with_policy(&p, None)?;
    if let Some(end) = valid.primary_key().key_expiration_time() {
        ensure!(
            expiry <= timestamp(end)?,
            "requested expiry exceeds primary key validity"
        );
    }
    let created = timestamp(key.creation_time())?;
    let seconds = expiry.checked_sub(created).context("invalid expiry")?;
    ensure!(
        expiry > now() && expiry <= u32::MAX as u64 && created <= now() && seconds > 0,
        "expiry or creation time out of bounds"
    );
    let flags = if let Some(old) = previous {
        let old = old.with_policy(&p, None)?;
        ensure!(
            matches!(old.revocation_status(), RevocationStatus::NotAsFarAsWeKnow),
            "revoked subkey"
        );
        let old_flags = old.key_flags().context("missing key flags")?;
        ensure!(Usage::from_flags(&old_flags)? == usage, "usage change");
        let prev = old
            .binding_signature()
            .signature_creation_time()
            .context("missing signature time")?;
        ensure!(
            timestamp(prev)? < now(),
            "retry after previous binding second"
        );
        old_flags
    } else {
        usage.flags()
    };
    let mut b = signer(SignatureType::SubkeyBinding)
        .set_key_flags(flags)?
        .set_key_validity_period(Duration::from_secs(seconds))?;
    match (usage, back) {
        (Usage::E, None) => (),
        (Usage::S | Usage::A, Some(back)) => {
            back.verify_primary_key_binding(pk, key)?;
            b = b.set_embedded_signature(back)?;
        }
        _ => bail!("invalid reverse signature for usage"),
    }
    let sig = b.sign_subkey_binding(primary, pk, key)?;
    sig.verify_subkey_binding(pk, pk, key)?;
    // A Sequoia PublicParts view can still own secret MPIs. Strip them
    // explicitly even for local callers that bypass packet serialization.
    let bare = key.clone().take_secret().0;
    let c = cert
        .clone()
        .insert_packets([Packet::PublicSubkey(bare), Packet::Signature(sig)])?
        .0;
    verify_binding(&c, &key.fingerprint().to_hex(), usage, Some(expiry))?;
    Ok(c)
}

pub fn verify_binding(cert: &Cert, fpr: &str, usage: Usage, expiry: Option<u64>) -> Result<()> {
    check_binding(cert, fpr, usage, expiry, true)
}

/// GnuPG authentication-only keys may not have a 0x19. Arbor's issuance
/// path still requires it for both signing and authentication.
pub fn verify_existing(cert: &Cert, fpr: &str, usage: Usage) -> Result<()> {
    if find(cert, fpr).is_err() {
        live(cert)?;
        ensure!(usage == Usage::E, "GnuPG hybrid is encryption-only");
        return compat::find(cert, fpr)?.usable();
    }
    check_binding(cert, fpr, usage, None, false)
}

pub fn existing_usage(cert: &Cert, fp: &str) -> Result<Usage> {
    if find(cert, fp).is_err() {
        compat::find(cert, fp)?;
        return Ok(Usage::E);
    }
    let p = policy();
    let k = cert
        .with_policy(&p, None)?
        .keys()
        .subkeys()
        .find(|k| k.key().fingerprint().to_hex() == fp)
        .context("no valid binding")?;
    Usage::from_flags(&k.key_flags().context("missing key flags")?)
}

pub fn test_subkey(cert: &Cert, key: &SecretSub, usage: Usage) -> Result<()> {
    let fp = key.fingerprint().to_hex();
    let public = find(cert, &fp)?;
    ensure!(key.parts_as_public() == &public, "subkey material mismatch");
    check_algorithm(&public, usage, true)?;
    if usage == Usage::E {
        return challenge::test_secret(key);
    }
    let request = crate::util::uuid()?;
    let proof = sign_proof(cert, key, request.as_bytes())?;
    verify_proof(cert, &public, &proof, request.as_bytes())?;
    Ok(())
}

fn check_binding(
    cert: &Cert,
    fpr: &str,
    usage: Usage,
    expiry: Option<u64>,
    issued: bool,
) -> Result<()> {
    live(cert)?;
    let p = policy();
    let k = cert
        .with_policy(&p, None)?
        .keys()
        .subkeys()
        .find(|ka| ka.key().fingerprint().to_hex() == fpr)
        .context("missing valid subkey")?;
    k.alive()?;
    ensure!(
        matches!(k.revocation_status(), RevocationStatus::NotAsFarAsWeKnow),
        "revoked subkey"
    );
    ensure!(
        Usage::from_flags(&k.key_flags().context("no key flags")?)? == usage,
        "unexpected key flags"
    );
    if let Some(exp) = expiry {
        ensure!(k.key_expiration_time() == Some(at(exp)), "wrong expiration");
    }
    let pk = cert.primary_key().key();
    let binding = k.binding_signature();
    binding.verify_subkey_binding(pk, pk, k.key())?;
    if usage == Usage::S
        || (usage == Usage::A && (issued || binding.embedded_signatures().next().is_some()))
    {
        let mut embedded = binding.embedded_signatures();
        let back = embedded.next().context("missing reverse signature")?;
        ensure!(embedded.next().is_none(), "ambiguous reverse signature");
        back.verify_primary_key_binding(pk, k.key())?;
    }
    Ok(())
}

pub fn find(cert: &Cert, fp: &str) -> Result<PublicSub> {
    cert.keys()
        .subkeys()
        .find(|ka| ka.key().fingerprint().to_hex() == fp)
        .map(|ka| ka.key().clone())
        .context("unknown subkey")
}

pub fn revoked(cert: &Cert, fp: &str) -> Result<bool> {
    if find(cert, fp).is_err() {
        return Ok(compat::find(cert, fp)?.revoked);
    }
    let k = cert
        .keys()
        .subkeys()
        .find(|ka| ka.key().fingerprint().to_hex() == fp)
        .context("no such key")?;
    Ok(matches!(
        k.revocation_status(&policy(), None),
        RevocationStatus::Revoked(_)
    ))
}

pub fn revoke(
    cert: &Cert,
    primary: &mut dyn pgp::crypto::Signer,
    fpr: &str,
    reason: ReasonForRevocation,
) -> Result<Cert> {
    let k = find(cert, fpr)?;
    let sig = pgp::cert::SubkeyRevocationBuilder::new()
        .set_reason_for_revocation(reason, b"")?
        .build(primary, cert, &k, HashAlgorithm::SHA512)?;
    let pk = cert.primary_key().key();
    sig.verify_subkey_revocation(pk, pk, &k)?;
    let c = cert.clone().insert_packets(sig)?.0;
    ensure!(revoked(&c, fpr)?, "revocation is not effective");
    Ok(c)
}
