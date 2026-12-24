//! GnuPG's v5 Kyber hybrids (algorithm 8) are not RFC 9980 ML-KEM.
//! Sequoia treats their tag 7 and tag 14 packets as Unknown. Never pass
//! Unknown(SecretSubkey) through a TSK filter, public export or database.
//! Only GnuPG consumes these keys. Arbor verifies the v4 primary's signatures
//! and archives one original GnuPG subkey under the local escrow passphrase.
use super::*;
use openssl::symm::{Cipher, decrypt_aead, encrypt_aead};
use pgp::{
    crypto::hash::Hash,
    packet::{Tag, Unknown},
    policy::S2KContext,
};
use zeroize::Zeroizing;

#[derive(Clone)]
pub struct Kyber {
    pub fp: String,
    pub algorithm: &'static str,
    pub expires: Option<u64>,
    pub revoked: bool,
    pub binding: Signature,
    pub packet: Unknown,
    pub signatures: Vec<Signature>,
}

impl Kyber {
    pub fn usable(&self) -> Result<()> {
        ensure!(!self.revoked, "revoked GnuPG subkey");
        self.binding.signature_alive(None, None)?;
        ensure!(
            self.expires.is_none_or(|t| t > now()),
            "expired GnuPG subkey"
        );
        ensure!(
            u32::from_be_bytes(self.packet.body()[1..5].try_into()?) as u64 <= now() + 300,
            "future GnuPG subkey"
        );
        Ok(())
    }
}

fn parts(data: &[u8]) -> Result<(&[u8], &'static str)> {
    ensure!(
        data.len() >= 10 && data[0] == 5 && data[5] == 8,
        "unsupported opaque OpenPGP subkey"
    );
    let (size, algo, prefix) = match u32::from_be_bytes(data[6..10].try_into()?) {
        1227 => (1237, "ky768_cv25519", &b"\x03\x2b\x65\x6e"[..]),
        1634 => (1644, "ky1024_cv448", &b"\x03\x2b\x65\x6f"[..]),
        _ => bail!("unsupported GnuPG Kyber key length"),
    };
    ensure!(
        data.len() >= size && data[10..].starts_with(prefix),
        "invalid GnuPG Kyber public key"
    );
    Ok((&data[..size], algo))
}

fn material(body: &[u8]) -> Vec<u8> {
    let mut buf = vec![0x9a];
    buf.extend_from_slice(&(body.len() as u32).to_be_bytes());
    buf.extend_from_slice(body);
    buf
}

pub fn no_opaque_secrets(cert: &Cert) -> Result<()> {
    ensure!(
        !cert
            .unknowns()
            .any(|u| matches!(u.unknown().tag(), Tag::SecretKey | Tag::SecretSubkey)),
        "opaque private packet in certificate"
    );
    Ok(())
}

/// Build from public packets, reconstructing only the public prefix of
/// recognized v5 secret packets. This also handles GnuPG primary stubs.
pub fn public(cert: &Cert) -> Result<Cert> {
    if no_opaque_secrets(cert).is_ok() {
        return Ok(cert.clone().strip_secret_key_material());
    }
    let packets = cert
        .clone()
        .into_packets()
        .map(|packet| {
            if let Packet::Unknown(u) = &packet {
                ensure!(u.tag() != Tag::SecretKey, "unsupported secret primary key");
                if u.tag() == Tag::SecretSubkey {
                    let mut pk =
                        Unknown::new(Tag::PublicSubkey, anyhow::anyhow!("GnuPG v5 public subkey"));
                    pk.set_body(parts(u.body())?.0.to_vec());
                    return Ok(Packet::Unknown(pk));
                }
            }
            Ok(packet)
        })
        .collect::<Result<Vec<_>>>()?;
    let out = Cert::from_packets(packets.into_iter())?;
    no_opaque_secrets(&out)?;
    Ok(out)
}

pub fn keys(cert: &Cert) -> Result<Vec<Kyber>> {
    no_opaque_secrets(cert)?;
    let pk = cert.primary_key().key();
    let mut result = vec![];
    for u in cert
        .unknowns()
        .filter(|u| u.unknown().tag() == Tag::PublicSubkey)
    {
        let data = u.unknown().body();
        if data.first() != Some(&5) || data.get(5) != Some(&8) {
            continue;
        }
        let (body, algorithm) = parts(data)?;
        ensure!(
            pk.version() == 4 && body == data,
            "invalid v5 subkey in public certificate"
        );
        ensure!(result.len() < 32, "too many GnuPG hybrid keys");
        let bytes = material(data);
        let fp = hex::encode_upper(openssl::sha::sha256(&bytes));
        let mut signatures = Vec::new();
        // A parser without native v5 support may move all of these signatures
        // to the certificate's unassigned list. Never associate by position.
        for (n, sig) in cert
            .bad_signatures()
            .chain(cert.unknowns().flat_map(|item| item.signatures()))
            .enumerate()
        {
            ensure!(n < 512, "too many unassigned signatures");
            if !matches!(
                sig.typ(),
                SignatureType::SubkeyBinding | SignatureType::SubkeyRevocation
            ) || sig.version() != 4
                || !matches!(
                    sig.hash_algo(),
                    HashAlgorithm::SHA256 | HashAlgorithm::SHA384 | HashAlgorithm::SHA512
                )
            {
                continue;
            }
            let mut h = sig.hash_algo().context()?.for_signature(sig.version());
            pk.hash(&mut h)?;
            h.update(&bytes);
            if sig.verify_hash(pk, h).is_ok() {
                signatures.push(sig.clone());
            }
        }
        // Identical signatures can occur in multiple unknown-component
        // bundles immediately after a merge, before the next parse.
        signatures.sort_by(Signature::normalized_cmp);
        signatures.dedup_by(|a, b| a.normalized_eq(b));
        let revoked = signatures
            .iter()
            .any(|s| s.typ() == SignatureType::SubkeyRevocation);
        let binding = signatures
            .iter()
            .filter(|s| s.typ() == SignatureType::SubkeyBinding)
            .max_by_key(|s| s.signature_creation_time())
            .with_context(|| format!("missing verified GnuPG binding for {fp}"))?
            .clone();
        ensure!(
            Usage::from_flags(&binding.key_flags().context("missing GnuPG key flags")?)?
                == Usage::E,
            "invalid GnuPG key flags"
        );
        let created = u32::from_be_bytes(body[1..5].try_into()?) as u64;
        let expires = binding.key_validity_period().map(|d| created + d.as_secs());
        result.push(Kyber {
            fp,
            algorithm,
            expires,
            revoked,
            binding,
            signatures,
            packet: u.unknown().clone(),
        });
    }
    Ok(result)
}

pub fn find(cert: &Cert, fp: &str) -> Result<Kyber> {
    keys(cert)?
        .into_iter()
        .find(|k| k.fp == fp)
        .context("unknown GnuPG subkey")
}

pub fn append(bytes: &mut Vec<u8>, key: &Kyber, secret: Option<&Unknown>) -> Result<()> {
    bytes.extend(Packet::Unknown(secret.unwrap_or(&key.packet).clone()).to_vec()?);
    for sig in &key.signatures {
        bytes.extend(Packet::Signature(sig.clone()).to_vec()?);
    }
    Ok(())
}

/// Cert::merge_public in Sequoia 2.6 appends known subkeys and loose
/// signatures, but not the other certificate's unknown component bundles.
/// Reattach each such public component with its associated signatures, then
/// let Sequoia deduplicate and validate the resulting certificate again.
pub fn merge_public(current: &Cert, incoming: &Cert) -> Result<Cert> {
    no_opaque_secrets(current)?;
    no_opaque_secrets(incoming)?;
    ensure!(
        !current.is_tsk() && !incoming.is_tsk(),
        "expected public certificates"
    );
    let hybrids = keys(incoming)?;
    let merged = current.clone().merge_public(incoming.clone())?;
    if incoming.unknowns().next().is_none() {
        return Ok(merged);
    }
    let mut all = merged.into_packets().collect::<Vec<_>>();
    for component in incoming.unknowns() {
        all.push(Packet::Unknown(component.unknown().clone()));
        all.extend(component.signatures().cloned().map(Packet::Signature));
    }
    // Canonicalization can discard an unassigned signature when the previous
    // certificate had no unknown components. Carry verified bindings along.
    for key in hybrids {
        all.extend(key.signatures.into_iter().map(Packet::Signature));
    }
    let result = Cert::from_packets(all.into_iter())?;
    no_opaque_secrets(&result)?;
    Ok(result)
}

/// Retain the native Sequoia components and their related signatures.
pub fn native(cert: &Cert) -> Result<Cert> {
    let keys = keys(cert)?;
    if keys.is_empty() {
        return Ok(cert.clone());
    }
    Cert::from_packets(cert.clone().into_packets().filter(|p| {
        match p {
            Packet::Unknown(u) => !keys.iter().any(|k| k.packet.body() == u.body()),
            Packet::Signature(s) => !keys
                .iter()
                .any(|k| k.signatures.iter().any(|v| v.normalized_eq(s))),
            _ => true,
        }
    }))
}

/// Keep each binding next to its public key for GnuPG, even after merging.
pub fn ordered_public(cert: &Cert) -> Result<Vec<u8>> {
    let keys = keys(cert)?;
    if keys.is_empty() {
        return cert.to_vec();
    }
    let mut out = native(cert)?.to_vec()?;
    for key in &keys {
        append(&mut out, key, None)?;
    }
    Ok(out)
}

pub fn append_exports(out: &mut Vec<u8>, cert: &Cert) -> Result<()> {
    for key in keys(cert)? {
        ensure!(
            key.signatures.iter().all(|s| s.exportable().is_ok()),
            "nonexportable GnuPG binding"
        );
        append(out, &key, None)?;
    }
    Ok(())
}

pub fn secret(cert: &Cert, key: &Kyber) -> Result<Zeroizing<Vec<u8>>> {
    let u = cert
        .unknowns()
        .map(|u| u.unknown())
        .find(|u| u.tag() == Tag::SecretSubkey && u.body().starts_with(key.packet.body()))
        .context("no selected GnuPG secret subkey")?;
    validate_secret(u.body(), key)?;
    Ok(Zeroizing::new(u.body().to_vec()))
}

fn validate_secret(data: &[u8], key: &Kyber) -> Result<()> {
    let rest = data
        .strip_prefix(key.packet.body())
        .context("wrong GnuPG subkey")?;
    // GNU S2K mode 1003. Never accept a card reference or a dummy packet.
    ensure!(
        rest.len() >= 13
            && rest.len() <= 32768
            && rest.starts_with(b"\xff\x07\x00\x65\x00GNU\x03")
            && u32::from_be_bytes(rest[9..13].try_into()?) as usize == rest.len() - 13
            && rest[13..].starts_with(b"(13:composite-key(21:protected-private-key")
            && !rest.windows(20).any(|s| s == b"shadowed-private-key"),
        "expected a protected GnuPG software hybrid subkey"
    );
    Ok(())
}

// GnuPG extensions can include private MPIs outside the protected component.
// Always seal the complete body locally, including on the device's disk.
// ARBGPG01 | 16-byte salt | 12-byte nonce | 16-byte tag | ciphertext.
const MAGIC: &[u8] = b"ARBGPG01";

fn derive(salt: &[u8], pass: &Password) -> Result<pgp::crypto::SessionKey> {
    S2K::Argon2 {
        salt: salt.try_into()?,
        t: 3,
        p: 1,
        m: 16,
    }
    .derive_key_with_policy(pass, 32, &policy(), S2KContext::SKESK)
}
fn aad(root: &str, key: &Kyber) -> Vec<u8> {
    format!("Arbor GnuPG archive v1 {root} {} e", key.fp).into_bytes()
}
pub fn seal(root: &str, key: &Kyber, data: &[u8], pass: &str) -> Result<Blob> {
    ensure!(!pass.is_empty(), "empty wrapping passphrase");
    seal_with(root, key, data, &Password::from(pass))
}
pub(crate) fn seal_with(root: &str, key: &Kyber, data: &[u8], pass: &Password) -> Result<Blob> {
    validate_secret(data, key)?;
    let mut out = vec![0; 52];
    out[..8].copy_from_slice(MAGIC);
    openssl::rand::rand_bytes(&mut out[8..36])?;
    let secret = derive(&out[8..24], pass)?;
    let (prefix, tag) = out.split_at_mut(36);
    let ciphertext = encrypt_aead(
        Cipher::aes_256_gcm(),
        &secret,
        Some(&prefix[24..]),
        &aad(root, key),
        data,
        tag,
    )?;
    out.extend(ciphertext);
    Ok(Blob(out))
}
pub fn check_archive(key: &Kyber, blob: &Blob) -> Result<()> {
    ensure!(
        blob.0.starts_with(MAGIC)
            && (key.packet.body().len() + 65..=key.packet.body().len() + 32820)
                .contains(&blob.0.len()),
        "invalid GnuPG archive"
    );
    Ok(())
}
pub fn open(root: &str, key: &Kyber, blob: &Blob, pass: &str) -> Result<Zeroizing<Vec<u8>>> {
    ensure!(!pass.is_empty(), "empty wrapping passphrase");
    open_with(root, key, blob, &Password::from(pass))
}
pub(crate) fn open_with(
    root: &str,
    key: &Kyber,
    blob: &Blob,
    pass: &Password,
) -> Result<Zeroizing<Vec<u8>>> {
    check_archive(key, blob)?;
    let data = &blob.0;
    let secret = derive(&data[8..24], pass)?;
    let clear = Zeroizing::new(
        decrypt_aead(
            Cipher::aes_256_gcm(),
            &secret,
            Some(&data[24..36]),
            &aad(root, key),
            &data[52..],
            &data[36..52],
        )
        .context("GnuPG archive authentication failed")?,
    );
    validate_secret(&clear, key)?;
    Ok(clear)
}

pub fn gpg_bundle(cert: &Cert, key: &Kyber, data: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    validate_secret(data, key)?;
    let cert = Cert::from_packets(cert.clone().into_packets().filter(|p| match p {
        Packet::Unknown(_) | Packet::PublicSubkey(_) => false,
        Packet::Signature(s) => !matches!(
            s.typ(),
            SignatureType::SubkeyBinding
                | SignatureType::SubkeyRevocation
                | SignatureType::PrimaryKeyBinding
        ),
        _ => true,
    }))?;
    let mut out = Zeroizing::new(
        cert.as_tsk()
            .set_filter(|_| false)
            .emit_secret_key_stubs(true)
            .to_vec()?,
    );
    let mut packet = Unknown::new(Tag::SecretSubkey, anyhow::anyhow!("GnuPG v5 secret subkey"));
    packet.set_body(data.to_vec());
    append(&mut out, key, Some(&packet))?;
    Ok(out)
}
