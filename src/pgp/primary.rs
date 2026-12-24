//! A first import carries a public certificate and one protected key packet.
//! The signer can check possession without learning the unlock passphrase.
use super::*;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PrimaryUpload {
    pub packet: Blob,
    pub proof: Blob,
}

fn message(service: &str, public: &Blob, packet: &Blob) -> Vec<u8> {
    let mut out = b"Arbor protected primary import v1\0".to_vec();
    for field in [service.as_bytes(), &public.0, &packet.0] {
        out.extend_from_slice(&(field.len() as u64).to_be_bytes());
        out.extend_from_slice(field);
    }
    out
}

fn read_packet(packet: &Blob, cert: &Cert) -> Result<Primary> {
    let Packet::SecretKey(key) = single(packet)? else {
        bail!("expected exactly one protected primary packet");
    };
    check_protection(&key)?;
    ensure!(
        key.parts_as_public() == cert.primary_key().key(),
        "protected primary does not match the certificate"
    );
    Ok(key)
}

impl PrimaryUpload {
    /// Sign using the key read back from the exact bytes that will be sent.
    pub fn new(service: &str, public: &Blob, key: Primary, signer_pass: &Password) -> Result<Self> {
        let cert = parse_cert(public)?;
        live(&cert)?;
        check_protection(&key)?;
        let packet = Blob(Packet::SecretKey(key).to_vec()?);
        let mut pair = unlock_with(read_packet(&packet, &cert)?, signer_pass)?.into_keypair()?;
        let input = message(service, public, &packet);
        let sig = signer(SignatureType::Binary).sign_message(&mut pair, &input)?;
        drop(pair);
        sig.verify_message(cert.primary_key().key(), &input)?;
        Ok(Self {
            packet,
            proof: sig_bytes(sig)?,
        })
    }

    /// The authenticated administrator supplies the ciphertext. The proof
    /// binds it to this signer and certificate. Actual decryption at the
    /// signer happens only on an explicit or configured automatic unlock.
    pub(crate) fn verify(self, service: &str, public: &Blob, cert: &Cert) -> Result<Primary> {
        live(cert)?;
        let key = read_packet(&self.packet, cert)?;
        let sig = parse_sig(&self.proof)?;
        let pk = cert.primary_key().key();
        ensure!(
            sig.typ() == SignatureType::Binary
                && sig.version() == pk.version()
                && sig.hash_algo() == HashAlgorithm::SHA512
                && sig.issuer_fingerprints().eq([&pk.fingerprint()])
                && sig.issuers().all(|id| id == &pk.keyid()),
            "invalid primary import proof"
        );
        sig.verify_message(pk, message(service, public, &self.packet))?;
        Ok(key)
    }
}
