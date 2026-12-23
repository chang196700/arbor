//! Single-recipient proof of possession for encryption subkeys. The device never
//! exports arbitrary decrypted material. Only an Arbor challenge for a local
//! pending operation can yield a response.
use super::*;
use crate::util::{digest, uuid};
use pgp::{
    KeyHandle,
    crypto::{Decryptor, SessionKey},
    packet::{PKESK, SKESK},
    parse::stream::*,
    serialize::stream::{Encryptor, LiteralWriter, Message, Recipient},
};
use std::io::{Read, Write};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Challenge {
    context: String,
    recipient: String,
    token: String,
}

pub fn seal(sub: &PublicSub, operation: &[u8]) -> Result<(Blob, String)> {
    let token = uuid()?;
    let data = Challenge {
        context: digest(operation),
        recipient: sub.fingerprint().to_hex(),
        token: token.clone(),
    };
    let mut out = Vec::new();
    let r = Recipient::new(None, sub.key_handle(), sub);
    let enc = Encryptor::for_recipients(Message::new(&mut out), [r])
        .symmetric_algo(SymmetricAlgorithm::AES256)
        .aead_algo(AEADAlgorithm::OCB)
        .build()?;
    let mut w = LiteralWriter::new(enc).build()?;
    w.write_all(&serde_json::to_vec(&data)?)?;
    w.finalize()?;
    Ok((Blob(out), digest(token)))
}

struct Helper<'a> {
    decryptor: &'a mut dyn Decryptor,
    sub: &'a PublicSub,
}

impl VerificationHelper for Helper<'_> {
    fn get_certs(&mut self, _: &[KeyHandle]) -> pgp::Result<Vec<Cert>> {
        Ok(vec![])
    }
    fn check(&mut self, m: MessageStructure<'_>) -> pgp::Result<()> {
        let mut layers = m.into_iter();
        ensure!(
            matches!(
                layers.next(),
                Some(MessageLayer::Encryption {
                    sym_algo: SymmetricAlgorithm::AES256,
                    aead_algo: Some(AEADAlgorithm::OCB)
                })
            ) && layers.next().is_none(),
            "unexpected encryption format"
        );
        Ok(())
    }
}

impl DecryptionHelper for Helper<'_> {
    fn decrypt(
        &mut self,
        pkesks: &[PKESK],
        skesks: &[SKESK],
        sym: Option<SymmetricAlgorithm>,
        decrypt: &mut dyn FnMut(Option<SymmetricAlgorithm>, &SessionKey) -> bool,
    ) -> pgp::Result<Option<Cert>> {
        ensure!(
            pkesks.len() == 1 && skesks.is_empty(),
            "invalid challenge recipients"
        );
        let pkesk = &pkesks[0];
        ensure!(
            pkesk.recipient().as_ref() == Some(&self.sub.key_handle()),
            "wrong challenge recipient"
        );
        let (algo, session) = pkesk
            .decrypt(self.decryptor, sym)
            .context("invalid challenge")?;
        ensure!(decrypt(algo, &session), "invalid challenge");
        Ok(None)
    }
}

pub fn answer_with(
    key: &PublicSub,
    pair: &mut dyn Decryptor,
    encrypted: &Blob,
    operation: &[u8],
) -> Result<String> {
    ensure!(encrypted.0.len() <= 16384, "challenge too large");
    let helper = Helper {
        decryptor: pair,
        sub: key,
    };
    let p = policy();
    let mut reader = DecryptorBuilder::from_bytes(&encrypted.0)?.with_policy(&p, None, helper)?;
    let mut clear = zeroize::Zeroizing::new(Vec::new());
    (&mut reader).take(1025).read_to_end(&mut clear)?;
    ensure!(
        clear.len() <= 1024 && reader.message_processed(),
        "invalid challenge"
    );
    let ch: Challenge = serde_json::from_slice(&clear)?;
    ensure!(
        ch.context == digest(operation)
            && ch.recipient == key.fingerprint().to_hex()
            && ch.token.len() == 64
            && ch.token.bytes().all(|b| b.is_ascii_hexdigit()),
        "challenge context mismatch"
    );
    Ok(ch.token)
}

pub fn answer(sub: &SecretSub, encrypted: &Blob, operation: &[u8]) -> Result<String> {
    let mut pair = sub.clone().into_keypair()?;
    answer_with(sub.parts_as_public(), &mut pair, encrypted, operation)
}

pub fn test_secret(sub: &SecretSub) -> Result<()> {
    let context = uuid()?;
    let (ch, expected) = seal(sub.parts_as_public(), context.as_bytes())?;
    ensure!(
        digest(answer(sub, &ch, context.as_bytes())?) == expected,
        "keypair mismatch"
    );
    Ok(())
}
