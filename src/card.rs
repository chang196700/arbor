//! Read an existing OpenPGP card's decryption slot. No card administration,
//! key creation, export of secrets, or automatic PIN retries.
use crate::{pgp::PublicSub, util::Blob};
use anyhow::{Result, bail};

#[cfg(not(feature = "pcsc"))]
pub fn answer(_key: &PublicSub, _data: &Blob, _context: &[u8]) -> Result<String> {
    bail!("PC/SC support disabled at build time")
}

#[cfg(not(feature = "pcsc"))]
pub fn read(_fingerprint: &str) -> Result<PublicSub> {
    bail!("PC/SC support disabled at build time")
}

#[cfg(feature = "pcsc")]
pub use pcsc::{answer, read};

#[cfg(feature = "pcsc")]
mod pcsc {
    use super::*;
    use crate::{
        openpgp::{
            crypto::{
                Decryptor, SessionKey, ecdh,
                mpi::{Ciphertext, MPI, PublicKey},
            },
            packet::{
                Key,
                key::{Key4, PublicParts, UnspecifiedRole},
            },
            types::{Curve, HashAlgorithm, PublicKeyAlgorithm, SymmetricAlgorithm},
        },
        pgp::{Usage, challenge, check_algorithm},
        util::fingerprint,
    };
    use anyhow::{Context, ensure};
    use card_backend_pcsc::PcscBackend;
    use openpgp_card::{
        Card,
        ocard::{
            KeyType,
            algorithm::{AlgorithmAttributes, Curve as CardCurve},
            crypto::{Cryptogram, PublicKeyMaterial},
        },
        state::Transaction,
    };
    use std::time::SystemTime;
    use zeroize::Zeroizing;

    fn with_slot<T>(
        wanted: &str,
        run: impl FnOnce(&mut Card<Transaction<'_>>) -> Result<T>,
    ) -> Result<T> {
        let wanted = fingerprint(wanted)?;
        ensure!(wanted.len() == 40, "only v4 E cards are supported");
        for backend in PcscBackend::card_backends(None)?.flatten() {
            let Ok(mut card) = Card::new(backend) else {
                continue;
            };
            let Ok(mut tx) = card.transaction() else {
                continue;
            };
            let Ok(Some(fp)) = tx.fingerprint(KeyType::Decryption) else {
                continue;
            };
            if hex::encode_upper(fp.as_bytes()) == wanted {
                return run(&mut tx);
            }
        }
        bail!("no accessible OpenPGP card with the selected E fingerprint")
    }

    fn material(m: PublicKeyMaterial, created: SystemTime) -> Result<PublicSub> {
        let k = match m {
            PublicKeyMaterial::R(r) => Key4::import_public_rsa(r.v(), r.n(), created)?,
            PublicKeyMaterial::E(ec) => {
                let AlgorithmAttributes::Ecc(attr) = ec.algo() else {
                    bail!("invalid card ECC attributes")
                };
                let p = ec.data();
                match attr.curve() {
                    CardCurve::Curve25519 if p.len() == 32 => {
                        Key4::import_public_cv25519(p, None, None, created)?
                    }
                    CardCurve::NistP256r1 if p.len() == 65 && p[0] == 4 => Key4::new(
                        created,
                        PublicKeyAlgorithm::ECDH,
                        PublicKey::ECDH {
                            curve: Curve::NistP256,
                            q: MPI::new(p),
                            hash: HashAlgorithm::SHA256,
                            sym: SymmetricAlgorithm::AES128,
                        },
                    )?,
                    _ => bail!("unsupported card curve or point format"),
                }
            }
        };
        let key: PublicSub = k.into();
        check_algorithm(&key, Usage::E, true)?;
        Ok(key)
    }

    pub fn read(expected: &str) -> Result<PublicSub> {
        with_slot(expected, |tx| {
            let created = tx
                .key_generation_time(KeyType::Decryption)?
                .context("missing key creation time")?;
            let k = material(
                tx.public_key_material(KeyType::Decryption)?,
                (&created).into(),
            )?;
            ensure!(
                k.fingerprint().to_hex() == fingerprint(expected)?,
                "card parameters differ; supply the exact public subkey packet"
            );
            Ok(k)
        })
    }

    struct Slot<'a> {
        key: &'a PublicSub,
        attempted: bool,
    }
    impl Decryptor for Slot<'_> {
        fn public(&self) -> &Key<PublicParts, UnspecifiedRole> {
            self.key.role_as_unspecified()
        }
        fn decrypt(&mut self, cipher: &Ciphertext, plain_len: Option<usize>) -> Result<SessionKey> {
            ensure!(!self.attempted, "refusing to retry card PIN");
            self.attempted = true;
            let cryptogram = match (cipher, self.key.mpis()) {
                (Ciphertext::RSA { c }, PublicKey::RSA { .. }) => Cryptogram::RSA(c.value()),
                (
                    Ciphertext::ECDH { e, .. },
                    PublicKey::ECDH {
                        curve: Curve::Cv25519,
                        ..
                    },
                ) if e.value().len() == 33 && e.value()[0] == 0x40 => {
                    Cryptogram::ECDH(&e.value()[1..])
                }
                (
                    Ciphertext::ECDH { e, .. },
                    PublicKey::ECDH {
                        curve: Curve::NistP256,
                        ..
                    },
                ) if e.value().len() == 65 && e.value()[0] == 4 => Cryptogram::ECDH(e.value()),
                _ => bail!("unsupported card operation"),
            };
            let fp = self.key.fingerprint().to_hex();
            with_slot(&fp, |tx| {
                if tx.feature_pinpad_verify() {
                    tx.verify_user_pinpad(&|| eprintln!("Use the reader's PIN pad"))?;
                } else {
                    let pin = rpassword::prompt_password(format!("OpenPGP card {fp} user PIN: "))?;
                    ensure!(!pin.is_empty(), "empty card PIN");
                    tx.verify_user_pin(pin.into())?;
                }
                let output = Zeroizing::new(tx.card().decipher(cryptogram)?);
                if matches!(cipher, Ciphertext::RSA { .. }) {
                    return Ok(SessionKey::from(output.as_slice()));
                }
                let shared = match (self.key.mpis(), output.len()) {
                    (
                        PublicKey::ECDH {
                            curve: Curve::NistP256,
                            ..
                        },
                        65,
                    ) if output[0] == 4 => &output[1..33],
                    (_, 32) => &output[..],
                    _ => bail!("invalid ECDH card response"),
                };
                ensure!(shared.iter().any(|b| *b != 0), "invalid ECDH result");
                ecdh::decrypt_unwrap(self.public(), &shared.into(), cipher, plain_len)
            })
        }
    }

    pub fn answer(key: &PublicSub, data: &Blob, context: &[u8]) -> Result<String> {
        ensure!(key.version() == 4, "only v4 cards supported");
        check_algorithm(key, Usage::E, true)?;
        challenge::answer_with(
            key,
            &mut Slot {
                key,
                attempted: false,
            },
            data,
            context,
        )
    }
}
