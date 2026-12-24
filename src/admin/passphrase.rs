//! Short-lived, client-only credentials for one import. Never serializable.
use crate::{openpgp::crypto, util::password};
use anyhow::{Result, ensure};
use openssl::{hash::MessageDigest, memcmp, pkey::PKey, rand::rand_bytes, sign::Signer};
use std::path::Path;
use zeroize::Zeroizing;

type Tag = Zeroizing<[u8; 32]>;

/// Only the signer credential crosses a trust boundary at manual unlock.
/// Retain just its per-import comparison tag. Both local roles may share
/// a passphrase, so we never compare them with each other.
pub(super) struct ImportChecks {
    key: crypto::Password,
    signer: Option<Tag>,
}

// Sequoia keeps the per-import comparison key and wrapping credentials
// encrypted in memory between cryptographic operations.
impl ImportChecks {
    pub fn new() -> Result<Self> {
        let mut key = Tag::default();
        rand_bytes(&mut *key)?;
        Ok(Self {
            key: crypto::Password::from(&key[..]),
            signer: None,
        })
    }

    fn tag(&self, value: &str) -> Result<Tag> {
        let key = self.key.map(|bytes| PKey::hmac(bytes))?;
        let mut mac = Signer::new(MessageDigest::sha256(), &key)?;
        mac.update(value.as_bytes())?;
        let mut tag = Tag::default();
        ensure!(mac.sign(&mut *tag)? == tag.len(), "invalid comparison tag");
        Ok(tag)
    }

    fn wrapping(
        &self,
        file: Option<&Path>,
        prompt: &str,
        repeat: &str,
    ) -> Result<(crypto::Password, Tag)> {
        let (wrapped, tag) = {
            let value = password(file, prompt)?;
            (crypto::Password::from(value.as_str()), self.tag(&value)?)
        };
        // The first plaintext has already been wiped before the repeat prompt.
        if file.is_none() {
            let confirmation = self.tag(&password(None, repeat)?)?;
            ensure!(memcmp::eq(&*tag, &*confirmation), "passphrases differ");
        }
        Ok((wrapped, tag))
    }

    pub fn signer(&mut self, file: Option<&Path>) -> Result<crypto::Password> {
        let (wrapped, tag) = self.wrapping(
            file,
            "New Arbor signer passphrase (for later unlock): ",
            "Repeat Arbor signer passphrase: ",
        )?;
        self.signer = Some(tag);
        Ok(wrapped)
    }

    pub fn escrow(&self, file: Option<&Path>) -> Result<crypto::Password> {
        let (wrapped, tag) = self.wrapping(
            file,
            "New escrow passphrase (local only): ",
            "Repeat escrow passphrase: ",
        )?;
        if let Some(signer) = &self.signer {
            ensure!(
                !memcmp::eq(&**signer, &*tag),
                "choose an escrow passphrase different from the Arbor signer passphrase"
            );
        }
        Ok(wrapped)
    }

    /// Each key gets a fresh read. No cache of the previous plaintext or
    /// primary unlock credential is carried forward for subsequent subkeys.
    pub fn source(&self, file: Option<&Path>, sub: Option<&str>) -> Result<crypto::Password> {
        let prompt = match sub {
            Some(fp) => format!("Source passphrase for {fp} (local only): "),
            None => "Original OpenPGP primary passphrase (local only): ".to_owned(),
        };
        let value = password(file, &prompt)?;
        if let Some(signer) = &self.signer {
            let tag = self.tag(&value)?;
            ensure!(
                !memcmp::eq(&**signer, &*tag),
                "choose a new Arbor signer passphrase different from the original OpenPGP passphrase"
            );
        }
        Ok(crypto::Password::from(value.as_str()))
    }
}
