//! Local device state. No function in this module uploads an unprotected key.
use crate::{
    openpgp::{
        Cert, Packet, packet::key::SecretKeyMaterial, parse::Parse, serialize::SerializeInto,
    },
    pgp::{self, Algorithm, PublicSub, SecretSub, Usage, challenge},
    protocol::*,
    util::*,
};
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use std::{
    fs,
    path::{Path, PathBuf},
};

mod renewal;
pub mod sync;
pub use renewal::Renewals;

pub trait Remote {
    fn send(&self, request: Envelope) -> Result<Reply>;
}

impl Remote for &crate::authority::Authority {
    fn send(&self, request: Envelope) -> Result<Reply> {
        self.handle(request)
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    pub primary: String,
    pub service: String,
    pub endpoint: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connect_ip: Option<std::net::IpAddr>,
    pub ca_file: Option<PathBuf>,
    pub gpg_home: Option<PathBuf>,
    pub sq_home: Option<PathBuf>,
}

impl Profile {
    fn validate(&self) -> Result<()> {
        ensure!(
            valid_id(&self.service) && fingerprint(&self.primary)? == self.primary,
            "invalid service or primary fingerprint"
        );
        for p in [&self.gpg_home, &self.sq_home, &self.ca_file]
            .into_iter()
            .flatten()
        {
            ensure!(p.is_absolute(), "profile paths must be absolute");
        }
        Ok(())
    }
    pub fn load(dir: &Path) -> Result<Self> {
        let p: Self = serde_json::from_slice(
            &fs::read(dir.join("profile.json")).context("initialize the device first")?,
        )?;
        p.validate()?;
        Ok(p)
    }
    pub fn save(&self, dir: &Path) -> Result<()> {
        self.validate()?;
        write_atomic(
            &dir.join("profile.json"),
            &serde_json::to_vec_pretty(self)?,
            false,
        )
    }
}

pub fn initialize(dir: &Path, profile: &Profile, pass: &str) -> Result<String> {
    profile.validate()?;
    private_dir(dir)?;
    let path = dir.join("identity.pgp");
    ensure!(
        !path.exists() && !dir.join("profile.json").exists(),
        "device already initialized"
    );
    private_dir(&dir.join("keys"))?;
    private_dir(&dir.join("pending"))?;
    let key = pgp::generate(6, Usage::S, Algorithm::Curve25519)?;
    let device = key.fingerprint().to_hex();
    let encoded = pgp::secret_packet(key, pass)?;
    write_atomic(&path, &encoded.0, false)?;
    if let Err(e) = profile.save(dir) {
        let _ = fs::remove_file(path);
        return Err(e);
    }
    Ok(device)
}

/// Run on the original host, not on the remote signer. Never copy secret
/// subkeys to the primary import package, even if some are protected by a PIN.
pub fn primary_bundle(input: &[u8], expected: &str) -> Result<Vec<u8>> {
    let cert = Cert::from_bytes(input)?;
    ensure!(
        cert.fingerprint().to_hex() == fingerprint(expected)?,
        "unexpected primary"
    );
    let fp = cert.fingerprint();
    let sk = cert.primary_key().key().clone().parts_into_secret()?;
    ensure!(
        matches!(sk.secret(), SecretKeyMaterial::Encrypted(_)),
        "protect the primary before export"
    );
    let public = pgp::compat::public(&cert)?;
    let cert = public.insert_packets(Packet::SecretKey(sk))?.0;
    let serialized = cert
        .as_tsk()
        .set_filter(|k| k.fingerprint() == fp)
        .to_vec()?;
    let parsed = Cert::from_bytes(&serialized)?;
    ensure!(
        parsed.keys().secret().count() == 1 && parsed.primary_key().key().has_secret(),
        "invalid primary bundle"
    );
    Ok(serialized)
}

/// Select one protected software subkey for local migration. Other keys
/// (including the primary) are public in the resulting transferable key.
pub fn subkey_bundle(input: &[u8], expected: &str, sub: &str) -> Result<Vec<u8>> {
    let cert = Cert::from_bytes(input)?;
    ensure!(
        cert.fingerprint().to_hex() == fingerprint(expected)?,
        "unexpected primary"
    );
    let sub = fingerprint(sub)?;
    let k = cert
        .keys()
        .subkeys()
        .secret()
        .find(|k| k.key().fingerprint().to_hex() == sub)
        .context("no such secret subkey")?;
    ensure!(
        matches!(k.key().secret(), SecretKeyMaterial::Encrypted(_)),
        "protect the selected subkey first"
    );
    let public = pgp::compat::public(&cert)?;
    let cert = public
        .insert_packets(Packet::SecretSubkey(k.key().clone()))?
        .0;
    let serialized = cert
        .as_tsk()
        .set_filter(|k| k.fingerprint().to_hex() == sub)
        .to_vec()?;
    let parsed = Cert::from_bytes(&serialized)?;
    ensure!(
        parsed.keys().secret().count() == 1
            && !parsed.primary_key().key().has_secret()
            && parsed
                .keys()
                .subkeys()
                .secret()
                .any(|k| k.key().fingerprint().to_hex() == sub),
        "invalid subkey bundle"
    );
    Ok(serialized)
}

pub struct Client<T> {
    pub dir: PathBuf,
    pub profile: Profile,
    identity: SecretSub,
    password: Password,
    remote: T,
}

#[derive(Serialize)]
pub struct Outcome {
    pub id: String,
    pub sub: String,
    pub status: &'static str,
    pub revision: Option<u64>,
    pub expires: Option<u64>,
}

impl<T: Remote> Client<T> {
    pub fn open(dir: &Path, password: Password, remote: T) -> Result<Self> {
        private_dir(dir)?;
        let profile = Profile::load(dir)?;
        let identity = pgp::unlock(
            pgp::parse_secret(&Blob(fs::read(dir.join("identity.pgp"))?))?,
            &password,
        )?;
        Ok(Self {
            dir: dir.to_owned(),
            profile,
            password,
            identity,
            remote,
        })
    }

    pub fn device(&self) -> String {
        self.identity.fingerprint().to_hex()
    }

    pub fn call(&self, auth: u64, action: Action) -> Result<Reply> {
        let req = Envelope::new(
            &self.identity,
            &self.profile.service,
            &self.profile.primary,
            auth,
            action,
        )?;
        match self.remote.send(req)? {
            Reply::Failure { error } => bail!("{error}"),
            reply => Ok(reply),
        }
    }

    pub fn load(&self) -> Result<Snapshot> {
        Ok(serde_json::from_slice(
            &fs::read(self.dir.join("state.json"))
                .context("no local certificate; enroll or refresh first")?,
        )?)
    }

    fn cache(&self, state: &Snapshot) -> Result<Cert> {
        let c = pgp::parse_cert(&state.certificate)?;
        ensure!(
            c.fingerprint().to_hex() == self.profile.primary,
            "wrong certificate"
        );
        c.with_policy(&pgp::policy(), None)?;
        if self.dir.join("state.json").exists() {
            let prev = self.load()?;
            ensure!(
                state.revision >= prev.revision && state.authorization >= prev.authorization,
                "server rollback detected"
            );
            if prev.revision == state.revision {
                ensure!(
                    prev.certificate == state.certificate,
                    "conflicting certificate revision"
                );
            }
            sync::verify_merged(&pgp::parse_cert(&prev.certificate)?, &c, false)?;
        }
        for k in &state.keys {
            if pgp::find(&c, &k.sub).is_err() {
                pgp::compat::find(&c, &k.sub)?;
                ensure!(
                    k.usage == Usage::E && k.custody == Custody::Managed && !k.owner,
                    "unexpected GnuPG key assignment"
                );
            }
            if k.revoked {
                ensure!(pgp::revoked(&c, &k.sub)?, "missing revocation");
            }
        }
        write_atomic(
            &self.dir.join("state.json"),
            &serde_json::to_vec(state)?,
            false,
        )?;
        write_atomic(
            &self.dir.join("certificate.pgp"),
            &state.certificate.0,
            false,
        )?;
        Ok(c)
    }

    pub fn enroll(&self, invitation: Option<String>) -> Result<bool> {
        match self.call(0, Action::Enroll { invitation })? {
            Reply::Active { state } => {
                self.cache(&state)?;
                Ok(true)
            }
            Reply::Pending { id } if id == self.device() => Ok(false),
            _ => bail!("unexpected enrollment response"),
        }
    }

    pub fn refresh(&self) -> Result<Snapshot> {
        match self.call(0, Action::Status)? {
            Reply::Active { state } => {
                self.cache(&state)?;
                Ok(state)
            }
            Reply::Pending { .. } => bail!("awaiting administrator approval"),
            _ => bail!("unexpected status response"),
        }
    }

    fn local_path(&self, sub: &str) -> Result<PathBuf> {
        Ok(self.dir.join("keys").join(fingerprint(sub)?))
    }

    pub fn local_key(&self, sub: &str) -> Result<SecretSub> {
        let blob = Blob(fs::read(self.local_path(sub)?).context("missing local private key")?);
        let secret = pgp::unlock(pgp::parse_secret(&blob)?, &self.password)?;
        ensure!(
            secret.fingerprint().to_hex() == sub,
            "local subkey mismatch"
        );
        Ok(secret)
    }

    fn save_key(&self, key: SecretSub) -> Result<()> {
        let path = self.local_path(&key.fingerprint().to_hex())?;
        write_atomic(&path, &pgp::secret_packet(key, &self.password)?.0, false)
    }

    pub fn import_existing(&self, sub: &str, input: &[u8], pass: &str) -> Result<()> {
        let s = self.refresh()?;
        let info = s
            .keys
            .iter()
            .find(|k| k.sub == sub && k.owner && !k.frozen && k.custody != Custody::Card)
            .context("not an assigned software key")?;
        let cert = pgp::parse_cert(&s.certificate)?;
        pgp::verify_existing(&cert, sub, info.usage)?;
        let bundle = Cert::from_bytes(input)?;
        ensure!(
            !bundle.primary_key().key().has_secret() && bundle.fingerprint() == cert.fingerprint(),
            "expected a matching public primary without its secret"
        );
        let k = bundle
            .keys()
            .subkeys()
            .secret()
            .find(|k| k.key().fingerprint().to_hex() == sub)
            .context("subkey absent from bundle")?
            .key()
            .clone();
        let k = if matches!(k.secret(), SecretKeyMaterial::Encrypted(_)) {
            pgp::unlock(k, pass)?
        } else {
            k
        };
        pgp::test_subkey(&cert, &k, info.usage)?;
        self.save_key(k)
    }

    pub fn start(
        &self,
        usage: Usage,
        algo: Algorithm,
        custody: Custody,
        change: Change,
        card: Option<PublicSub>,
    ) -> Result<Intent> {
        let s = self.refresh()?;
        let cert = pgp::parse_cert(&s.certificate)?;
        pgp::live(&cert)?;
        ensure!(
            change != Change::Renew && (usage == Usage::E || custody == Custody::Local),
            "invalid purpose"
        );
        let key = if custody == Custody::Card {
            let k = card.context("provide a public key for the card")?;
            ensure!(
                k.version() == 4 && cert.primary_key().key().version() == 4,
                "card requires v4"
            );
            pgp::check_algorithm(&k, usage, false)?;
            k
        } else {
            let secret = pgp::generate(cert.primary_key().key().version(), usage, algo)?;
            let key = secret.parts_as_public().clone();
            self.save_key(secret)?;
            key
        };
        let intent = Intent {
            id: uuid()?,
            public: pgp::sub_packet(&key)?,
            usage,
            custody,
            change,
        };
        self.persist(&intent)?;
        Ok(intent)
    }

    pub fn begin_renewal(&self, sub: &str) -> Result<Intent> {
        let s = self.refresh()?;
        let info = s
            .keys
            .iter()
            .find(|k| k.sub == sub && k.owner && !k.frozen && !k.revoked && !k.replacing)
            .context("no renewable subkey")?;
        let end = info.expires.context("key does not expire")?;
        let cert = pgp::parse_cert(&s.certificate)?;
        // A short-lived primary may already cap a brand-new binding. No
        // renewal can extend it, so do not leave an unfulfillable intent.
        if let Some(expiry) = cert
            .with_policy(&pgp::policy(), None)?
            .primary_key()
            .key_expiration_time()
        {
            ensure!(end < pgp::timestamp(expiry)?, PRIMARY_EXPIRY_LIMIT);
        }
        let key = pgp::find(&cert, sub)?;
        let intent = Intent {
            id: uuid()?,
            public: pgp::sub_packet(&key)?,
            usage: info.usage,
            custody: info.custody,
            change: Change::Renew,
        };
        self.persist(&intent)?;
        Ok(intent)
    }

    fn persist(&self, intent: &Intent) -> Result<()> {
        write_atomic(
            &self.dir.join("pending").join(&intent.id),
            &serde_json::to_vec(intent)?,
            false,
        )
    }

    pub fn pending(&self, id: &str) -> Result<Intent> {
        ensure!(valid_id(id), "invalid operation id");
        let op: Intent = serde_json::from_slice(&fs::read(self.dir.join("pending").join(id))?)?;
        ensure!(op.id == id, "local request id mismatch");
        Ok(op)
    }

    fn proof(&self, c: &Challenges, cert: &Cert, old: bool) -> Result<Proof> {
        let t = &c.ticket;
        let sub = if old {
            let Change::Rotate { old } = &t.intent.change else {
                bail!("unexpected old key request")
            };
            pgp::find(cert, old)?
        } else {
            pgp::parse_public(&t.intent.public)?
        };
        let context = t.proof_bytes(old)?;
        if t.intent.usage == Usage::E {
            let data = if old { &c.previous } else { &c.encrypted }
                .as_ref()
                .context("missing challenge")?;
            let response = if t.intent.custody == Custody::Card {
                ensure!(sub.version() == 4, "card protocol requires v4");
                crate::card::answer(&sub, data, &context)?
            } else {
                challenge::answer(
                    &self.local_key(&sub.fingerprint().to_hex())?,
                    data,
                    &context,
                )?
            };
            Ok(Proof::Decrypted(response))
        } else {
            let key = self.local_key(&sub.fingerprint().to_hex())?;
            Ok(Proof::Signed(pgp::sign_proof(cert, &key, &context)?))
        }
    }

    pub fn submit(&self, id: &str) -> Result<Outcome> {
        let intent = self.pending(id)?;
        let current = self.refresh()?;
        let auth = current.authorization;
        let cert = pgp::parse_cert(&current.certificate)?;
        let pubkey = pgp::parse_public(&intent.public)?;
        let fp = pubkey.fingerprint().to_hex();
        let mut reply = self.call(
            auth,
            Action::Prepare {
                intent: intent.clone(),
            },
        )?;
        let mut requested_expiry = None;
        if let Reply::Challenge { data } = &reply {
            let t = &data.ticket;
            ensure!(
                t.service == self.profile.service
                    && t.device == self.device()
                    && t.primary == self.profile.primary
                    && t.intent == intent
                    && t.authorization == auth
                    && t.sub == fp
                    && t.deadline >= now()
                    && t.deadline <= now() + PROOF_TTL + 30
                    && t.expires > now()
                    && t.expires <= now() + 315360030
                    && valid_id(&t.nonce),
                "server changed request scope"
            );
            requested_expiry = Some(t.expires);
            let proof = self.proof(data, &cert, false)?;
            let old = if t.require_old {
                Some(self.proof(data, &cert, true)?)
            } else {
                None
            };
            reply = self.call(
                auth,
                Action::Complete {
                    id: id.to_owned(),
                    nonce: t.nonce.clone(),
                    proof,
                    old,
                },
            )?;
        }
        if let Reply::Pending { id: returned } = &reply {
            ensure!(returned == id, "wrong operation");
            return Ok(Outcome {
                id: id.to_owned(),
                sub: fp,
                status: "pending-approval",
                revision: None,
                expires: None,
            });
        }
        let Reply::Completed {
            id: returned,
            sub,
            expires,
            revision,
            needs_confirmation,
            state,
        } = reply
        else {
            bail!("unexpected issuance response")
        };
        ensure!(
            id == returned
                && sub == fp
                && revision <= state.revision
                && requested_expiry.is_none_or(|requested| requested == expires)
                && state.keys.iter().any(|k| k.sub == fp
                    && k.owner
                    && k.usage == intent.usage
                    && k.custody == intent.custody
                    && !k.frozen
                    && !k.revoked
                    && k.expires == Some(expires)),
            "unexpected issuance result"
        );
        let new_cert = pgp::parse_cert(&state.certificate)?;
        ensure!(pgp::find(&new_cert, &sub)? == pubkey, "key changed");
        pgp::verify_binding(&new_cert, &fp, intent.usage, Some(expires))?;
        self.cache(&state)?;
        let mut final_rev = revision;
        if needs_confirmation {
            let Change::Rotate { old } = &intent.change else {
                bail!("unsolicited key replacement")
            };
            ensure!(
                state
                    .keys
                    .iter()
                    .any(|k| k.sub == sub && k.owner && !k.frozen),
                "new key unavailable"
            );
            if intent.custody != Custody::Card {
                let installed = self.local_key(&sub)?;
                if intent.usage == Usage::E {
                    challenge::test_secret(&installed)?;
                } else {
                    pgp::verify_proof(
                        &new_cert,
                        &pubkey,
                        &pgp::sign_proof(&new_cert, &installed, b"Arbor/v1/installed")?,
                        b"Arbor/v1/installed",
                    )?;
                }
            }
            let Reply::Completed {
                state,
                needs_confirmation: false,
                ..
            } = self.call(
                state.authorization,
                Action::ConfirmRotation {
                    id: id.to_owned(),
                    sub: sub.clone(),
                },
            )?
            else {
                bail!("rotation unconfirmed")
            };
            let rotated = pgp::parse_cert(&state.certificate)?;
            ensure!(pgp::revoked(&rotated, old)?, "old key not revoked");
            pgp::verify_binding(&rotated, &sub, intent.usage, Some(expires))?;
            self.cache(&state)?;
            final_rev = state.revision;
        }
        fs::remove_file(self.dir.join("pending").join(id))?;
        Ok(Outcome {
            id: id.to_owned(),
            sub,
            status: "verified",
            revision: Some(final_rev),
            expires: Some(expires),
        })
    }

    pub fn upload(&self, sub: &str, pass: &str) -> Result<u64> {
        let state = self.refresh()?;
        let k = state
            .keys
            .iter()
            .find(|k| k.sub == sub && k.custody == Custody::Managed && k.owner && !k.frozen)
            .context("not an owned managed key")?;
        self.check_version(sub, k.version)?;
        let key = self.local_key(sub)?;
        let cert = pgp::parse_cert(&state.certificate)?;
        pgp::verify_existing(&cert, sub, k.usage)?;
        ensure!(
            &pgp::find(&cert, sub)? == key.parts_as_public(),
            "key mismatch"
        );
        let packet = pgp::secret_packet(key, pass)?;
        let checksum = digest(&packet.0);
        let Reply::Cipher {
            sub: received,
            ciphertext,
            version,
        } = self.call(
            state.authorization,
            Action::Stage {
                sub: sub.to_owned(),
                base: k.version,
                ciphertext: packet,
            },
        )?
        else {
            bail!("missing upload read-back")
        };
        ensure!(
            version == k.version + 1 && received == sub && digest(&ciphertext.0) == checksum,
            "upload mismatch"
        );
        pgp::test_subkey(
            &cert,
            &pgp::unlock(pgp::parse_secret(&ciphertext)?, pass)?,
            k.usage,
        )?;
        let Reply::Stored { sub: s, version: v } = self.call(
            state.authorization,
            Action::ConfirmUpload {
                sub: sub.to_owned(),
                checksum,
                version,
            },
        )?
        else {
            bail!("upload unconfirmed")
        };
        ensure!(s == sub && v == version, "confirmation mismatch");
        self.record_version(sub, v)?;
        Ok(v)
    }

    fn check_version(&self, sub: &str, version: u64) -> Result<()> {
        let path = self.local_path(sub)?.with_extension("version");
        if path.exists() {
            ensure!(
                version >= fs::read_to_string(&path)?.parse()?,
                "escrow version rollback"
            );
        }
        Ok(())
    }

    fn record_version(&self, sub: &str, version: u64) -> Result<()> {
        self.check_version(sub, version)?;
        let path = self.local_path(sub)?.with_extension("version");
        write_atomic(&path, version.to_string().as_bytes(), false)
    }

    pub fn download(&self, sub: &str, pass: &str) -> Result<u64> {
        let s = self.refresh()?;
        let k = s
            .keys
            .iter()
            .find(|k| k.sub == sub && k.custody == Custody::Managed && k.downloadable && !k.frozen)
            .context("no download grant")?;
        self.check_version(sub, k.version)?;
        let cert = pgp::parse_cert(&s.certificate)?;
        pgp::verify_existing(&cert, sub, k.usage)?;
        let Reply::Cipher {
            sub: returned,
            ciphertext,
            version,
        } = self.call(
            s.authorization,
            Action::Download {
                sub: sub.to_owned(),
            },
        )?
        else {
            bail!("no encrypted key")
        };
        ensure!(
            returned == sub && version == k.version && version > 0,
            "unexpected escrow version; refresh"
        );
        if pgp::find(&cert, sub).is_ok() {
            let packet = pgp::parse_secret(&ciphertext)?;
            ensure!(
                &pgp::find(&cert, sub)? == packet.parts_as_public(),
                "unexpected escrow key"
            );
            let clear = pgp::unlock(packet, pass)?;
            pgp::test_subkey(&cert, &clear, k.usage)?;
            self.save_key(clear)?;
        } else {
            let key = pgp::compat::find(&cert, sub)?;
            let body = pgp::compat::open(&self.profile.primary, &key, &ciphertext, pass)?;
            let local = pgp::compat::seal(&self.profile.primary, &key, &body, &self.password)?;
            write_atomic(&self.local_path(sub)?, &local.0, false)?;
        }
        self.record_version(sub, version)?;
        Ok(version)
    }
}
