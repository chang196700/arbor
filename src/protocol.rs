//! Arbor v1. Every envelope signs the exact bytes received. No HTTP header or
//! assertion provided by the gateway is part of an authorization decision.
use crate::{
    openpgp::{
        Packet,
        crypto::KeyPair,
        packet::signature::SignatureBuilder,
        serialize::SerializeInto,
        types::{HashAlgorithm, SignatureType},
    },
    pgp::{self, SignProof, Usage},
    util::*,
};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};

pub const DOMAIN: &[u8] = b"Arbor/v1/device-request\0";
pub const PROOF_TTL: u64 = 300;
pub const REQUEST_SKEW: u64 = 90;
pub(crate) const PRIMARY_EXPIRY_LIMIT: &str =
    "primary key expiration prevents renewal; administrator review required";
pub(crate) const LIFETIME_LIMIT: &str = "current lifetime policy cannot extend this subkey";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum Custody {
    Local,
    Card,
    Managed,
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Change {
    Issue,
    Renew,
    Rotate { old: String },
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Intent {
    pub id: String,
    pub usage: Usage,
    pub custody: Custody,
    pub change: Change,
    pub public: Blob,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ticket {
    pub service: String,
    pub primary: String,
    pub device: String,
    pub intent: Intent,
    pub sub: String,
    pub expires: u64,
    pub authorization: u64,
    pub policy: u64,
    pub nonce: String,
    pub deadline: u64,
    pub require_old: bool,
}

impl Ticket {
    pub fn proof_bytes(&self, old: bool) -> Result<Vec<u8>> {
        let mut bytes = b"Arbor/v1/subkey-possession\0".to_vec();
        bytes.push(u8::from(old));
        bytes.extend(serde_json::to_vec(self)?);
        Ok(bytes)
    }
}

#[derive(Serialize, Deserialize)]
pub struct Challenges {
    pub ticket: Ticket,
    pub encrypted: Option<Blob>,
    pub previous: Option<Blob>,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Proof {
    Signed(SignProof),
    Decrypted(String),
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub enum Action {
    Enroll {
        invitation: Option<String>,
    },
    Status,
    Prepare {
        intent: Intent,
    },
    Complete {
        id: String,
        nonce: String,
        proof: Proof,
        old: Option<Proof>,
    },
    Result {
        id: String,
    },
    ConfirmRotation {
        id: String,
        sub: String,
    },
    Stage {
        sub: String,
        ciphertext: Blob,
        base: u64,
    },
    ConfirmUpload {
        sub: String,
        checksum: String,
        version: u64,
    },
    Download {
        sub: String,
    },
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub service: String,
    pub primary: String,
    pub device: String,
    pub nonce: String,
    pub time: u64,
    pub authorization: u64,
    pub action: Action,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Envelope {
    pub identity: Blob,
    pub body: Blob,
    pub signature: Blob,
}

impl Envelope {
    pub fn new(
        key: &pgp::SecretSub,
        service: &str,
        primary: &str,
        authorization: u64,
        action: Action,
    ) -> Result<Self> {
        let body = Blob(serde_json::to_vec(&Request {
            service: service.to_owned(),
            primary: fingerprint(primary)?,
            device: key.fingerprint().to_hex(),
            nonce: uuid()?,
            time: now(),
            authorization,
            action,
        })?);
        let mut signer: KeyPair = key.clone().into_keypair()?;
        let sig = SignatureBuilder::new(SignatureType::Binary)
            .set_hash_algo(HashAlgorithm::SHA512)
            .sign_message(&mut signer, [DOMAIN, body.0.as_slice()].concat())?;
        Ok(Self {
            identity: pgp::sub_packet(key.parts_as_public())?,
            body,
            signature: Blob(Packet::Signature(sig).to_vec()?),
        })
    }

    pub fn verify(&self, service: &str) -> Result<Request> {
        ensure!(
            self.identity.0.len() <= 128
                && self.signature.0.len() <= 512
                && self.body.0.len() <= 1024 * 1024,
            "envelope size"
        );
        let key = pgp::parse_public(&self.identity)?;
        ensure!(
            key.version() == 6
                && key.pk_algo() == crate::openpgp::types::PublicKeyAlgorithm::Ed25519,
            "not an Arbor identity key"
        );
        let signature = pgp::parse_sig(&self.signature)?;
        ensure!(
            signature.typ() == SignatureType::Binary
                && signature.version() == 6
                && signature.hash_algo() == HashAlgorithm::SHA512,
            "unexpected signature type"
        );
        signature.verify_message(&key, [DOMAIN, self.body.0.as_slice()].concat())?;
        let r: Request = serde_json::from_slice(&self.body.0)?;
        ensure!(
            r.device == key.fingerprint().to_hex()
                && r.service == service
                && fingerprint(&r.primary)? == r.primary,
            "request scope mismatch"
        );
        ensure!(
            now().abs_diff(r.time) <= REQUEST_SKEW && valid_id(&r.nonce),
            "invalid or stale device request"
        );
        Ok(r)
    }
}

pub fn valid_id(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Subject {
    pub sub: String,
    pub algorithm: String,
    pub algorithm_id: u8,
    pub usage: Usage,
    pub custody: Custody,
    pub frozen: bool,
    pub revoked: bool,
    pub expires: Option<u64>,
    pub owner: bool,
    pub downloadable: bool,
    pub version: u64,
    pub replacing: bool,
}

#[derive(Serialize, Deserialize)]
pub struct Snapshot {
    pub authorization: u64,
    pub certificate: Blob,
    pub revision: u64,
    pub keys: Vec<Subject>,
    pub window: u64,
    pub pending_publications: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum Reply {
    Pending {
        id: String,
    },
    Active {
        state: Snapshot,
    },
    Challenge {
        data: Box<Challenges>,
    },
    Completed {
        id: String,
        sub: String,
        expires: u64,
        revision: u64,
        needs_confirmation: bool,
        state: Snapshot,
    },
    Cipher {
        sub: String,
        ciphertext: Blob,
        version: u64,
    },
    Stored {
        sub: String,
        version: u64,
    },
    Failure {
        error: String,
    },
}
