//! RFC 9180 Auth mode. Only a paired client and the signer see the command
//! or result. TLS remains mandatory. Separate direction labels, a pinned
//! service and enrollment, and the request nonce scope each response.
use crate::{authority::Admin, util::*};
use anyhow::{Context, Result, ensure};
use hpke::{
    Deserializable, Kem as KemTrait, OpModeR, OpModeS, Serializable, aead::ChaCha20Poly1305,
    kdf::HkdfSha256, kem::X25519HkdfSha256 as Kem,
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::Value;
use std::path::Path;
use zeroize::Zeroizing;

type Secret = <Kem as KemTrait>::PrivateKey;
type Public = <Kem as KemTrait>::PublicKey;
type Enc = <Kem as KemTrait>::EncappedKey;

#[derive(Serialize, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
pub struct Ticket {
    pub service: String,
    pub id: String,
    pub server_key: String,
    pub public_key: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Envelope {
    pub id: String,
    enc: Blob,
    body: Blob,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub nonce: String,
    pub time: u64,
    pub command: Admin,
}
pub type Reply = Result<Value, String>;

pub struct Identity(Secret);

fn public(s: &str) -> Result<Public> {
    ensure!(
        crate::protocol::valid_id(s) && s == s.to_ascii_lowercase(),
        "invalid administrator public key"
    );
    Ok(Public::from_bytes(&hex::decode(s)?)?)
}

impl Identity {
    pub fn create(path: &Path) -> Result<Self> {
        let (secret, _) = Kem::gen_keypair();
        let bytes = Zeroizing::new(hex::encode(secret.to_bytes()));
        write_new(path, bytes.as_bytes())?;
        Ok(Self(secret))
    }
    pub fn load(path: &Path) -> Result<Self> {
        let text = secret_file(path)?;
        let bytes = Zeroizing::new(
            hex::decode(text.as_bytes()).context("invalid administrator credential")?,
        );
        Ok(Self(Secret::from_bytes(&bytes)?))
    }
    pub fn public(&self) -> String {
        hex::encode(Kem::sk_to_pk(&self.0).to_bytes())
    }

    fn seal<T: Serialize>(
        &self,
        peer: &str,
        context: &[u8],
        id: &str,
        object: &T,
        aad: &[u8],
    ) -> Result<Envelope> {
        let data = Zeroizing::new(serde_json::to_vec(object)?);
        let mode = OpModeS::Auth((self.0.clone(), Kem::sk_to_pk(&self.0)));
        let (enc, body) = hpke::single_shot_seal::<ChaCha20Poly1305, HkdfSha256, Kem>(
            &mode,
            &public(peer)?,
            context,
            &data,
            aad,
        )?;
        Ok(Envelope {
            id: id.into(),
            enc: Blob(enc.to_bytes().to_vec()),
            body: Blob(body),
        })
    }

    fn open<T: DeserializeOwned>(
        &self,
        peer: &str,
        context: &[u8],
        envelope: &Envelope,
        aad: &[u8],
    ) -> Result<T> {
        let mode = OpModeR::Auth(public(peer)?);
        let plain = Zeroizing::new(hpke::single_shot_open::<ChaCha20Poly1305, HkdfSha256, Kem>(
            &mode,
            &self.0,
            &Enc::from_bytes(&envelope.enc.0)?,
            context,
            &envelope.body.0,
            aad,
        )?);
        Ok(serde_json::from_slice(&plain)?)
    }

    pub fn request(&self, ticket: &Ticket, request: &Request) -> Result<Envelope> {
        ensure!(
            self.public() == ticket.public_key,
            "credential does not match this pairing"
        );
        self.seal(
            &ticket.server_key,
            &ticket.context("request")?,
            &ticket.id,
            request,
            b"",
        )
    }
    pub fn read_request(&self, ticket: &Ticket, envelope: &Envelope) -> Result<Request> {
        ensure!(envelope.id == ticket.id, "wrong administrator");
        self.open(
            &ticket.public_key,
            &ticket.context("request")?,
            envelope,
            b"",
        )
    }
    pub fn respond(&self, ticket: &Ticket, nonce: &str, reply: &Reply) -> Result<Envelope> {
        self.seal(
            &ticket.public_key,
            &ticket.context("response")?,
            &ticket.id,
            reply,
            nonce.as_bytes(),
        )
    }
    pub fn read_response(
        &self,
        ticket: &Ticket,
        nonce: &str,
        envelope: &Envelope,
    ) -> Result<Value> {
        ensure!(envelope.id == ticket.id, "wrong administrator");
        let reply: Reply = self.open(
            &ticket.server_key,
            &ticket.context("response")?,
            envelope,
            nonce.as_bytes(),
        )?;
        reply.map_err(anyhow::Error::msg)
    }
}

impl Ticket {
    fn context(&self, direction: &str) -> Result<Vec<u8>> {
        ensure!(
            crate::protocol::valid_id(&self.id) && crate::protocol::valid_id(&self.service),
            "invalid pairing"
        );
        Ok(format!("Arbor/v1/admin/{direction}/{}/{}", self.service, self.id).into_bytes())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::authority::Authority;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn admin_request_and_response_are_scoped_authenticated_and_single_use() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let p = dir.path();
        let server = Authority::open(&p.join("server"))?;
        let client = Identity::create(&p.join("client.key"))?;
        let other = Identity::create(&p.join("other.key"))?;
        let ticket: Ticket = serde_json::from_value(server.admin(Admin::Authorize {
            name: "primary".into(),
            public_key: client.public(),
        })?)?;
        let mut request = Request {
            nonce: uuid()?,
            time: now(),
            command: Admin::Info,
        };
        let mut tampered = client.request(&ticket, &request)?;
        tampered.body.0[0] ^= 1;
        assert!(server.remote_admin(tampered).is_err());
        let fake = Ticket {
            public_key: other.public(),
            ..ticket.clone()
        };
        assert!(
            server
                .remote_admin(other.request(&fake, &request)?)
                .is_err()
        );
        let wrong = Ticket {
            service: uuid()?,
            ..ticket.clone()
        };
        assert!(
            server
                .remote_admin(client.request(&wrong, &request)?)
                .is_err()
        );
        let reply = server.remote_admin(client.request(&ticket, &request)?)?;
        assert!(client.read_response(&ticket, &uuid()?, &reply).is_err());
        assert_eq!(
            client.read_response(&ticket, &request.nonce, &reply)?["service"],
            server.service()
        );
        assert!(
            server
                .remote_admin(client.request(&ticket, &request)?)
                .is_err()
        );
        request.nonce = uuid()?;
        request.time = now() - 1000;
        assert!(
            server
                .remote_admin(client.request(&ticket, &request)?)
                .is_err()
        );
        request.time = now();
        request.command = Admin::Authorize {
            name: "no".into(),
            public_key: other.public(),
        };
        let denied = server.remote_admin(client.request(&ticket, &request)?)?;
        assert!(
            client
                .read_response(&ticket, &request.nonce, &denied)
                .is_err()
        );
        let secret = "not-in-wire-body";
        let command = Admin::Unlock {
            root: "A".repeat(40),
            pass: secret.to_owned().into(),
            seconds: 60,
        };
        let outstanding = client.request(
            &ticket,
            &Request {
                command,
                time: now(),
                nonce: uuid()?,
            },
        )?;
        let wire = serde_json::to_string(&outstanding)?;
        assert!(!wire.contains(secret) && !wire.contains("unlock"));
        server.admin(Admin::Deauthorize { id: ticket.id })?;
        assert!(server.remote_admin(outstanding).is_err());
        std::fs::set_permissions(p.join("client.key"), std::fs::Permissions::from_mode(0o644))?;
        assert!(Identity::load(&p.join("client.key")).is_err());
        Ok(())
    }
}
