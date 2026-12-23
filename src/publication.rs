//! Only approved, public projections cross the publisher boundary.
use crate::{
    openpgp::{Cert, Packet, parse::Parse, serialize::SerializeInto},
    pgp,
    util::*,
};
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

mod worker;
pub use worker::{Delivery, Publisher};

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Destination {
    Hkps(String),
    Wkd,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    pub destination: Destination,
    /// Exact UTF-8 user ID packets, not substrings, regexes, or addresses.
    pub uids: Vec<String>,
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct JobId {
    pub root: String,
    pub name: String,
    pub revision: u64,
    pub config: u64,
}

#[derive(Serialize, Deserialize)]
pub struct Job {
    pub id: JobId,
    pub destination: Destination,
    pub copies: Vec<Copy>,
    pub remove: Vec<String>,
    pub readback_only: bool,
}

#[derive(Serialize, Deserialize)]
pub struct Copy {
    pub certificate: Blob,
    pub address: Option<String>,
}

pub fn https_origin(s: &str) -> Result<reqwest::Url> {
    let u = reqwest::Url::parse(s)?;
    ensure!(
        u.scheme() == "https"
            && u.host().is_some()
            && u.username().is_empty()
            && u.password().is_none()
            && u.query().is_none()
            && u.fragment().is_none()
            && u.path() == "/",
        "expected an HTTPS origin with no credentials or path"
    );
    Ok(u)
}

pub fn domain(name: &str) -> Result<&str> {
    ensure!(
        name.len() <= 240
            && name.contains('.')
            && name.split('.').all(|p| !p.is_empty()
                && p.len() <= 63
                && !p.starts_with('-')
                && !p.ends_with('-')
                && p.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')),
        "invalid WKD domain (use lowercase ASCII or punycode)"
    );
    Ok(name)
}

/// Advanced WKD uses SHA-1 and z-base-32 as the directory addressing scheme.
pub fn wkd_path(address: &str) -> Result<String> {
    let (local, host) = address.rsplit_once('@').context("invalid WKD address")?;
    domain(host)?;
    ensure!(
        !local.is_empty()
            && local.len() <= 64
            && !local.contains('@')
            && !local.chars().any(char::is_control),
        "invalid WKD local part"
    );
    let hash = zbase32::encode(openssl::sha::sha1(local.to_ascii_lowercase().as_bytes()));
    Ok(format!(".well-known/openpgpkey/{host}/hu/{hash}"))
}

pub fn user_ids(c: &Cert) -> Result<BTreeSet<String>> {
    c.userids()
        .map(|u| Ok(std::str::from_utf8(u.userid().value())?.to_owned()))
        .collect()
}

fn filtered(cert: &Cert, allowed: &BTreeSet<String>) -> Result<Blob> {
    ensure!(
        !cert.is_tsk() && !allowed.is_empty(),
        "refusing unsafe publication"
    );
    // Construct from the public key packets and *verified self* signatures.
    // Drop user attributes, other certifications, unknown packets, and
    // non-exportable material. Keep the complete revocation history.
    let pk = cert.primary_key();
    let mut packets = vec![Packet::PublicKey(pk.key().clone())];
    packets.extend(
        pk.self_signatures()
            .chain(pk.self_revocations())
            .cloned()
            .map(Packet::Signature),
    );
    for uid in cert.userids() {
        let Ok(name) = std::str::from_utf8(uid.userid().value()) else {
            continue;
        };
        if allowed.contains(name) {
            ensure!(
                uid.self_signatures().next().is_some(),
                "UID has no verifiable self-certification"
            );
            packets.push(Packet::UserID(uid.userid().clone()));
            packets.extend(
                uid.self_signatures()
                    .chain(uid.self_revocations())
                    .cloned()
                    .map(Packet::Signature),
            );
        }
    }
    for k in cert.keys().subkeys() {
        packets.push(Packet::PublicSubkey(k.key().clone()));
        packets.extend(
            k.self_signatures()
                .chain(k.self_revocations())
                .cloned()
                .map(Packet::Signature),
        );
    }
    let projected = Cert::from_packets(packets.into_iter())?;
    let mut bytes = projected.export_to_vec()?;
    pgp::compat::append_exports(&mut bytes, cert)?;
    let reloaded = Cert::from_bytes(&bytes)?;
    let policy = pgp::policy();
    ensure!(
        cert.with_policy(&policy, None)?
            .primary_key()
            .key_expiration_time()
            == reloaded
                .with_policy(&policy, None)?
                .primary_key()
                .key_expiration_time(),
        "selected UIDs would alter primary key expiration"
    );
    ensure!(
        user_ids(&reloaded)? == *allowed,
        "UID selection is absent, ambiguous, or not exportable"
    );
    ensure!(
        reloaded.user_attributes().next().is_none(),
        "attribute leak"
    );
    crate::client::sync::verify_merged(cert, &reloaded, true)?;
    Ok(Blob(bytes))
}

impl Settings {
    pub fn project(&self, cert: &Cert) -> Result<Vec<Copy>> {
        let ids: BTreeSet<_> = self.uids.iter().cloned().collect();
        ensure!(
            ids.len() == self.uids.len() && ids.len() <= 64,
            "duplicate or excessive UID list"
        );
        match &self.destination {
            Destination::Hkps(origin) => {
                https_origin(origin)?;
                if ids.is_empty() {
                    return Ok(vec![]);
                }
                Ok(vec![Copy {
                    certificate: filtered(cert, &ids)?,
                    address: None,
                }])
            }
            Destination::Wkd => {
                let mut groups: BTreeMap<String, (String, BTreeSet<String>)> = BTreeMap::new();
                for value in ids {
                    let uid = cert
                        .userids()
                        .find(|u| u.userid().value() == value.as_bytes())
                        .context("unknown WKD UID")?;
                    let email = uid.userid().email()?.context("WKD UID needs a mailbox")?;
                    let (local, host) = email.rsplit_once('@').context("invalid mailbox")?;
                    let address = format!("{local}@{}", host.to_ascii_lowercase());
                    let path = wkd_path(&address)?;
                    groups
                        .entry(path)
                        .or_insert_with(|| (address, BTreeSet::new()))
                        .1
                        .insert(value);
                }
                let mut copies = Vec::new();
                let mut total = 0;
                for (address, allowed) in groups.into_values() {
                    let certificate = filtered(cert, &allowed)?;
                    total += certificate.0.len();
                    ensure!(
                        total <= MAX_BODY / 2,
                        "split the WKD target into smaller UID lists"
                    );
                    copies.push(Copy {
                        address: Some(address),
                        certificate,
                    });
                }
                Ok(copies)
            }
        }
    }
}

impl Job {
    pub fn active_paths(&self) -> Result<BTreeSet<String>> {
        self.copies
            .iter()
            .filter_map(|c| c.address.as_ref())
            .map(|s| wkd_path(s))
            .collect()
    }
    pub fn check(&self) -> Result<()> {
        for c in &self.copies {
            let cert = pgp::parse_cert(&c.certificate)?;
            ensure!(
                cert.fingerprint().to_hex() == self.id.root,
                "wrong publication fingerprint"
            );
            match (&self.destination, &c.address) {
                (Destination::Hkps(origin), None) => {
                    https_origin(origin)?;
                }
                (Destination::Wkd, Some(address)) => {
                    wkd_path(address)?;
                    ensure!(cert.userids().next().is_some(), "missing WKD UID");
                    for uid in cert.userids() {
                        ensure!(
                            uid.userid()
                                .email()?
                                .is_some_and(|e| e.eq_ignore_ascii_case(address)),
                            "mismatched WKD mailbox"
                        );
                    }
                }
                _ => bail!("invalid publication job"),
            }
        }
        Ok(())
    }
}
