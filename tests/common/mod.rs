#![allow(dead_code)]
pub mod tls;
use anyhow::Result;
use arbor::{
    authority::{Admin, Authority, Permissions},
    client::{self, Client, Profile},
    openpgp::{Profile as Version, cert::CertBuilder, serialize::SerializeInto},
    pgp::Usage,
    util::*,
};
use std::path::Path;

pub fn primary(v: u8) -> Result<(String, Vec<u8>)> {
    let (cert, _) = CertBuilder::new()
        .set_profile(if v == 4 {
            Version::RFC4880
        } else {
            Version::RFC9580
        })?
        .add_userid("Test <arbor@example.org>")
        .add_userid("Private <private@example.org>")
        .set_password(Some("primary".into()))
        .generate()?;
    Ok((cert.fingerprint().to_hex(), cert.as_tsk().to_vec()?))
}

// Normalize isolated test fixtures to the protected packet used on the wire.
// The actual import CLI additionally changes the source passphrase.
pub fn prepared_import(
    auth: &Authority,
    expected: &str,
    bytes: &[u8],
    pass: &str,
    auto: bool,
    managed: Vec<arbor::authority::ManagedImport>,
) -> Result<Admin> {
    let (cert, key) = arbor::pgp::import(bytes, pass)?;
    let bundle = arbor::pgp::public_bytes(&cert)?;
    let primary = arbor::pgp::PrimaryUpload::new(auth.service(), &bundle, key, &pass.into())?;
    Ok(Admin::Merge {
        expected: expected.into(),
        bundle,
        primary: Some(primary),
        auto,
        managed,
    })
}

pub fn root(auth: &Authority, v: u8, auto: bool) -> Result<String> {
    let (fp, key) = primary(v)?;
    auth.admin(prepared_import(auth, &fp, &key, "primary", auto, vec![])?)?;
    Ok(fp)
}
pub fn unlock(auth: &Authority, fp: &str) -> Result<()> {
    auth.admin(Admin::Unlock {
        root: fp.into(),
        pass: "primary".to_owned().into(),
        seconds: 600,
    })?;
    Ok(())
}
pub fn device<'a>(auth: &'a Authority, path: &Path, root: &str) -> Result<Client<&'a Authority>> {
    let p = Profile {
        primary: root.into(),
        service: auth.service().into(),
        endpoint: "unix:///test".into(),
        connect_ip: None,
        ca_file: None,
        gpg_home: None,
        sq_home: None,
    };
    client::initialize(path, &p, "device passphrase")?;
    Client::open(path, "device passphrase".to_owned().into(), auth)
}
pub fn permissions() -> Permissions {
    Permissions {
        issue: vec![Usage::S, Usage::A, Usage::E],
        managed: true,
        e_slots: 3,
        download: vec![],
    }
}
pub fn invite(auth: &Authority, root: &str, id: Option<String>) -> Result<String> {
    Ok(auth.admin(Admin::Invite {
        root: root.into(),
        device: id,
        permissions: permissions(),
        seconds: 300,
    })?["invitation"]
        .as_str()
        .unwrap()
        .to_owned())
}
