use super::write_atomic;
use anyhow::Result;
use openssl::{
    asn1::Asn1Time,
    bn::BigNum,
    ec::{EcGroup, EcKey},
    hash::MessageDigest,
    nid::Nid,
    pkey::PKey,
    x509::{
        X509, X509NameBuilder,
        extension::{BasicConstraints, ExtendedKeyUsage, KeyUsage, SubjectAlternativeName},
    },
};
use std::path::Path;

pub fn certificates(path: &Path) -> Result<()> {
    let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)?;
    let authority = PKey::from_ec_key(EcKey::generate(&group)?)?;
    let key = PKey::from_ec_key(EcKey::generate(&group)?)?;
    let start = Asn1Time::days_from_now(0)?;
    let end = Asn1Time::days_from_now(1)?;
    let mut issuer = X509NameBuilder::new()?;
    issuer.append_entry_by_text("CN", "Arbor disposable test CA")?;
    let issuer = issuer.build();
    let mut ca = X509::builder()?;
    ca.set_version(2)?;
    let serial = BigNum::from_u32(7)?.to_asn1_integer()?;
    ca.set_serial_number(&serial)?;
    ca.set_subject_name(&issuer)?;
    ca.set_issuer_name(&issuer)?;
    ca.set_pubkey(&authority)?;
    ca.set_not_before(&start)?;
    ca.set_not_after(&end)?;
    ca.append_extension(BasicConstraints::new().critical().ca().build()?)?;
    ca.append_extension(
        KeyUsage::new()
            .critical()
            .key_cert_sign()
            .crl_sign()
            .build()?,
    )?;
    ca.sign(&authority, MessageDigest::sha256())?;
    let ca = ca.build();
    let mut leaf = X509::builder()?;
    let serial = BigNum::from_u32(8)?.to_asn1_integer()?;
    leaf.set_version(2)?;
    leaf.set_serial_number(&serial)?;
    let mut name = X509NameBuilder::new()?;
    name.append_entry_by_text("CN", "localhost")?;
    leaf.set_subject_name(&name.build())?;
    leaf.set_issuer_name(&issuer)?;
    leaf.set_not_before(&start)?;
    leaf.set_not_after(&end)?;
    leaf.set_pubkey(&key)?;
    leaf.append_extension(BasicConstraints::new().critical().build()?)?;
    leaf.append_extension(KeyUsage::new().critical().digital_signature().build()?)?;
    leaf.append_extension(ExtendedKeyUsage::new().server_auth().build()?)?;
    leaf.append_extension(
        SubjectAlternativeName::new()
            .dns("localhost")
            .dns("signer.example.test")
            .dns("openpgpkey.example.org")
            .ip("127.0.0.1")
            .build(&leaf.x509v3_context(Some(&ca), None))?,
    )?;
    leaf.sign(&authority, MessageDigest::sha256())?;
    write_atomic(&path.join("ca.pem"), &ca.to_pem()?, false)?;
    write_atomic(&path.join("leaf.pem"), &leaf.build().to_pem()?, false)?;
    write_atomic(
        &path.join("leaf.key"),
        &key.private_key_to_pem_pkcs8()?,
        false,
    )?;
    Ok(())
}
