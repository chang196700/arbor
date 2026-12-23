use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use openssl::rand::rand_bytes;
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, DirBuilder, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};
use zeroize::Zeroizing;

pub const MAX_BODY: usize = 8 * 1024 * 1024;
pub type Password = Zeroizing<String>;

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("invalid system clock")
        .as_secs()
}

pub fn uuid() -> Result<String> {
    let mut data = [0; 32];
    rand_bytes(&mut data)?;
    Ok(hex::encode(data))
}

pub fn digest(data: impl AsRef<[u8]>) -> String {
    hex::encode(openssl::sha::sha256(data.as_ref()))
}

pub fn fingerprint(s: &str) -> Result<String> {
    ensure!(
        matches!(s.len(), 40 | 64) && s.bytes().all(|b| b.is_ascii_hexdigit()),
        "expected a full v4 or v6 fingerprint"
    );
    Ok(s.to_ascii_uppercase())
}

#[derive(Clone, Default, PartialEq, Eq)]
pub struct Blob(pub Vec<u8>);

impl Serialize for Blob {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&STANDARD.encode(&self.0))
    }
}

impl<'de> Deserialize<'de> for Blob {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        STANDARD
            .decode(String::deserialize(d)?)
            .map(Self)
            .map_err(serde::de::Error::custom)
    }
}

pub fn private_dir(path: &Path) -> Result<()> {
    DirBuilder::new().recursive(true).mode(0o700).create(path)?;
    let md = fs::symlink_metadata(path)?;
    ensure!(
        md.is_dir() && md.mode() & 0o077 == 0,
        "expected a private (0700) directory: {}",
        path.display()
    );
    Ok(())
}

pub fn write_atomic(path: &Path, data: &[u8], public: bool) -> Result<()> {
    write_file(path, data, public, false)
}

/// Write a private output without replacing an existing file or symlink.
pub fn write_new(path: &Path, data: &[u8]) -> Result<()> {
    write_file(path, data, false, true)
}

fn write_file(path: &Path, data: &[u8], public: bool, exclusive: bool) -> Result<()> {
    let parent = path.parent().context("missing parent directory")?;
    let parent = if parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        parent
    };
    let mut tmp = tempfile::NamedTempFile::new_in(parent)?;
    tmp.as_file()
        .set_permissions(fs::Permissions::from_mode(if public {
            0o644
        } else {
            0o600
        }))?;
    tmp.write_all(data)?;
    tmp.as_file().sync_all()?;
    if exclusive {
        tmp.persist_noclobber(path)
            .with_context(|| format!("cannot create new file {}", path.display()))?;
    } else {
        tmp.persist(path)?;
    }
    fs::File::open(parent)?.sync_all()?;
    Ok(())
}

pub fn secret_file(path: &Path) -> Result<Password> {
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .with_context(|| format!("cannot read private credential {}", path.display()))?;
    let md = f.metadata()?;
    ensure!(
        md.is_file() && matches!(md.mode() & 0o777, 0o600 | 0o400) && md.len() <= 4096,
        "credential must be a private regular file (0600 or 0400), at most 4096 bytes"
    );
    let mut text = Zeroizing::new(String::new());
    f.take(4097).read_to_string(&mut text)?;
    if text.ends_with('\n') {
        text.pop();
        if text.ends_with('\r') {
            text.pop();
        }
    }
    ensure!(
        !text.is_empty() && text.len() <= 4096 && !text.contains(['\r', '\n', '\0']),
        "expected one nonempty credential line"
    );
    Ok(text)
}

pub fn password(file: Option<&Path>, prompt: &str) -> Result<Password> {
    if let Some(path) = file {
        return secret_file(path);
    }
    let value = Zeroizing::new(rpassword::prompt_password(prompt)?);
    ensure!(!value.is_empty(), "empty password");
    Ok(value)
}
