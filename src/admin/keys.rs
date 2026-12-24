use crate::{
    authority::Admin,
    openpgp::{Cert, parse::Parse},
    pgp::{Algorithm, PrimaryUpload, management},
    util::*,
};
use anyhow::{Context, Result, ensure};
use clap::Args;
use serde_json::{Value, json};
use std::{
    fs,
    io::Read,
    path::{Path, PathBuf},
    process::Stdio,
};
use zeroize::Zeroizing;

const MAX_BACKUP: usize = 16 * 1024 * 1024;

fn bounded(input: impl Read) -> Result<Zeroizing<Vec<u8>>> {
    let mut data = Zeroizing::new(Vec::new());
    input.take((MAX_BACKUP + 1) as u64).read_to_end(&mut data)?;
    ensure!(
        !data.is_empty() && data.len() <= MAX_BACKUP,
        "expected a nonempty OpenPGP backup up to 16 MiB"
    );
    Ok(data)
}
pub(super) fn read_backup(file: &Path) -> Result<Zeroizing<Vec<u8>>> {
    bounded(fs::File::open(file).with_context(|| format!("cannot open {}", file.display()))?)
}

pub(super) fn gpg_output(home: Option<&Path>, args: &[&str]) -> Result<Zeroizing<Vec<u8>>> {
    let mut gpg = crate::gpg::command(home);
    gpg.args([
        "--no-auto-key-retrieve",
        "--no-auto-key-locate",
        "--no-auto-check-trustdb",
    ]);
    let mut child = gpg
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .spawn()
        .context("cannot start local GnuPG")?;
    let data = bounded(child.stdout.take().context("no GnuPG output")?);
    if data.is_err() {
        let _ = child.kill();
    }
    let status = child.wait()?;
    ensure!(
        status.success(),
        "GnuPG operation failed. No partial export was accepted"
    );
    data
}

#[derive(Args)]
pub struct Create {
    /// Exact OpenPGP User ID. Repeat for multiple identities.
    #[arg(long, required = true)]
    uid: Vec<String>,
    #[arg(long, default_value_t = 4)]
    key_version: u8,
    #[arg(long, default_value = "25519")]
    algorithm: Algorithm,
    /// Primary validity in seconds. Zero means no expiration.
    #[arg(long, default_value_t = 0)]
    expires_in: u64,
    /// Parent of the new, private fingerprint directory (default: <admin-home>/backups).
    #[arg(long, visible_alias = "backup")]
    backup_dir: Option<PathBuf>,
    /// Enable automatic credential loading on future signer starts.
    #[arg(long)]
    auto: bool,
}
impl Create {
    pub fn run(
        self,
        home: &Path,
        password_file: Option<&Path>,
        send: impl Fn(Admin) -> Result<Value>,
    ) -> Result<Value> {
        let info = send(Admin::Info)?;
        let service = super::protected_import_service(&info)?;
        let signer = super::passphrase::ImportChecks::new()?.signer(password_file)?;
        let management::Created {
            fingerprint,
            secret,
            public,
            revocation,
        } = management::create_with(
            self.key_version,
            self.algorithm,
            &self.uid,
            self.expires_in,
            &signer,
        )?;
        let bundle = Blob(public);
        let protected = Cert::from_bytes(&secret)?
            .primary_key()
            .key()
            .clone()
            .parts_into_secret()?;
        let primary = PrimaryUpload::new(service, &bundle, protected, &signer)?;
        drop(signer);
        let parent = self.backup_dir.unwrap_or_else(|| home.join("backups"));
        let folder = parent.join(&fingerprint);
        private_dir(&folder)?;
        // Complete the local backup before any network side effect. Never
        // roll it back on an ambiguous failure (the signer may have imported).
        write_new(&folder.join("primary.pgp"), &secret)?;
        write_new(&folder.join("revocation.sig"), &revocation)?;
        write_new(&folder.join("public.pgp"), &bundle.0)?;
        let backup = fs::canonicalize(&folder)?;
        let mut result = send(Admin::Merge {
            expected: fingerprint.clone(),
            bundle,
            primary: Some(primary),
            auto: self.auto,
            managed: Vec::new(),
        })
        .with_context(|| {
            format!(
                "primary {} saved at {}. Check admin info before retrying import",
                fingerprint,
                backup.display()
            )
        })?;
        result["backup"] = json!(backup);
        result["created"] = json!(true);
        Ok(result)
    }
}
