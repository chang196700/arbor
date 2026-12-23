use crate::{
    authority::Admin,
    pgp::{Algorithm, management},
    util::*,
};
use anyhow::{Context, Result, ensure};
use clap::Args;
use serde_json::{Value, json};
use std::{
    fs,
    io::Read,
    path::{Path, PathBuf},
    process::{Command, Stdio},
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
    let mut gpg = Command::new("gpg");
    gpg.args([
        "--no-options",
        "--batch",
        "--no-tty",
        "--no-auto-key-retrieve",
        "--no-auto-key-locate",
        "--no-auto-check-trustdb",
    ]);
    if let Some(home) = home {
        gpg.arg("--homedir").arg(home);
    }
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
        send: impl FnOnce(Admin) -> Result<Value>,
    ) -> Result<Value> {
        let pass = password(password_file, "New primary passphrase: ")?;
        if password_file.is_none() {
            let again = password(None, "Repeat primary passphrase: ")?;
            ensure!(pass == again, "passphrases differ");
        }
        let key = management::create(
            self.key_version,
            self.algorithm,
            &self.uid,
            self.expires_in,
            &pass,
        )?;
        let parent = self.backup_dir.unwrap_or_else(|| home.join("backups"));
        let folder = parent.join(&key.fingerprint);
        private_dir(&folder)?;
        // Complete the local backup before any network side effect. Never
        // roll it back on an ambiguous failure (the signer may have imported).
        write_new(&folder.join("primary.pgp"), &key.secret)?;
        write_new(&folder.join("revocation.sig"), &key.revocation)?;
        write_new(&folder.join("public.pgp"), &key.public)?;
        let backup = fs::canonicalize(&folder)?;
        let mut result = send(Admin::Import {
            expected: key.fingerprint.clone(),
            secret: Blob(key.secret),
            pass,
            auto: self.auto,
        })
        .with_context(|| {
            format!(
                "primary {} saved at {}. Check admin info before retrying import",
                key.fingerprint,
                backup.display()
            )
        })?;
        result["backup"] = json!(backup);
        result["created"] = json!(true);
        Ok(result)
    }
}
