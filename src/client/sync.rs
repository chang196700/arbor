//! Public synchronization and separate, explicit, local secret installation.
use super::*;
use crate::openpgp::{cert::amalgamation::ValidateAmalgamation, types::RevocationStatus};
use std::{
    io::{Read, Seek, Write},
    process::{Command, Stdio},
    time::{Duration, Instant},
};

/// Additional signatures are common after a merge. Check the effective
/// bindings, not serialized certificate equality. In cache mode a later
/// binding is allowed, but older signatures and lost revocations aren't.
pub fn verify_merged(expected: &Cert, found: &Cert, strict: bool) -> Result<()> {
    ensure!(
        !found.is_tsk() && found.fingerprint() == expected.fingerprint(),
        "wrong public certificate"
    );
    pgp::compat::no_opaque_secrets(found)?;
    let incoming = pgp::compat::keys(found)?;
    for old in pgp::compat::keys(expected)? {
        let new = incoming
            .iter()
            .find(|k| k.fp == old.fp)
            .context("missing GnuPG hybrid key")?;
        ensure!(!old.revoked || new.revoked, "lost GnuPG revocation");
        ensure!(
            !strict || old.revoked == new.revoked,
            "unexpected GnuPG revocation"
        );
        ensure!(
            new.binding.normalized_eq(&old.binding)
                || (!strict
                    && new.binding.signature_creation_time()
                        > old.binding.signature_creation_time()),
            "stale or conflicting GnuPG binding"
        );
    }
    let p = pgp::policy();
    found.with_policy(&p, None)?;
    if matches!(
        expected.revocation_status(&p, None),
        RevocationStatus::Revoked(_)
    ) {
        ensure!(
            matches!(
                found.revocation_status(&p, None),
                RevocationStatus::Revoked(_)
            ),
            "lost primary revocation"
        );
    }
    for old in expected.keys().subkeys() {
        let fp = old.key().fingerprint();
        let new = found
            .keys()
            .subkeys()
            .find(|k| k.key().fingerprint() == fp)
            .with_context(|| format!("missing subkey {fp}"))?;
        let was_revoked = matches!(
            old.revocation_status(&p, None),
            RevocationStatus::Revoked(_)
        );
        let is_revoked = matches!(
            new.revocation_status(&p, None),
            RevocationStatus::Revoked(_)
        );
        ensure!(!was_revoked || is_revoked, "lost revocation {fp}");
        if is_revoked {
            ensure!(!strict || was_revoked, "unexpected revocation {fp}");
            continue;
        }
        // Imported certificates can contain obsolete, unsupported packets.
        let Ok(old) = old.with_policy(&p, None) else {
            continue;
        };
        let new = new.with_policy(&p, None)?;
        let a = old.binding_signature();
        let b = new.binding_signature();
        if !a.normalized_eq(b) {
            ensure!(
                !strict && b.signature_creation_time() > a.signature_creation_time(),
                "stale or conflicting binding for {fp}"
            );
        }
        b.verify_subkey_binding(
            found.primary_key().key(),
            found.primary_key().key(),
            new.key(),
        )?;
        if strict {
            ensure!(
                old.key_flags() == new.key_flags()
                    && old.key_expiration_time() == new.key_expiration_time(),
                "binding metadata mismatch {fp}"
            );
            for back in b.embedded_signatures() {
                back.verify_primary_key_binding(found.primary_key().key(), new.key())?;
            }
        }
    }
    Ok(())
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug, clap::ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum Tool {
    Gpg,
    Sq,
}

#[derive(Serialize, Deserialize)]
pub struct Report {
    pub target: Tool,
    pub home: PathBuf,
    pub desired: u64,
    pub verified: Option<u64>,
    pub error: Option<String>,
}

impl Tool {
    fn home(self, p: &Profile) -> Option<&Path> {
        match self {
            Self::Gpg => p.gpg_home.as_deref(),
            Self::Sq => p.sq_home.as_deref(),
        }
    }

    fn run(self, home: &Path, args: &[&str], input: Option<&[u8]>) -> Result<Vec<u8>> {
        ensure!(home.is_absolute(), "tool homedir must be absolute");
        private_dir(home)?;
        let mut cmd = match self {
            Self::Gpg => {
                let mut c = Command::new("gpg");
                c.args(["--no-options", "--batch", "--no-tty", "--homedir"])
                    .arg(home);
                c
            }
            Self::Sq => {
                let mut c = Command::new("sq");
                c.arg("--home").arg(home).arg("--batch");
                c
            }
        };
        // Anonymous files prevent blocked pipes when a tool produces a lot of
        // output. Only encrypted key packets ever enter the private import.
        let mut out = tempfile::tempfile()?;
        if let Some(bytes) = input {
            let mut f = tempfile::tempfile()?;
            f.write_all(bytes)?;
            f.rewind()?;
            cmd.stdin(f);
        } else {
            cmd.stdin(Stdio::null());
        }
        let mut child = cmd
            .args(args)
            .stdout(out.try_clone()?)
            .stderr(Stdio::null())
            .spawn()
            .with_context(|| format!("cannot start {self:?}"))?;
        let start = Instant::now();
        loop {
            if let Some(status) = child.try_wait()? {
                ensure!(
                    status.success(),
                    "{self:?} {} exited with {status}",
                    args[0]
                );
                break;
            }
            if start.elapsed() > Duration::from_secs(60) {
                let _ = child.kill();
                let _ = child.wait();
                bail!("{self:?} timed out");
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        ensure!(
            out.metadata()?.len() <= MAX_BODY as u64,
            "certificate too large"
        );
        out.rewind()?;
        let mut buf = Vec::new();
        out.take(MAX_BODY as u64 + 1).read_to_end(&mut buf)?;
        ensure!(buf.len() <= MAX_BODY, "output too large");
        Ok(buf)
    }

    fn export(self, home: &Path, fp: &str) -> Result<Vec<u8>> {
        match self {
            Self::Gpg => self.run(home, &["--export", fp], None),
            Self::Sq => self.run(home, &["cert", "export", "--cert", fp], None),
        }
    }

    fn publish(self, home: &Path, cert: &Cert) -> Result<()> {
        ensure!(!cert.is_tsk(), "refusing automatic secret import");
        let fp = cert.fingerprint().to_hex();
        let mut public = pgp::compat::native(cert)?.export_to_vec()?;
        pgp::compat::append_exports(&mut public, cert)?;
        let args: &[&str] = match self {
            Self::Gpg if self.export(home, &fp)?.is_empty() => &["--import"],
            Self::Gpg => &["--import-options", "merge-only", "--import"],
            Self::Sq => &["cert", "import"],
        };
        self.run(home, args, Some(&public))?;
        let result = Cert::from_bytes(&self.export(home, &fp)?)?;
        verify_merged(cert, &result, true)
    }
}

impl<T: Remote> Client<T> {
    /// Called after a successful local update. Failures are independent and
    /// never invalidate a completed issuance or queue a second signing request.
    pub fn sync_public(&self, force: bool) -> Result<Vec<Report>> {
        let state = self.load()?;
        let cert = pgp::parse_cert(&state.certificate)?;
        ensure!(
            cert.fingerprint().to_hex() == self.profile.primary,
            "wrong local certificate"
        );
        let file = self.dir.join("sync.json");
        let previous: Vec<Report> = if file.exists() {
            serde_json::from_slice(&fs::read(&file)?)?
        } else {
            vec![]
        };
        let mut reports = Vec::new();
        for target in [Tool::Gpg, Tool::Sq] {
            let Some(home) = target.home(&self.profile) else {
                continue;
            };
            let prior = previous
                .iter()
                .find(|r| r.target == target && r.home == home);
            let mut verified = prior.and_then(|r| r.verified);
            let error = if force
                || verified != Some(state.revision)
                || prior.is_some_and(|r| r.error.is_some())
            {
                match target.publish(home, &cert) {
                    Ok(()) => {
                        verified = Some(state.revision);
                        None
                    }
                    Err(e) => Some(e.to_string()),
                }
            } else {
                None
            };
            reports.push(Report {
                target,
                home: home.to_owned(),
                desired: state.revision,
                verified,
                error,
            });
        }
        write_atomic(&file, &serde_json::to_vec_pretty(&reports)?, false)?;
        Ok(reports)
    }

    pub fn install(&self, target: Tool, sub: &str, pass: &str) -> Result<()> {
        let home = target
            .home(&self.profile)
            .context("enable that sync target first")?;

        let state = self.refresh()?;
        let info = state
            .keys
            .iter()
            .find(|k| {
                k.sub == sub
                    && !k.frozen
                    && k.custody != Custody::Card
                    && (k.owner || k.downloadable)
            })
            .context("not an authorized software key")?;
        let cert = pgp::parse_cert(&state.certificate)?;
        pgp::verify_existing(&cert, sub, info.usage)?;
        if pgp::find(&cert, sub).is_err() {
            ensure!(target == Tool::Gpg, "this hybrid key requires GnuPG");
            let key = pgp::compat::find(&cert, sub)?;
            let local = Blob(fs::read(self.local_path(sub)?)?);
            let secret = pgp::compat::open(&self.profile.primary, &key, &local, &self.password)?;
            let bundle = pgp::compat::gpg_bundle(&cert, &key, &secret)?;
            target.publish(home, &cert)?;
            return import_gpg_archive(home, &bundle, sub);
        }
        ensure!(!pass.is_empty(), "empty protection password");
        let key = self.local_key(sub)?;
        ensure!(
            key.parts_as_public() == &pgp::find(&cert, sub)?,
            "local key mismatch"
        );
        target.publish(home, &cert)?;
        let encrypted = key.encrypt_secret(&crate::openpgp::crypto::Password::from(pass))?;
        let tsk = pgp::compat::native(&cert)?
            .insert_packets(Packet::SecretSubkey(encrypted))?
            .0;
        ensure!(
            tsk.keys().secret().count() == 1 && !tsk.primary_key().key().has_secret(),
            "unexpected secret material"
        );
        let bundle = tsk
            .as_tsk()
            .set_filter(|k| k.fingerprint().to_hex() == sub)
            .emit_secret_key_stubs(target == Tool::Gpg)
            .to_vec()?;
        let args: &[&str] = match target {
            Tool::Gpg => &["--import"],
            Tool::Sq => &["key", "import"],
        };
        target.run(home, args, Some(&bundle))?;
        Ok(())
    }
}

// GnuPG's original hybrid packet can contain an unwrapped component. Pipe it
// directly to the local process. Never put it in a temporary file.
fn import_gpg_archive(home: &Path, bundle: &[u8], sub: &str) -> Result<()> {
    let mut child = Command::new("gpg")
        .args(["--no-options", "--batch", "--no-tty", "--homedir"])
        .arg(home)
        .arg("--import")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()?;
    let written = child
        .stdin
        .take()
        .context("missing GnuPG input")?
        .write_all(bundle);
    let status = child.wait()?;
    written?;
    ensure!(status.success(), "GnuPG hybrid import failed");
    let metadata = Tool::Gpg.run(
        home,
        &[
            "--with-colons",
            "--with-secret",
            "--with-subkey-fingerprint",
            "--list-keys",
            sub,
        ],
        None,
    )?;
    let mut software = false;
    for line in std::str::from_utf8(&metadata)?.lines() {
        let fields = line.split(':').collect::<Vec<_>>();
        match fields[0] {
            "pub" | "sub" => software = fields[0] == "sub" && fields.get(14) == Some(&"+"),
            "fpr" if software && fields.get(9) == Some(&sub) => return Ok(()),
            _ => {}
        }
    }
    bail!("GnuPG did not retain the selected secret")
}
