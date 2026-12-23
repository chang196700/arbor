//! Atomic public certificate merge and append-only import of encrypted backups.
use super::*;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManagedImport {
    pub sub: String,
    pub usage: Usage,
    pub ciphertext: Blob,
}

pub(super) fn check_cipher(cert: &Cert, sub: &str, usage: Usage, ciphertext: &Blob) -> Result<()> {
    pgp::verify_existing(cert, sub, usage)?;
    if let Ok(key) = pgp::find(cert, sub) {
        pgp::check_algorithm(&key, usage, true)?;
        ensure!(
            pgp::parse_secret(ciphertext)?.parts_as_public() == &key,
            "escrow fingerprint mismatch"
        );
    } else {
        pgp::compat::check_archive(&pgp::compat::find(cert, sub)?, ciphertext)?;
    }
    Ok(())
}

impl Authority {
    pub(super) fn import_bundle(
        &self,
        expected: &str,
        bundle: Blob,
        pass: Option<Password>,
        auto: bool,
        managed: Vec<ManagedImport>,
    ) -> Result<Value> {
        self.check_enabled()?;
        self.finish_removals()?;
        let root = fingerprint(expected)?;
        self.root_ready(&root)?;
        ensure!(
            bundle.0.len() <= MAX_BODY / 2 && managed.len() <= 128,
            "import too large"
        );
        // Legacy Import and a concurrent first import may include a primary.
        // Never use that to change an existing signer's protection or policy.
        let (incoming, primary) = if let Some(pass) = pass {
            let (public, protected) = pgp::import(&bundle.0, &pass)?;
            (public, Some(protected))
        } else {
            (pgp::parse_cert(&bundle)?, None)
        };
        ensure!(incoming.fingerprint().to_hex() == root, "wrong primary");
        let tx = self.db.unchecked_transaction()?;
        let exists: bool = self.db.query_row(
            "SELECT EXISTS(SELECT 1 FROM roots WHERE fp=?)",
            [&root],
            |r| r.get(0),
        )?;
        let (cert, revision, changed) = if exists {
            let (old, rev) = self.certificate(&root)?;
            let merged = pgp::compat::merge_public(&old, &incoming)?;
            crate::client::sync::verify_merged(&old, &merged, false)?;
            crate::client::sync::verify_merged(&incoming, &merged, false)?;
            let changed = pgp::public_bytes(&old)? != pgp::public_bytes(&merged)?;
            let revision = if changed {
                let new = self.commit_cert(&root, &merged, rev)?;
                // Do not let stale approvals survive a changed certificate.
                self.db.execute("DELETE FROM operations WHERE root=? AND status IN ('pending','approved','ready')",[&root])?;
                self.apply_revocations(&root, &merged)?;
                // A stale target configuration must not block a revocation or
                // expand its allowlist. Leave incompatible targets for review.
                for row in self
                    .db
                    .prepare("SELECT name,settings FROM targets WHERE root=?")?
                    .query_map([&root], |r| {
                        Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
                    })?
                {
                    let (name, settings) = row?;
                    if serde_json::from_str::<crate::publication::Settings>(&settings)?
                        .project(&merged)
                        .is_err()
                    {
                        self.db.execute("UPDATE targets SET last_error='needs-review' WHERE root=? AND name=? AND last_error IS NOT 'withdraw-wkd'",params![root,name])?;
                    }
                }
                self.audit(&root, None, None, "merge")?;
                new
            } else {
                rev
            };
            (merged, revision, changed)
        } else {
            ensure!(
                primary.is_some(),
                "first import requires a protected primary secret"
            );
            let public = pgp::public_bytes(&incoming)?;
            ensure!(public.0.len() <= MAX_BODY / 2, "certificate too large");
            self.db.execute(
                "INSERT INTO roots(fp,cert,auto) VALUES(?,?,?)",
                params![root, public.0, auto],
            )?;
            self.audit(&root, None, None, "import")?;
            (incoming, 1, true)
        };

        let mut added = Vec::new();
        let mut kept = Vec::new();
        let mut seen = std::collections::BTreeSet::new();
        for item in managed {
            let sub = fingerprint(&item.sub)?;
            ensure!(seen.insert(sub.clone()), "duplicate subkey in import");
            self.escrow_ready(&root, &sub)?;
            check_cipher(&cert, &sub, item.usage, &item.ciphertext)
                .with_context(|| format!("invalid managed subkey {sub}"))?;
            let usage = serde_json::to_value(item.usage)?;
            ensure!(
                !self.db.query_row(
                    "SELECT EXISTS(SELECT 1 FROM pending_revocations WHERE root=? AND sub=?)",
                    params![root, sub],
                    |r| r.get::<_, bool>(0)
                )?,
                "pending revocation"
            );
            self.db.execute("INSERT INTO subjects(root,fp,owner,usage,custody) VALUES(?,?,NULL,?,'managed') ON CONFLICT(root,fp) DO NOTHING",params![root,sub,usage.as_str()])?;
            ensure!(self.db.query_row("SELECT EXISTS(SELECT 1 FROM subjects WHERE root=? AND fp=? AND usage=? AND custody='managed' AND frozen IS NULL AND revoked=0)",params![root,sub,usage.as_str()],|r|r.get::<_,bool>(0))?, "existing local, card, frozen or conflicting subkey {sub}");
            let active: Option<bool> = self.db.query_row(
                "SELECT max(active) FROM escrow WHERE root=? AND sub=?",
                params![root, sub],
                |r| r.get(0),
            )?;
            match active {
                Some(true) => kept.push(sub),
                Some(false) => bail!("upload pending for {sub}"),
                None => {
                    self.db.execute(
                        "INSERT INTO escrow(root,sub,version,ciphertext,active) VALUES(?,?,1,?,1)",
                        params![root, sub, item.ciphertext.0],
                    )?;
                    self.audit(&root, None, Some(&sub), "import-managed")?;
                    added.push(sub);
                }
            }
        }
        let path = self.home.join("keys").join(&root);
        if !exists {
            let key = primary.context("missing primary")?;
            write_new(&path, &Packet::SecretKey(key).to_vec()?)?;
        }
        if let Err(err) = tx.commit() {
            if !exists
                && self
                    .db
                    .query_row("SELECT count(*) FROM roots WHERE fp=?", [&root], |r| {
                        r.get::<_, u64>(0)
                    })
                    .ok()
                    == Some(0)
            {
                let _ = fs::remove_file(&path);
            }
            return Err(err.into());
        }
        if pgp::live(&cert).is_err() {
            self.keys.borrow_mut().remove(&root);
        }
        let status = if !exists {
            "imported"
        } else if changed || !added.is_empty() {
            "merged"
        } else {
            "unchanged"
        };
        Ok(
            json!({"primary":root,"revision":revision,"status":status,"public_changed":changed,
            "unlocked":self.keys.borrow().contains_key(&root),"managed_added":added,"managed_kept":kept}),
        )
    }

    pub(super) fn apply_revocations(&self, root: &str, cert: &Cert) -> Result<()> {
        let mut revoked = pgp::compat::keys(cert)?
            .into_iter()
            .filter(|k| k.revoked)
            .map(|k| k.fp)
            .collect::<Vec<_>>();
        for k in cert.keys().subkeys() {
            let sub = k.key().fingerprint().to_hex();
            if pgp::revoked(cert, &sub)? {
                revoked.push(sub);
            }
        }
        for sub in revoked {
            self.abort_rotation(root, &sub)?;
            self.db.execute("UPDATE subjects SET frozen='revocation',revoked=1 WHERE root=? AND fp=? AND revoked=0",params![root,sub])?;
            self.db.execute(
                "DELETE FROM pending_revocations WHERE root=? AND sub=?",
                params![root, sub],
            )?;
            self.db.execute(
                "DELETE FROM grants WHERE root=? AND sub=?",
                params![root, sub],
            )?;
        }
        Ok(())
    }
}
