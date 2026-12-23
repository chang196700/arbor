use super::*;

impl Authority {
    pub(super) fn escrow(&self, r: &Request) -> Result<Reply> {
        let root = &r.primary;
        let device = &r.device;
        let sub = match &r.action {
            Action::Stage { sub, .. }
            | Action::ConfirmUpload { sub, .. }
            | Action::Download { sub } => sub,
            _ => bail!("unknown escrow operation"),
        };
        let (owner, usage): (Option<String>, String) = self
            .db
            .query_row(
                "SELECT owner,usage
                FROM subjects
                WHERE root=? AND fp=? AND custody='managed' AND frozen IS NULL
                AND revoked=0",
                params![root, sub],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .context("unavailable escrow key")?;
        let (cert, _) = self.certificate(root)?;
        let usage = serde_json::from_value(Value::String(usage))?;
        pgp::verify_existing(&cert, sub, usage)?;
        match &r.action {
            Action::Stage {
                ciphertext, base, ..
            } => {
                ensure!(owner.as_ref() == Some(device), "only the owner may upload");
                let sk = pgp::parse_secret(ciphertext)?;
                ensure!(
                    sk.parts_as_public() == &pgp::find(&cert, sub)?,
                    "escrow fingerprint mismatch"
                );
                let current:u64=self.db.query_row("SELECT coalesce(max(version),0) FROM escrow WHERE root=? AND sub=? AND active=1",params![root,sub],|row|row.get(0))?;
                ensure!(*base == current, "stale escrow version");
                let version = current + 1;
                self.db.execute(
                    "INSERT INTO escrow VALUES (?,?,?,?,0) ON CONFLICT(root,sub,version) DO UPDATE
                        SET ciphertext=excluded.ciphertext
                        WHERE active=0",
                    params![root, sub, version, ciphertext.0],
                )?;
                let stored = self.db.query_row(
                    "SELECT ciphertext FROM escrow WHERE root=? AND sub=? AND version=?",
                    params![root, sub, version],
                    |row| row.get(0),
                )?;
                self.audit(root, Some(device), Some(sub), "stage")?;
                Ok(Reply::Cipher {
                    sub: sub.clone(),
                    ciphertext: Blob(stored),
                    version,
                })
            }
            Action::ConfirmUpload {
                checksum, version, ..
            } => {
                ensure!(owner.as_ref() == Some(device), "only the owner may confirm");
                let bytes:Vec<u8>=self.db.query_row("SELECT ciphertext FROM escrow WHERE root=? AND sub=? AND version=? AND active=0",params![root,sub,version],|row|row.get(0))?;
                ensure!(digest(bytes) == *checksum, "wrong escrow version");
                self.db.execute(
                    "DELETE FROM escrow WHERE root=? AND sub=? AND version<?",
                    params![root, sub, version],
                )?;
                self.db.execute(
                    "UPDATE escrow SET active=1 WHERE root=? AND sub=? AND version=?",
                    params![root, sub, version],
                )?;
                self.db.execute(
                    "DELETE FROM review_escrow WHERE root=? AND sub=?",
                    params![root, sub],
                )?;
                self.audit(root, Some(device), Some(sub), "confirm-upload")?;
                Ok(Reply::Stored {
                    sub: sub.clone(),
                    version: *version,
                })
            }
            Action::Download { .. } => {
                self.escrow_ready(root, sub)?;
                let (data, version): (Vec<u8>, u64) = self
                    .db
                    .query_row(
                        "SELECT ciphertext,version
                            FROM escrow e JOIN grants g USING(root,sub)
                            WHERE e.root=? AND e.sub=? AND e.active=1 AND g.device=?",
                        params![root, sub, device],
                        |row| Ok((row.get(0)?, row.get(1)?)),
                    )
                    .context("not authorized or escrow pending")?;
                self.audit(root, Some(device), Some(sub), "download")?;
                Ok(Reply::Cipher {
                    sub: sub.clone(),
                    ciphertext: Blob(data),
                    version,
                })
            }
            _ => bail!("unexpected action"),
        }
    }
}
