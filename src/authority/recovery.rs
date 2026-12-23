//! A restored database cannot prove its own freshness. Restoring trust
//! requires an independently retained public certificate and high-water mark.
//! No previous device grant or target is trusted just by leaving pause mode.
use super::*;

impl Authority {
    pub(super) fn root_ready(&self, root: &str) -> Result<()> {
        self.check_enabled()?;
        ensure!(!self.deleted(root)?, "primary is disabled");
        let pending: bool = self.db.query_row(
            "SELECT EXISTS(SELECT 1 FROM review_roots WHERE root=?)",
            [root],
            |r| r.get(0),
        )?;
        ensure!(!pending, "primary requires recovery review");
        Ok(())
    }

    pub(super) fn escrow_ready(&self, root: &str, sub: &str) -> Result<()> {
        let pending: bool = self.db.query_row(
            "SELECT EXISTS(SELECT 1 FROM review_escrow WHERE root=? AND sub=?)",
            params![root, sub],
            |r| r.get(0),
        )?;
        ensure!(!pending, "escrow version requires recovery review");
        Ok(())
    }

    pub(super) fn recovery(&self, resume: bool) -> Result<Value> {
        let tx = self.db.unchecked_transaction()?;
        if !resume {
            self.keys.borrow_mut().clear();
            self.db.execute_batch("UPDATE administrators SET revoked=unixepoch() WHERE revoked IS NULL;
                DELETE FROM invites;
                DELETE FROM grants;
                DELETE FROM operations WHERE status IN ('pending','approved','ready');
                UPDATE devices SET state='review',permissions='{}' WHERE state IN ('active','pending');
                UPDATE devices SET auth=max(auth+1,unixepoch());
                UPDATE roots SET policy=max(policy+1,unixepoch()),auto=0;
                INSERT OR IGNORE INTO review_roots SELECT fp FROM roots;
                INSERT OR REPLACE INTO review_escrow SELECT root,sub,version FROM escrow WHERE active=1;
                DELETE FROM escrow WHERE active=0;
                UPDATE targets SET verified=0,config=max(config+1,unixepoch()),last_error='needs-review';")?;
        }
        self.db.execute("UPDATE server SET paused=?", [!resume])?;
        self.audit(
            "*",
            None,
            None,
            if resume {
                "recovery-resume"
            } else {
                "recovery-pause"
            },
        )?;
        let remaining: u64 = self
            .db
            .query_row("SELECT count(*) FROM review_roots", [], |r| r.get(0))?;
        tx.commit()?;
        Ok(json!({"paused":!resume,"primaries_needing_review":remaining}))
    }

    pub(super) fn reconcile(&self, root: &str, latest: &Blob, revision: u64) -> Result<Value> {
        let tx = self.db.unchecked_transaction()?;
        let (current, restored) = self.certificate(root)?;
        ensure!(
            revision >= restored && revision < i64::MAX as u64,
            "expected the last trusted certificate revision"
        );
        let known = pgp::parse_cert(latest)?;
        ensure!(
            known.fingerprint() == current.fingerprint(),
            "wrong recovery primary"
        );
        let merged = current.clone().merge_public(known.clone())?;
        crate::client::sync::verify_merged(&current, &merged, false)?;
        crate::client::sync::verify_merged(&known, &merged, false)?;
        ensure!(
            self.db
                .execute("DELETE FROM review_roots WHERE root=?", [root])?
                == 1,
            "primary not under review"
        );
        self.db
            .execute("UPDATE roots SET rev=? WHERE fp=?", params![revision, root])?;
        let new = self.commit_cert(root, &merged, revision)?;
        for k in merged.keys().subkeys() {
            let sub = k.key().fingerprint().to_hex();
            if pgp::revoked(&merged, &sub)? {
                self.abort_rotation(root, &sub)?;
                self.db.execute(
                    "UPDATE subjects SET frozen='revocation',revoked=1 WHERE root=? AND fp=?",
                    params![root, sub],
                )?;
                self.db.execute(
                    "DELETE FROM pending_revocations WHERE root=? AND sub=?",
                    params![root, sub],
                )?;
            }
        }
        self.audit(root, None, None, "reconcile")?;
        tx.commit()?;
        Ok(json!({"primary":root,"revision":new,"unlocked":false}))
    }

    pub(super) fn review_escrow(
        &self,
        root: &str,
        sub: &str,
        version: u64,
        checksum: &str,
    ) -> Result<Value> {
        let tx = self.db.unchecked_transaction()?;
        let blob: Vec<u8> = self.db.query_row(
            "SELECT ciphertext FROM escrow JOIN review_escrow USING(root,sub,version)
            WHERE root=? AND sub=? AND version=? AND active=1",
            params![root, sub, version],
            |r| r.get(0),
        )?;
        ensure!(
            digest(&blob) == checksum,
            "restored ciphertext does not match trusted record"
        );
        let (cert, _) = self.certificate(root)?;
        pgp::verify_binding(&cert, sub, Usage::E, None)?;
        ensure!(
            pgp::parse_secret(&Blob(blob))?.parts_as_public() == &pgp::find(&cert, sub)?,
            "wrong escrow key"
        );
        self.db.execute(
            "DELETE FROM review_escrow WHERE root=? AND sub=?",
            params![root, sub],
        )?;
        self.audit(root, None, Some(sub), "review-escrow")?;
        tx.commit()?;
        Ok(json!({"reviewed":sub,"version":version}))
    }
}
