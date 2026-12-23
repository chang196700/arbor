//! Primary lifecycle. A suspended primary is still a recoverable identity.
//! Irreversible removal is a distinct operation with a durable cleanup record.
use super::*;

#[derive(Clone, Default, Serialize, Deserialize, clap::Args)]
#[group(id = "PrimaryChanges")]
#[serde(default, deny_unknown_fields)]
pub struct Edit {
    /// Local administrative label. An empty string clears it.
    #[arg(long)]
    pub label: Option<String>,
    /// Lifetime of new bindings in seconds.
    #[arg(long)]
    pub lifetime: Option<u64>,
    /// Renewal window in seconds.
    #[arg(long)]
    pub window: Option<u64>,
    /// Enable or disable self-service rotations (true/false).
    #[arg(long)]
    pub self_rotate: Option<bool>,
    /// Enable or disable automatic credential loading (true/false).
    #[arg(long)]
    pub auto: Option<bool>,
    /// Add an exact OpenPGP User ID. Requires the primary to be unlocked.
    #[arg(long)]
    pub add_uid: Vec<String>,
    /// Sign an irreversible revocation of an exact User ID.
    #[arg(long)]
    pub revoke_uid: Vec<String>,
    /// Change the primary expiration to this many seconds from now. Zero removes it.
    #[arg(long)]
    pub expires_in: Option<u64>,
}

impl Admin {
    pub(super) fn mutating_root(&self) -> Option<&str> {
        use Admin::*;
        match self {
            Edit { root, .. }
            | Delete { root }
            | Unlock { root, .. }
            | Policy { root, .. }
            | Invite { root, .. }
            | CancelInvite { root, .. }
            | Approve { root, .. }
            | Assign { root, .. }
            | Disable { root, .. }
            | Grant { root, .. }
            | GrantBatch { root, .. }
            | Scope { root, .. }
            | Decide { root, .. }
            | Revoke { root, .. }
            | Target { root, .. }
            | ReviewEscrow { root, .. } => Some(root),
            Info
            | Show { .. }
            | Audit { .. }
            | Export { .. }
            | Lock { .. }
            | Restore { .. }
            | Purge { .. }
            | Merge { .. }
            | Import { .. }
            | Recovery { .. }
            | Reconcile { .. }
            | Authorize { .. }
            | Administrators
            | Deauthorize { .. } => None,
        }
    }
}

impl Authority {
    pub(super) fn deleted(&self, root: &str) -> Result<bool> {
        Ok(self.db.query_row(
            "SELECT EXISTS(SELECT 1 FROM root_metadata WHERE root=? AND deleted_at IS NOT NULL)",
            [root],
            |r| r.get(0),
        )?)
    }

    pub(super) fn edit(&self, root: &str, changes: Edit) -> Result<Value> {
        self.root_ready(root)?;
        let policy_change = changes.auto.is_some()
            || changes.self_rotate.is_some()
            || changes.lifetime.is_some()
            || changes.window.is_some();
        let signing = !changes.add_uid.is_empty()
            || !changes.revoke_uid.is_empty()
            || changes.expires_in.is_some();
        ensure!(
            policy_change || signing || changes.label.is_some(),
            "no changes requested"
        );
        let tx = self.db.unchecked_transaction()?;
        let (cert, mut revision) = self.certificate(root)?;
        if let Some(label) = &changes.label {
            ensure!(
                label.len() <= 256 && !label.chars().any(char::is_control),
                "invalid label"
            );
            self.db.execute(
                "INSERT INTO root_metadata(root,label) VALUES(?,?)
                ON CONFLICT(root) DO UPDATE SET label=excluded.label",
                params![root, label],
            )?;
        }
        if policy_change {
            let (lifetime, window): (u64, u64) = self.db.query_row(
                "SELECT coalesce(?1,lifetime),coalesce(?2,renew_window) FROM roots WHERE fp=?3",
                params![changes.lifetime, changes.window, root],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?;
            ensure!(
                window > 0 && window < lifetime && lifetime <= 315360000,
                "invalid policy durations"
            );
            self.db.execute(
                "UPDATE roots SET lifetime=?,renew_window=?,auto=coalesce(?,auto),
                self_rotate=coalesce(?,self_rotate) WHERE fp=?",
                params![lifetime, window, changes.auto, changes.self_rotate, root],
            )?;
        }
        if signing {
            let edited = self.sign(root, |signer| {
                pgp::management::edit_certificate(&cert, signer, &changes)
            })?;
            // Reject edits which would silently change what a selected UID
            // projection asserts about the primary key's expiration.
            for row in self
                .db
                .prepare("SELECT settings FROM targets WHERE root=?")?
                .query_map([root], |r| r.get::<_, String>(0))?
            {
                serde_json::from_str::<crate::publication::Settings>(&row?)?.project(&edited)?;
            }
            revision = self.commit_cert(root, &edited, revision)?;
        }
        if policy_change || signing {
            self.db
                .execute("UPDATE roots SET policy=policy+1 WHERE fp=?", [root])?;
            self.db.execute(
                "DELETE FROM operations WHERE root=? AND status IN ('pending','approved','ready')",
                [root],
            )?;
            self.db
                .execute("DELETE FROM invites WHERE root=?", [root])?;
        }
        self.audit(root, None, None, "edit")?;
        tx.commit()?;
        if changes.auto == Some(false) {
            self.keys.borrow_mut().remove(root);
        }
        Ok(json!({"primary":root,"updated":true,"revision":revision,"certificate_changed":signing}))
    }

    pub(super) fn delete(&self, root: &str) -> Result<Value> {
        self.root_ready(root)?;
        let tx = self.db.unchecked_transaction()?;
        let time = now();
        ensure!(
            self.db
                .execute("UPDATE roots SET auto=0,policy=policy+1 WHERE fp=?", [root])?
                == 1,
            "unknown primary"
        );
        self.db.execute(
            "INSERT INTO root_metadata(root,deleted_at) VALUES(?,?)
            ON CONFLICT(root) DO UPDATE SET deleted_at=excluded.deleted_at",
            params![root, time],
        )?;
        self.db
            .execute("DELETE FROM invites WHERE root=?", [root])?;
        self.db
            .execute("UPDATE devices SET auth=auth+1 WHERE root=?", [root])?;
        self.db.execute(
            "UPDATE operations SET status='interrupted',challenge=NULL,expect=NULL,expect_old=NULL
            WHERE root=? AND status IN ('pending','approved','ready','confirm')",
            [root],
        )?;
        self.db.execute(
            "UPDATE targets SET config=config+1,last_error='needs-review' WHERE root=?",
            [root],
        )?;
        self.audit(root, None, None, "delete")?;
        tx.commit()?;
        self.keys.borrow_mut().remove(root);
        Ok(json!({"primary":root,"deleted_at":time,"recoverable":true,"unlocked":false}))
    }

    pub(super) fn restore(&self, root: &str) -> Result<Value> {
        self.check_enabled()?;
        let tx = self.db.unchecked_transaction()?;
        ensure!(
            self.db.execute(
                "UPDATE root_metadata SET deleted_at=NULL WHERE root=? AND deleted_at IS NOT NULL",
                [root]
            )? == 1,
            "primary is not disabled"
        );
        self.root_ready(root)?;
        // A fast restore cannot cancel a WKD withdrawal that is still in
        // flight. Only an explicit target configuration may publish again.
        self.db.execute(
            "UPDATE targets SET config=config+1,last_error=CASE WHEN EXISTS(
                 SELECT 1 FROM wkd_paths w WHERE w.root=targets.root AND w.name=targets.name
             ) THEN 'withdraw-wkd' ELSE 'needs-review' END WHERE root=?",
            [root],
        )?;
        self.audit(root, None, None, "restore")?;
        tx.commit()?;
        Ok(
            json!({"primary":root,"restored":true,"unlocked":false,"auto":false,"publication_review_required":true}),
        )
    }

    pub(super) fn purge(&self, root: &str, confirm: &str) -> Result<Value> {
        self.check_enabled()?;
        ensure!(
            root == fingerprint(root)? && root == confirm,
            "confirm the full primary fingerprint"
        );
        ensure!(
            self.deleted(root)?,
            "disable the primary with delete before purge"
        );
        let tx = self.db.unchecked_transaction()?;
        let paths: u64 =
            self.db
                .query_row("SELECT count(*) FROM wkd_paths WHERE root=?", [root], |r| {
                    r.get(0)
                })?;
        ensure!(
            paths == 0,
            "wait for the gateway to remove the primary's WKD files"
        );
        self.db
            .execute("INSERT INTO pending_key_removal(root) VALUES(?)", [root])?;
        // Keep the device nonce cache until its ordinary expiry. Identities
        // may also be registered with another primary.
        for table in [
            "review_escrow",
            "review_roots",
            "grants",
            "escrow",
            "operations",
            "subjects",
            "devices",
            "pending_revocations",
            "invites",
            "targets",
            "root_metadata",
            "audit",
        ] {
            self.db
                .execute(&format!("DELETE FROM {table} WHERE root=?"), [root])?;
        }
        ensure!(
            self.db.execute("DELETE FROM roots WHERE fp=?", [root])? == 1,
            "unknown primary"
        );
        self.audit(root, None, None, "purge")?;
        tx.commit()?;
        self.keys.borrow_mut().remove(root);
        self.finish_removals()
            .context("database removal committed; encrypted file cleanup still pending")?;
        Ok(json!({"primary":root,"purged":true,"recoverable":false}))
    }

    pub(super) fn finish_removals(&self) -> Result<()> {
        let dir = self.home.join("keys");
        let pending = self
            .db
            .prepare("SELECT root FROM pending_key_removal")?
            .query_map([], |r| r.get::<_, String>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        for fp in pending {
            let exists: bool = self.db.query_row(
                "SELECT EXISTS(SELECT 1 FROM roots WHERE fp=?)",
                [&fp],
                |r| r.get(0),
            )?;
            ensure!(
                !exists && fingerprint(&fp)? == fp,
                "conflicting pending key removal"
            );
            match fs::remove_file(dir.join(&fp)) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
                result => result?,
            }
            fs::File::open(&dir)?.sync_all()?;
            self.db
                .execute("DELETE FROM pending_key_removal WHERE root=?", [&fp])?;
        }
        Ok(())
    }
}
