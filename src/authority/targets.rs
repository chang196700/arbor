use super::*;
use crate::publication::{Delivery, Job, JobId, Settings};

impl Authority {
    pub(super) fn configure_target(
        &self,
        root: &str,
        name: &str,
        settings: Settings,
    ) -> Result<Value> {
        ensure!(
            (1..=64).contains(&name.len())
                && name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-'),
            "invalid target name"
        );
        let tx = self.db.unchecked_transaction()?;
        let (cert, revision) = self.certificate(root)?;
        let current: Option<(u64, String)> = self
            .db
            .query_row(
                "SELECT config,settings FROM targets WHERE root=? AND name=?",
                params![root, name],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let config = if let Some((seq, old)) = current {
            ensure!(
                serde_json::from_str::<Settings>(&old)?.destination == settings.destination,
                "use a separate name for a different destination"
            );
            seq + 1
        } else {
            ensure!(!settings.uids.is_empty(), "cannot create an empty target");
            1
        };
        let job = Job {
            id: JobId {
                root: root.into(),
                name: name.into(),
                revision,
                config,
            },
            copies: settings.project(&cert)?,
            destination: settings.destination.clone(),
            remove: vec![],
            readback_only: false,
        };
        self.db.execute("INSERT INTO targets(root,name,settings,config,desired) VALUES(?,?,?,?,?)
            ON CONFLICT(root,name) DO UPDATE SET settings=excluded.settings,config=excluded.config,desired=excluded.desired,last_error=NULL",
            params![root,name,serde_json::to_string(&settings)?,config,revision])?;
        // A removed address remains reserved until the old public file has
        // actually been deleted. Other primaries cannot take it over meanwhile.
        for path in job.active_paths()? {
            self.db.execute(
                "INSERT OR IGNORE INTO wkd_paths VALUES(?,?,?)",
                params![path, root, name],
            )?;
            let (owner, target): (String, String) = self.db.query_row(
                "SELECT root,name FROM wkd_paths WHERE filesystem_path=?",
                [path],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )?;
            ensure!(
                owner == root && target == name,
                "WKD address already belongs to {owner}/{target}"
            );
        }
        self.audit(root, None, None, "configure-publication")?;
        tx.commit()?;
        Ok(
            json!({"target":name,"config":config,"revision":revision,"uids":settings.uids,"destination":settings.destination,"disabled":settings.uids.is_empty()}),
        )
    }

    pub fn jobs(&self) -> Result<Vec<JobId>> {
        self.check_enabled()?;
        let mut stmt = self
            .db
            .prepare("SELECT root,name,desired,config FROM pending_targets ORDER BY root,name")?;
        let ids = stmt
            .query_map([], |r| {
                Ok(JobId {
                    root: r.get(0)?,
                    name: r.get(1)?,
                    revision: r.get(2)?,
                    config: r.get(3)?,
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(ids)
    }

    pub fn job(&self, id: JobId) -> Result<Job> {
        self.check_enabled()?;
        let (raw, submitted, withdrawing): (String, bool, bool) = self
            .db
            .query_row(
                "SELECT settings,last_error IS 'submitted-readback-unconfirmed',last_error IS 'withdraw-wkd'
                FROM pending_targets
                WHERE root=? AND name=? AND config=? AND desired=?",
                params![id.root, id.name, id.config, id.revision],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .context("publication superseded")?;
        let mut settings: Settings = serde_json::from_str(&raw)?;
        if withdrawing || self.deleted(&id.root)? {
            // A disabled primary may only remove files that it owns.
            ensure!(
                matches!(settings.destination, crate::publication::Destination::Wkd),
                "disabled target"
            );
            settings.uids.clear();
        }
        let (cert, rev) = self.certificate(&id.root)?;
        ensure!(rev == id.revision, "stale publication revision");
        let copies = settings.project(&cert)?;
        let readback_only = submitted
            && matches!(
                settings.destination,
                crate::publication::Destination::Hkps(_)
            );
        let mut job = Job {
            id,
            destination: settings.destination,
            copies,
            remove: vec![],
            readback_only,
        };
        let mut active = job.active_paths()?;
        let mut stmt = self
            .db
            .prepare("SELECT filesystem_path FROM wkd_paths WHERE root=? AND name=?")?;
        for row in stmt.query_map(params![job.id.root, job.id.name], |r| r.get::<_, String>(0))? {
            let path = row?;
            if !active.remove(&path) {
                job.remove.push(path);
            }
        }
        ensure!(active.is_empty(), "WKD ownership mismatch");
        job.check()?;
        Ok(job)
    }

    pub fn receipt(&self, id: JobId, delivery: Delivery) -> Result<()> {
        self.check_enabled()?;
        let tx = self.db.unchecked_transaction()?;
        if delivery == Delivery::Verified {
            let job = self.job(id.clone())?;
            for path in job.remove {
                self.db.execute(
                    "DELETE FROM wkd_paths WHERE root=? AND name=? AND filesystem_path=?",
                    params![id.root, id.name, path],
                )?;
            }
            self.db.execute(
                "UPDATE targets SET verified=desired,verified_config=config,
                    last_error=CASE WHEN last_error IS 'withdraw-wkd' THEN 'needs-review' END
                    WHERE root=? AND name=?",
                params![id.root, id.name],
            )?;
            self.audit(&id.root, None, None, "published")?;
        } else {
            let code = match delivery {
                Delivery::Submitted => "submitted-readback-unconfirmed",
                _ => "delivery-failed",
            };
            ensure!(
                self.db.execute(
                    "UPDATE targets SET last_error=CASE WHEN last_error IS 'withdraw-wkd' THEN last_error ELSE ? END
                    WHERE root=? AND name=? AND config=? AND desired=? AND EXISTS(SELECT 1
                    FROM pending_targets p
                    WHERE p.root=targets.root AND p.name=targets.name)",
                    params![code, id.root, id.name, id.config, id.revision]
                )? == 1,
                "receipt superseded"
            );
        }
        tx.commit()?;
        Ok(())
    }
}
