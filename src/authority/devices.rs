use super::*;

use crate::openpgp::cert::amalgamation::ValidateAmalgamation;

pub(super) struct Device {
    pub key: Vec<u8>,
    pub state: String,
    pub permissions: Permissions,
    pub auth: u64,
}

impl Authority {
    pub(super) fn device(&self, root: &str, id: &str) -> Result<Device> {
        let (key, state, auth, p): (Vec<u8>, String, u64, String) = self
            .db
            .query_row(
                "SELECT pub,state,auth,permissions FROM devices WHERE root=? AND id=?",
                params![root, id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .context("unknown device")?;
        Ok(Device {
            key,
            state,
            auth,
            permissions: if p == "{}" {
                Permissions::default()
            } else {
                serde_json::from_str(&p)?
            },
        })
    }

    fn check_access(&self, root: &str, sub: &str) -> Result<()> {
        self.escrow_ready(root, sub)?;
        let usage: String = self
            .db
            .query_row(
                "SELECT usage FROM subjects WHERE root=? AND fp=?
             AND custody='managed' AND frozen IS NULL AND revoked=0",
                params![root, sub],
                |row| row.get(0),
            )
            .context("no such active managed subkey")?;
        let (cert, _) = self.certificate(root)?;
        pgp::verify_existing(&cert, sub, serde_json::from_value(Value::String(usage))?)
    }

    fn activate(&self, root: &str, id: &str, scope: &Permissions) -> Result<()> {
        let mut p = scope.clone();
        let download = std::mem::take(&mut p.download);
        self.root_ready(root)?;
        ensure!(
            self.db.execute(
                "UPDATE devices SET state='active',permissions=?,auth=auth+1
                WHERE root=? AND id=? AND state IN ('pending','review')",
                params![serde_json::to_string(&p)?, root, id]
            )? == 1,
            "not a pending device"
        );
        for fp in &download {
            self.check_access(root, fp)?;
            self.db
                .execute("INSERT INTO grants VALUES(?,?,?)", params![root, id, fp])?;
        }
        self.audit(root, Some(id), None, "activate")
    }

    pub(super) fn enroll(
        &self,
        r: &Request,
        identity: &Blob,
        token: Option<&str>,
    ) -> Result<Reply> {
        let root = &r.primary;
        let id = &r.device;
        let (cert, _) = self.certificate(root)?;
        pgp::live(&cert)?;
        let count: u64 = self.db.query_row(
            "SELECT count(*) FROM devices WHERE root=? AND state='pending'",
            [root],
            |row| row.get(0),
        )?;
        ensure!(count < 512 || token.is_some(), "pending device limit");
        self.db
            .execute(
                "INSERT INTO devices(root,id,pub,state) VALUES(?,?,?,'pending')",
                params![root, id, identity.0],
            )
            .context("already registered; use status")?;
        if let Some(token) = token {
            let hash = digest(token);
            let scope: String = self
                .db
                .query_row(
                    "DELETE
                    FROM invites
                    WHERE hash=? AND root=? AND (device IS NULL OR device=?) AND deadline>?
                    RETURNING permissions",
                    params![hash, root, id, now()],
                    |row| row.get(0),
                )
                .context("invalid or expired invitation")?;
            self.activate(root, id, &serde_json::from_str(&scope)?)?;
            Ok(Reply::Active {
                state: self.snapshot(r)?,
            })
        } else {
            self.audit(root, Some(id), None, "requested")?;
            Ok(Reply::Pending { id: id.to_owned() })
        }
    }

    pub(super) fn snapshot(&self, r: &Request) -> Result<Snapshot> {
        let root = &r.primary;
        let (cert, revision) = self.certificate(root)?;
        let mut keys = Vec::new();
        let mut stmt=self.db.prepare("SELECT fp,usage,custody,frozen IS NOT NULL,revoked,owner IS ?2,
        EXISTS(SELECT 1 FROM grants WHERE root=?1 AND sub=s.fp AND device=?2),
        coalesce((SELECT version FROM escrow WHERE root=?1 AND sub=s.fp AND active=1),0),
        EXISTS(SELECT 1 FROM operations WHERE root=?1 AND (old=s.fp OR sub=s.fp) AND status='confirm')
        FROM subjects s WHERE root=?1 AND (owner=?2 OR EXISTS(SELECT 1 FROM grants WHERE root=?1 AND sub=s.fp AND device=?2)) ORDER BY fp")?;
        let mut rows = stmt.query(params![root, r.device])?;
        let policy = pgp::policy();
        while let Some(row) = rows.next()? {
            let sub: String = row.get(0)?;
            let (algorithm, algorithm_id, expires) = if let Ok(key) = pgp::find(&cert, &sub) {
                let expires = cert
                    .keys()
                    .subkeys()
                    .find(|k| k.key().fingerprint().to_hex() == sub)
                    .and_then(|k| k.with_policy(&policy, None).ok())
                    .and_then(|k| k.key_expiration_time())
                    .map(pgp::timestamp)
                    .transpose()?;
                (pgp::describe(&key), u8::from(key.pk_algo()), expires)
            } else {
                let k = pgp::compat::find(&cert, &sub)?;
                (k.algorithm.to_owned(), 8, k.expires)
            };
            keys.push(Subject {
                sub,
                algorithm,
                algorithm_id,
                usage: serde_json::from_value(Value::String(row.get(1)?))?,
                custody: serde_json::from_value(Value::String(row.get(2)?))?,
                frozen: row.get(3)?,
                revoked: row.get(4)?,
                owner: row.get(5)?,
                downloadable: row.get(6)?,
                version: row.get(7)?,
                replacing: row.get(8)?,
                expires,
            });
        }
        let pending_publications = self.db.query_row(
            "SELECT count(*) FROM pending_targets WHERE root=?",
            [root],
            |x| x.get(0),
        )?;
        let window =
            self.db
                .query_row("SELECT renew_window FROM roots WHERE fp=?", [root], |x| {
                    x.get(0)
                })?;
        Ok(Snapshot {
            authorization: self.device(root, &r.device)?.auth,
            certificate: pgp::public_bytes(&cert)?,
            revision,
            keys,
            window,
            pending_publications,
        })
    }

    pub(super) fn add_subject(
        &self,
        root: &str,
        dev: &str,
        sub: &str,
        usage: Usage,
        kind: Custody,
    ) -> Result<()> {
        let u = serde_json::to_value(usage)?;
        let k = serde_json::to_value(kind)?;
        self.db.execute(
            "INSERT INTO subjects(root,fp,owner,usage,custody) VALUES(?,?,?,?,?)",
            params![root, sub, dev, u.as_str(), k.as_str()],
        )?;
        Ok(())
    }

    fn invalidate(&self, root: &str, device: &str) -> Result<()> {
        self.db.execute(
            "UPDATE devices SET auth=auth+1 WHERE root=? AND id=?",
            params![root, device],
        )?;
        self.db.execute(
            "DELETE
                FROM operations
                WHERE root=? AND device=? AND status IN ('ready','pending','approved')",
            params![root, device],
        )?;
        Ok(())
    }

    fn grant_batch(
        &self,
        root: &str,
        device: &str,
        subs: Vec<String>,
        allow: bool,
    ) -> Result<Value> {
        ensure!(!subs.is_empty(), "missing grant fingerprints");
        ensure!(
            self.device(root, device)?.state == "active",
            "inactive device"
        );
        if allow {
            self.root_ready(root)?;
        }
        for sub in &subs {
            if allow {
                self.check_access(root, sub)?;
                self.db
                    .execute(
                        "INSERT INTO grants VALUES (?,?,?)",
                        params![root, device, sub],
                    )
                    .context("duplicate grant")?;
            } else {
                ensure!(
                    self.db.execute(
                        "DELETE FROM grants WHERE root=? AND device=? AND sub=?",
                        params![root, device, sub]
                    )? == 1,
                    "not granted"
                );
            }
            self.audit(
                root,
                Some(device),
                Some(sub),
                if allow { "grant" } else { "withdraw" },
            )?;
        }
        self.invalidate(root, device)?;
        Ok(json!({"allowed":allow,"subkeys":subs}))
    }

    pub(super) fn manage(&self, cmd: Admin) -> Result<Value> {
        let tx = self.db.unchecked_transaction()?;
        let value = match cmd {
            Admin::Invite {
                root,
                device,
                permissions,
                seconds,
            } => {
                self.root_ready(&root)?;
                ensure!(
                    (1..=604800).contains(&seconds),
                    "invitation duration outside 1s..7d"
                );
                if let Some(d) = &device {
                    ensure!(valid_id(d), "invalid device fingerprint");
                }
                for fp in &permissions.download {
                    self.check_access(&root, fp)?;
                }
                let token = uuid()?;
                let hash = digest(&token);
                let end = now() + seconds;
                self.db.execute(
                    "INSERT INTO invites VALUES(?,?,?,?,?)",
                    params![
                        hash,
                        root,
                        device,
                        end,
                        serde_json::to_string(&permissions)?
                    ],
                )?;
                self.audit(&root, device.as_deref(), None, "invite")?;
                json!({"invitation":token,"hash":hash,"expires":end})
            }
            Admin::CancelInvite { root, hash } => {
                ensure!(
                    self.db.execute(
                        "DELETE FROM invites WHERE root=? AND hash=?",
                        params![root, hash]
                    )? == 1,
                    "unknown invitation"
                );
                self.audit(&root, None, None, "cancel-invite")?;
                json!({"cancelled":true})
            }
            Admin::Approve {
                root,
                device,
                permissions,
            } => {
                self.check_enabled()?;
                self.activate(&root, &device, &permissions)?;
                json!({"approved":device})
            }
            Admin::Disable { root, device } => {
                ensure!(
                    self.db.execute(
                        "UPDATE devices SET state='disabled' WHERE root=? AND id=?",
                        params![root, device]
                    )? == 1,
                    "unknown device"
                );
                self.invalidate(&root, &device)?;
                self.db.execute(
                    "DELETE FROM grants WHERE root=? AND device=?",
                    params![root, device],
                )?;
                self.db.execute(
                    "DELETE FROM invites WHERE root=? AND device=?",
                    params![root, device],
                )?;
                self.audit(&root, Some(&device), None, "disable")?;
                let owned = self
                    .db
                    .prepare("SELECT fp FROM subjects WHERE root=? AND owner=? AND revoked=0")?
                    .query_map(params![root, device], |r| r.get::<_, String>(0))?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                let downloaded = self
                    .db
                    .prepare(
                        "SELECT DISTINCT sub FROM audit
                     WHERE root=? AND device=? AND action='download'",
                    )?
                    .query_map(params![root, device], |r| r.get::<_, String>(0))?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                json!({"disabled":device,"review_owned":owned,"review_downloads":downloaded})
            }
            Admin::Grant {
                root,
                device,
                sub,
                allow,
            } => self.grant_batch(&root, &device, vec![sub], allow)?,
            Admin::GrantBatch {
                root,
                device,
                subs,
                allow,
            } => self.grant_batch(&root, &device, subs, allow)?,
            Admin::Scope {
                root,
                device,
                permissions,
            } => {
                self.root_ready(&root)?;
                ensure!(
                    permissions.download.is_empty(),
                    "change existing downloads with grant"
                );
                ensure!(
                    self.db.execute(
                        "UPDATE devices SET permissions=? WHERE root=? AND id=? AND state='active'",
                        params![serde_json::to_string(&permissions)?, root, device]
                    )? == 1,
                    "inactive device"
                );
                self.invalidate(&root, &device)?;
                self.audit(&root, Some(&device), None, "set-issue-scope")?;
                json!({"device":device,"issuance":permissions})
            }
            Admin::Assign {
                root,
                sub,
                device,
                usage,
                custody,
            } => {
                self.check_enabled()?;
                ensure!(
                    self.device(&root, &device)?.state == "active",
                    "inactive device"
                );
                let (c, _) = self.certificate(&root)?;
                let key = pgp::find(&c, &sub)?;
                pgp::check_algorithm(&key, usage, true)?;
                pgp::verify_existing(&c, &sub, usage)?;
                ensure!(
                    custody != Custody::Card || usage == Usage::E,
                    "only encryption subkeys may be card-managed"
                );
                ensure!(
                    custody != Custody::Card || key.version() == 4,
                    "unsupported card version"
                );
                ensure!(
                    !self.db.query_row(
                        "SELECT EXISTS(SELECT 1 FROM pending_revocations WHERE root=? AND sub=?)",
                        params![root, sub],
                        |r| r.get::<_, bool>(0)
                    )?,
                    "frozen"
                );
                let assigned=custody==Custody::Managed && self.db.execute(
                    "UPDATE subjects SET owner=? WHERE root=? AND fp=? AND owner IS NULL AND custody='managed' AND usage=? AND frozen IS NULL AND revoked=0",
                    params![device,root,sub,serde_json::to_value(usage)?.as_str()])?==1;
                if !assigned {
                    self.add_subject(&root, &device, &sub, usage, custody)?;
                }
                self.audit(&root, Some(&device), Some(&sub), "assign-existing")?;
                json!({"assigned":sub})
            }
            Admin::Decide {
                root,
                device,
                id,
                approve,
            } => {
                self.check_enabled()?;
                let dev = self.device(&root, &device)?;
                ensure!(dev.state == "active", "device inactive");
                let policy: u64 =
                    self.db
                        .query_row("SELECT policy FROM roots WHERE fp=?", [&root], |r| r.get(0))?;
                let status: String = self
                    .db
                    .query_row(
                        "SELECT status
                        FROM operations
                        WHERE root=? AND device=? AND id=? AND old IS NOT NULL
                        AND (status='confirm' OR deadline>?)",
                        params![root, device, id, now()],
                        |r| r.get(0),
                    )
                    .context("no active replacement request")?;
                ensure!(
                    matches!(status.as_str(), "pending" | "confirm"),
                    "no pending rotation"
                );
                if !approve {
                    ensure!(
                        status == "pending",
                        "new key already issued; revoke explicitly"
                    );
                    self.db.execute("UPDATE operations SET status='rejected' WHERE root=? AND device=? AND id=?",params![root,device,id])?;
                } else {
                    self.db.execute(
                        "UPDATE operations SET status=?,auth=?,policy=?,deadline=?
                            WHERE root=? AND device=? AND id=?",
                        params![
                            if status == "pending" {
                                "approved"
                            } else {
                                "confirm"
                            },
                            dev.auth,
                            policy,
                            now() + 86400,
                            root,
                            device,
                            id
                        ],
                    )?;
                }
                self.audit(
                    &root,
                    Some(&device),
                    None,
                    if approve {
                        "approve-rotation"
                    } else {
                        "deny-rotation"
                    },
                )?;
                json!({"approved":approve})
            }
            Admin::Show { root } => self.show(&root)?,
            _ => bail!("unexpected admin command"),
        };
        tx.commit()?;
        Ok(value)
    }

    fn show(&self, root: &str) -> Result<Value> {
        let (cert, revision) = self.certificate(root)?;
        let (label, deleted_at): (String, Option<u64>) = self
            .db
            .query_row(
                "SELECT label,deleted_at FROM root_metadata WHERE root=?",
                [root],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?
            .unwrap_or_default();
        let expiry = cert
            .with_policy(&pgp::policy(), None)
            .ok()
            .and_then(|v| v.primary_key().key_expiration_time())
            .map(pgp::timestamp)
            .transpose()?;
        let mut result = json!({"primary":root,"revision":revision,"version":cert.primary_key().key().version(),
            "label":label,"deleted_at":deleted_at,"primary_expires":expiry,
            "revoked_uids":cert.userids().filter(|u|matches!(u.revocation_status(&pgp::policy(), None), crate::openpgp::types::RevocationStatus::Revoked(_))).map(|u|u.userid().to_string()).collect::<Vec<_>>(),
            "uids":cert.userids().map(|u|u.userid().to_string()).collect::<Vec<_>>(),
            "subkeys":cert.keys().subkeys().map(|k|json!({"fingerprint":k.key().fingerprint().to_hex(),"algorithm":pgp::describe(k.key()),"algorithm_id":u8::from(k.key().pk_algo())})).collect::<Vec<_>>()});
        for k in pgp::compat::keys(&cert)? {
            result["subkeys"].as_array_mut().context("invalid subkey list")?.push(json!({"fingerprint":k.fp,"algorithm":k.algorithm,"algorithm_id":8,"version":5,"gpg_only":true,"revoked":k.revoked}));
        }
        for (table, cols) in [
            ("devices", "id,state,permissions,auth"),
            ("subjects", "fp,owner,usage,custody,frozen,revoked"),
            ("grants", "device,sub"),
            ("operations", "id,device,sub,old,status,deadline,revision"),
            ("pending_revocations", "sub,reason"),
            (
                "targets",
                "name,settings,config,desired,verified,verified_config,last_error",
            ),
            ("review_escrow", "sub,version"),
        ] {
            let mut stmt = self
                .db
                .prepare(&format!("SELECT {cols} FROM {table} WHERE root=?"))?;
            let entries = stmt
                .query_map([root], |row| {
                    let mut item = json!({});
                    for (i, col) in cols.split(',').enumerate() {
                        use rusqlite::types::ValueRef;
                        item[col] = match row.get_ref(i)? {
                            ValueRef::Integer(n) => json!(n),
                            ValueRef::Text(s) if matches!(col, "permissions" | "settings") => {
                                serde_json::from_slice(s).unwrap_or(Value::Null)
                            }
                            ValueRef::Text(s) => json!(String::from_utf8_lossy(s)),
                            _ => Value::Null,
                        };
                    }
                    Ok(item)
                })?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            result[table] = json!(entries);
        }
        let escrow=self.db.prepare("SELECT sub,version,active,ciphertext FROM escrow WHERE root=?")?.query_map([root],|r|{
            let raw:Vec<u8>=r.get(3)?;
            Ok(json!({"sub":r.get::<_,String>(0)?,"version":r.get::<_,u64>(1)?,"active":r.get::<_,bool>(2)?,"checksum":digest(raw)}))
        })?.collect::<rusqlite::Result<Vec<_>>>()?;
        result["escrow"] = json!(escrow);
        Ok(result)
    }
}
