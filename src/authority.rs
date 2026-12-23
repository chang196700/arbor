//! This module runs in the trusted signer process. The HTTP process has no
//! access to its data directory, credentials or administrative socket.
use crate::{
    openpgp::{
        Cert, Packet, crypto::Signer, parse::Parse, serialize::SerializeInto,
        types::ReasonForRevocation,
    },
    pgp::{self, Usage},
    protocol::*,
    util::*,
};
use anyhow::{Context, Result, bail, ensure};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::{
    cell::RefCell,
    collections::HashMap,
    fs,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

mod devices;
mod escrow;
mod issuance;
mod management;
mod recovery;
mod remote;
mod targets;
pub use management::Edit;

#[derive(Clone, Serialize, Deserialize, Default)]
pub struct Permissions {
    pub issue: Vec<Usage>,
    pub managed: bool,
    pub e_slots: u32,
    pub download: Vec<String>,
}

#[derive(Clone, Copy, Serialize, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum Reason {
    Compromised,
    Superseded,
    Retired,
}

impl Reason {
    fn pgp(self) -> ReasonForRevocation {
        match self {
            Self::Compromised => ReasonForRevocation::KeyCompromised,
            Self::Superseded => ReasonForRevocation::KeySuperseded,
            Self::Retired => ReasonForRevocation::KeyRetired,
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "command", rename_all = "snake_case", deny_unknown_fields)]
pub enum Admin {
    Info,
    Edit {
        root: String,
        changes: Edit,
    },
    Delete {
        root: String,
    },
    Restore {
        root: String,
    },
    Purge {
        root: String,
        confirm: String,
    },
    Authorize {
        name: String,
        public_key: String,
    },
    Administrators,
    Deauthorize {
        id: String,
    },
    Import {
        expected: String,
        secret: Blob,
        pass: Password,
        auto: bool,
    },
    Unlock {
        root: String,
        pass: Password,
        seconds: u64,
    },
    Lock {
        root: String,
    },
    Policy {
        root: String,
        lifetime: u64,
        window: u64,
        self_rotate: bool,
        auto: bool,
    },
    Invite {
        root: String,
        device: Option<String>,
        permissions: Permissions,
        seconds: u64,
    },
    CancelInvite {
        root: String,
        hash: String,
    },
    Approve {
        root: String,
        device: String,
        permissions: Permissions,
    },
    Assign {
        root: String,
        sub: String,
        device: String,
        usage: Usage,
        custody: Custody,
    },
    Disable {
        root: String,
        device: String,
    },
    Grant {
        root: String,
        device: String,
        sub: String,
        allow: bool,
    },
    GrantBatch {
        root: String,
        device: String,
        subs: Vec<String>,
        allow: bool,
    },
    Scope {
        root: String,
        device: String,
        permissions: Permissions,
    },
    Decide {
        root: String,
        device: String,
        id: String,
        approve: bool,
    },
    Revoke {
        root: String,
        sub: String,
        reason: Reason,
    },
    Show {
        root: String,
    },
    Export {
        root: String,
    },
    Recovery {
        resume: bool,
    },
    Reconcile {
        root: String,
        certificate: Blob,
        revision: u64,
    },
    ReviewEscrow {
        root: String,
        sub: String,
        version: u64,
        checksum: String,
    },
    Audit {
        root: String,
    },
    Target {
        root: String,
        name: String,
        settings: crate::publication::Settings,
    },
}

struct KeySlot {
    signer: Box<dyn Signer>,
    until: Option<Instant>,
}

pub struct Authority {
    pub(crate) db: Connection,
    pub(crate) home: PathBuf,
    service: String,
    keys: RefCell<HashMap<String, KeySlot>>,
    // Only the serialized signer dispatcher can supply an authenticated actor.
    administrator: RefCell<Option<String>>,
}

impl Authority {
    pub fn open(home: &Path) -> Result<Self> {
        private_dir(home)?;
        private_dir(&home.join("keys"))?;
        let path = home.join("arbor.sqlite3");
        let file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .mode(0o600)
            .open(&path)?;
        ensure!(file.metadata()?.is_file(), "invalid database path");
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
        let db = Connection::open(path)?;
        db.busy_timeout(Duration::from_secs(3))?;
        let version: u32 = db.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        ensure!(version <= 2, "newer Arbor database");
        db.execute_batch(include_str!("schema.sql"))?;
        db.execute(
            "INSERT OR IGNORE INTO server(singleton,service) VALUES (1,?)",
            [uuid()?],
        )?;
        let service = db.query_row("SELECT service FROM server", [], |r| r.get(0))?;
        let server = Self {
            db,
            home: home.to_owned(),
            service,
            keys: RefCell::default(),
            administrator: RefCell::default(),
        };
        server.finish_removals()?;
        Ok(server)
    }

    pub fn service(&self) -> &str {
        &self.service
    }
    fn check_enabled(&self) -> Result<()> {
        ensure!(!self.paused()?, "recovery mode");
        Ok(())
    }

    pub fn paused(&self) -> Result<bool> {
        Ok(self
            .db
            .query_row("SELECT paused FROM server", [], |r| r.get(0))?)
    }

    pub fn auto_unlock(&self, credentials: &Path) -> Result<Vec<String>> {
        self.check_enabled()?;
        let mut failed = Vec::new();
        for item in self
            .db
            .prepare("SELECT fp FROM roots WHERE auto=1 AND fp NOT IN (SELECT root FROM root_metadata WHERE deleted_at IS NOT NULL)")?
            .query_map([], |r| r.get::<_, String>(0))?
        {
            let fp = item?;
            let result = secret_file(&credentials.join(fingerprint(&fp)?))
                .and_then(|pass| self.unlock_root(&fp, &pass, 0));
            if result.is_err() {
                failed.push(fp);
            } else if !self.flush_revocations(&fp)?.is_empty() {
                eprintln!("some frozen subkeys still await revocation for {fp}");
            }
        }
        Ok(failed)
    }

    pub fn expire_keys(&self) {
        self.keys
            .borrow_mut()
            .retain(|_, key| key.until.is_none_or(|t| Instant::now() < t));
    }

    fn sign<T>(&self, root: &str, f: impl FnOnce(&mut dyn Signer) -> Result<T>) -> Result<T> {
        self.root_ready(root)?;
        self.expire_keys();
        let mut keys = self.keys.borrow_mut();
        let slot = keys.get_mut(root).context("primary locked")?;
        f(slot.signer.as_mut())
    }

    pub fn certificate(&self, root: &str) -> Result<(Cert, u64)> {
        let (raw, rev): (Vec<u8>, u64) = self
            .db
            .query_row("SELECT cert,rev FROM roots WHERE fp=?", [root], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .context("unknown primary")?;
        let cert = pgp::parse_cert(&Blob(raw))?;
        ensure!(
            cert.fingerprint().to_hex() == root,
            "certificate scope mismatch"
        );
        Ok((cert, rev))
    }

    fn commit_cert(&self, root: &str, cert: &Cert, revision: u64) -> Result<u64> {
        ensure!(cert.fingerprint().to_hex() == root, "wrong primary");
        let data = pgp::public_bytes(cert)?;
        ensure!(
            data.0.len() <= MAX_BODY / 2,
            "certificate exceeds supported size"
        );
        ensure!(
            self.db.execute(
                "UPDATE roots SET cert=?,rev=rev+1 WHERE fp=? AND rev=?",
                params![data.0, root, revision]
            )? == 1,
            "certificate update conflict"
        );
        self.db.execute(
            "UPDATE targets
                SET desired=?,last_error=CASE WHEN last_error IN ('needs-review','withdraw-wkd') THEN last_error END
                WHERE root=?",
            params![revision + 1, root],
        )?;
        Ok(revision + 1)
    }

    fn audit(
        &self,
        root: &str,
        device: Option<&str>,
        sub: Option<&str>,
        action: &str,
    ) -> Result<()> {
        self.db.execute(
            "INSERT INTO audit(created,root,device,sub,action) VALUES(?,?,?,?,?)",
            params![now(), root, device, sub, action],
        )?;
        if let Some(id) = self.administrator.borrow().as_deref() {
            self.db.execute(
                "INSERT INTO audit_administrators(seq,administrator) VALUES(?,?)",
                params![self.db.last_insert_rowid(), id],
            )?;
        }
        Ok(())
    }

    fn unlock_root(&self, root: &str, pass: &str, seconds: u64) -> Result<()> {
        self.root_ready(root)?;
        ensure!(seconds <= 86400, "unlock interval too long");
        let (cert, _) = self.certificate(root)?;
        let raw = fs::read(self.home.join("keys").join(fingerprint(root)?))?;
        let Packet::SecretKey(sk) = Packet::from_bytes(&raw)? else {
            bail!("invalid primary file")
        };
        let signer = pgp::prove_primary(&cert, &pgp::unlock(sk, pass)?)?;
        let until = (seconds != 0).then(|| Instant::now() + Duration::from_secs(seconds));
        self.keys.borrow_mut().insert(
            root.to_owned(),
            KeySlot {
                signer: Box::new(signer),
                until,
            },
        );
        self.audit(root, None, None, "unlock")?;
        Ok(())
    }

    pub fn admin(&self, cmd: Admin) -> Result<Value> {
        self.expire_keys();
        if let Some(root) = cmd.mutating_root() {
            ensure!(
                !self.deleted(root)?,
                "primary is disabled; restore it first"
            );
        }
        match cmd {
            Admin::Authorize { name, public_key } => self.authorize_admin(&name, &public_key),
            Admin::Administrators => self.administrators(),
            Admin::Deauthorize { id } => self.deauthorize_admin(&id),
            Admin::Edit { root, changes } => self.edit(&root, changes),
            Admin::Delete { root } => self.delete(&root),
            Admin::Restore { root } => self.restore(&root),
            Admin::Purge { root, confirm } => self.purge(&root, &confirm),
            Admin::Info => {
                let mut roots = Vec::new();
                for r in self.db.prepare("SELECT fp,rev,auto,self_rotate,lifetime,renew_window,fp IN (SELECT root
                        FROM review_roots),coalesce(label,''),deleted_at
                        FROM roots LEFT JOIN root_metadata ON root=fp
                        ORDER BY fp")?.query_map([],|r|{
                    let fp:String=r.get(0)?;
                    Ok(json!({"primary":fp,"revision":r.get::<_,u64>(1)?,"auto":r.get::<_,bool>(2)?,
                        "self_rotate":r.get::<_,bool>(3)?,"unlocked":self.keys.borrow().contains_key(&fp),
                        "lifetime":r.get::<_,u64>(4)?,"window":r.get::<_,u64>(5)?,"needs_review":r.get::<_,bool>(6)?,
                        "label":r.get::<_,String>(7)?,"deleted_at":r.get::<_,Option<u64>>(8)?}))
                })?{roots.push(r?);}
                Ok(json!({"service":self.service,"paused":self.paused()?,"roots":roots}))
            }
            Admin::Import {
                expected,
                secret,
                pass,
                auto,
            } => {
                self.check_enabled()?;
                self.finish_removals()?;
                let (cert, protected) = pgp::import(&secret.0, &pass)?;
                let fp = cert.fingerprint().to_hex();
                ensure!(fingerprint(&expected)? == fp, "wrong primary");
                let path = self.home.join("keys").join(&fp);
                let tx = self.db.unchecked_transaction()?;
                let public = pgp::public_bytes(&cert)?;
                ensure!(public.0.len() <= MAX_BODY / 2, "certificate too large");
                self.db
                    .execute(
                        "INSERT INTO roots(fp,cert,auto) VALUES(?,?,?)",
                        params![fp, public.0, auto],
                    )
                    .context("primary already imported")?;
                ensure!(!path.exists(), "key file already exists");
                write_atomic(&path, &Packet::SecretKey(protected).to_vec()?, false)?;
                self.audit(&fp, None, None, "import")?;
                tx.commit()?;
                Ok(json!({"primary":fp,"revision":1,"unlocked":false}))
            }
            Admin::Unlock {
                root,
                pass,
                seconds,
            } => {
                ensure!(seconds > 0, "manual unlock requires a timeout");
                self.unlock_root(&root, &pass, seconds)?;
                let pending = self.flush_revocations(&root)?;
                Ok(json!({"unlocked":true,"pending_revocations":pending}))
            }
            Admin::Lock { root } => {
                self.certificate(&root)?;
                self.keys.borrow_mut().remove(&root);
                self.audit(&root, None, None, "lock")?;
                Ok(json!({"locked":true}))
            }
            Admin::Policy {
                root,
                lifetime,
                window,
                self_rotate,
                auto,
            } => {
                ensure!(
                    window > 0 && window < lifetime && lifetime <= 315360000,
                    "invalid policy durations"
                );
                let tx = self.db.unchecked_transaction()?;
                ensure!(self.db.execute("UPDATE roots SET auto=?,lifetime=?,renew_window=?,self_rotate=?,policy=policy+1
                        WHERE fp=?",params![auto,lifetime,window,self_rotate,root])?==1,"unknown primary");
                self.db.execute("DELETE FROM operations WHERE root=? AND status IN ('pending','approved','ready')",[&root])?;
                self.db
                    .execute("DELETE FROM invites WHERE root=?", [&root])?;
                self.audit(&root, None, None, "policy")?;
                tx.commit()?;
                if !auto {
                    self.keys.borrow_mut().remove(&root);
                }
                Ok(json!({"updated":true}))
            }
            Admin::Revoke { root, sub, reason } => self.freeze(&root, &sub, reason),
            Admin::Target {
                root,
                name,
                settings,
            } => self.configure_target(&root, &name, settings),
            Admin::Recovery { resume } => self.recovery(resume),
            Admin::Reconcile {
                root,
                certificate,
                revision,
            } => self.reconcile(&root, &certificate, revision),
            Admin::ReviewEscrow {
                root,
                sub,
                version,
                checksum,
            } => self.review_escrow(&root, &sub, version, &checksum),
            Admin::Export { root } => {
                Ok(json!({"certificate":pgp::public_bytes(&self.certificate(&root)?.0)?}))
            }
            Admin::Audit { root } => {
                let rows = self
                    .db
                    .prepare(
                        "SELECT created,device,sub,action,administrator
                        FROM audit LEFT JOIN audit_administrators USING(seq)
                        WHERE root=? OR root='*'
                        ORDER BY seq DESC LIMIT 500",
                    )?
                    .query_map([root], |r| {
                        Ok(json!({
                            "time":r.get::<_,u64>(0)?, "device":r.get::<_,Option<String>>(1)?,
                            "sub":r.get::<_,Option<String>>(2)?, "action":r.get::<_,String>(3)?,
                            "administrator":r.get::<_,Option<String>>(4)?
                        }))
                    })?
                    .collect::<rusqlite::Result<Vec<_>>>()?;
                Ok(json!(rows))
            }
            cmd => self.manage(cmd),
        }
    }

    fn freeze(&self, root: &str, sub: &str, reason: Reason) -> Result<Value> {
        let tx = self.db.unchecked_transaction()?;
        let (cert, _) = self.certificate(root)?;
        let key = pgp::find(&cert, sub)?;
        if pgp::revoked(&cert, sub)? {
            return Ok(json!({"revoked":true}));
        }
        // Imported legacy subkeys may have no registered device. Record a
        // durable freeze independently of device ownership in all cases.
        let fp = key.fingerprint().to_hex();
        self.db.execute(
            "INSERT INTO pending_revocations(root,sub,reason)
                VALUES (?,?,?) ON CONFLICT(root,sub) DO NOTHING",
            params![root, fp, serde_json::to_string(&reason)?],
        )?;
        self.db.execute(
            "UPDATE subjects SET frozen='revocation' WHERE root=? AND fp=?",
            params![root, sub],
        )?;
        self.db.execute(
            "DELETE
                FROM operations
                WHERE root=? AND (sub=? OR old=?) AND status IN ('ready','pending','approved')",
            params![root, sub, sub],
        )?;
        self.abort_rotation(root, sub)?;
        self.db.execute(
            "DELETE FROM grants WHERE root=? AND sub=?",
            params![root, sub],
        )?;
        self.audit(root, None, Some(sub), "freeze")?;
        tx.commit()?;
        self.expire_keys();
        if !self.paused()? && self.keys.borrow().contains_key(root) {
            self.apply_revocation(root, sub)?;
        }
        Ok(json!({"frozen":true,"revoked":pgp::revoked(&self.certificate(root)?.0,sub)?}))
    }

    fn abort_rotation(&self, root: &str, sub: &str) -> Result<()> {
        // Retain the issuance history, but release the unique reservation
        // on the older key. A delayed confirmation must not revoke it.
        self.db.execute(
            "UPDATE operations SET status='interrupted'
                         WHERE root=? AND (sub=? OR old=?) AND status='confirm'",
            params![root, sub, sub],
        )?;
        Ok(())
    }

    fn apply_revocation(&self, root: &str, sub: &str) -> Result<()> {
        let tx = self.db.unchecked_transaction()?;
        let (c, rev) = self.certificate(root)?;
        let reason: String = self.db.query_row(
            "SELECT reason FROM pending_revocations WHERE root=? AND sub=?",
            params![root, sub],
            |r| r.get(0),
        )?;
        let reason: Reason = serde_json::from_str(&reason)?;
        let cert = self.sign(root, |p| pgp::revoke(&c, p, sub, reason.pgp()))?;
        self.commit_cert(root, &cert, rev)?;
        self.db.execute(
            "UPDATE subjects SET revoked=1 WHERE root=? AND fp=?",
            params![root, sub],
        )?;
        self.db.execute(
            "DELETE FROM pending_revocations WHERE root=? AND sub=?",
            params![root, sub],
        )?;
        self.audit(root, None, Some(sub), "revoke")?;
        tx.commit()?;
        Ok(())
    }

    pub fn flush_revocations(&self, root: &str) -> Result<Vec<String>> {
        let ids = self
            .db
            .prepare("SELECT sub FROM pending_revocations WHERE root=?")?
            .query_map([root], |r| r.get::<_, String>(0))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(ids
            .into_iter()
            .filter(|id| self.apply_revocation(root, id).is_err())
            .collect())
    }

    pub fn handle(&self, envelope: Envelope) -> Result<Reply> {
        self.check_enabled()?;
        let req = envelope.verify(&self.service)?;
        let tx = self.db.unchecked_transaction()?;
        self.db
            .execute("DELETE FROM nonces WHERE deadline<?", [now()])?;
        self.db
            .execute(
                "INSERT INTO nonces(device,nonce,deadline) VALUES(?,?,?)",
                params![req.device, req.nonce, req.time + REQUEST_SKEW],
            )
            .context("request replay")?;
        tx.commit()?;
        let tx = self.db.unchecked_transaction()?;
        let answer = self.dispatch(&req, &envelope.identity)?;
        tx.commit()?;
        Ok(answer)
    }

    fn dispatch(&self, r: &Request, identity: &Blob) -> Result<Reply> {
        self.root_ready(&r.primary)?;
        if let Action::Enroll { invitation } = &r.action {
            return self.enroll(r, identity, invitation.as_deref());
        }
        let record = self.device(&r.primary, &r.device)?;
        ensure!(record.key == identity.0, "device key mismatch");
        if record.state == "pending" && matches!(r.action, Action::Status) {
            return Ok(Reply::Pending {
                id: r.device.clone(),
            });
        }
        ensure!(record.state == "active", "registration inactive");
        ensure!(
            matches!(r.action, Action::Status) || r.authorization == record.auth,
            "authorization changed; refresh first"
        );
        match &r.action {
            Action::Status => Ok(Reply::Active {
                state: self.snapshot(r)?,
            }),
            Action::Prepare { intent } => self.prepare(r, &record, intent),
            Action::Complete {
                id,
                nonce,
                proof,
                old,
            } => self.complete(r, &record, id, nonce, proof, old.as_ref()),
            Action::Result { id } => self.result(r, id),
            Action::ConfirmRotation { id, sub } => self.confirm_rotation(r, &record, id, sub),
            Action::Stage { .. } | Action::ConfirmUpload { .. } | Action::Download { .. } => {
                self.escrow(r)
            }
            _ => bail!("unknown request"),
        }
    }
}
