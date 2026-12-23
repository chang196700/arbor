use super::{devices::Device, *};
use crate::openpgp::{cert::amalgamation::ValidateAmalgamation, packet::Signature};
use pgp::{PublicSub, challenge};

const PENDING: &str = "pending";
const CONFIRM: &str = "confirm";
const DONE: &str = "done";

struct Authorization {
    key: PublicSub,
    old: Option<PublicSub>,
    auto_rotate: bool,
    policy: u64,
    limit: u64,
}

fn prove(
    cert: &Cert,
    key: &PublicSub,
    usage: Usage,
    proof: &Proof,
    expected: Option<String>,
    message: &[u8],
) -> Result<Option<Signature>> {
    match (usage, proof, expected) {
        (Usage::E, Proof::Decrypted(secret), Some(hash)) => {
            ensure!(
                secret.len() == 64
                    && openssl::memcmp::eq(digest(secret).as_bytes(), hash.as_bytes()),
                "invalid decryption proof"
            );
            Ok(None)
        }
        (Usage::S | Usage::A, Proof::Signed(sig), None) => {
            Ok(Some(pgp::verify_proof(cert, key, sig, message)?))
        }
        _ => bail!("wrong proof type"),
    }
}

impl Authority {
    fn owned(
        &self,
        r: &Request,
        cert: &Cert,
        sub: &str,
        usage: Usage,
        custody: Custody,
    ) -> Result<PublicSub> {
        let u = serde_json::to_value(usage)?;
        let c = serde_json::to_value(custody)?;
        let ok: bool = self.db.query_row(
            "SELECT EXISTS(SELECT 1
                FROM subjects
                WHERE root=? AND fp=? AND owner=? AND usage=? AND custody=? AND revoked=0
                AND frozen IS NULL)",
            params![r.primary, sub, r.device, u.as_str(), c.as_str()],
            |row| row.get(0),
        )?;
        ensure!(ok, "subkey not owned, wrong usage or key frozen");
        pgp::verify_existing(cert, sub, usage)?;
        pgp::find(cert, sub)
    }

    fn authorize(
        &self,
        r: &Request,
        d: &Device,
        intent: &Intent,
        cert: &Cert,
    ) -> Result<Authorization> {
        let root = &r.primary;
        let pk = cert.primary_key().key();
        let key = pgp::parse_public(&intent.public)?;
        let sub = key.fingerprint().to_hex();
        ensure!(
            sub != r.device,
            "device authentication key must be kept separate"
        );
        ensure!(
            pk.version() == key.version() && pk.fingerprint() != key.fingerprint(),
            "invalid key version or role"
        );
        ensure!(
            pgp::timestamp(key.creation_time())? <= now(),
            "future creation time"
        );
        ensure!(
            intent.custody == Custody::Local
                || intent.usage == Usage::E
                || (intent.custody == Custody::Managed && intent.change == Change::Renew),
            "only encryption subkeys may be managed or on card"
        );
        ensure!(
            intent.custody != Custody::Card || key.version() == 4,
            "only v4 card keys"
        );
        let renewal = intent.change == Change::Renew;
        pgp::check_algorithm(&key, intent.usage, renewal)?;
        if !renewal {
            ensure!(
                !cert
                    .keys()
                    .any(|k| k.key().fingerprint() == key.fingerprint()),
                "already bound"
            );
        }
        let (auto_rotate, policy, lifetime, window): (bool, u64, u64, u64) = self.db.query_row(
            "SELECT self_rotate,policy,lifetime,renew_window FROM roots WHERE fp=?",
            [root],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )?;
        let p = pgp::policy();
        pgp::live(cert)?;
        let valid = cert.with_policy(&p, None)?;
        let mut limit = now().checked_add(lifetime).context("invalid lifetime")?;
        let primary_expiry = valid
            .primary_key()
            .key_expiration_time()
            .map(pgp::timestamp)
            .transpose()?;
        if let Some(end) = primary_expiry {
            limit = limit.min(end);
        }
        ensure!(limit > now(), "expired primary");
        let old = match &intent.change {
            Change::Issue => {
                ensure!(
                    d.permissions.issue.contains(&intent.usage),
                    "device not authorized to issue this usage"
                );
                if intent.custody == Custody::Managed {
                    ensure!(d.permissions.managed, "no escrow permission");
                }
                let limit = if intent.usage == Usage::E {
                    d.permissions.e_slots
                } else {
                    1
                };
                let usage = serde_json::to_value(intent.usage)?;
                let issued: u32 = self.db.query_row(
                    "SELECT count(*)
                        FROM subjects s
                        WHERE s.root=? AND s.owner=? AND s.usage=? AND NOT EXISTS(SELECT 1
                        FROM operations o
                        WHERE o.root=s.root AND o.sub=s.fp AND o.old IS NOT NULL
                        AND o.status IN ('done','confirm','interrupted'))",
                    params![root, r.device, usage.as_str()],
                    |row| row.get(0),
                )?;
                ensure!(
                    issued < limit,
                    "initial issuance limit reached; request a rotation"
                );
                None
            }
            Change::Renew => {
                let existing = self.owned(r, cert, &sub, intent.usage, intent.custody)?;
                ensure!(existing == key, "public key changed");
                let ka = cert
                    .keys()
                    .subkeys()
                    .find(|k| k.key().fingerprint() == key.fingerprint())
                    .context("not bound")?
                    .with_policy(&p, None)?;
                let end = pgp::timestamp(ka.key_expiration_time().context("key does not expire")?)?;
                ensure!(end <= now() + window, "outside renewal window");
                ensure!(
                    primary_expiry.is_none_or(|expiry| end < expiry),
                    PRIMARY_EXPIRY_LIMIT
                );
                ensure!(limit > end, LIFETIME_LIMIT);
                ensure!(
                    !self.has_open_rotation(root, &sub)?,
                    "replacement already signed"
                );
                None
            }
            Change::Rotate { old } => {
                ensure!(
                    intent.custody != Custody::Managed,
                    "shared keys need separate issuance and grants"
                );
                ensure!(
                    !self.has_open_rotation(root, old)?,
                    "complete the previous rotation first"
                );
                Some(self.owned(r, cert, old, intent.usage, intent.custody)?)
            }
        };
        Ok(Authorization {
            key,
            old,
            auto_rotate,
            policy,
            limit,
        })
    }

    fn has_open_rotation(&self, root: &str, sub: &str) -> Result<bool> {
        Ok(self.db.query_row(
            "SELECT EXISTS(SELECT 1 FROM operations
              WHERE root=? AND (sub=? OR old=?) AND status='confirm')",
            params![root, sub, sub],
            |x| x.get(0),
        )?)
    }

    pub(super) fn prepare(&self, r: &Request, d: &Device, intent: &Intent) -> Result<Reply> {
        ensure!(valid_id(&intent.id), "invalid operation identifier");
        let root = &r.primary;
        let device = &r.device;
        let id = &intent.id;
        self.db.execute(
            "DELETE FROM operations WHERE status IN ('ready','pending','approved') AND deadline<=?",
            [now()],
        )?;
        let current: Option<(String, String, u64, u64)> = self
            .db
            .query_row(
                "SELECT intent,status,auth,policy FROM operations
             WHERE root=? AND device=? AND id=?",
                params![root, device, id],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .optional()?;
        let encoded = serde_json::to_string(intent)?;
        if let Some((prev, status, _, _)) = &current {
            ensure!(prev == &encoded, "operation id conflict");
            if matches!(status.as_str(), CONFIRM | DONE) {
                return self.result(r, id);
            }
            ensure!(
                !matches!(status.as_str(), "rejected" | "interrupted"),
                "operation rejected"
            );
        }
        let (cert, _) = self.certificate(root)?;
        let Authorization {
            key,
            old,
            auto_rotate,
            policy,
            limit,
        } = self.authorize(r, d, intent, &cert)?;
        let sub = key.fingerprint().to_hex();
        let need_admin = old.is_some() && !auto_rotate;
        if let Some((_, status, auth, epoch)) = &current {
            ensure!(*auth == d.auth && *epoch == policy, "stale authorization");
            if status == PENDING {
                return Ok(Reply::Pending { id: id.clone() });
            }
        } else {
            let count: usize = self.db.query_row(
                "SELECT count(*)
                    FROM operations
                    WHERE root=? AND device=? AND status IN ('ready','pending','approved')",
                params![root, device],
                |row| row.get(0),
            )?;
            ensure!(count < 32, "too many pending operations");
            self.db.execute(
                "INSERT INTO operations(root,device,id,sub,old,intent,auth,policy,status,deadline)
                    VALUES (?,?,?,?,?,?,?,?,?,?)",
                params![
                    root,
                    device,
                    id,
                    sub,
                    old.as_ref().map(|k| k.fingerprint().to_hex()),
                    encoded,
                    d.auth,
                    policy,
                    if need_admin { PENDING } else { "approved" },
                    now() + 86400
                ],
            )?;
            if need_admin {
                self.audit(root, Some(device), Some(&sub), "request-rotation")?;
                return Ok(Reply::Pending { id: id.clone() });
            }
        }
        let ticket = Ticket {
            service: self.service.clone(),
            primary: root.clone(),
            device: device.clone(),
            intent: intent.clone(),
            sub,
            expires: limit,
            authorization: d.auth,
            policy,
            nonce: uuid()?,
            deadline: now() + PROOF_TTL,
            require_old: old.is_some() && auto_rotate,
        };
        let mut expected = None;
        let mut expected_old = None;
        let mut c = Challenges {
            ticket,
            encrypted: None,
            previous: None,
        };
        if intent.usage == Usage::E {
            let (ch, hash) = challenge::seal(&key, &c.ticket.proof_bytes(false)?)?;
            c.encrypted = Some(ch);
            expected = Some(hash);
            if let Some(old) = old.filter(|_| c.ticket.require_old) {
                let (ch, hash) = challenge::seal(&old, &c.ticket.proof_bytes(true)?)?;
                c.previous = Some(ch);
                expected_old = Some(hash);
            }
        }
        self.db.execute(
            "UPDATE operations SET status='ready',challenge=?,expect=?,expect_old=?
                WHERE root=? AND device=? AND id=?",
            params![
                serde_json::to_string(&c.ticket)?,
                expected,
                expected_old,
                root,
                device,
                id
            ],
        )?;
        Ok(Reply::Challenge { data: Box::new(c) })
    }

    pub(super) fn complete(
        &self,
        r: &Request,
        d: &Device,
        id: &str,
        nonce: &str,
        proof: &Proof,
        old_proof: Option<&Proof>,
    ) -> Result<Reply> {
        let root = &r.primary;
        let (raw, expect, expect_old): (String, Option<String>, Option<String>) = self
            .db
            .query_row(
                "SELECT challenge,expect,expect_old
                    FROM operations
                    WHERE root=? AND device=? AND id=? AND status='ready' AND deadline>?",
                params![root, r.device, id, now()],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .context("no active challenge")?;
        let t: Ticket = serde_json::from_str(&raw)?;
        let (cert, revision) = self.certificate(root)?;
        let rights = self.authorize(r, d, &t.intent, &cert)?;
        ensure!(
            t.nonce == nonce
                && t.deadline > now()
                && t.authorization == d.auth
                && t.policy == rights.policy
                && t.expires <= rights.limit,
            "expired or superseded challenge"
        );
        let back = prove(
            &cert,
            &rights.key,
            t.intent.usage,
            proof,
            expect,
            &t.proof_bytes(false)?,
        )?;
        if rights.old.is_some() && rights.auto_rotate {
            prove(
                &cert,
                rights.old.as_ref().context("missing old key")?,
                t.intent.usage,
                old_proof.context("proof of old key required")?,
                expect_old,
                &t.proof_bytes(true)?,
            )?;
        } else {
            ensure!(old_proof.is_none(), "unexpected old key proof");
        }
        let updated = self.sign(root, |signer| {
            pgp::bind(&cert, signer, &rights.key, t.intent.usage, t.expires, back)
        })?;
        if t.intent.change != Change::Renew {
            self.add_subject(root, &r.device, &t.sub, t.intent.usage, t.intent.custody)?;
        }
        let rev = self.commit_cert(root, &updated, revision)?;
        ensure!(
            self.db.execute(
                "UPDATE operations
                SET status=?,revision=?,expires=?,challenge=NULL,expect=NULL,expect_old=NULL
                WHERE root=? AND device=? AND id=? AND status='ready'",
                params![
                    if rights.old.is_some() { CONFIRM } else { DONE },
                    rev,
                    t.expires,
                    root,
                    r.device,
                    id
                ]
            )? == 1,
            "challenge already consumed"
        );
        self.audit(
            root,
            Some(&r.device),
            Some(&t.sub),
            match t.intent.change {
                Change::Issue => "issue",
                Change::Renew => "renew",
                Change::Rotate { .. } => "replace",
            },
        )?;
        self.result(r, id)
    }

    pub(super) fn result(&self, r: &Request, id: &str) -> Result<Reply> {
        let (status,sub,expires,rev):(String,String,Option<u64>,Option<u64>)=self.db.query_row(
            "SELECT status,sub,expires,revision FROM operations WHERE root=? AND device=? AND id=?",params![r.primary,r.device,id],
            |row|Ok((row.get(0)?,row.get(1)?,row.get(2)?,row.get(3)?))).context("unknown operation")?;
        ensure!(
            !matches!(status.as_str(), "rejected" | "interrupted"),
            "request rejected"
        );
        if !matches!(status.as_str(), CONFIRM | DONE) {
            return Ok(Reply::Pending { id: id.to_owned() });
        }
        Ok(Reply::Completed {
            id: id.to_owned(),
            sub,
            expires: expires.context("missing expiry")?,
            revision: rev.context("missing revision")?,
            needs_confirmation: status == CONFIRM,
            state: self.snapshot(r)?,
        })
    }

    pub(super) fn confirm_rotation(
        &self,
        r: &Request,
        d: &Device,
        id: &str,
        sub: &str,
    ) -> Result<Reply> {
        let root = &r.primary;
        let (old, encoded, auth, epoch, status, deadline): (String, String, u64, u64, String, u64) =
            self.db.query_row(
                "SELECT old,intent,auth,policy,status,deadline
                    FROM operations
                    WHERE root=? AND device=? AND id=? AND sub=? AND old IS NOT NULL",
                params![root, r.device, id, sub],
                |row| {
                    Ok((
                        row.get(0)?,
                        row.get(1)?,
                        row.get(2)?,
                        row.get(3)?,
                        row.get(4)?,
                        row.get(5)?,
                    ))
                },
            )?;
        if status == DONE {
            return self.result(r, id);
        }
        let policy: u64 =
            self.db
                .query_row("SELECT policy FROM roots WHERE fp=?", [root], |row| {
                    row.get(0)
                })?;
        ensure!(
            status == CONFIRM && auth == d.auth && epoch == policy && deadline > now(),
            "rotation requires administrator review"
        );
        let intent: Intent = serde_json::from_str(&encoded)?;
        let (cert, rev) = self.certificate(root)?;
        self.owned(r, &cert, sub, intent.usage, intent.custody)?;
        self.owned(r, &cert, &old, intent.usage, intent.custody)?;
        let updated = self.sign(root, |signer| {
            pgp::revoke(&cert, signer, &old, ReasonForRevocation::KeySuperseded)
        })?;
        self.commit_cert(root, &updated, rev)?;
        self.db.execute(
            "UPDATE subjects SET frozen='replaced',revoked=1 WHERE root=? AND fp=?",
            params![root, old],
        )?;
        self.db.execute(
            "UPDATE operations SET status='done' WHERE root=? AND device=? AND id=?",
            params![root, r.device, id],
        )?;
        self.audit(root, Some(&r.device), Some(&old), "supersede")?;
        self.result(r, id)
    }
}
