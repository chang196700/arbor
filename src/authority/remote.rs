//! The network gateway is an untrusted relay. Enrolling or revoking an
//! administrator requires a privileged local socket (also reachable via SSH).
use super::*;
use crate::admin::channel::{Envelope as Sealed, Identity, Ticket};

impl Authority {
    pub(super) fn authorize_admin(&self, name: &str, public_key: &str) -> Result<Value> {
        self.check_enabled()?;
        ensure!(
            !name.trim().is_empty() && name.len() <= 128 && !name.chars().any(char::is_control),
            "invalid administrator name"
        );
        let path = self.home.join("admin.key");
        let server = if path.try_exists()? {
            Identity::load(&path)?
        } else {
            let active: bool = self.db.query_row(
                "SELECT EXISTS(SELECT 1 FROM administrators WHERE revoked IS NULL)",
                [],
                |r| r.get(0),
            )?;
            ensure!(
                !active,
                "missing administration key; revoke old pairings first"
            );
            Identity::create(&path)?
        };
        let ticket = Ticket {
            service: self.service().into(),
            id: uuid()?,
            public_key: public_key.into(),
            server_key: server.public(),
        };
        ensure!(
            public_key != ticket.server_key,
            "server identity cannot be an administrator"
        );
        // Validate that the supplied public key is usable before persisting it.
        server.respond(&ticket, &uuid()?, &Ok(Value::Null))?;
        let tx = self.db.unchecked_transaction()?;
        self.db
            .execute(
                "INSERT INTO administrators(id,name,public_key,created) VALUES(?,?,?,?)",
                params![ticket.id, name, public_key, now()],
            )
            .context("administrator credential already authorized")?;
        self.audit("*", Some(&ticket.id), None, "authorize-admin")?;
        tx.commit()?;
        Ok(serde_json::to_value(ticket)?)
    }
    pub(super) fn administrators(&self) -> Result<Value> {
        let rows=self.db.prepare("SELECT id,name,public_key,created,last_used,revoked FROM administrators ORDER BY created,id")?
            .query_map([], |r|Ok(json!({"id":r.get::<_,String>(0)?,"name":r.get::<_,String>(1)?,
                "public_key":r.get::<_,String>(2)?,"created":r.get::<_,u64>(3)?,
                "last_used":r.get::<_,Option<u64>>(4)?,"revoked":r.get::<_,Option<u64>>(5)?})))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(json!({"administrators":rows}))
    }
    pub(super) fn deauthorize_admin(&self, id: &str) -> Result<Value> {
        let tx = self.db.unchecked_transaction()?;
        ensure!(
            self.db.execute(
                "UPDATE administrators SET revoked=? WHERE id=? AND revoked IS NULL",
                params![now(), id]
            )? == 1,
            "no such active administrator"
        );
        self.audit("*", Some(id), None, "deauthorize-admin")?;
        tx.commit()?;
        Ok(json!({"deauthorized":id}))
    }

    pub(crate) fn remote_admin(&self, packet: Sealed) -> Result<Sealed> {
        self.check_enabled()?;
        ensure!(valid_id(&packet.id), "invalid administrator");
        let public_key: String = self.db.query_row(
            "SELECT public_key FROM administrators WHERE id=? AND revoked IS NULL",
            [&packet.id],
            |r| r.get(0),
        )?;
        let server = Identity::load(&self.home.join("admin.key"))?;
        let ticket = Ticket {
            service: self.service().into(),
            server_key: server.public(),
            public_key,
            id: packet.id.clone(),
        };
        let request = server.read_request(&ticket, &packet)?;
        let time = now();
        ensure!(
            valid_id(&request.nonce) && request.time.abs_diff(time) <= REQUEST_SKEW,
            "invalid administrator request"
        );
        // Commit replay protection before executing the action. A lost reply
        // must never turn into a second import, grant, or deletion.
        let tx = self.db.unchecked_transaction()?;
        self.db
            .execute("DELETE FROM admin_nonces WHERE deadline<?", [time])?;
        self.db.execute(
            "INSERT INTO admin_nonces(administrator,nonce,deadline) VALUES(?,?,?)",
            params![ticket.id, request.nonce, request.time + REQUEST_SKEW],
        )?;
        self.db.execute(
            "UPDATE administrators SET last_used=? WHERE id=?",
            params![time, ticket.id],
        )?;
        tx.commit()?;
        let response = match request.command {
            Admin::Authorize { .. } | Admin::Deauthorize { .. } | Admin::Recovery { .. }
            | Admin::Reconcile { .. } | Admin::ReviewEscrow { .. } => {
                Err("administrator enrollment and disaster recovery require SSH or local administration".into())
            }
            cmd => {
                self.administrator.replace(Some(ticket.id.clone()));
                let result = self.admin(cmd);
                self.administrator.take();
                result.map_err(|e| e.to_string())
            }
        };
        server.respond(&ticket, &request.nonce, &response)
    }
}
