use super::*;
use serde_json::{Value, json};

#[derive(Default, Serialize)]
pub struct Renewals {
    pub renewed: Vec<Outcome>,
    pub attention: Vec<Value>,
}

impl<T: Remote> Client<T> {
    pub fn pending_operations(&self) -> Result<Vec<Intent>> {
        let mut ops = Vec::new();
        for entry in fs::read_dir(self.dir.join("pending"))? {
            let name = entry?.file_name();
            if let Some(s) = name.to_str().filter(|n| valid_id(n)) {
                ops.push(self.pending(s)?);
            }
        }
        ops.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(ops)
    }

    pub fn renewal(&self, sub: &str) -> Result<Intent> {
        for op in self.pending_operations()? {
            if op.change == Change::Renew
                && pgp::parse_public(&op.public)?.fingerprint().to_hex() == sub
            {
                return Ok(op);
            }
        }
        self.begin_renewal(sub)
    }

    /// One scheduler invocation. A failed key or tool must not cause us to
    /// skip refreshing the certificate, or to reissue a different key.
    pub fn tick(&self, interactive_card: bool) -> Result<Renewals> {
        let state = self.refresh()?;
        let mut result = Renewals::default();
        for k in &state.keys {
            if !k.owner || k.frozen || k.revoked || k.replacing {
                continue;
            }
            let Some(end) = k.expires else { continue };
            if end > now().saturating_add(state.window) {
                continue;
            }
            let attempt = (|| -> Result<Outcome> {
                ensure!(end > now(), "expired; administrator review required");
                ensure!(
                    interactive_card || k.custody != Custody::Card,
                    "insert card and renew interactively"
                );
                let op = self.renewal(&k.sub)?;
                self.submit(&op.id)
            })();
            match attempt {
                Ok(value) => result.renewed.push(value),
                Err(e) => result
                    .attention
                    .push(json!({"sub":k.sub,"expires":end,"reason":e.to_string()})),
            }
        }
        Ok(result)
    }
}
