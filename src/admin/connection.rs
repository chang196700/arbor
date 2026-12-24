use super::channel::{Identity, Request, Ticket};
use crate::{
    authority::Admin,
    transport::{self, AdminRequest},
    util::*,
};
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    io::Read,
    net::IpAddr,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};
use zeroize::Zeroizing;

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ssh {
    pub host: String,
    pub server_home: PathBuf,
}

impl Ssh {
    fn call(&self, frame: AdminRequest) -> Result<Value> {
        // ssh concatenates command arguments for the remote shell. Restrict
        // both configuration values. No user data is interpolated into it.
        let home = self.server_home.to_str().context("non-UTF-8 remote home")?;
        ensure!(
            self.host.len() <= 255
                && self
                    .host
                    .as_bytes()
                    .first()
                    .is_some_and(u8::is_ascii_alphanumeric)
                && self
                    .host
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"_.@-".contains(&c)),
            "expected user@host or an SSH alias"
        );
        ensure!(
            self.server_home.is_absolute()
                && home.len() <= 1024
                && home
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b"/._-".contains(&c)),
            "expected an absolute remote directory without shell metacharacters"
        );

        let bytes = Zeroizing::new(serde_json::to_vec(&frame)?);
        drop(frame);
        ensure!(bytes.len() <= MAX_BODY, "administrative request too large");
        let mut child = Command::new("ssh")
            .args([
                "-T",
                "-o",
                "StrictHostKeyChecking=yes",
                "-o",
                "ForwardAgent=no",
                "-o",
                "ClearAllForwardings=yes",
                "-o",
                "ConnectTimeout=12",
                "-o",
                "ServerAliveInterval=20",
                "-o",
                "ServerAliveCountMax=3",
                "--",
                &self.host,
                "/usr/local/bin/arbord",
                "--home",
                home,
                "admin-stdio",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .context("cannot start ssh")?;
        let output = (|| -> Result<_> {
            let mut stdin = child.stdin.take().context("SSH stdin missing")?;
            transport::write_frame(&mut stdin, &bytes)?;
            drop(bytes);
            drop(stdin);
            transport::read_frame(&mut child.stdout.take().context("SSH stdout missing")?)
        })();
        if output.is_err() {
            let _ = child.kill();
        }
        let status = child.wait()?;
        let raw=output.context("SSH did not return an administration frame; check the host key, access and arbord version")?;
        ensure!(
            status.success(),
            "SSH administration disconnected; check state before retrying"
        );
        let response: Result<Value, String> = serde_json::from_slice(&raw)?;
        response.map_err(anyhow::Error::msg)
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Https {
    pub origin: String,
    pub connect_ip: Option<IpAddr>,
    pub ca_file: Option<PathBuf>,
    pub ticket: Ticket,
}

impl Https {
    fn call(&self, dir: &Path, command: Admin) -> Result<Value> {
        let https =
            transport::https_client(&self.origin, self.connect_ip, self.ca_file.as_deref())?;
        let identity = Identity::load(&dir.join("credential.key"))?;
        let req = Request {
            command,
            nonce: uuid()?,
            time: now(),
        };
        let packet = identity.request(&self.ticket, &req)?;
        drop(req.command);
        let body = serde_json::to_vec(&packet)?;
        ensure!(
            body.len() <= MAX_BODY - 256,
            "administrative request too large"
        );
        let response = https
            .0
            .post(https.1.join("v1/admin")?)
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(body)
            .send()
            .context("HTTPS administration failed; check server state before retrying")?;
        if response.status().as_u16() == 403 {
            bail!(
                "administration rejected; verify pairing, clock, signer availability and recovery state"
            );
        }
        ensure!(
            response.status().as_u16() == 200,
            "HTTPS administration returned HTTP {}",
            response.status()
        );
        let mut bytes = Vec::new();
        response.take(MAX_BODY as u64 + 1).read_to_end(&mut bytes)?;
        ensure!(bytes.len() <= MAX_BODY, "oversized administration response");
        identity.read_response(&self.ticket, &req.nonce, &serde_json::from_slice(&bytes)?)
    }
}

#[derive(Clone)]
pub enum Connection {
    Ssh(Ssh),
    Https(Https),
    Local(PathBuf),
}

impl Connection {
    pub fn send(&self, dir: &Path, service: Option<&str>, command: Admin) -> Result<Value> {
        let frame = AdminRequest {
            service: service.map(str::to_owned),
            request: command,
        };
        match self {
            Self::Ssh(s) => s.call(frame),
            Self::Https(h) => {
                ensure!(
                    service == Some(h.ticket.service.as_str()),
                    "wrong signer service ID"
                );
                h.call(dir, frame.request)
            }
            Self::Local(socket) => transport::local_request(socket, frame),
        }
    }
}
