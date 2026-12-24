//! Administrator configuration is independent of both the device and the signer.
pub mod channel;
mod connection;
mod import;
pub use import::local_subkey;
mod keys;
pub mod operations;
mod passphrase;

use crate::{authority::Admin, protocol::valid_id, util::*};
use anyhow::{Context, Result, bail, ensure};
use channel::{Identity, Ticket};
use clap::{Args, Subcommand, ValueEnum};
use connection::{Connection, Https, Ssh};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    env, fs,
    net::IpAddr,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
};

fn protected_import_service(info: &Value) -> Result<&str> {
    ensure!(
        info["protected_import"] == true,
        "upgrade arbord to 0.4.0 or later for password-free import"
    );
    ensure!(info["paused"] == false, "signer paused or incompatible");
    info["service"]
        .as_str()
        .filter(|id| valid_id(id))
        .context("invalid signer service ID")
}

#[derive(Clone, Copy, Serialize, Deserialize, ValueEnum)]
#[serde(rename_all = "lowercase")]
enum Via {
    Ssh,
    Https,
    Local,
}

#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    service: Option<String>,
    default: Option<Via>,
    ssh: Option<Ssh>,
    https: Option<Https>,
    socket: Option<PathBuf>,
}

impl Config {
    fn load(dir: &Path) -> Result<Self> {
        let path = dir.join("config.json");
        match fs::symlink_metadata(&path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(e.into()),
            Ok(meta) => {
                ensure!(
                    meta.is_file() && meta.mode() & 0o077 == 0 && meta.len() < 64 * 1024,
                    "invalid admin configuration permissions or size"
                );
                let cfg: Config = serde_json::from_slice(&fs::read(path)?)?;
                ensure!(
                    cfg.service.as_deref().is_some_and(valid_id),
                    "invalid signer service ID"
                );
                Ok(cfg)
            }
        }
    }
    fn save(&self, dir: &Path) -> Result<Value> {
        write_atomic(
            &dir.join("config.json"),
            &serde_json::to_vec_pretty(self)?,
            false,
        )?;
        Ok(self.summary(dir))
    }
    fn summary(&self, dir: &Path) -> Value {
        json!({"admin_home":dir,"service":self.service,"default":self.default,
            "ssh":self.ssh,"socket":self.socket,
            "https":self.https.as_ref().map(|h|json!({"server":h.origin,"connect_ip":h.connect_ip,"id":h.ticket.id}))})
    }
    fn connect(&self, via: Option<Via>) -> Result<Connection> {
        Ok(
            match via
                .or(self.default)
                .context("run arbor admin init --ssh user@host, or configure an HTTPS ticket")?
            {
                Via::Ssh => Connection::Ssh(self.ssh.clone().context("SSH is not configured")?),
                Via::Https => Connection::Https(self.https.clone().context("HTTPS is not paired")?),
                Via::Local => Connection::Local(
                    self.socket
                        .clone()
                        .context("no local admin socket configured")?,
                ),
            },
        )
    }
    fn pin(&mut self, id: &str) -> Result<()> {
        ensure!(
            valid_id(id) && self.service.as_deref().is_none_or(|s| s == id),
            "service ID changed; verify the signer and use a separate --admin-home"
        );
        self.service = Some(id.to_owned());
        Ok(())
    }
    fn add(&mut self, dir: &Path, c: Connection) -> Result<()> {
        if let Connection::Https(ref endpoint) = c {
            self.pin(&endpoint.ticket.service)?;
        }
        let info = c.send(dir, self.service.as_deref(), Admin::Info)?;
        self.pin(
            info["service"]
                .as_str()
                .context("missing service identifier")?,
        )?;
        let via = match c {
            Connection::Ssh(s) => {
                self.ssh = Some(s);
                Via::Ssh
            }
            Connection::Local(path) => {
                self.socket = Some(path);
                Via::Local
            }
            Connection::Https(h) => {
                self.https = Some(h);
                Via::Https
            }
        };
        self.default.get_or_insert(via);
        Ok(())
    }
}

#[derive(Args)]
pub struct Options {
    /// Private administration directory, independent of ARBOR_HOME.
    #[arg(long, global = true, env = "ARBOR_ADMIN_HOME")]
    admin_home: Option<PathBuf>,
    /// Select a saved connection for this command. No automatic fallback.
    #[arg(long,global=true,conflicts_with_all=["ssh","socket"])]
    via: Option<Via>,
    /// SSH host or configured alias. Use init to remember it.
    #[arg(long, global = true, conflicts_with = "socket")]
    ssh: Option<String>,
    /// Override the SSH signer's directory (default /var/lib/arbor).
    #[arg(long, global = true, requires = "ssh")]
    server_home: Option<PathBuf>,
    /// Explicit local admin.sock on this machine.
    #[arg(long, global = true)]
    socket: Option<PathBuf>,
    #[command(subcommand)]
    action: Command,
}

#[derive(Args)]
struct Address {
    /// HTTPS origin of the Arbor gateway.
    #[arg(long)]
    server: String,
    /// Connect directly to an IP while still checking the HTTPS name.
    #[arg(long)]
    connect_ip: Option<IpAddr>,
    #[arg(long)]
    ca_file: Option<PathBuf>,
}
impl Address {
    fn bind(self, ticket: Ticket) -> Result<Connection> {
        Ok(Connection::Https(Https {
            origin: self.server,
            connect_ip: self.connect_ip,
            ca_file: self.ca_file.map(fs::canonicalize).transpose()?,
            ticket,
        }))
    }
}

#[derive(Subcommand)]
enum Command {
    /// Save a verified SSH host, local socket, or HTTPS pairing ticket.
    Init {
        /// Optionally require a known service ID at first connection.
        #[arg(long)]
        service: Option<String>,
        /// Ticket supplied by an out-of-band administrator.
        #[arg(long,requires="server",conflicts_with_all=["ssh","socket"])]
        ticket: Option<PathBuf>,
        #[arg(long, requires = "ticket")]
        server: Option<String>,
        #[arg(long, requires = "server")]
        connect_ip: Option<IpAddr>,
        #[arg(long, requires = "server")]
        ca_file: Option<PathBuf>,
    },
    /// Generate a local HTTPS credential and print only its public key.
    Keygen,
    /// Pair this computer for HTTPS using an existing SSH or local connection.
    Pair {
        #[command(flatten)]
        address: Address,
        #[arg(long)]
        name: String,
    },
    /// Show the pinned service and configured transports.
    Config,
    /// Verify and select a saved default transport.
    Use { transport: Via },
    /// Generate a protected primary and backup locally, then import it locked.
    Create(keys::Create),
    #[command(flatten)]
    Operation(operations::Operation),
}

fn identity(dir: &Path) -> Result<Identity> {
    let key = dir.join("credential.key");
    if key.try_exists()? {
        Identity::load(&key)
    } else {
        Identity::create(&key)
    }
}
fn default_dir() -> Result<PathBuf> {
    let path = match env::var_os("XDG_CONFIG_HOME").map(PathBuf::from) {
        Some(dir) if dir.is_absolute() => dir,
        _ => {
            PathBuf::from(env::var_os("HOME").context("set HOME or --admin-home")?).join(".config")
        }
    };
    Ok(path.join("arbor/admin"))
}

impl Options {
    pub fn run(self, password_file: Option<&Path>) -> Result<Value> {
        if let Command::Operation(operations::Operation::Import(options)) = &self.action
            && options.dry_run
        {
            return options.run(password_file, true, |_| {
                bail!("unexpected network request during dry run")
            });
        }
        let dir = match self.admin_home {
            Some(path) => path,
            None => default_dir()?,
        };
        private_dir(&dir)?;
        ensure!(
            fs::metadata(&dir)?.uid() == rustix::process::geteuid().as_raw(),
            "administration directory has another owner"
        );
        let dir = fs::canonicalize(dir)?;
        let dir = dir.as_path();
        let lock = fs::File::open(dir)?;
        lock.try_lock()
            .context("another administration command is using this profile")?;
        let mut config = Config::load(dir)?;
        let direct = if let Some(host) = self.ssh {
            Some(Connection::Ssh(Ssh {
                host,
                server_home: self
                    .server_home
                    .unwrap_or_else(|| PathBuf::from("/var/lib/arbor")),
            }))
        } else if let Some(socket) = self.socket {
            ensure!(socket.is_absolute(), "use an absolute socket path");
            Some(Connection::Local(socket))
        } else {
            None
        };
        match self.action {
            Command::Config => return Ok(config.summary(dir)),
            Command::Use { transport } => {
                let selected = config.connect(Some(transport))?;
                selected.send(dir, config.service.as_deref(), Admin::Info)?;
                config.default = Some(transport);
                return config.save(dir);
            }
            Command::Keygen => return Ok(json!({"public_key":identity(dir)?.public()})),
            Command::Init {
                service,
                ticket,
                server,
                connect_ip,
                ca_file,
            } => {
                if let Some(id) = service {
                    config.pin(&id)?;
                }
                let link = if let Some(ticket) = ticket {
                    let address = Address {
                        server: server.context("missing HTTPS server")?,
                        connect_ip,
                        ca_file,
                    };
                    address.bind(serde_json::from_slice(&fs::read(ticket)?)?)?
                } else {
                    direct.context("provide --ssh, --socket, or --server and --ticket")?
                };
                config.add(dir, link)?;
                return config.save(dir);
            }
            _ => (),
        }
        // One-off explicit transports are verified against the profile if
        // one exists. Init is the only way to save a new SSH or socket path.
        let link = if let Some(c) = direct {
            config.add(dir, c.clone())?;
            c
        } else {
            config.connect(self.via)?
        };
        let service = config.service.clone().context("missing service ID")?;
        let send = |cmd| link.send(dir, Some(&service), cmd);
        match self.action {
            Command::Create(c) => c.run(dir, password_file, send),
            Command::Operation(command) => command.execute(password_file, true, send),
            Command::Pair { address, name } => {
                ensure!(
                    !matches!(link, Connection::Https(_)),
                    "pair via SSH or a local admin socket"
                );
                let public_key = identity(dir)?.public();
                let ticket: Ticket =
                    serde_json::from_value(send(Admin::Authorize { name, public_key })?)?;
                let id = ticket.id.clone();
                let result = (|| {
                    config.add(dir, address.bind(ticket)?)?;
                    config.save(dir)
                })();
                if result.is_err() && send(Admin::Deauthorize { id: id.clone() }).is_err() {
                    bail!(
                        "pairing did not complete; check administrator {id} using SSH before retrying"
                    )
                }
                result
            }
            _ => unreachable!(),
        }
    }
}
