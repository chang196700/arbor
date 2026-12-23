#![forbid(unsafe_code)]
use anyhow::{Context, Result, ensure};
use arbor::{
    authority::{Admin, Permissions, Reason},
    pgp::Usage,
    protocol::Custody,
    publication::{Destination, Publisher, Settings},
    transport,
    util::*,
};
use clap::{Args, Parser, Subcommand};
use serde_json::{Value, json};
use std::{fs, net::SocketAddr, path::PathBuf, time::Duration};

#[derive(Parser)]
#[command(
    name = "arbord",
    version,
    about = "Arbor local signing service, HTTPS gateway and administration"
)]
struct Cli {
    /// Private signer directory. Unused by gateway and publish.
    #[arg(
        long,
        global = true,
        env = "ARBORD_HOME",
        default_value = ".arbor/server"
    )]
    home: PathBuf,
    /// Private file with the primary passphrase. Prompts if omitted.
    #[arg(long, global = true)]
    password_file: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Args)]
struct Scope {
    /// Allowed first issuances. S and A each have one slot.
    #[arg(long, value_delimiter = ',')]
    issue: Vec<Usage>,
    /// Allow managed encryption subkeys.
    #[arg(long)]
    managed: bool,
    /// Number of initial encryption slots.
    #[arg(long, default_value_t = 1)]
    e_slots: u32,
    /// Exact managed E fingerprints the device may claim.
    #[arg(long, value_delimiter = ',')]
    download: Vec<String>,
}
impl Scope {
    fn permissions(self) -> Result<Permissions> {
        ensure!(
            !self.managed || self.issue.contains(&Usage::E),
            "--managed requires --issue e"
        );
        ensure!(
            !self.issue.contains(&Usage::E) || self.e_slots > 0,
            "missing E slots"
        );
        Ok(Permissions {
            issue: self.issue,
            managed: self.managed,
            e_slots: self.e_slots,
            download: self
                .download
                .iter()
                .map(|s| fingerprint(s))
                .collect::<Result<_>>()?,
        })
    }
}

#[derive(Args)]
struct Output {
    /// Signer's device socket. Never use admin.sock.
    #[arg(long)]
    socket: PathBuf,
    /// Advanced WKD HTTPS document root.
    #[arg(long)]
    wkd_root: Option<PathBuf>,
    /// Additional root certificate for the publication destinations.
    #[arg(long)]
    publish_ca: Option<PathBuf>,
}

#[derive(Subcommand)]
enum Command {
    /// Update this server binary. Running services keep their current version until restarted.
    Update {
        #[command(flatten)]
        options: arbor::update::Options,
        /// After replacement, restart the standard Linux signer and gateway. Manual keys relock.
        #[arg(long, conflicts_with = "check")]
        restart: bool,
    },
    /// Run the single-writer signer on local sockets.
    Run {
        #[arg(long)]
        socket: Option<PathBuf>,
        #[arg(long, env = "CREDENTIALS_DIRECTORY")]
        credentials_dir: Option<PathBuf>,
        /// Start paused and invalidate invitations and in-flight approvals.
        #[arg(long)]
        recovery: bool,
    },
    /// Serve HTTPS as a separate user and process pending publications.
    Gateway {
        #[command(flatten)]
        out: Output,
        /// HTTPS address (default 127.0.0.1:8443).
        #[arg(long, conflicts_with = "proxy_socket")]
        listen: Option<SocketAddr>,
        #[arg(
            long,
            required_unless_present = "proxy_socket",
            conflicts_with = "proxy_socket"
        )]
        tls_cert: Option<PathBuf>,
        #[arg(
            long,
            required_unless_present = "proxy_socket",
            conflicts_with = "proxy_socket"
        )]
        tls_key: Option<PathBuf>,
        /// Instead of a TCP listener, serve HTTP on a private Unix socket behind a TLS proxy.
        #[arg(long)]
        proxy_socket: Option<PathBuf>,
        /// Seconds between delivery cycles. Zero disables this worker.
        #[arg(long, default_value_t = 60)]
        interval: u64,
    },
    /// Process all pending publication targets once.
    Publish {
        #[command(flatten)]
        out: Output,
    },
    /// List primary fingerprints, policies, locks and service identifier.
    Info,
    /// Import a passphrase-protected primary-only secret bundle.
    Import {
        #[arg(long)]
        primary: String,
        #[arg(long)]
        file: PathBuf,
        #[arg(long)]
        auto: bool,
    },
    /// Unlock one primary for up to 24 hours.
    Unlock {
        primary: String,
        #[arg(long, default_value_t = 900)]
        seconds: u64,
    },
    Lock {
        primary: String,
    },
    /// Replace the complete policy. Durations in seconds; invalidates invitations.
    Policy {
        primary: String,
        #[arg(long)]
        lifetime: u64,
        #[arg(long)]
        window: u64,
        #[arg(long)]
        self_rotate: bool,
        #[arg(long)]
        auto: bool,
    },
    /// Write a one-time invitation to a private file.
    Invite {
        primary: String,
        #[arg(long)]
        device: Option<String>,
        #[arg(long, default_value_t = 900)]
        seconds: u64,
        #[arg(long)]
        out: PathBuf,
        #[command(flatten)]
        permissions: Scope,
    },
    CancelInvite {
        primary: String,
        hash: String,
    },
    /// Activate a pending identity after out-of-band verification.
    Approve {
        primary: String,
        device: String,
        #[command(flatten)]
        permissions: Scope,
    },
    /// Assign an already-bound subkey to a device.
    Assign {
        primary: String,
        device: String,
        sub: String,
        #[arg(long)]
        usage: Usage,
        #[arg(long, default_value = "local")]
        custody: Custody,
    },
    /// Disable access immediately, and list keys for incident review.
    Disable {
        primary: String,
        device: String,
    },
    /// Grant or withdraw an exact list of E fingerprints in one transaction.
    Grant {
        primary: String,
        device: String,
        #[arg(required = true, value_delimiter = ',')]
        subs: Vec<String>,
        #[arg(long)]
        withdraw: bool,
    },
    /// Replace initial issuance limits. Existing owners and downloads stay unchanged.
    Scope {
        primary: String,
        device: String,
        #[command(flatten)]
        permissions: Scope,
    },
    /// Decide a pending replacement or re-authorize an interrupted confirmation.
    Decide {
        primary: String,
        device: String,
        id: String,
        #[arg(long, required_unless_present = "reject", conflicts_with = "reject")]
        approve: bool,
        #[arg(long)]
        reject: bool,
    },
    /// Freeze immediately. A locked primary queues the revocation signature.
    Revoke {
        primary: String,
        sub: String,
        #[arg(long)]
        reason: Reason,
    },
    /// Replace one publication allowlist. Repeat --uid with exact UID strings.
    Target {
        primary: String,
        name: String,
        #[arg(long, required_unless_present = "hkps", conflicts_with = "hkps")]
        wkd: bool,
        #[arg(long)]
        hkps: Option<String>,
        #[arg(long, required_unless_present = "disable", conflicts_with = "disable")]
        uid: Vec<String>,
        #[arg(long)]
        disable: bool,
    },
    /// Inspect registrations, requests, grants, subkeys and publication progress.
    Show {
        primary: String,
    },
    /// Write a binary public OpenPGP certificate.
    Export {
        primary: String,
        #[arg(long)]
        out: PathBuf,
    },
    /// Pause for recovery. Use --resume only after state review.
    Recovery {
        #[arg(long)]
        resume: bool,
    },
    /// Compare a restored primary with a separately retained public record.
    Reconcile {
        primary: String,
        #[arg(long)]
        file: PathBuf,
        #[arg(long)]
        revision: u64,
    },
    /// Check an escrow version against an independently retained checksum.
    ReviewEscrow {
        primary: String,
        sub: String,
        #[arg(long)]
        version: u64,
        #[arg(long)]
        checksum: String,
    },
    Audit {
        primary: String,
    },
}

fn cycle(out: &Output) -> Result<Vec<Value>> {
    let publisher = Publisher::new(out.wkd_root.clone(), out.publish_ca.as_deref())?;
    transport::publish_once(&out.socket, &publisher)
}

fn print_json(value: impl serde::Serialize) -> Result<()> {
    println!("{}", serde_json::to_string_pretty(&value)?);
    Ok(())
}

fn main() -> Result<()> {
    let args = Cli::parse();
    let send = |cmd| transport::admin(&args.home, cmd);
    let pass = || password(args.password_file.as_deref(), "Primary passphrase: ");
    let fp = |s: String| fingerprint(&s);
    let cmd = match args.command {
        Command::Update { options, restart } => {
            if restart {
                arbor::update::validate_service_install()?;
            }
            let result = options.run(arbor::update::Program::Server)?;
            print_json(&result)?;
            if restart && result.installed {
                arbor::update::restart_services()?;
            }
            return Ok(());
        }
        Command::Run {
            socket,
            credentials_dir,
            recovery,
        } => {
            return transport::run(
                &args.home,
                socket.as_deref(),
                credentials_dir.as_deref(),
                recovery,
            );
        }
        Command::Gateway {
            out,
            listen,
            tls_cert,
            tls_key,
            proxy_socket,
            interval,
        } => {
            let socket = out.socket.clone();
            if interval != 0 {
                std::thread::spawn(move || {
                    loop {
                        match cycle(&out) {
                            Ok(reports) => {
                                for r in reports {
                                    if r["delivery"] != "verified" || r["recorded"] != true {
                                        eprintln!(
                                            "publication pending: {} {}",
                                            r["job"]["name"], r["delivery"]
                                        );
                                    }
                                }
                            }
                            Err(_) => eprintln!("publisher cannot reach signer or load settings"),
                        }
                        std::thread::sleep(Duration::from_secs(interval));
                    }
                });
            }
            let runtime = tokio::runtime::Runtime::new()?;
            if let Some(path) = proxy_socket {
                return runtime.block_on(transport::gateway::serve_proxy(socket, &path));
            }
            return runtime.block_on(transport::gateway::serve(
                socket,
                listen.unwrap_or_else(|| ([127, 0, 0, 1], 8443).into()),
                &tls_cert.context("missing TLS certificate")?,
                &tls_key.context("missing TLS private key")?,
            ));
        }
        Command::Publish { out } => {
            let results = cycle(&out)?;
            print_json(&results)?;
            ensure!(
                results
                    .iter()
                    .all(|r| r["recorded"] == true && r["delivery"] == "verified"),
                "some publications remain pending"
            );
            return Ok(());
        }
        Command::Info => Admin::Info,
        Command::Import {
            primary,
            file,
            auto,
        } => {
            let secret = Blob(fs::read(file)?);
            ensure!(secret.0.len() <= MAX_BODY / 2, "import too large");
            Admin::Import {
                expected: fp(primary)?,
                secret,
                pass: pass()?,
                auto,
            }
        }
        Command::Unlock { primary, seconds } => Admin::Unlock {
            root: fp(primary)?,
            pass: pass()?,
            seconds,
        },
        Command::Lock { primary } => Admin::Lock { root: fp(primary)? },
        Command::Policy {
            primary,
            lifetime,
            window,
            self_rotate,
            auto,
        } => Admin::Policy {
            root: fp(primary)?,
            lifetime,
            window,
            self_rotate,
            auto,
        },
        Command::Invite {
            primary,
            device,
            seconds,
            permissions,
            out,
        } => {
            ensure!(!out.try_exists()?, "invitation output exists");
            let root = fp(primary)?;
            let mut result = send(Admin::Invite {
                root: root.clone(),
                device: device.map(fp).transpose()?,
                seconds,
                permissions: permissions.permissions()?,
            })?;
            let token = result["invitation"].take();
            let data = token.as_str().context("no invitation in response")?;
            if let Err(e) = write_atomic(&out, data.as_bytes(), false) {
                let _ = send(Admin::CancelInvite {
                    root,
                    hash: digest(data),
                });
                return Err(e);
            }
            return print_json(
                json!({"file":out,"hash":result["hash"],"expires":result["expires"]}),
            );
        }
        Command::CancelInvite { primary, hash } => Admin::CancelInvite {
            root: fp(primary)?,
            hash,
        },
        Command::Approve {
            primary,
            device,
            permissions,
        } => Admin::Approve {
            root: fp(primary)?,
            device: fp(device)?,
            permissions: permissions.permissions()?,
        },
        Command::Assign {
            primary,
            device,
            sub,
            usage,
            custody,
        } => Admin::Assign {
            root: fp(primary)?,
            device: fp(device)?,
            sub: fp(sub)?,
            usage,
            custody,
        },
        Command::Disable { primary, device } => Admin::Disable {
            root: fp(primary)?,
            device: fp(device)?,
        },
        Command::Grant {
            primary,
            device,
            subs,
            withdraw,
        } => Admin::GrantBatch {
            root: fp(primary)?,
            device: fp(device)?,
            subs: subs.into_iter().map(fp).collect::<Result<_>>()?,
            allow: !withdraw,
        },
        Command::Scope {
            primary,
            device,
            permissions,
        } => Admin::Scope {
            root: fp(primary)?,
            device: fp(device)?,
            permissions: permissions.permissions()?,
        },
        Command::Decide {
            primary,
            device,
            id,
            approve,
            ..
        } => Admin::Decide {
            root: fp(primary)?,
            device: fp(device)?,
            id,
            approve,
        },
        Command::Revoke {
            primary,
            sub,
            reason,
        } => Admin::Revoke {
            root: fp(primary)?,
            sub: fp(sub)?,
            reason,
        },
        Command::Target {
            primary,
            name,
            hkps,
            uid,
            ..
        } => Admin::Target {
            root: fp(primary)?,
            name,
            settings: Settings {
                destination: hkps.map_or(Destination::Wkd, Destination::Hkps),
                uids: uid,
            },
        },
        Command::Show { primary } => Admin::Show { root: fp(primary)? },
        Command::Export { primary, out } => {
            let value = send(Admin::Export { root: fp(primary)? })?;
            let bytes: Blob = serde_json::from_value(value["certificate"].clone())?;
            write_atomic(&out, &bytes.0, false)?;
            return print_json(json!({"file":out}));
        }
        Command::Recovery { resume } => Admin::Recovery { resume },
        Command::Reconcile {
            primary,
            file,
            revision,
        } => Admin::Reconcile {
            root: fp(primary)?,
            certificate: Blob(fs::read(file)?),
            revision,
        },
        Command::ReviewEscrow {
            primary,
            sub,
            version,
            checksum,
        } => Admin::ReviewEscrow {
            root: fp(primary)?,
            sub: fp(sub)?,
            version,
            checksum,
        },
        Command::Audit { primary } => Admin::Audit { root: fp(primary)? },
    };
    print_json(send(cmd)?)
}
