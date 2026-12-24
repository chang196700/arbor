#![forbid(unsafe_code)]
use anyhow::{Context, Result, ensure};
use arbor::{admin::operations::Operation, publication::Publisher, transport};
use clap::{Args, Parser, Subcommand};
use serde_json::Value;
use std::{net::SocketAddr, path::PathBuf, time::Duration};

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
    /// Private passphrase file. For import, the local source. For unlock, the Arbor signer.
    #[arg(long, global = true)]
    password_file: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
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
    /// Serve a single framed request from an authenticated SSH session.
    AdminStdio,
    #[command(flatten)]
    Admin(Operation),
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
    match args.command {
        Command::Update { options, restart } => {
            if restart {
                arbor::update::validate_service_install()?;
            }
            let result = options.run(arbor::update::Program::Server)?;
            print_json(&result)?;
            if restart && result.installed {
                arbor::update::restart_services()?;
            }
            Ok(())
        }
        Command::Run {
            socket,
            credentials_dir,
            recovery,
        } => transport::run(
            &args.home,
            socket.as_deref(),
            credentials_dir.as_deref(),
            recovery,
        ),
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
            runtime.block_on(transport::gateway::serve(
                socket,
                listen.unwrap_or_else(|| ([127, 0, 0, 1], 8443).into()),
                &tls_cert.context("missing TLS certificate")?,
                &tls_key.context("missing TLS private key")?,
            ))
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
            Ok(())
        }
        Command::AdminStdio => transport::admin_stdio(&args.home),
        Command::Admin(op) => {
            print_json(op.execute(args.password_file.as_deref(), false, |cmd| {
                transport::admin(&args.home, cmd)
            })?)
        }
    }
}

#[test]
fn command_schema_is_consistent() {
    use clap::CommandFactory;
    Cli::command().debug_assert();
}
