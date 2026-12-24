#![forbid(unsafe_code)]
use anyhow::{Context, Result, bail, ensure};
use arbor::{
    card,
    client::{self, Client, Profile, sync::Tool},
    pgp::{self, Algorithm, PublicSub, Usage},
    protocol::{Change, Custody, Intent},
    transport::Endpoint,
    util::*,
};
use clap::{Args, Parser, Subcommand};
use serde_json::{Value, json};
use std::{
    fs,
    path::{Path, PathBuf},
};

#[derive(Parser)]
#[command(
    name = "arbor",
    version,
    about = "Arbor OpenPGP device and administration client"
)]
struct Cli {
    /// Device profile directory. Admin commands use --admin-home separately.
    #[arg(
        long,
        global = true,
        env = "ARBOR_HOME",
        default_value = ".arbor/device"
    )]
    home: PathBuf,
    /// Private passphrase file. For admin import, the local source. For create/unlock, the Arbor signer.
    #[arg(long, global = true)]
    password_file: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Args)]
struct KeyOptions {
    /// Defaults to the version-appropriate 25519 variant.
    #[arg(long, conflicts_with = "card")]
    algorithm: Option<Algorithm>,
    /// Full v4 fingerprint of the card's E slot.
    #[arg(long)]
    card: Option<String>,
    /// Exact binary public subkey packet, if not derivable from the card.
    #[arg(long, requires = "card")]
    card_packet: Option<PathBuf>,
}

impl KeyOptions {
    fn public(&self) -> Result<Option<PublicSub>> {
        let Some(expected) = &self.card else {
            return Ok(None);
        };
        let fp = fingerprint(expected)?;
        let key = if let Some(path) = &self.card_packet {
            pgp::parse_public(&Blob(fs::read(path)?))?
        } else {
            card::read(&fp)?
        };
        ensure!(
            key.fingerprint().to_hex() == fp,
            "card fingerprint mismatch"
        );
        Ok(Some(key))
    }
}

#[derive(Subcommand)]
enum Command {
    /// Manage a signer from here via SSH, paired HTTPS or a local socket.
    Admin(arbor::admin::Options),
    /// Update this client from a verified immutable GitHub release.
    Update(arbor::update::Options),
    /// Offline. Export only the encrypted primary secret, leaving subkeys public.
    PreparePrimary {
        #[arg(long)]
        primary: String,
        #[arg(long)]
        file: PathBuf,
        #[arg(long)]
        out: PathBuf,
    },
    /// Offline. Extract one protected subkey and a public primary for import-sub.
    PrepareSub {
        #[arg(long)]
        primary: String,
        #[arg(long)]
        sub: String,
        #[arg(long)]
        file: PathBuf,
        #[arg(long)]
        out: PathBuf,
    },
    /// Read the decryption slot without exporting any card secret.
    Card {
        fingerprint: String,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Pin the service ID and primary fingerprint. No network request.
    Init {
        #[arg(long)]
        server: String,
        /// Connect directly to this IP, keeping the HTTPS hostname for TLS verification.
        #[arg(long)]
        connect_ip: Option<std::net::IpAddr>,
        #[arg(long)]
        service: String,
        #[arg(long)]
        primary: String,
        #[arg(long)]
        ca_file: Option<PathBuf>,
    },
    /// Register with an invitation or request manual approval.
    Enroll {
        #[arg(long)]
        invitation_file: Option<PathBuf>,
    },
    /// Refresh and validate current bindings and revocations.
    Status,
    /// List locally pending requests without contacting the server.
    Pending,
    /// Locally generate and bind one new key.
    Issue {
        #[arg(long)]
        usage: Usage,
        #[arg(long, conflicts_with = "card")]
        managed: bool,
        #[command(flatten)]
        key: KeyOptions,
    },
    /// Renew the same subkey in its renewal window.
    Renew { sub: String },
    /// Request replacement of an owned dedicated subkey.
    Rotate {
        sub: String,
        #[command(flatten)]
        key: KeyOptions,
    },
    /// Retry an interrupted issuance, approval, renewal or confirmation.
    Resume { id: String },
    /// Refresh and renew eligible keys once. Suitable for a system timer.
    Tick {
        #[arg(long)]
        interactive_card: bool,
    },
    /// Import a single assigned software subkey into this device only.
    ImportSub {
        sub: String,
        #[arg(
            long,
            required_unless_present = "from_gpg",
            conflicts_with = "from_gpg"
        )]
        file: Option<PathBuf>,
        #[arg(long)]
        from_gpg: bool,
        #[arg(long, requires = "from_gpg")]
        gpg_home: Option<PathBuf>,
        #[arg(long)]
        source_pass_file: Option<PathBuf>,
    },
    /// Protect and stage an owned managed subkey, verify read-back, then activate.
    Upload {
        sub: String,
        #[arg(long)]
        escrow_pass_file: Option<PathBuf>,
    },
    /// Fetch granted S/A/E subkeys. Decryption happens only on this machine.
    Download {
        #[arg(required = true, value_delimiter = ',')]
        subs: Vec<String>,
        #[arg(long)]
        escrow_pass_file: Option<PathBuf>,
    },
    /// Update optional public sync destinations and force a verified refresh.
    Sync {
        #[arg(long, conflicts_with = "disable_gpg")]
        gpg_home: Option<PathBuf>,
        #[arg(long, conflicts_with = "disable_sq")]
        sq_home: Option<PathBuf>,
        #[arg(long)]
        disable_gpg: bool,
        #[arg(long)]
        disable_sq: bool,
    },
    /// Explicitly copy one software secret to an enabled local tool.
    Install {
        sub: String,
        #[arg(long)]
        target: Tool,
        #[arg(long)]
        protection_file: Option<PathBuf>,
        #[arg(long, required = true)]
        confirm: bool,
    },
}

fn print_json(value: Value) -> Result<()> {
    println!("{}", serde_json::to_string_pretty(&value)?);
    Ok(())
}

fn handle(client: &Client<Endpoint>, op: Intent) -> Result<Value> {
    let result = client
        .submit(&op.id)
        .with_context(|| format!("operation {} remains local; use resume with this id", op.id))?;
    Ok(serde_json::to_value(result)?)
}

fn main() -> Result<()> {
    let args = Cli::parse();
    let home = &args.home;
    let local = || password(args.password_file.as_deref(), "Local Arbor passphrase: ");
    match args.command {
        Command::Admin(options) => return print_json(options.run(args.password_file.as_deref())?),
        Command::Update(options) => {
            return print_json(serde_json::to_value(
                options.run(arbor::update::Program::Client)?,
            )?);
        }
        Command::PreparePrimary { primary, file, out } => {
            ensure!(!out.try_exists()?, "output already exists");
            let bundle = client::primary_bundle(&fs::read(file)?, &primary)?;
            write_atomic(&out, &bundle, false)?;
            return print_json(json!({"primary":fingerprint(&primary)?,"file":out}));
        }
        Command::PrepareSub {
            primary,
            sub,
            file,
            out,
        } => {
            ensure!(!out.try_exists()?, "output already exists");
            let bundle = client::subkey_bundle(&fs::read(file)?, &primary, &sub)?;
            write_atomic(&out, &bundle, false)?;
            return print_json(json!({"sub":fingerprint(&sub)?,"file":out}));
        }
        Command::Card {
            fingerprint: fp,
            out,
        } => {
            let key = card::read(&fp)?;
            if let Some(path) = out {
                write_atomic(&path, &pgp::sub_packet(&key)?.0, false)?;
            }
            return print_json(
                json!({"sub":key.fingerprint().to_hex(),"algorithm":format!("{:?}",key.pk_algo())}),
            );
        }
        _ => (),
    }
    private_dir(home)?;
    let lock = fs::File::options()
        .create(true)
        .truncate(false)
        .write(true)
        .open(home.join("device.lock"))?;
    lock.try_lock()
        .context("this device profile is already in use")?;
    if let Command::Init {
        server,
        connect_ip,
        service,
        primary,
        ca_file,
    } = args.command
    {
        let profile = Profile {
            endpoint: server,
            connect_ip,
            service,
            primary: fingerprint(&primary)?,
            ca_file: ca_file.map(fs::canonicalize).transpose()?,
            gpg_home: None,
            sq_home: None,
        };
        Endpoint::for_profile(&profile)?;
        let device = client::initialize(home, &profile, &local()?)?;
        return print_json(
            json!({"primary":profile.primary,"device":device,"service":profile.service}),
        );
    }
    let endpoint = Endpoint::for_profile(&Profile::load(home)?)?;
    let mut client = Client::open(home, local()?, endpoint)?;
    let mut force = false;
    let mut attention = false;
    let mut result = match args.command {
        Command::Enroll { invitation_file } => {
            let token = invitation_file
                .as_deref()
                .map(secret_file)
                .transpose()?
                .map(|s| s.to_string());
            if !client.enroll(token)? {
                return print_json(json!({"status":"pending-approval","device":client.device()}));
            }
            json!({"status":"active"})
        }
        Command::Status => {
            client.refresh()?;
            json!({"status":"active"})
        }
        Command::Pending => {
            let mut operations = Vec::new();
            for op in client.pending_operations()? {
                let key = pgp::parse_public(&op.public)?;
                operations.push(json!({"id":op.id,"sub":key.fingerprint().to_hex(),"usage":op.usage,"custody":op.custody,"change":op.change}));
            }
            return print_json(json!({"device":client.device(),"pending":operations}));
        }
        Command::Issue {
            usage,
            managed,
            key,
        } => {
            let custody = if managed {
                Custody::Managed
            } else if key.card.is_some() {
                Custody::Card
            } else {
                Custody::Local
            };
            let intent = client.start(
                usage,
                key.algorithm.unwrap_or(Algorithm::Curve25519),
                custody,
                Change::Issue,
                key.public()?,
            )?;
            handle(&client, intent)?
        }
        Command::Renew { sub } => handle(&client, client.renewal(&fingerprint(&sub)?)?)?,
        Command::Rotate { sub, key } => {
            let old = fingerprint(&sub)?;
            let s = client.refresh()?;
            let k = s
                .keys
                .iter()
                .find(|k| k.sub == old && k.owner && !k.frozen)
                .context("no matching owned subkey")?;
            ensure!(
                k.custody != Custody::Managed,
                "issue and authorize shared keys separately"
            );
            ensure!(
                (k.custody == Custody::Card) == key.card.is_some(),
                "replacement must preserve custody"
            );
            let intent = client.start(
                k.usage,
                key.algorithm.unwrap_or(Algorithm::Curve25519),
                k.custody,
                Change::Rotate { old },
                key.public()?,
            )?;
            handle(&client, intent)?
        }
        Command::Resume { id } => handle(&client, client.pending(&id)?)?,
        Command::Tick { interactive_card } => {
            let report = client.tick(interactive_card)?;
            attention = !report.attention.is_empty();
            serde_json::to_value(report)?
        }
        Command::ImportSub {
            sub,
            file,
            gpg_home,
            from_gpg: _,
            source_pass_file,
        } => {
            let sub = fingerprint(&sub)?;
            let bundle = arbor::admin::local_subkey(
                &client.profile.primary,
                &sub,
                file.as_deref(),
                gpg_home.as_deref(),
            )?;
            let origin = password(source_pass_file.as_deref(), "Source key passphrase: ")?;
            client.import_existing(&sub, &bundle, &origin)?;
            json!({"imported":sub})
        }
        Command::Upload {
            sub,
            escrow_pass_file,
        } => {
            let sub = fingerprint(&sub)?;
            let secret = password(
                escrow_pass_file.as_deref(),
                "Independent escrow passphrase: ",
            )?;
            let version = client.upload(&sub, &secret)?;
            client.refresh()?;
            json!({"uploaded":sub,"version":version})
        }
        Command::Download {
            subs,
            escrow_pass_file,
        } => {
            let ids = subs
                .iter()
                .map(|s| fingerprint(s))
                .collect::<Result<Vec<_>>>()?;
            let secret = password(escrow_pass_file.as_deref(), "Escrow passphrase: ")?;
            let mut downloaded = vec![];
            let mut failed = vec![];
            for sub in ids {
                match client.download(&sub, &secret) {
                    Ok(version) => downloaded.push(json!({"sub":sub,"version":version})),
                    Err(e) => failed.push(json!({"sub":sub,"error":e.to_string()})),
                }
            }
            attention = !failed.is_empty();
            json!({"downloaded":downloaded,"failed":failed})
        }
        Command::Sync {
            gpg_home,
            sq_home,
            disable_gpg,
            disable_sq,
        } => {
            let profile = &mut client.profile;
            update(&mut profile.gpg_home, gpg_home.as_deref(), disable_gpg)?;
            update(&mut profile.sq_home, sq_home.as_deref(), disable_sq)?;
            profile.save(home)?;
            client.refresh()?;
            force = true;
            json!({"status":"refreshed"})
        }
        Command::Install {
            sub,
            target,
            protection_file,
            ..
        } => {
            let sub = fingerprint(&sub)?;
            let archive = client
                .load()?
                .keys
                .iter()
                .any(|k| k.sub == sub && k.algorithm_id == 8);
            let secret = if archive {
                ensure!(
                    target == Tool::Gpg,
                    "GnuPG hybrid keys require --target gpg"
                );
                ensure!(
                    protection_file.is_none(),
                    "the hybrid archive retains its original GnuPG protection. Omit --protection-file"
                );
                Password::default()
            } else {
                password(protection_file.as_deref(), "Local tool import passphrase: ")?
            };
            client.install(target, &sub, &secret)?;
            json!({"secret_imported":sub,"target":target,"original_gpg_protection":archive})
        }
        _ => bail!("unreachable offline command"),
    };
    let state = client.load()?;
    result["device"] = json!(client.device());
    result["primary"] = json!(client.profile.primary);
    result["certificate_revision"] = json!(state.revision);
    result["pending_publications"] = json!(state.pending_publications);
    result["keys"] = json!(state.keys);
    let reports = client.sync_public(force)?;
    attention |= reports.iter().any(|r| r.error.is_some());
    result["sync"] = json!(reports);
    print_json(result)?;
    ensure!(
        !attention,
        "some operations need attention; inspect the report before retrying"
    );
    Ok(())
}

fn update(target: &mut Option<PathBuf>, new: Option<&Path>, disable: bool) -> Result<()> {
    if disable {
        *target = None;
    }
    if let Some(path) = new {
        private_dir(path)?;
        *target = Some(fs::canonicalize(path)?);
    }
    Ok(())
}

#[test]
fn command_schema_is_consistent() {
    use clap::CommandFactory;
    Cli::command().debug_assert();
}
