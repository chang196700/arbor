//! One management vocabulary for the standalone signer CLI and arbor admin.
//! File I/O belongs to the invoking machine. Paths never enter the RPC.
use crate::{
    authority::{Admin, Edit, Permissions, Reason},
    pgp::{self, Usage},
    protocol::Custody,
    publication::{Destination, Settings},
    util::*,
};
use anyhow::{Context, Result, ensure};
use clap::{Args, Subcommand};
use serde_json::{Value, json};
use std::{
    fs,
    path::{Path, PathBuf},
};

#[derive(Args)]
#[group(id = "IssuanceScope")]
pub struct Scope {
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

#[derive(Subcommand)]
pub enum Operation {
    /// List primary fingerprints, policies, locks and service identifier.
    #[command(visible_alias = "list")]
    Info,
    /// Change only specified metadata, certificate or policy fields.
    Edit {
        primary: String,
        #[command(flatten)]
        changes: Edit,
    },
    /// Suspend a primary, lock it and retain its history.
    Delete {
        primary: String,
    },
    /// Restore a suspended primary. It stays locked.
    Restore {
        primary: String,
    },
    /// Irreversibly erase a previously suspended primary and its managed data.
    Purge {
        primary: String,
        /// Repeat the full primary fingerprint.
        #[arg(long)]
        confirm: String,
    },
    /// Pair a client's public key for HTTPS administration (local or SSH only).
    Authorize {
        #[arg(long)]
        name: String,
        #[arg(long)]
        public_key: String,
        /// Optional local output for the public pairing ticket.
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// List paired HTTPS identities and revocations.
    Administrators,
    /// Immediately withdraw an HTTPS administration credential (local or SSH only).
    Deauthorize {
        id: String,
    },
    /// Import an encrypted primary from a file or from local GnuPG.
    Import {
        #[arg(long)]
        primary: String,
        /// Encrypted OpenPGP backup. The client strips secret subkeys locally.
        #[arg(
            long,
            required_unless_present = "from_gpg",
            conflicts_with = "from_gpg"
        )]
        file: Option<PathBuf>,
        /// Read the primary from local GnuPG (arbor admin only).
        #[arg(long)]
        from_gpg: bool,
        #[arg(long, requires = "from_gpg")]
        gpg_home: Option<PathBuf>,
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

impl Operation {
    pub fn execute(
        self,
        password_file: Option<&Path>,
        on_client: bool,
        send: impl Fn(Admin) -> Result<Value>,
    ) -> Result<Value> {
        let pass = || password(password_file, "Primary passphrase: ");
        let fp = |s: String| fingerprint(&s);
        let cmd = match self {
            Self::Info => Admin::Info,
            Self::Edit { primary, changes } => Admin::Edit {
                root: fp(primary)?,
                changes,
            },
            Self::Delete { primary } => Admin::Delete { root: fp(primary)? },
            Self::Restore { primary } => Admin::Restore { root: fp(primary)? },
            Self::Purge { primary, confirm } => {
                let root = fp(primary)?;
                let confirm = fp(confirm)?;
                ensure!(
                    root == confirm,
                    "confirmation does not match the primary fingerprint"
                );
                Admin::Purge { root, confirm }
            }
            Self::Administrators => Admin::Administrators,
            Self::Deauthorize { id } => Admin::Deauthorize { id },
            Self::Authorize {
                name,
                public_key,
                out,
            } => {
                if let Some(path) = &out {
                    ensure!(!path.try_exists()?, "ticket output already exists");
                }
                let ticket = send(Admin::Authorize { name, public_key })?;
                if let Some(path) = out
                    && let Err(e) = write_new(&path, &serde_json::to_vec_pretty(&ticket)?)
                {
                    if let Some(id) = ticket["id"].as_str() {
                        let _ = send(Admin::Deauthorize { id: id.into() });
                    }
                    return Err(e);
                }
                return Ok(ticket);
            }
            Self::Import {
                primary,
                file,
                from_gpg,
                gpg_home,
                auto,
            } => {
                let expected = fp(primary)?;
                let raw = if from_gpg {
                    ensure!(
                        on_client,
                        "use arbor admin import --from-gpg on the key holder"
                    );
                    super::keys::from_gpg(&expected, gpg_home.as_deref())?
                } else {
                    super::keys::read_backup(&file.context("missing input file")?)?
                };
                let secret = Blob(if on_client {
                    crate::client::primary_bundle(&raw, &expected)?
                } else {
                    raw.to_vec()
                });
                ensure!(secret.0.len() <= MAX_BODY / 2, "import too large");
                Admin::Import {
                    expected,
                    secret,
                    pass: pass()?,
                    auto,
                }
            }
            Self::Unlock { primary, seconds } => Admin::Unlock {
                root: fp(primary)?,
                pass: pass()?,
                seconds,
            },
            Self::Lock { primary } => Admin::Lock { root: fp(primary)? },
            Self::Policy {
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
            Self::Invite {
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
                if let Err(e) = write_new(&out, data.as_bytes()) {
                    let _ = send(Admin::CancelInvite {
                        root,
                        hash: digest(data),
                    });
                    return Err(e);
                }
                return Ok(json!({"file":out,"hash":result["hash"],"expires":result["expires"]}));
            }
            Self::CancelInvite { primary, hash } => Admin::CancelInvite {
                root: fp(primary)?,
                hash,
            },
            Self::Approve {
                primary,
                device,
                permissions,
            } => Admin::Approve {
                root: fp(primary)?,
                device: fp(device)?,
                permissions: permissions.permissions()?,
            },
            Self::Assign {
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
            Self::Disable { primary, device } => Admin::Disable {
                root: fp(primary)?,
                device: fp(device)?,
            },
            Self::Grant {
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
            Self::Scope {
                primary,
                device,
                permissions,
            } => Admin::Scope {
                root: fp(primary)?,
                device: fp(device)?,
                permissions: permissions.permissions()?,
            },
            Self::Decide {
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
            Self::Revoke {
                primary,
                sub,
                reason,
            } => Admin::Revoke {
                root: fp(primary)?,
                sub: fp(sub)?,
                reason,
            },
            Self::Target {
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
            Self::Show { primary } => Admin::Show { root: fp(primary)? },
            Self::Export { primary, out } => {
                let root = fp(primary)?;
                let value = send(Admin::Export { root: root.clone() })?;
                let bytes: Blob = serde_json::from_value(value["certificate"].clone())?;
                ensure!(
                    pgp::parse_cert(&bytes)?.fingerprint().to_hex() == root,
                    "different primary in export"
                );
                if on_client {
                    write_new(&out, &bytes.0)?;
                } else {
                    write_atomic(&out, &bytes.0, false)?;
                }
                return Ok(json!({"file":out}));
            }
            Self::Recovery { resume } => Admin::Recovery { resume },
            Self::Reconcile {
                primary,
                file,
                revision,
            } => {
                let root = fp(primary)?;
                let public = Blob(fs::read(file)?);
                ensure!(
                    pgp::parse_cert(&public)?.fingerprint().to_hex() == root,
                    "expected the trusted public certificate"
                );
                Admin::Reconcile {
                    root,
                    certificate: public,
                    revision,
                }
            }
            Self::ReviewEscrow {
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
            Self::Audit { primary } => Admin::Audit { root: fp(primary)? },
        };
        send(cmd)
    }
}
