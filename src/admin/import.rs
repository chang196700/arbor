//! Local export, key selection and encryption. Only the first import requires
//! a primary secret. Neither software subkey passwords nor card PINs go on RPC.
use super::keys::{gpg_output, read_backup};
use crate::{
    authority::{Admin, ManagedImport},
    openpgp::{
        Cert, Packet, crypto::S2K, packet::key::SecretKeyMaterial, parse::Parse,
        serialize::SerializeInto,
    },
    pgp::{self, Usage, compat},
    util::*,
};
use anyhow::{Context, Result, bail, ensure};
use clap::Args;
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
};

#[derive(Args)]
pub struct Import {
    #[arg(long)]
    primary: String,
    /// OpenPGP backup, or a public certificate for an existing primary.
    #[arg(
        long,
        required_unless_present = "from_gpg",
        conflicts_with = "from_gpg"
    )]
    file: Option<PathBuf>,
    /// Use the local GnuPG keyring. Export each requested secret separately.
    #[arg(long)]
    from_gpg: bool,
    #[arg(long, requires = "from_gpg")]
    gpg_home: Option<PathBuf>,
    /// Select software subkeys by full fingerprint or s,a,e. Bare --managed selects all eligible keys.
    #[arg(long,num_args=0..=1,default_missing_value="all",value_delimiter=',',value_name="SUBKEY")]
    managed: Vec<String>,
    /// Local source subkey password, if different from the primary's.
    #[arg(long, requires = "managed")]
    source_pass_file: Option<PathBuf>,
    /// Separate local wrapping password. Never sent to Arbor.
    #[arg(long, requires = "managed")]
    escrow_pass_file: Option<PathBuf>,
    /// List local candidates only. No secret export from GnuPG, password prompt or RPC.
    #[arg(long)]
    pub(super) dry_run: bool,
    /// Enable automatic loading only when creating a new primary.
    #[arg(long)]
    auto: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "lowercase")]
enum Storage {
    Software,
    Card,
    Missing,
    Stub,
}

fn inventory(data: &[u8]) -> Result<BTreeMap<String, Storage>> {
    let mut out = BTreeMap::new();
    let mut pending = None;
    for line in std::str::from_utf8(data)?.lines() {
        let fields: Vec<_> = line.split(':').collect();
        match fields[0] {
            "pub" | "sec" => pending = None,
            "sub" | "ssb" => {
                pending = Some(match fields.get(14).copied().unwrap_or("") {
                    "+" => Storage::Software,
                    "#" | "" => Storage::Missing,
                    _ => Storage::Card,
                })
            }
            "fpr" => {
                if let Some(kind) = pending.take() {
                    let sub = fingerprint(fields.get(9).context("missing GnuPG fingerprint")?)?;
                    out.insert(sub, kind);
                }
            }
            _ => {}
        }
    }
    Ok(out)
}

fn file_storage(source: &Cert, fp: &str, public: &Cert) -> Storage {
    if let Some(k) = source
        .keys()
        .subkeys()
        .secret()
        .find(|k| k.key().fingerprint().to_hex() == fp)
    {
        return match k.key().secret() {
            SecretKeyMaterial::Encrypted(e) if matches!(e.s2k(), S2K::Private { tag: 101, .. }) => {
                Storage::Stub
            }
            _ => Storage::Software,
        };
    }
    if let Ok(key) = compat::find(public, fp)
        && compat::secret(source, &key).is_ok()
    {
        return Storage::Software;
    }
    Storage::Missing
}

fn gpg_cert(home: Option<&Path>, args: &[&str], expected: &str) -> Result<Cert> {
    let raw = gpg_output(home, args)?;
    let cert = Cert::from_bytes(&raw)?;
    ensure!(
        cert.fingerprint().to_hex() == expected,
        "GnuPG returned another primary"
    );
    Ok(cert)
}

fn ring_inventory(home: Option<&Path>, fp: &str) -> Result<BTreeMap<String, Storage>> {
    inventory(&gpg_output(
        home,
        &[
            "--with-colons",
            "--with-secret",
            "--with-subkey-fingerprint",
            "--list-keys",
            fp,
        ],
    )?)
}

/// Local device migration. The calling device keeps this secret to itself.
pub fn local_subkey(
    primary: &str,
    sub: &str,
    file: Option<&Path>,
    home: Option<&Path>,
) -> Result<Vec<u8>> {
    let fp = fingerprint(primary)?;
    let sub = fingerprint(sub)?;
    let source = if let Some(file) = file {
        read_backup(file)?
    } else {
        ensure!(
            matches!(
                ring_inventory(home, &fp)?.get(&sub),
                Some(Storage::Software)
            ),
            "not a locally exportable software subkey"
        );
        zeroize::Zeroizing::new(sub_from_gpg(home, &fp, &sub)?.as_tsk().to_vec()?)
    };
    crate::client::subkey_bundle(&source, &fp, &sub)
}

fn primary_from_gpg(home: Option<&Path>, fp: &str, public: &Cert) -> Result<Cert> {
    let only = gpg_cert(
        home,
        &[
            "--output",
            "-",
            "--export-filter",
            "drop-subkey=key_algo >= 0",
            "--export-secret-keys",
            &format!("{fp}!"),
        ],
        fp,
    )
    .context(
        "cannot export the protected primary. Check GnuPG pinentry access to the current terminal and that the primary is exportable",
    )?;
    compat::no_opaque_secrets(&only)?;
    ensure!(
        only.keys().subkeys().secret().next().is_none(),
        "GnuPG exported unexpected secret subkeys"
    );
    let key = only
        .primary_key()
        .key()
        .clone()
        .parts_into_secret()
        .context("missing primary private key")?;
    Ok(public.clone().insert_packets(Packet::SecretKey(key))?.0)
}

fn sub_from_gpg(home: Option<&Path>, fp: &str, sub: &str) -> Result<Cert> {
    gpg_cert(
        home,
        &[
            "--output",
            "-",
            "--export-filter",
            &format!("drop-subkey=fpr != {sub}"),
            "--export-secret-subkeys",
            &format!("{sub}!"),
        ],
        fp,
    )
    .with_context(|| {
        format!("cannot export software subkey {sub}. Check GnuPG pinentry and key availability")
    })
}

struct Selection {
    keys: Vec<Value>,
    selected: Vec<(String, Usage)>,
}

impl Import {
    fn select(&self, fp: &str, source: &Cert, public: &Cert) -> Result<Selection> {
        let home = self.gpg_home.as_deref();
        let from_ring = if self.from_gpg && (self.dry_run || !self.managed.is_empty()) {
            ring_inventory(home, fp)?
        } else {
            BTreeMap::new()
        };
        let mut exact = BTreeSet::new();
        let mut by_usage = Vec::new();
        let mut all = false;
        for selector in &self.managed {
            match selector.to_lowercase().as_str() {
                "all" => all = true,
                "s" => by_usage.push(Usage::S),
                "a" => by_usage.push(Usage::A),
                "e" => by_usage.push(Usage::E),
                _ => {
                    exact.insert(fingerprint(selector)?);
                }
            }
        }
        let mut keys = Vec::new();
        let mut selected = Vec::new();
        if self.dry_run || !self.managed.is_empty() {
            let mut subs = public
                .keys()
                .subkeys()
                .map(|k| {
                    (
                        k.key().fingerprint().to_hex(),
                        pgp::describe(k.key()),
                        k.key().version(),
                    )
                })
                .collect::<Vec<_>>();
            subs.extend(
                compat::keys(public)?
                    .into_iter()
                    .map(|k| (k.fp, k.algorithm.to_owned(), 5)),
            );
            for (sub, algorithm, version) in subs {
                let storage = if self.from_gpg {
                    from_ring.get(&sub).copied().unwrap_or(Storage::Missing)
                } else {
                    file_storage(source, &sub, public)
                };
                let usage = pgp::existing_usage(public, &sub).ok();
                let usable = usage.is_some_and(|usage| {
                    pgp::verify_existing(public, &sub, usage).is_ok()
                        && (version == 5
                            || pgp::find(public, &sub)
                                .and_then(|k| pgp::check_algorithm(&k, usage, true))
                                .is_ok())
                });
                let explicit = exact.remove(&sub);
                let eligible = storage == Storage::Software && usable;
                let requested = explicit || all || usage.is_some_and(|u| by_usage.contains(&u));
                if explicit && !eligible && !self.dry_run {
                    bail!(
                        "selected subkey {sub} is unavailable, inactive, on a card or unsupported"
                    );
                }
                if requested && eligible {
                    selected.push((sub.clone(), usage.context("missing usage")?));
                }
                keys.push(json!({"fingerprint":sub,"usage":usage,"storage":storage,"algorithm":algorithm,"version":version,"eligible":eligible,"selected":requested&&eligible}));
            }
        }
        ensure!(exact.is_empty(), "unknown selected subkey(s) {exact:?}");
        Ok(Selection { keys, selected })
    }

    fn prepare(
        &self,
        source: &Cert,
        public: &Cert,
        selected: Vec<(String, Usage)>,
        pass: Option<&Password>,
        password_file: Option<&Path>,
    ) -> Result<Vec<ManagedImport>> {
        let home = self.gpg_home.as_deref();
        let root = public.fingerprint().to_hex();
        let fp = root.as_str();
        let mut managed = Vec::new();
        if !selected.is_empty() {
            let escrow = password(
                self.escrow_pass_file.as_deref(),
                "New escrow passphrase (local only): ",
            )?;
            if self.escrow_pass_file.is_none() {
                ensure!(
                    escrow == password(None, "Repeat escrow passphrase: ")?,
                    "escrow passphrases differ"
                );
            }
            ensure!(pass != Some(&escrow), "use a separate escrow passphrase");
            let mut origin = if let Some(path) = &self.source_pass_file {
                Some(secret_file(path)?)
            } else if pass.is_some() {
                pass.cloned()
            } else {
                password_file.map(secret_file).transpose()?
            };
            ensure!(
                origin.as_ref() != Some(&escrow),
                "use an escrow passphrase different from the source passphrase"
            );
            for (sub, usage) in selected {
                let single;
                let input = if self.from_gpg {
                    single = sub_from_gpg(home, fp, &sub)?;
                    &single
                } else {
                    source
                };
                let ciphertext = if let Ok(key) = compat::find(public, &sub) {
                    let body = compat::secret(input, &key)?;
                    let blob = compat::seal(fp, &key, &body, &escrow)?;
                    ensure!(
                        compat::open(fp, &key, &blob, &escrow)? == body,
                        "failed GnuPG archive read-back"
                    );
                    blob
                } else {
                    let key = input
                        .keys()
                        .subkeys()
                        .secret()
                        .find(|k| k.key().fingerprint().to_hex() == sub)
                        .with_context(|| format!("missing software subkey {sub}"))?
                        .key()
                        .clone();
                    let clear = if matches!(key.secret(), SecretKeyMaterial::Encrypted(_)) {
                        let unlocked = origin.as_ref().map(|pass| pgp::unlock(key.clone(), pass));
                        match unlocked {
                            Some(Ok(clear)) => clear,
                            Some(Err(err))
                                if self.source_pass_file.is_some() || password_file.is_some() =>
                            {
                                return Err(err.context(format!(
                                    "cannot unlock {sub}. Check --source-pass-file"
                                )));
                            }
                            _ => {
                                let secret =
                                    password(None, &format!("Source passphrase for {sub}: "))?;
                                ensure!(secret != escrow, "use a separate escrow passphrase");
                                let clear = pgp::unlock(key, &secret)?;
                                origin = Some(secret);
                                clear
                            }
                        }
                    } else {
                        key
                    };
                    pgp::test_subkey(public, &clear, usage)?;
                    let blob = pgp::secret_packet(clear, &escrow)?;
                    pgp::test_subkey(
                        public,
                        &pgp::unlock(pgp::parse_secret(&blob)?, &escrow)?,
                        usage,
                    )?;
                    blob
                };
                managed.push(ManagedImport {
                    sub,
                    usage,
                    ciphertext,
                });
            }
        }
        Ok(managed)
    }

    pub(super) fn run(
        &self,
        password_file: Option<&Path>,
        on_client: bool,
        send: impl Fn(Admin) -> Result<Value>,
    ) -> Result<Value> {
        let fp = fingerprint(&self.primary)?;
        ensure!(
            on_client || (!self.from_gpg && self.managed.is_empty()),
            "use arbor admin import on the key holder for GnuPG or managed keys"
        );
        let home = self.gpg_home.as_deref();
        let source = if self.from_gpg {
            gpg_cert(home, &["--output", "-", "--export", &fp], &fp)
                .context("cannot read public certificate from GnuPG")?
        } else {
            Cert::from_bytes(&read_backup(self.file.as_deref().context("missing file")?)?)?
        };
        ensure!(
            source.fingerprint().to_hex() == fp,
            "wrong primary fingerprint"
        );
        if !on_client {
            compat::no_opaque_secrets(&source)?;
            ensure!(
                source.keys().subkeys().secret().next().is_none(),
                "use arbor admin import on the key holder to filter a full backup"
            );
        }
        let public = compat::public(&source)?;
        let Selection { keys, mut selected } = self.select(&fp, &source, &public)?;
        if self.dry_run {
            return Ok(
                json!({"primary":fp,"dry_run":true,"subkeys":keys,"selected":selected.len(),"uids":public.userids().count()}),
            );
        }
        let info = send(Admin::Info)?;
        ensure!(info["paused"] == false, "signer paused or incompatible");
        let existing = info["roots"]
            .as_array()
            .context("invalid signer response")?
            .iter()
            .find(|r| r["primary"] == fp);
        let mut kept = Vec::new();
        if let Some(root) = existing {
            ensure!(
                root["deleted_at"].is_null(),
                "primary is disabled. Restore it first"
            );
            ensure!(
                root["needs_review"] == false,
                "primary requires recovery review"
            );
            if !selected.is_empty() {
                let show = send(Admin::Show { root: fp.clone() })?;
                let escrow = show["escrow"]
                    .as_array()
                    .context("invalid escrow response")?;
                selected.retain(|(sub, _)| {
                    if escrow
                        .iter()
                        .any(|k| k["sub"] == *sub && k["active"] == true)
                    {
                        kept.push(sub.clone());
                        false
                    } else {
                        true
                    }
                });
            }
        }
        let (bundle, pass) = if existing.is_some() {
            (pgp::public_bytes(&public)?, None)
        } else {
            let full = if self.from_gpg {
                primary_from_gpg(home, &fp, &public)?
            } else {
                source.clone()
            };
            let primary = full
                .primary_key()
                .key()
                .clone()
                .parts_into_secret()
                .context("first import requires an exportable primary secret")?;
            ensure!(
                matches!(primary.secret(), SecretKeyMaterial::Encrypted(_)),
                "primary must be passphrase protected"
            );
            let pass = password(password_file, "Primary passphrase: ")?;
            pgp::prove_primary(&public, &pgp::unlock(primary.clone(), &pass)?)?;
            let cert = public.clone().insert_packets(Packet::SecretKey(primary))?.0;
            let bundle = Blob(cert.as_tsk().to_vec()?);
            (bundle, Some(pass))
        };
        ensure!(bundle.0.len() <= MAX_BODY / 2, "import too large");
        let managed = self.prepare(&source, &public, selected, pass.as_ref(), password_file)?;
        let mut result = send(Admin::Merge {
            expected: fp,
            bundle,
            pass,
            auto: self.auto,
            managed,
        })?;
        if let Some(list) = result["managed_kept"].as_array_mut() {
            list.extend(kept.into_iter().map(Value::String));
        }
        if !self.managed.is_empty() {
            result["subkeys"] = json!(keys);
        }
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn gpg_inventory_never_selects_cards_or_stubs_as_software() -> Result<()> {
        let mut input = String::new();
        for (n, token) in ["+", "006600011200", "#", ""].iter().enumerate() {
            let mut fields = vec![""; 18];
            fields[0] = "sub";
            fields[14] = token;
            input.push_str(&format!("{}\nfpr:::::::::{n:040X}:\n", fields.join(":")));
        }
        let found = inventory(input.as_bytes())?;
        assert_eq!(found.len(), 4);
        assert!(matches!(found[&format!("{:040X}", 0)], Storage::Software));
        assert!(matches!(found[&format!("{:040X}", 1)], Storage::Card));
        assert!(matches!(found[&format!("{:040X}", 2)], Storage::Missing));
        assert!(matches!(found[&format!("{:040X}", 3)], Storage::Missing));
        Ok(())
    }
}
