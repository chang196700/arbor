//! Runs as the network user. No signing API, admin password or database.
use super::*;
use crate::client::sync::verify_merged;
use reqwest::blocking::{Client, Response};
use std::{
    fs,
    io::Read,
    path::{Path, PathBuf},
    time::Duration,
};

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Debug)]
#[serde(rename_all = "lowercase")]
pub enum Delivery {
    Failed,
    Submitted,
    Verified,
}

pub struct Publisher {
    client: Client,
    web_root: Option<PathBuf>,
}

fn read_body(response: Response) -> Result<Cert> {
    ensure!(
        response.status().is_success(),
        "directory did not return a certificate"
    );
    let mut data = Vec::new();
    response
        .error_for_status()?
        .take(MAX_BODY as u64 + 1)
        .read_to_end(&mut data)?;
    ensure!(data.len() <= MAX_BODY, "read-back response too large");
    let cert = Cert::from_bytes(&data)?;
    ensure!(!cert.is_tsk(), "directory returned private data");
    pgp::compat::no_opaque_secrets(&cert)?;
    Ok(cert)
}

fn safe_path(root: &Path, relative: &str) -> Result<PathBuf> {
    let parts: Vec<_> = relative.split('/').collect();
    let [".well-known", "openpgpkey", host, "hu", hash] = parts.as_slice() else {
        bail!("invalid WKD path")
    };
    domain(host)?;
    ensure!(
        hash.len() == 32
            && hash
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit()),
        "invalid WKD hash"
    );
    let mut dir = root.to_owned();
    ensure!(
        dir.is_absolute() && fs::symlink_metadata(&dir)?.is_dir(),
        "WKD root must be an existing absolute directory"
    );
    for component in &parts[..4] {
        dir.push(component);
        if let Err(e) = fs::create_dir(&dir)
            && e.kind() != std::io::ErrorKind::AlreadyExists
        {
            return Err(e.into());
        }
        ensure!(
            fs::symlink_metadata(&dir)?.is_dir(),
            "refusing non-directory or symlink in WKD path"
        );
    }
    Ok(dir.join(hash))
}

fn check_owner(path: &Path, fp: &str) -> Result<Option<Cert>> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
        Ok(meta) => {
            ensure!(
                meta.is_file() && meta.len() <= MAX_BODY as u64,
                "unexpected WKD entry"
            );
            let old = Cert::from_bytes(&fs::read(path)?)?;
            ensure!(
                !old.is_tsk() && old.fingerprint().to_hex() == fp,
                "WKD file belongs to another primary"
            );
            pgp::compat::no_opaque_secrets(&old)?;
            Ok(Some(old))
        }
    }
}

impl Publisher {
    pub(crate) fn lock(&self) -> Result<Option<fs::File>> {
        if let Some(root) = &self.web_root {
            let dir = fs::File::open(root)?;
            dir.try_lock().context("another WKD writer is active")?;
            return Ok(Some(dir));
        }
        Ok(None)
    }
    pub fn new(web_root: Option<PathBuf>, ca: Option<&Path>) -> Result<Self> {
        let mut builder = Client::builder()
            .https_only(true)
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(20))
            .connect_timeout(Duration::from_secs(5));
        if let Some(file) = ca {
            builder =
                builder.add_root_certificate(reqwest::Certificate::from_pem(&fs::read(file)?)?);
        }
        Ok(Self {
            web_root,
            client: builder.build()?,
        })
    }

    /// Submission and independent read-back are deliberately separate.
    pub fn submit(&self, job: &Job) -> Result<()> {
        job.check()?;
        if job.readback_only {
            return Ok(());
        }
        match &job.destination {
            Destination::Hkps(origin) => {
                let url = https_origin(origin)?.join("pks/add")?;
                for c in &job.copies {
                    use crate::openpgp::armor::{Kind, Writer};
                    use std::io::Write;
                    pgp::parse_cert(&c.certificate)?;
                    let mut writer = Writer::new(Vec::new(), Kind::PublicKey)?;
                    writer.write_all(&c.certificate.0)?;
                    let armor = String::from_utf8(writer.finalize()?)?;
                    let response = self
                        .client
                        .post(url.clone())
                        .form(&[("keytext", armor)])
                        .send()?;
                    ensure!(response.status().is_success(), "keyserver rejected update");
                }
            }
            Destination::Wkd => {
                let root = self
                    .web_root
                    .as_ref()
                    .context("missing WKD output directory")?;
                for retired in &job.remove {
                    let file = safe_path(root, retired)?;
                    if check_owner(&file, &job.id.root)?.is_some() {
                        fs::remove_file(&file)?;
                        fs::File::open(file.parent().context("bad path")?)?.sync_all()?;
                    }
                }
                for c in &job.copies {
                    let address = c.address.as_deref().context("missing mailbox")?;
                    let file = safe_path(root, &wkd_path(address)?)?;
                    let policy = file
                        .parent()
                        .and_then(Path::parent)
                        .context("bad path")?
                        .join("policy");
                    if !policy.try_exists()? {
                        write_atomic(&policy, b"", true)?;
                    }
                    ensure!(
                        fs::symlink_metadata(&policy)?.is_file(),
                        "unsafe WKD policy file"
                    );
                    if let Some(old) = check_owner(&file, &job.id.root)? {
                        verify_merged(&old, &pgp::parse_cert(&c.certificate)?, false)?;
                    }
                    write_atomic(&file, &c.certificate.0, true)?;
                    ensure!(fs::read(file)? == c.certificate.0, "WKD file changed");
                }
            }
        }
        Ok(())
    }

    pub fn readback(&self, job: &Job) -> Result<()> {
        job.check()?;
        for retired in &job.remove {
            let file = safe_path(self.web_root.as_ref().context("missing WKD root")?, retired)?;
            ensure!(!file.try_exists()?, "retired WKD file still present");
        }
        for copy in &job.copies {
            let expected = pgp::parse_cert(&copy.certificate)?;
            let actual = match &job.destination {
                Destination::Hkps(origin) => {
                    let url = https_origin(origin)?.join("pks/lookup")?;
                    read_body(
                        self.client
                            .get(url)
                            .query(&[("op", "get"), ("search", &format!("0x{}", job.id.root))])
                            .send()?,
                    )?
                }
                Destination::Wkd => {
                    let address = copy.address.as_deref().context("invalid WKD job")?;
                    let (local, host) = address.rsplit_once('@').context("invalid WKD address")?;
                    let url = format!("https://openpgpkey.{host}/{}", wkd_path(address)?);
                    read_body(self.client.get(url).query(&[("l", local)]).send()?)?
                }
            };
            verify_merged(&expected, &actual, true)?;
            if job.destination == Destination::Wkd {
                ensure!(
                    user_ids(&expected)? == user_ids(&actual)?
                        && actual.user_attributes().next().is_none(),
                    "WKD UID mismatch"
                );
            }
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "../../tests/common/tls.rs"]
mod test_tls;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::openpgp::cert::CertBuilder;
    use openssl::ssl::{SslAcceptor, SslFiletype, SslMethod};
    use std::{
        io::{BufRead, BufReader, Write},
        net::TcpListener,
    };

    #[test]
    fn advanced_wkd_over_tls() -> Result<()> {
        let temp = tempfile::tempdir()?;
        let dir = temp.path();
        test_tls::certificates(dir)?;
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let addr = listener.local_addr()?;
        // Pin this synthetic name to loopback only. No DNS or external access.
        let client = Client::builder()
            .https_only(true)
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .add_root_certificate(reqwest::Certificate::from_pem(&fs::read(
                dir.join("ca.pem"),
            )?)?)
            .resolve("openpgpkey.example.org", addr)
            .timeout(Duration::from_secs(5))
            .build()?;
        let web = dir.join("www");
        fs::create_dir(&web)?;
        let publisher = Publisher {
            client,
            web_root: Some(web.clone()),
        };
        let _lock = publisher.lock()?;
        let uid = "Joe Doe <Joe.Doe@Example.ORG>";
        let (c, _) = CertBuilder::new()
            .add_userid(uid)
            .add_userid("Other <private@example.org>")
            .generate()?;
        let cert = c.strip_secret_key_material();
        let settings = Settings {
            destination: Destination::Wkd,
            uids: vec![uid.into()],
        };
        let job = Job {
            id: JobId {
                root: cert.fingerprint().to_hex(),
                name: "web".into(),
                config: 1,
                revision: 1,
            },
            destination: Destination::Wkd,
            copies: settings.project(&cert)?,
            remove: vec![],
            readback_only: false,
        };
        publisher.submit(&job)?;
        let mut builder = SslAcceptor::mozilla_modern_v5(SslMethod::tls())?;
        builder.set_private_key_file(dir.join("leaf.key"), SslFiletype::PEM)?;
        builder.set_certificate_chain_file(dir.join("leaf.pem"))?;
        let acceptor = builder.build();
        let handle = std::thread::spawn(move || -> Result<()> {
            let (stream, _) = listener.accept()?;
            stream.set_read_timeout(Some(Duration::from_secs(5)))?;
            let mut reader = BufReader::new(acceptor.accept(stream)?);
            let mut req = String::new();
            reader.read_line(&mut req)?;
            let path = wkd_path("Joe.Doe@example.org")?;
            ensure!(
                req == format!("GET /{path}?l=Joe.Doe HTTP/1.1\r\n"),
                "wrong WKD query {req}"
            );
            loop {
                let mut line = String::new();
                ensure!(reader.read_line(&mut line)? > 0, "empty request");
                if line == "\r\n" {
                    break;
                }
            }
            let body = fs::read(web.join(path))?;
            let stream = reader.get_mut();
            write!(
                stream,
                "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",
                body.len()
            )?;
            stream.write_all(&body)?;
            let _ = stream.shutdown();
            Ok(())
        });
        publisher.readback(&job)?;
        handle.join().unwrap()?;
        Ok(())
    }
}
