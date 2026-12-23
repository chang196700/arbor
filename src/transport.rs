//! Length-delimited local RPC. Admin messages and gateway messages are
//! deserialized on distinct, filesystem-protected Unix domain sockets.
use crate::{
    authority::{Admin, Authority},
    client::{Profile, Remote},
    protocol::{Envelope, Reply},
    publication::{Delivery, Job, JobId, Publisher, https_origin},
    util::{MAX_BODY, private_dir},
};
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use serde_json::{Value, json};
use std::{
    fs,
    io::{Read, Write},
    os::unix::{
        fs::{FileTypeExt, MetadataExt, PermissionsExt},
        net::{UnixListener, UnixStream},
    },
    path::{Path, PathBuf},
    sync::mpsc::{self, RecvTimeoutError, SyncSender},
    thread,
    time::Duration,
};
use zeroize::Zeroizing;

pub mod gateway;

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
enum Call {
    Health,
    Device(Envelope),
    Jobs,
    Fetch(JobId),
    Receipt(JobId, Delivery),
}

fn write_frame(stream: &mut UnixStream, bytes: &[u8]) -> Result<()> {
    ensure!(
        !bytes.is_empty() && bytes.len() <= MAX_BODY,
        "invalid local frame length"
    );
    stream.write_all(&(bytes.len() as u32).to_be_bytes())?;
    stream.write_all(bytes)?;
    Ok(())
}

fn read_frame(stream: &mut UnixStream) -> Result<Zeroizing<Vec<u8>>> {
    let mut prefix = [0u8; 4];
    stream.read_exact(&mut prefix)?;
    let len = u32::from_be_bytes(prefix) as usize;
    ensure!((1..=MAX_BODY).contains(&len), "invalid local frame length");
    let mut out = Zeroizing::new(vec![0u8; len]);
    stream.read_exact(&mut out)?;
    Ok(out)
}

fn rpc<R: DeserializeOwned>(socket: &Path, req: &impl Serialize) -> Result<R> {
    let mut s = UnixStream::connect(socket)
        .with_context(|| format!("cannot connect to {}", socket.display()))?;
    s.set_read_timeout(Some(Duration::from_secs(60)))?;
    s.set_write_timeout(Some(Duration::from_secs(10)))?;
    let raw = Zeroizing::new(serde_json::to_vec(req)?);
    write_frame(&mut s, &raw)?;
    let response: Result<R, String> = serde_json::from_slice(&read_frame(&mut s)?)?;
    response.map_err(anyhow::Error::msg)
}

pub fn admin(home: &Path, cmd: Admin) -> Result<Value> {
    private_dir(home)?;
    rpc(&home.join("admin.sock"), &cmd)
}

pub enum Endpoint {
    Unix(PathBuf),
    Https(reqwest::blocking::Client, reqwest::Url),
}

impl Endpoint {
    pub fn for_profile(profile: &Profile) -> Result<Self> {
        if let Some(path) = profile.endpoint.strip_prefix("unix://") {
            ensure!(
                profile.connect_ip.is_none(),
                "--connect-ip requires an HTTPS hostname"
            );
            ensure!(
                Path::new(path).is_absolute() && profile.ca_file.is_none(),
                "expected unix:///absolute/path"
            );
            Ok(Self::Unix(path.into()))
        } else {
            let url = https_origin(&profile.endpoint)?.join("v1/request")?;
            let mut client = reqwest::blocking::Client::builder()
                .https_only(true)
                .redirect(reqwest::redirect::Policy::none())
                .connect_timeout(Duration::from_secs(5))
                .timeout(Duration::from_secs(60));
            if let Some(ip) = profile.connect_ip {
                let host = url
                    .domain()
                    .context("--connect-ip requires an HTTPS hostname")?;
                // Only override the dial address. The original hostname still
                // determines SNI, the HTTP Host header and certificate checks.
                client = client.no_proxy().resolve(host, (ip, 0).into());
            }
            if let Some(ca) = &profile.ca_file {
                client =
                    client.add_root_certificate(reqwest::Certificate::from_pem(&fs::read(ca)?)?);
            }
            Ok(Self::Https(client.build()?, url))
        }
    }
}

impl Remote for Endpoint {
    fn send(&self, req: Envelope) -> Result<Reply> {
        match self {
            Self::Unix(path) => rpc(path, &Call::Device(req)),
            Self::Https(client, url) => {
                let response = client
                    .post(url.clone())
                    .json(&req)
                    .send()?
                    .error_for_status()?;
                let mut bytes = Vec::new();
                response.take(MAX_BODY as u64 + 1).read_to_end(&mut bytes)?;
                ensure!(bytes.len() <= MAX_BODY, "oversized response");
                Ok(serde_json::from_slice(&bytes)?)
            }
        }
    }
}

fn bind(path: &Path, shared: bool) -> Result<UnixListener> {
    let parent = path.parent().context("missing socket directory")?;
    let dir = fs::symlink_metadata(parent)?;
    ensure!(
        dir.is_dir() && dir.mode() & 0o027 == 0,
        "socket directory must be private (0700 or 0750)"
    );
    if let Ok(meta) = fs::symlink_metadata(path) {
        ensure!(
            meta.file_type().is_socket(),
            "refusing to replace a non-socket"
        );
        match UnixStream::connect(path) {
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused => fs::remove_file(path)?,
            _ => bail!("socket is in use or inaccessible: {}", path.display()),
        }
    }
    let listener = UnixListener::bind(path)?;
    fs::set_permissions(
        path,
        fs::Permissions::from_mode(if shared { 0o660 } else { 0o600 }),
    )?;
    Ok(listener)
}

struct Work {
    admin: bool,
    frame: Zeroizing<Vec<u8>>,
    response: SyncSender<Vec<u8>>,
}

fn listener(socket: UnixListener, admin: bool, queue: SyncSender<Work>) {
    for incoming in socket.incoming() {
        let Ok(mut stream) = incoming else {
            thread::sleep(Duration::from_millis(50));
            continue;
        };
        let timeout = Some(Duration::from_secs(10));
        if stream.set_read_timeout(timeout).is_err() || stream.set_write_timeout(timeout).is_err() {
            continue;
        }
        let Ok(frame) = read_frame(&mut stream) else {
            continue;
        };
        let (response, rx) = mpsc::sync_channel(1);
        if queue
            .send(Work {
                admin,
                frame,
                response,
            })
            .is_err()
        {
            break;
        }
        if let Ok(data) = rx.recv() {
            let _ = write_frame(&mut stream, &data);
        }
    }
}

fn dispatch(server: &Authority, admin: bool, bytes: &[u8]) -> Result<Value> {
    if admin {
        return server.admin(serde_json::from_slice(bytes)?);
    }
    match serde_json::from_slice::<Call>(bytes)? {
        Call::Health => Ok(json!(!server.paused()?)),
        Call::Device(request) => Ok(serde_json::to_value(server.handle(request)?)?),
        Call::Jobs => Ok(serde_json::to_value(server.jobs()?)?),
        Call::Fetch(id) => Ok(serde_json::to_value(server.job(id)?)?),
        Call::Receipt(id, status) => {
            server.receipt(id, status)?;
            Ok(Value::Null)
        }
    }
}

/// Exactly one writer owns the database and unlocked key slots. Bounded
/// connection readers keep slow peers out of that writer's event loop.
pub fn run(
    home: &Path,
    device_socket: Option<&Path>,
    credentials: Option<&Path>,
    recovery: bool,
) -> Result<()> {
    private_dir(home)?;
    let lock = fs::File::options()
        .create(true)
        .truncate(false)
        .write(true)
        .open(home.join("signer.lock"))?;
    lock.try_lock().context("signer already running")?;
    let server = Authority::open(home)?;
    if recovery {
        server.admin(Admin::Recovery { resume: false })?;
    }
    if !server.paused()?
        && let Some(dir) = credentials
    {
        for root in server.auto_unlock(dir)? {
            eprintln!("automatic unlock failed for {root}");
        }
    }
    let admin = bind(&home.join("admin.sock"), false)?;
    let default = home.join("device.sock");
    let public = bind(device_socket.unwrap_or(&default), device_socket.is_some())?;
    let (queue, rx) = mpsc::sync_channel::<Work>(8);
    for _ in 0..4 {
        let listener_socket = public.try_clone()?;
        let send = queue.clone();
        thread::spawn(move || listener(listener_socket, false, send));
    }
    thread::spawn(move || listener(admin, true, queue));
    eprintln!("Arbor signer ready, service {}", server.service());
    loop {
        server.expire_keys();
        match rx.recv_timeout(Duration::from_secs(1)) {
            Ok(w) => {
                let result = dispatch(&server, w.admin, &w.frame).map_err(|e| e.to_string());
                let response = serde_json::to_vec(&result)?;
                let _ = w.response.send(response);
            }
            Err(RecvTimeoutError::Timeout) => (),
            Err(RecvTimeoutError::Disconnected) => bail!("local listeners stopped"),
        }
    }
}

/// Re-fetch each target at the point of use; never reuse a queued public
/// projection across revisions. Failed targets do not block other targets.
pub fn publish_once(socket: &Path, publisher: &Publisher) -> Result<Vec<Value>> {
    let ids: Vec<JobId> = rpc(socket, &Call::Jobs)?;
    let mut results = Vec::new();
    for id in ids {
        let result = (|| -> Result<(Delivery, Option<String>)> {
            let mut job: Job = rpc(socket, &Call::Fetch(id.clone()))?;
            let _lock = if matches!(job.destination, crate::publication::Destination::Wkd) {
                let lock = publisher.lock()?;
                // A preceding writer may have completed while we acquired
                // the directory lock. Revalidate both epochs under the lock.
                job = rpc(socket, &Call::Fetch(id.clone()))?;
                lock
            } else {
                None
            };
            ensure!(job.id == id, "publication scope changed");
            if let Err(e) = publisher.submit(&job) {
                return Ok((Delivery::Failed, Some(e.to_string())));
            }
            match publisher.readback(&job) {
                Ok(()) => Ok((Delivery::Verified, None)),
                Err(e) => Ok((Delivery::Submitted, Some(e.to_string()))),
            }
        })();
        let (delivery, error) = result.unwrap_or_else(|e| (Delivery::Failed, Some(e.to_string())));
        let stored = rpc::<()>(socket, &Call::Receipt(id.clone(), delivery)).is_ok();
        results.push(json!({"job":id,"delivery":delivery,"recorded":stored,"error":error}));
    }
    Ok(results)
}
