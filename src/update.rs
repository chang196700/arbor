//! Self-update is independent of every key store, profile, and signer socket.
//! GitHub's immutable release record supplies the expected digest. Never load
//! a bearer token or trust a URL, checksum file or mirror chosen by a caller.
use anyhow::{Context, Result, bail, ensure};
use clap::Args;
use openssl::sha::Sha256;
use reqwest::{Url, blocking::Client, redirect};
use semver::Version;
use serde::{Deserialize, Serialize};
use std::{
    env,
    fs::{self, File},
    io::{Read, Write},
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::Path,
    process::{Command, Stdio},
    time::{Duration, Instant},
};

const REPOSITORY: &str = "chang196700/arbor";
const REPOSITORY_ID: u64 = 1508432431;
const CURRENT: &str = env!("CARGO_PKG_VERSION");
const MAX_METADATA: u64 = 1024 * 1024;
const MAX_BINARY: u64 = 128 * 1024 * 1024;
const DOWNLOAD_LIMIT: Duration = Duration::from_secs(60 * 60);

#[cfg(test)]
mod tests;

#[derive(Args)]
pub struct Options {
    /// Show latest stable version, asset and SHA-256 without modifying files.
    #[arg(long, conflicts_with = "reinstall")]
    check: bool,
    /// Choose a stable vX.Y.Z release. Downgrades are not allowed.
    #[arg(long)]
    tag: Option<String>,
    /// Allow replacing this same version with its official binary.
    #[arg(long)]
    reinstall: bool,
}

#[derive(Clone, Copy)]
pub enum Program {
    Client,
    Server,
}
impl Program {
    fn name(self) -> &'static str {
        match self {
            Self::Client => "arbor",
            Self::Server => "arbord",
        }
    }
}

fn platform() -> Result<&'static str> {
    match (env::consts::ARCH, env::consts::OS) {
        ("x86_64", "linux") if cfg!(target_env = "gnu") => Ok("x86_64-unknown-linux-gnu"),
        ("aarch64", "linux") if cfg!(target_env = "gnu") => Ok("aarch64-unknown-linux-gnu"),
        ("x86_64", "macos") => Ok("x86_64-apple-darwin"),
        ("aarch64", "macos") => Ok("aarch64-apple-darwin"),
        _ => bail!("no release binary for this target; install from source"),
    }
}

#[derive(Deserialize)]
struct Release {
    tag_name: String,
    html_url: String,
    draft: bool,
    prerelease: bool,
    immutable: bool,
    assets: Vec<Asset>,
}
#[derive(Deserialize)]
struct Asset {
    id: u64,
    name: String,
    state: String,
    size: u64,
    digest: Option<String>,
    browser_download_url: String,
}

#[derive(Serialize)]
pub struct Report {
    program: &'static str,
    current: &'static str,
    release: String,
    asset: String,
    sha256: String,
    available: bool,
    pub installed: bool,
}

fn stable(tag: &str) -> Result<Version> {
    let version = Version::parse(tag.strip_prefix('v').context("expected vX.Y.Z")?)?;
    ensure!(
        version.pre.is_empty() && version.build.is_empty() && format!("v{version}") == tag,
        "only stable vX.Y.Z tags are supported"
    );
    Ok(version)
}

fn select<'a>(
    release: &'a Release,
    program: Program,
    requested: Option<&str>,
) -> Result<(&'a Asset, Report)> {
    let version = stable(&release.tag_name)?;
    let current = Version::parse(CURRENT)?;
    ensure!(
        version >= current,
        "refusing to downgrade from {current} to {version}"
    );
    ensure!(
        release.immutable && !release.draft && !release.prerelease,
        "release is not an immutable stable release"
    );
    ensure!(
        requested.is_none_or(|tag| tag == release.tag_name),
        "release tag mismatch"
    );
    ensure!(
        release.html_url
            == format!(
                "https://github.com/{REPOSITORY}/releases/tag/{}",
                release.tag_name
            ),
        "unexpected release origin"
    );
    let name = format!("{}-{}", program.name(), platform()?);
    let mut candidates = release.assets.iter().filter(|a| a.name == name);
    let a = candidates
        .next()
        .with_context(|| format!("release lacks {name}"))?;
    ensure!(
        candidates.next().is_none()
            && a.id != 0
            && a.state == "uploaded"
            && (1..=MAX_BINARY).contains(&a.size),
        "ambiguous, incomplete or oversized release asset"
    );
    ensure!(
        a.browser_download_url
            == format!(
                "https://github.com/{REPOSITORY}/releases/download/{}/{name}",
                release.tag_name
            ),
        "unexpected asset origin"
    );
    let hash = a
        .digest
        .as_deref()
        .and_then(|s| s.strip_prefix("sha256:"))
        .context("missing GitHub SHA-256 digest")?;
    ensure!(
        hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit()),
        "invalid GitHub digest"
    );
    Ok((
        a,
        Report {
            program: program.name(),
            current: CURRENT,
            release: release.tag_name.clone(),
            asset: name,
            sha256: hash.to_ascii_lowercase(),
            available: version > current,
            installed: false,
        },
    ))
}

fn trusted_redirect(url: &Url) -> bool {
    url.scheme() == "https"
        && url.username().is_empty()
        && url.password().is_none()
        && url.port().is_none()
        && matches!(
            url.host_str(),
            Some(
                "github.com"
                    | "api.github.com"
                    | "release-assets.githubusercontent.com"
                    | "objects.githubusercontent.com"
                    | "github-releases.githubusercontent.com"
            )
        )
}

fn github() -> Result<Client> {
    Ok(Client::builder()
        .https_only(true)
        .user_agent(concat!("arbor/", env!("CARGO_PKG_VERSION")))
        .connect_timeout(Duration::from_secs(12))
        .timeout(Duration::from_secs(45))
        .redirect(redirect::Policy::custom(|attempt| {
            if attempt.previous().len() < 4 && trusted_redirect(attempt.url()) {
                attempt.follow()
            } else {
                attempt.error("untrusted update redirect")
            }
        }))
        .build()?)
}

fn asset_request(client: &Client, url: &str) -> reqwest::blocking::RequestBuilder {
    // The blocking client bounds each read. A RequestBuilder timeout
    // would also interrupt a slow transfer that is still making progress.
    client
        .get(url)
        .header(reqwest::header::ACCEPT, "application/octet-stream")
}

fn download(client: &Client, asset: &Asset) -> Result<reqwest::blocking::Response> {
    let api = format!(
        "https://api.github.com/repositories/{REPOSITORY_ID}/releases/assets/{}",
        asset.id
    );
    let fetch = |url: &str| {
        asset_request(client, url)
            .send()
            .map_err(|e| e.without_url())
    };
    // Some networks reach the GitHub API but time out on github.com, or vice
    // versa. Retry once before downloading any bytes. Never retry bad data.
    let first = fetch(&api);
    let retry = match &first {
        Err(e) => e.is_connect() || e.is_timeout(),
        Ok(r) => matches!(r.status().as_u16(), 403 | 404 | 408 | 429 | 500..=599),
    };
    let response = if retry {
        eprintln!("GitHub asset API unavailable, retrying the official release URL");
        fetch(&asset.browser_download_url)?
    } else {
        first?
    };
    ensure!(
        response.status().as_u16() == 200
            && response.content_length().is_none_or(|n| n == asset.size),
        "invalid GitHub asset response ({})",
        response.status()
    );
    Ok(response)
}

impl Options {
    pub fn run(self, program: Program) -> Result<Report> {
        let client = github()?;
        let endpoint = if let Some(tag) = &self.tag {
            stable(tag)?;
            format!("tags/{tag}")
        } else {
            "latest".to_owned()
        };
        // A numeric repository ID prevents a re-created name from silently
        // changing the update source. Check the canonical name on the result.
        let response = client
            .get(format!(
                "https://api.github.com/repositories/{REPOSITORY_ID}/releases/{endpoint}"
            ))
            .header(reqwest::header::ACCEPT, "application/vnd.github+json")
            .send()?;
        match response.status().as_u16() {
            200 => (),
            404 => bail!("no matching published release for {REPOSITORY}"),
            403 | 429 => bail!(
                "GitHub rejected the anonymous release lookup; check rate limits and retry later"
            ),
            code => bail!("GitHub release lookup failed (HTTP {code})"),
        }
        let mut bytes = Vec::new();
        response.take(MAX_METADATA + 1).read_to_end(&mut bytes)?;
        ensure!(
            bytes.len() as u64 <= MAX_METADATA,
            "release response too large"
        );
        let release: Release =
            serde_json::from_slice(&bytes).context("malformed GitHub release metadata")?;
        let (asset, mut report) = select(&release, program, self.tag.as_deref())?;
        if self.check || (!report.available && !self.reinstall) {
            return Ok(report);
        }
        let exe = env::current_exe()?.canonicalize()?;
        let original = fs::symlink_metadata(&exe)?;
        let dir = exe.parent().context("executable has no directory")?;
        let parent = fs::metadata(dir)?;
        let uid = rustix::process::geteuid().as_raw();
        ensure!(
            parent.uid() == uid
                && original.uid() == uid
                && original.is_file()
                && original.mode() & 0o6022 == 0
                && parent.mode() & 0o022 == 0,
            "update requires a binary and install directory owned by the current user and not writable by group or others"
        );
        let lock = File::open(dir)?;
        lock.try_lock().context("another update is running")?;
        eprintln!(
            "Downloading {} from {} ({} bytes)",
            asset.name, release.tag_name, asset.size
        );
        let response = download(&client, asset)?;
        install(&exe, &original, response, asset.size, &report)?;
        report.installed = true;
        Ok(report)
    }
}

fn receive_asset(
    source: impl Read,
    mut stage: impl Write,
    size: u64,
    expected_sha256: &str,
    elapsed: impl Fn() -> Duration,
) -> Result<()> {
    let mut reader = source.take(size + 1);
    let mut hash = Sha256::new();
    let mut buf = [0; 64 * 1024];
    let mut length = 0;
    let mut last_report = Duration::ZERO;
    loop {
        let n = reader
            .read(&mut buf)
            .with_context(|| format!("GitHub download interrupted at {length} of {size} bytes"))?;
        let age = elapsed();
        ensure!(
            age < DOWNLOAD_LIMIT,
            "GitHub download exceeded one hour at {length} of {size} bytes"
        );
        if n == 0 {
            break;
        }
        length += n as u64;
        ensure!(length <= size, "oversized update");
        hash.update(&buf[..n]);
        stage.write_all(&buf[..n])?;
        if age.saturating_sub(last_report) >= Duration::from_secs(60) {
            eprintln!("Downloaded {length} of {size} bytes in {}s", age.as_secs());
            last_report = age;
        }
    }
    ensure!(
        length == size && hex::encode(hash.finish()) == expected_sha256,
        "update size or SHA-256 mismatch"
    );
    Ok(())
}

/// Do not modify the installed executable until all checks have passed.
/// Dropping the temporary file on error leaves existing services untouched.
fn install(
    path: &Path,
    before: &fs::Metadata,
    source: impl Read,
    size: u64,
    report: &Report,
) -> Result<()> {
    let dir = path.parent().context("missing install directory")?;
    let mut stage = tempfile::Builder::new()
        .prefix(".arbor-update-")
        .tempfile_in(dir)?;
    let start = Instant::now();
    receive_asset(source, &mut stage, size, &report.sha256, || start.elapsed())?;
    stage
        .as_file()
        .set_permissions(fs::Permissions::from_mode(before.mode() & 0o755))?;
    stage.as_file().sync_all()?;
    let temporary = stage.into_temp_path();
    let probe = Command::new(&temporary)
        .arg("--version")
        .env_clear()
        .stdin(Stdio::null())
        .output()
        .context("cannot execute the verified release on this host")?;
    ensure!(
        probe.status.success()
            && String::from_utf8(probe.stdout)?.trim()
                == format!("{} {}", report.program, stable(&report.release)?),
        "downloaded binary failed the version check"
    );
    let current = fs::symlink_metadata(path)?;
    ensure!(
        current.dev() == before.dev() && current.ino() == before.ino() && current.is_file(),
        "installed binary changed concurrently"
    );
    temporary.persist(path)?;
    File::open(dir)?.sync_all()?;
    Ok(())
}

fn systemctl() -> Command {
    let mut c = Command::new("/usr/bin/systemctl");
    c.env_clear().stdin(Stdio::null());
    c
}

const UNITS: [&str; 2] = ["arbor-signer.service", "arbor-gateway.service"];

pub fn validate_service_install() -> Result<()> {
    ensure!(
        cfg!(target_os = "linux")
            && rustix::process::geteuid().is_root()
            && env::current_exe()?.canonicalize()? == Path::new("/usr/local/bin/arbord"),
        "--restart requires the root-owned Linux /usr/local/bin/arbord installation"
    );
    for unit in UNITS {
        ensure!(
            systemctl()
                .args(["is-active", "--quiet", unit])
                .status()?
                .success(),
            "service {unit} is not active"
        );
    }
    Ok(())
}

pub fn restart_services() -> Result<()> {
    // On Linux current_exe now refers to the replaced inode. The caller
    // validated the installation before the atomic rename.
    ensure!(
        systemctl().arg("restart").args(UNITS).status()?.success(),
        "binary installed; check systemd service status before using it"
    );
    Ok(())
}
