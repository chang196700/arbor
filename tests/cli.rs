mod common;
use anyhow::{Context, Result, ensure};
use arbor::{pgp, util::*};
use serde_json::Value;
use std::{
    fs,
    net::{TcpListener, TcpStream},
    path::Path,
    process::{Child, Command, Stdio},
    time::{Duration, Instant},
};

struct Daemon(Child);
impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
fn start(dir: &Path, args: &[&str]) -> Result<Daemon> {
    Ok(Daemon(
        Command::new(env!("CARGO_BIN_EXE_arbord"))
            .current_dir(dir)
            .env_remove("CREDENTIALS_DIRECTORY")
            .args(args)
            .stdin(Stdio::null())
            .spawn()?,
    ))
}

fn run(dir: &Path, admin: bool, args: &[&str]) -> Result<Value> {
    let mut cmd = if admin {
        Command::new(env!("CARGO_BIN_EXE_arbord"))
    } else {
        Command::new(env!("CARGO_BIN_EXE_arbor"))
    };
    cmd.current_dir(dir)
        .args(["--home", if admin { "server" } else { "device" }])
        .args([
            "--password-file",
            if admin { "primary.pass" } else { "device.pass" },
        ]);
    let out = cmd.args(args).output()?;
    ensure!(
        out.status.success(),
        "command {} failed: {}",
        args[0],
        String::from_utf8_lossy(&out.stderr)
    );
    Ok(serde_json::from_slice(&out.stdout)?)
}

fn wait_for(mut check: impl FnMut() -> bool) -> Result<()> {
    let start = Instant::now();
    while !check() {
        ensure!(
            start.elapsed() < Duration::from_secs(10),
            "daemon not ready"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
    Ok(())
}

#[test]
fn local_proxy_health_and_isolation() -> Result<()> {
    use std::{
        io::{Read, Write},
        os::unix::{fs::MetadataExt, net::UnixStream},
    };
    let temp = tempfile::Builder::new()
        .prefix("arbor-proxy")
        .tempdir_in("/tmp")?;
    let dir = temp.path();
    let proxy = dir.join("proxy/http.sock");
    let _signer = start(dir, &["--home", "server", "run"])?;
    wait_for(|| dir.join("server/device.sock").exists())?;
    let _gateway = start(
        dir,
        &[
            "gateway",
            "--socket",
            "server/device.sock",
            "--proxy-socket",
            proxy.to_str().unwrap(),
            "--interval",
            "0",
        ],
    )?;
    wait_for(|| proxy.exists())?;
    assert_eq!(fs::metadata(&proxy)?.mode() & 0o777, 0o600);
    let request = |method: &str, path: &str, body: &str| -> Result<String> {
        let mut s = UnixStream::connect(&proxy)?;
        s.set_read_timeout(Some(Duration::from_secs(5)))?;
        write!(
            s,
            "{method} {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )?;
        let mut result = String::new();
        s.read_to_string(&mut result)?;
        Ok(result)
    };
    let health = request("GET", "/healthz", "")?;
    assert!(health.starts_with("HTTP/1.1 200") && health.contains("\"status\":\"ok\""));
    let admin = r#"{"command":"info"}"#;
    assert!(request("POST", "/admin", admin)?.starts_with("HTTP/1.1 404"));
    assert!(request("POST", "/v1/request", admin)?.starts_with("HTTP/1.1 422"));
    run(dir, true, &["recovery"])?;
    assert!(request("GET", "/healthz", "")?.starts_with("HTTP/1.1 503"));
    Ok(())
}

#[test]
fn update_does_not_allocate_a_profile_or_require_a_signer() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let missing = tmp.path().join("unused");
    for bin in [env!("CARGO_BIN_EXE_arbor"), env!("CARGO_BIN_EXE_arbord")] {
        let status = Command::new(bin)
            .arg("--home")
            .arg(&missing)
            .args(["update", "--tag", "invalid-tag"])
            .stdin(Stdio::null())
            .output()?;
        assert!(!status.status.success());
        assert!(String::from_utf8_lossy(&status.stderr).contains("expected vX.Y.Z"));
        assert!(!missing.exists());
    }
    Ok(())
}

#[test]
fn cli_https() -> Result<()> {
    run_https(false)
}

#[test]
fn direct_ip_preserves_https_hostname() -> Result<()> {
    run_https(true)
}

fn run_https(direct: bool) -> Result<()> {
    let temp = tempfile::Builder::new()
        .prefix("arbor-cli")
        .tempdir_in("/tmp")?;
    let dir = temp.path();
    common::tls::certificates(dir)?;
    let (fp, bundle) = common::primary(4)?;
    write_atomic(&dir.join("primary.pass"), b"primary", false)?;
    write_atomic(&dir.join("device.pass"), b"device protection", false)?;
    write_atomic(&dir.join("input.pgp"), &bundle, false)?;
    let admin = |args: &[&str]| run(dir, true, args);
    let device = |args: &[&str]| run(dir, false, args);
    device(&[
        "prepare-primary",
        "--primary",
        &fp,
        "--file",
        "input.pgp",
        "--out",
        "primary.pgp",
    ])?;
    let _signer = start(dir, &["--home", "server", "run"])?;
    wait_for(|| dir.join("server/admin.sock").exists())?;
    admin(&["import", "--primary", &fp, "--file", "primary.pgp"])?;
    admin(&["policy", &fp, "--window", "119", "--lifetime", "120"])?;
    admin(&["unlock", &fp])?;
    let info = admin(&["info"])?;
    let service = info["service"].as_str().context("service id")?;
    let addr = TcpListener::bind("127.0.0.1:0")?.local_addr()?;
    let _gateway = start(
        dir,
        &[
            "gateway",
            "--socket",
            "server/device.sock",
            "--listen",
            &addr.to_string(),
            "--tls-cert",
            "leaf.pem",
            "--tls-key",
            "leaf.key",
            "--interval",
            "0",
        ],
    )?;
    wait_for(|| TcpStream::connect(addr).is_ok())?;
    let url = if direct {
        format!("https://signer.example.test:{}", addr.port())
    } else {
        format!("https://{addr}")
    };
    let mut init_args = vec![
        "init",
        "--primary",
        &fp,
        "--server",
        &url,
        "--service",
        service,
        "--ca-file",
        "ca.pem",
    ];
    if direct {
        init_args.extend(["--connect-ip", "127.0.0.1"]);
    }
    let init = device(&init_args)?;
    let id = init["device"].as_str().unwrap();
    admin(&[
        "invite",
        &fp,
        "--device",
        id,
        "--issue",
        "s,a,e",
        "--managed",
        "--e-slots",
        "3",
        "--out",
        "invite",
    ])?;
    let enrolled = device(&["enroll", "--invitation-file", "invite"])?;
    assert_eq!(enrolled["status"], "active");
    if direct {
        let path = dir.join("device/profile.json");
        let profile = fs::read_to_string(&path)?;
        write_atomic(
            &path,
            profile
                .replace("signer.example.test", "wrong.example.test")
                .as_bytes(),
            false,
        )?;
        assert!(device(&["status"]).is_err());
        write_atomic(&path, profile.as_bytes(), false)?;
        assert_eq!(device(&["status"])?["status"], "active");
    }
    let issued = device(&["issue", "--usage", "s"])?;
    let sub = issued["sub"].as_str().unwrap();
    std::thread::sleep(Duration::from_millis(1050));
    let tick = device(&["tick"])?;
    assert_eq!(tick["renewed"][0]["sub"], sub);
    assert_eq!(tick["certificate_revision"], 3);
    admin(&["revoke", &fp, sub, "--reason", "compromised"])?;
    let status = device(&["status"])?;
    assert_eq!(status["keys"][0]["revoked"], true);
    admin(&["export", &fp, "--out", "public.pgp"])?;
    let bytes = fs::read(dir.join("public.pgp"))?;
    assert_eq!(bytes, fs::read(dir.join("device/certificate.pgp"))?);
    assert!(pgp::revoked(&pgp::parse_cert(&Blob(bytes))?, sub)?);
    Ok(())
}
