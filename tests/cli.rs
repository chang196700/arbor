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
    assert!(request("POST", "/v1/admin", admin)?.starts_with("HTTP/1.1 422"));
    let sealed = serde_json::json!({"id":uuid()?,"enc":"AA==","body":"AA=="}).to_string();
    assert!(request("POST", "/v1/admin", &sealed)?.starts_with("HTTP/1.1 403"));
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
    write_atomic(&dir.join("primary.pass"), b"signer-only", false)?;
    write_atomic(&dir.join("original.pass"), b"primary", false)?;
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
    let first = Command::new(env!("CARGO_BIN_EXE_arbord"))
        .current_dir(dir)
        .args([
            "--home",
            "server",
            "--password-file",
            "original.pass",
            "import",
            "--primary",
            &fp,
            "--file",
            "primary.pgp",
            "--signer-pass-file",
            "primary.pass",
        ])
        .output()?;
    ensure!(
        first.status.success(),
        "{}",
        String::from_utf8_lossy(&first.stderr)
    );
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

#[test]
fn administrator_ssh_and_https_work_without_a_device_profile() -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let tmp = tempfile::Builder::new()
        .prefix("arbor-admin")
        .tempdir_in("/tmp")?;
    let dir = tmp.path();
    common::tls::certificates(dir)?;
    write_atomic(&dir.join("admin.pass"), b"test-primary", false)?;
    write_new(&dir.join("reimport.pass"), b"test reimport signer")?;
    let _signer = start(dir, &["--home", "server", "run"])?;
    wait_for(|| dir.join("server/admin.sock").exists())?;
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
    // Only replace the SSH executable. The remote command and both Unix
    // sockets use the real arbord binary and wire format.
    let ssh = dir.join("ssh");
    fs::write(
        &ssh,
        r#"#!/bin/sh
set -eu
while [ "$1" != "--" ]; do shift; done
shift
test "$1" = "admin@fixture"
test "$2" = "/usr/local/bin/arbord"
test "$3" = "--home"
test "$4" = "/var/lib/arbor"
test "$5" = "admin-stdio"
test "$#" = 5
exec "$TEST_ARBOR_SERVER" --home server admin-stdio
"#,
    )?;
    fs::set_permissions(&ssh, fs::Permissions::from_mode(0o700))?;
    let invoke = |profile: &str, args: &[&str]| -> Result<Value> {
        let result = Command::new(env!("CARGO_BIN_EXE_arbor"))
            .current_dir(dir)
            .env("PATH", dir)
            .env("TEST_ARBOR_SERVER", env!("CARGO_BIN_EXE_arbord"))
            .env("ARBOR_HOME", dir.join("unused-device"))
            .env("ARBOR_ADMIN_HOME", dir.join(profile))
            .args(["admin", "--password-file", "admin.pass"])
            .args(args)
            .stdin(Stdio::null())
            .output()?;
        ensure!(
            result.status.success(),
            "admin {args:?}: {}",
            String::from_utf8_lossy(&result.stderr)
        );
        Ok(serde_json::from_slice(&result.stdout)?)
    };
    let admin = |args: &[&str]| invoke("config", args);
    let config = admin(&["init", "--ssh", "admin@fixture"])?;
    assert_eq!(config["default"], "ssh");
    let url = format!("https://signer.example.test:{}", addr.port());
    let https = [
        "--server",
        &url,
        "--ca-file",
        "ca.pem",
        "--connect-ip",
        "127.0.0.1",
    ];
    let pair = admin(&[&["pair", "--name", "desktop"][..], &https].concat())?;
    assert_eq!(pair["service"], config["service"]);
    assert_eq!(pair["default"], "ssh");
    assert_eq!(
        admin(&["--via", "https", "list"])?["service"],
        config["service"]
    );
    let id = pair["https"]["id"].as_str().unwrap();
    let created = admin(&[
        "--via",
        "https",
        "create",
        "--uid",
        "Admin Test <a@example.org>",
        "--key-version",
        "6",
    ])?;
    let fp = created["primary"].as_str().unwrap();
    let backup = Path::new(created["backup"].as_str().unwrap());
    for name in ["primary.pgp", "public.pgp", "revocation.sig"] {
        assert_eq!(
            fs::metadata(backup.join(name))?.permissions().mode() & 0o777,
            0o600
        );
    }
    assert_eq!(created["unlocked"], false);
    admin(&["unlock", fp])?;
    admin(&[
        "--via", "https", "edit", fp, "--label", "work", "--window", "300",
    ])?;
    assert_eq!(admin(&["show", fp])?["label"], "work");
    let audit = admin(&["audit", fp])?;
    assert_eq!(audit[0]["action"], "edit");
    assert_eq!(audit[0]["administrator"], id);
    assert_eq!(audit[1]["action"], "unlock");
    assert!(audit[1]["administrator"].is_null());
    assert_eq!(audit[2]["administrator"], id);
    admin(&[
        "--via", "https", "invite", fp, "--issue", "s,e", "--out", "invite",
    ])?;
    assert_eq!(
        fs::metadata(dir.join("invite"))?.permissions().mode() & 0o777,
        0o600
    );
    admin(&["export", fp, "--out", "export.pgp"])?;
    assert_eq!(
        fs::read(dir.join("export.pgp"))?,
        fs::read(backup.join("public.pgp"))?
    );
    for via in ["ssh", "https"] {
        let repeat = admin(&[
            "--via",
            via,
            "import",
            "--primary",
            fp,
            "--file",
            "export.pgp",
        ])?;
        assert_eq!(repeat["status"], "unchanged");
        assert_eq!(repeat["unlocked"], true);
    }
    assert!(admin(&["export", fp, "--out", "invite"]).is_err());
    assert_eq!(
        admin(&["--via", "https", "delete", fp])?["recoverable"],
        true
    );
    assert!(admin(&["unlock", fp]).is_err());
    admin(&["restore", fp])?;
    assert_eq!(admin(&["info"])?["roots"][0]["unlocked"], false);
    assert!(admin(&["purge", fp, "--confirm", fp]).is_err());
    admin(&["delete", fp])?;
    assert!(admin(&["purge", fp, "--confirm", &"A".repeat(64)]).is_err());
    admin(&["--via", "https", "purge", fp, "--confirm", fp])?;
    assert_eq!(admin(&["info"])?["roots"], serde_json::json!([]));
    admin(&[
        "--via",
        "https",
        "import",
        "--primary",
        fp,
        "--file",
        backup.join("primary.pgp").to_str().unwrap(),
        "--signer-pass-file",
        "reimport.pass",
    ])?;
    // A second administrator receives a public ticket without ever using SSH.
    let pk = invoke("second", &["keygen"])?;
    admin(&[
        "authorize",
        "--name",
        "guest",
        "--public-key",
        pk["public_key"].as_str().unwrap(),
        "--out",
        "ticket",
    ])?;
    let init = invoke(
        "second",
        &[&["init", "--ticket", "ticket"][..], &https].concat(),
    )?;
    assert_eq!(init["default"], "https");
    assert_eq!(invoke("second", &["show", fp])?["primary"], fp);
    assert!(invoke("second", &["deauthorize", id]).is_err());
    admin(&["use", "https"])?;
    admin(&["--via", "ssh", "deauthorize", id])?;
    assert!(admin(&["info"]).is_err()); // No silent fallback to SSH.
    admin(&["use", "ssh"])?;
    assert!(admin(&["--ssh", "bad;host", "info"]).is_err());
    assert!(
        admin(&[
            "init",
            "--ssh",
            "admin@fixture",
            "--service",
            &"a".repeat(64)
        ])
        .is_err()
    );
    assert!(!dir.join("unused-device").exists());
    Ok(())
}

// Exercise the actual CLI and its GnuPG pipes under a fresh controlling
// terminal. The stand-in never calls an agent or opens the user's keyring.
#[cfg(any(target_os = "macos", target_os = "linux"))]
#[test]
fn gpg_import_forwards_the_foreground_terminal() -> Result<()> {
    use arbor::openpgp::{Cert, parse::Parse};
    use std::os::unix::fs::PermissionsExt;
    let tmp = tempfile::Builder::new()
        .prefix("arb-tty")
        .tempdir_in("/tmp")?;
    let dir = tmp.path();
    let (fp, secret) = common::primary(4)?;
    let public = Cert::from_bytes(&secret)?.strip_secret_key_material();
    write_new(&dir.join("public.pgp"), &pgp::public_bytes(&public)?.0)?;
    write_new(&dir.join("secret.pgp"), &secret)?;
    write_new(&dir.join("primary.pass"), b"primary")?;
    write_new(&dir.join("signer.pass"), b"separate signer")?;
    let _signer = start(dir, &["--home", "server", "run"])?;
    wait_for(|| dir.join("server/admin.sock").exists())?;
    fs::write(
        dir.join("gpg"),
        r#"#!/bin/sh
set -eu
test ! -t 0
test ! -t 1
test "$GPG_TTY" = "$EXPECTED"
case " $* " in
  *" --export "*) /bin/cat public.pgp ;;
  *" --export-secret-keys "*)
    /bin/cat secret.pgp
    if test "$MODE" = cancel; then : >cancelled; exit 1; fi ;;
  *) exit 2 ;;
esac
"#,
    )?;
    fs::set_permissions(dir.join("gpg"), fs::Permissions::from_mode(0o700))?;
    fs::write(
        dir.join("run.sh"),
        r#"set -eu
case "$MODE" in
  cancel) EXPECTED=$(tty); unset GPG_TTY ;;
  redirected) EXPECTED=$(tty); exec </dev/null ;;
  headless) EXPECTED=$GPG_TTY ;;
esac
export EXPECTED
export PATH="$PWD"
exec "$CLIENT" admin --socket "$PWD/server/admin.sock" --password-file primary.pass \
  import --from-gpg --primary "$FP" --signer-pass-file signer.pass >result.json
"#,
    )?;
    for mode in ["cancel", "redirected", "headless"] {
        let mut cmd = if mode == "headless" {
            let mut sh = Command::new("/bin/sh");
            sh.arg("run.sh");
            sh
        } else {
            let mut script = Command::new("/usr/bin/script");
            #[cfg(target_os = "macos")]
            script.args(["-q", "/dev/null", "/bin/sh", "run.sh"]);
            #[cfg(target_os = "linux")]
            script.args(["-qec", "/bin/sh run.sh", "/dev/null"]);
            script
        };
        let out = cmd
            .current_dir(dir)
            .env("SHELL", "/bin/sh")
            .env("CLIENT", env!("CARGO_BIN_EXE_arbor"))
            .env("ARBOR_ADMIN_HOME", dir.join("admin"))
            .env("GNUPGHOME", dir.join("unused"))
            .env("GPG_TTY", "/dev/tty-stale")
            .env("FP", &fp)
            .env("MODE", mode)
            .output()?;
        if mode == "cancel" {
            assert!(dir.join("cancelled").exists());
            assert!(fs::read(dir.join("result.json"))?.is_empty());
            continue;
        }
        ensure!(
            out.status.success(),
            "{mode}: {} {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let result: Value = serde_json::from_slice(&fs::read(dir.join("result.json"))?)?;
        // A failed export must not have created the primary.
        assert_eq!(
            result["status"],
            if mode == "redirected" {
                "imported"
            } else {
                "unchanged"
            }
        );
    }
    Ok(())
}

#[test]
#[ignore = "requires gpg and an isolated GnuPG agent"]
fn admin_imports_from_gpg_with_a_private_subkey() -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let tmp = tempfile::Builder::new()
        .prefix("arb-gpg")
        .tempdir_in("/tmp")?;
    let dir = tmp.path();
    let pass = dir.join("primary.pass");
    write_new(&pass, b"test only temporary passphrase")?;
    write_new(&dir.join("signer.pass"), b"arbor test signer")?;
    private_dir(&dir.join("gpg-home"))?;
    // Only inject the noninteractive pinentry options for this disposable keyring.
    let helper = dir.join("gpg");
    fs::write(
        &helper,
        r#"#!/bin/sh
set -eu
PATH="$ORIGINAL_PATH"
export PATH
exec gpg --batch --no-tty --pinentry-mode loopback --passphrase-file primary.pass "$@"
"#,
    )?;
    fs::set_permissions(&helper, fs::Permissions::from_mode(0o700))?;
    let command = |binary: &Path, args: &[&str]| -> Result<Vec<u8>> {
        let output = Command::new(binary)
            .current_dir(dir)
            .env("GNUPGHOME", dir.join("unused"))
            .env("ORIGINAL_PATH", std::env::var_os("PATH").unwrap())
            .env("PATH", dir)
            .env("ARBOR_ADMIN_HOME", dir.join("admin"))
            .args(args)
            .stdin(Stdio::null())
            .output()?;
        ensure!(
            output.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        Ok(output.stdout)
    };
    let gpg = |args: &[&str]| {
        command(
            &helper,
            &[&["--no-options", "--homedir", "gpg-home"][..], args].concat(),
        )
    };
    gpg(&[
        "--quick-generate-key",
        "Fixture <test@example.org>",
        "ed25519",
        "cert",
        "1d",
    ])?;
    let initial = gpg(&["--export", "test@example.org"])?;
    let fp = pgp::parse_cert(&Blob(initial))?.fingerprint().to_hex();
    gpg(&["--quick-add-key", &fp, "cv25519", "encr", "1d"])?;
    let complete = gpg(&["--export-secret-keys", &fp])?;
    assert!(pgp::import(&complete, "test only temporary passphrase").is_err());
    let _signer = start(dir, &["--home", "server", "run"])?;
    let socket = dir.join("server/admin.sock");
    wait_for(|| socket.exists())?;
    let admin = |args: &[&str]| -> Result<Value> {
        let result = command(
            Path::new(env!("CARGO_BIN_EXE_arbor")),
            &[
                &[
                    "admin",
                    "--password-file",
                    if args[0] == "unlock" {
                        "signer.pass"
                    } else {
                        "primary.pass"
                    },
                ][..],
                args,
            ]
            .concat(),
        )?;
        Ok(serde_json::from_slice(&result)?)
    };
    admin(&["init", "--socket", socket.to_str().unwrap()])?;
    let import = |primary: &str| {
        admin(&[
            "import",
            "--from-gpg",
            "--primary",
            primary,
            "--signer-pass-file",
            "signer.pass",
            "--gpg-home",
            "gpg-home",
        ])
    };
    assert!(import(&"F".repeat(40)).is_err());
    assert_eq!(import(&fp)?["unlocked"], false);
    assert_eq!(admin(&["unlock", &fp])?["unlocked"], true);
    admin(&["export", &fp, "--out", "public.pgp"])?;
    let cert = pgp::parse_cert(&Blob(fs::read(dir.join("public.pgp"))?))?;
    assert_eq!(cert.fingerprint().to_hex(), fp);
    assert_eq!(cert.keys().subkeys().count(), 1);
    assert!(!cert.is_tsk());
    assert_eq!(fs::read_dir(dir.join("server/keys"))?.count(), 1);
    assert!(!dir.join("unused").exists());
    // Add the remaining key types later to test additive imports against an
    // unlocked signer. A full GPG secret export can fail for this combination.
    for (alg, usage) in [
        ("ed25519", "sign"),
        ("ed25519", "auth"),
        ("kyber768_cv25519", "encr"),
        ("kyber1024_cv448", "encr"),
    ] {
        gpg(&["--quick-add-key", &fp, alg, usage, "1d"])?;
    }
    let raw = gpg(&["--export", &fp])?;
    let all = pgp::parse_cert(&Blob(raw))?;
    let hybrids = pgp::compat::keys(&all)?;
    assert_eq!(hybrids.len(), 2);
    let selected = admin(&[
        "import",
        "--primary",
        &fp,
        "--from-gpg",
        "--gpg-home",
        "gpg-home",
        "--managed",
        "--dry-run",
    ])?;
    assert_eq!(selected["selected"], 5);
    let subset = admin(&[
        "import",
        "--primary",
        &fp,
        "--from-gpg",
        "--gpg-home",
        "gpg-home",
        "--managed",
        "s,a",
        "--dry-run",
    ])?;
    assert_eq!(subset["selected"], 2);
    assert_eq!(admin(&["show", &fp])?["revision"], 1);
    let target = arbor::publication::Settings {
        destination: arbor::publication::Destination::Wkd,
        uids: vec!["Fixture <test@example.org>".to_owned()],
    };
    let projected = target.project(&all)?;
    assert_eq!(projected.len(), 1);
    let copy = pgp::parse_cert(&projected[0].certificate)?;
    assert_eq!(pgp::compat::keys(&copy)?.len(), 2);
    assert_eq!(copy.userids().count(), 1);
    assert!(!copy.is_tsk());
    let first = hybrids[0].fp.as_str();
    let exact = gpg(&["--export-secret-subkeys", &format!("{first}!")])?;
    use arbor::openpgp::{Cert, parse::Parse};
    let opaque = Cert::from_bytes(&exact)?;
    assert!(pgp::compat::no_opaque_secrets(&opaque).is_err());
    assert!(pgp::public_bytes(&opaque.clone().strip_secret_key_material()).is_err());
    let clean = pgp::compat::public(&opaque)?;
    assert_eq!(pgp::compat::keys(&clean)?[0].fp, first);
    let secret = pgp::compat::secret(&opaque, &hybrids[0])?;
    let mut sealed = pgp::compat::seal(&fp, &hybrids[0], &secret, "separate")?;
    assert!(pgp::compat::open(&fp, &hybrids[1], &sealed, "separate").is_err());
    assert!(pgp::compat::open(&"0".repeat(40), &hybrids[0], &sealed, "separate").is_err());
    sealed.0[60] ^= 1;
    assert!(pgp::compat::open(&fp, &hybrids[0], &sealed, "separate").is_err());
    // Reuse the local GnuPG passphrase for escrow, including for both hybrids.
    write_new(&dir.join("escrow.pass"), &fs::read(&pass)?)?;
    write_new(&dir.join("device.pass"), b"test device only")?;
    write_new(&dir.join("one.pgp"), &exact)?;
    let one = admin(&[
        "import",
        "--primary",
        &fp,
        "--file",
        "one.pgp",
        "--managed",
        first,
        "--escrow-pass-file",
        "escrow.pass",
    ])?;
    assert_eq!(one["managed_added"], serde_json::json!([first]));
    assert_eq!(one["unlocked"], true);
    let managed = admin(&[
        "import",
        "--primary",
        &fp,
        "--from-gpg",
        "--gpg-home",
        "gpg-home",
        "--managed",
        "--escrow-pass-file",
        "escrow.pass",
    ])?;
    assert_eq!(managed["status"], "merged");
    assert_eq!(managed["managed_added"].as_array().unwrap().len(), 4);
    assert_eq!(managed["managed_kept"], serde_json::json!([first]));
    let show = admin(&["show", &fp])?;
    assert_eq!(show["escrow"].as_array().unwrap().len(), 5);
    assert!(show["grants"].as_array().unwrap().is_empty());
    let again = admin(&[
        "import",
        "--primary",
        &fp,
        "--from-gpg",
        "--gpg-home",
        "gpg-home",
        "--managed",
    ])?;
    assert_eq!(again["status"], "unchanged");
    assert_eq!(again["managed_kept"].as_array().unwrap().len(), 5);
    assert_eq!(admin(&["show", &fp])?, show);
    let info = admin(&["info"])?;
    let device = |args: &[&str]| -> Result<Value> {
        let data = command(
            Path::new(env!("CARGO_BIN_EXE_arbor")),
            &[
                &["--home", "device", "--password-file", "device.pass"][..],
                args,
            ]
            .concat(),
        )?;
        Ok(serde_json::from_slice(&data)?)
    };
    let d = device(&[
        "init",
        "--primary",
        &fp,
        "--service",
        info["service"].as_str().unwrap(),
        "--server",
        &format!("unix://{}", dir.join("server/device.sock").display()),
    ])?;
    let id = d["device"].as_str().unwrap();
    admin(&["invite", &fp, "--device", id, "--out", "invite"])?;
    device(&["enroll", "--invitation-file", "invite"])?;
    let ids = show["subjects"]
        .as_array()
        .unwrap()
        .iter()
        .map(|k| k["fp"].as_str().unwrap())
        .collect::<Vec<_>>();
    assert!(device(&["download", first, "--escrow-pass-file", "escrow.pass"]).is_err());
    admin(&["grant", &fp, id, &ids.join(",")])?;
    let result = device(&[
        "download",
        &ids.join(","),
        "--escrow-pass-file",
        "escrow.pass",
    ])?;
    assert_eq!(result["downloaded"].as_array().unwrap().len(), 5);
    let signing = show["subjects"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["usage"] == "s")
        .unwrap()["fp"]
        .as_str()
        .unwrap();
    admin(&[
        "assign",
        &fp,
        id,
        signing,
        "--usage",
        "s",
        "--custody",
        "managed",
    ])?;
    device(&[
        "import-sub",
        signing,
        "--from-gpg",
        "--gpg-home",
        "gpg-home",
        "--source-pass-file",
        "primary.pass",
    ])?;
    let target = dir.join("restored");
    device(&["sync", "--gpg-home", target.to_str().unwrap()])?;
    for sub in ids {
        let mut args = vec!["install", sub, "--target", "gpg", "--confirm"];
        if !hybrids.iter().any(|k| k.fp == sub) {
            args.extend(["--protection-file", "primary.pass"]);
        }
        device(&args)?;
    }
    let restored = |args: &[&str]| {
        command(
            &helper,
            &[&["--no-options", "--homedir", "restored"][..], args].concat(),
        )
    };
    let listing = String::from_utf8(restored(&["--with-colons", "--list-secret-keys", &fp])?)?;
    assert!(
        listing
            .lines()
            .any(|line| line.starts_with("sec:") && line.split(':').nth(14) == Some("#"))
    );
    assert_eq!(
        listing
            .lines()
            .filter(|line| line.starts_with("ssb:") && line.split(':').nth(14) == Some("+"))
            .count(),
        5
    );
    for key in hybrids {
        let message = restored(&[
            "--trust-model",
            "always",
            "--recipient",
            &format!("{}!", key.fp),
            "--output",
            "-",
            "--encrypt",
            "public.pgp",
        ])?;
        fs::write(dir.join("message.pgp"), message)?;
        assert_eq!(
            restored(&["--output", "-", "--decrypt", "message.pgp"])?,
            fs::read(dir.join("public.pgp"))?
        );
    }
    Ok(())
}
