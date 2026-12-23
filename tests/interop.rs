mod common;
use anyhow::Result;
use arbor::{
    authority::{Admin, Authority, Reason},
    client::sync::Tool,
    pgp::{Algorithm, Usage},
    protocol::{Change, Custody},
};
use common::*;
use std::path::Path;

#[test]
#[ignore = "requires gpg in PATH, uses a disposable homedir"]
fn imported_gnupg_primary() -> Result<()> {
    use arbor::{
        openpgp::{Cert, parse::Parse},
        pgp,
        util::{private_dir, write_atomic},
    };
    let temp = tempfile::Builder::new()
        .prefix("arbor")
        .tempdir_in("/tmp")?;
    let home = temp.path().join("gpg");
    private_dir(&home)?;
    let pass = temp.path().join("pass");
    write_atomic(&pass, b"private test password", false)?;
    let run = |args: &[&str]| -> Result<Vec<u8>> {
        let out = std::process::Command::new("gpg")
            .arg("--homedir")
            .arg(&home)
            .args([
                "--batch",
                "--no-options",
                "--no-tty",
                "--pinentry-mode",
                "loopback",
                "--passphrase-file",
            ])
            .arg(&pass)
            .args(args)
            .output()?;
        anyhow::ensure!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        Ok(out.stdout)
    };
    run(&[
        "--quick-generate-key",
        "Arbor test <test@example.org>",
        "ed25519",
        "cert",
        "1d",
    ])?;
    let exported = run(&["--export-secret-keys", "test@example.org"])?;
    let fp = Cert::from_bytes(&exported)?.fingerprint();
    let (c, sk) = pgp::import(&exported, "private test password")?;
    assert_eq!(fp, c.fingerprint());
    pgp::prove_primary(&c, &pgp::unlock(sk, "private test password")?)?;
    Ok(())
}

#[test]
#[ignore = "records external v4/v6 and hybrid key support without assuming the installed versions support it"]
fn capability_matrix() -> Result<()> {
    let temp = tempfile::Builder::new()
        .prefix("arbor")
        .tempdir_in("/tmp")?;
    let auth = Authority::open(&temp.path().join("signer"))?;
    for version in [4, 6] {
        let path = temp.path().join(format!("v{version}"));
        let fp = root(&auth, version, false)?;
        unlock(&auth, &fp)?;
        let mut a = device(&auth, &path.join("client"), &fp)?;
        a.enroll(Some(invite(&auth, &fp, None)?))?;
        a.profile.gpg_home = Some(path.join("gpg"));
        a.profile.sq_home = Some(path.join("sq"));
        for algo in [Algorithm::Curve25519, Algorithm::Mlkem768] {
            let op = a.start(Usage::E, algo, Custody::Local, Change::Issue, None)?;
            let revision = a.submit(&op.id)?.revision.unwrap();
            let reports = a.sync_public(true)?;
            assert_eq!(reports.len(), 2);
            for report in reports {
                eprintln!(
                    "matrix v{version} {algo:?} {:?} verified={:?} error={:?}",
                    report.target, report.verified, report.error
                );
                assert_eq!(report.verified == Some(revision), report.error.is_none());
            }
        }
    }
    Ok(())
}

#[test]
#[ignore = "requires gpg and sq, attempts explicit secret import in disposable homedirs"]
fn secret_import() -> Result<()> {
    let temp = tempfile::Builder::new()
        .prefix("arbor")
        .tempdir_in("/tmp")?;
    let path = temp.path();
    let auth = Authority::open(&path.join("server"))?;
    let root = root(&auth, 4, false)?;
    unlock(&auth, &root)?;
    let mut a = device(&auth, &path.join("client"), &root)?;
    a.enroll(Some(invite(&auth, &root, None)?))?;
    a.profile.gpg_home = Some(path.join("gpg"));
    a.profile.sq_home = Some(path.join("sq"));
    let op = a.start(
        Usage::S,
        Algorithm::Curve25519,
        Custody::Local,
        Change::Issue,
        None,
    )?;
    let sub = a.submit(&op.id)?.sub;
    let sq = a.install(Tool::Sq, &sub, "example key passphrase");
    let gpg = a.install(Tool::Gpg, &sub, "example key passphrase");
    eprintln!("sq={sq:?}, gpg={gpg:?}");
    sq?;
    gpg?;
    use arbor::{
        openpgp::{Packet, parse::Parse},
        pgp,
        util::write_atomic,
    };
    use std::process::Command;
    write_atomic(&path.join("pass"), b"example key passphrase", false)?;
    write_atomic(&path.join("message"), b"Arbor interoperability test", false)?;
    let key = pgp::find(&auth.certificate(&root)?.0, &sub)?;
    let sq_home = path.join("sq");
    let gpg_home = path.join("gpg");
    for (tool, arguments) in [
        (
            "gpg",
            vec![
                "--homedir",
                gpg_home.to_str().unwrap(),
                "--batch",
                "--pinentry-mode",
                "loopback",
                "--passphrase-file",
                "pass",
                "--local-user",
                &format!("{sub}!"),
                "--output",
                "gpg.sig",
                "--detach-sign",
                "message",
            ],
        ),
        (
            "sq",
            vec![
                "--home",
                sq_home.to_str().unwrap(),
                "--batch",
                "--password-file",
                "pass",
                "sign",
                "--signer",
                &root,
                "--signature-file",
                "sq.sig",
                "message",
            ],
        ),
    ] {
        let output = Command::new(tool)
            .current_dir(path)
            .args(arguments)
            .output()?;
        anyhow::ensure!(
            output.status.success(),
            "{tool}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let Packet::Signature(sig) = Packet::from_file(path.join(format!("{tool}.sig")))? else {
            anyhow::bail!("expected detached signature")
        };
        sig.verify_message(&key, b"Arbor interoperability test")?;
    }
    Ok(())
}

#[test]
#[ignore = "requires gpg and sq in PATH, uses disposable homedirs"]
fn gnupg_and_sq() -> Result<()> {
    let temp = tempfile::Builder::new()
        .prefix("arbor")
        .tempdir_in("/tmp")?;
    let path = temp.path();
    let auth = Authority::open(&path.join("server"))?;
    let root = root(&auth, 4, false)?;
    unlock(&auth, &root)?;
    let mut a = device(&auth, &path.join("client"), &root)?;
    a.enroll(Some(invite(&auth, &root, None)?))?;
    assert!(a.sync_public(false)?.is_empty());
    a.profile.gpg_home = Some(path.join("gpg"));
    let one = a.sync_public(false)?;
    assert_eq!(one.len(), 1);
    assert!(one[0].error.is_none(), "{:?}", one[0].error);
    a.profile.sq_home = Some(path.join("sq"));
    let op = a.start(
        Usage::S,
        Algorithm::Curve25519,
        Custody::Local,
        Change::Issue,
        None,
    )?;
    let sub = a.submit(&op.id)?.sub;
    for report in a.sync_public(false)? {
        assert_eq!(
            report.verified,
            Some(2),
            "{:?} {:?}",
            report.target,
            report.error
        );
    }
    a.profile.sq_home = Some(Path::new("bad").into());
    auth.admin(Admin::Revoke {
        root,
        sub,
        reason: Reason::Compromised,
    })?;
    a.refresh()?;
    let reports = a.sync_public(false)?;
    assert_eq!(reports[0].target, Tool::Gpg);
    assert_eq!(reports[0].verified, Some(3), "{:?}", reports[0].error);
    assert!(reports[1].error.is_some());
    a.profile.gpg_home = None;
    a.profile.sq_home = Some(path.join("sq"));
    let reports = a.sync_public(false)?;
    assert_eq!(reports.len(), 1);
    assert_eq!(reports[0].target, Tool::Sq);
    assert_eq!(reports[0].verified, Some(3), "{:?}", reports[0].error);
    Ok(())
}
