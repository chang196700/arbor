mod common;
use anyhow::Result;
use arbor::{
    authority::{Admin, Authority},
    pgp,
    publication::*,
    util::*,
};
use common::*;
use std::fs;

const A: &str = "Test <arbor@example.org>";
const B: &str = "Private <private@example.org>";

fn target(root: &str, name: &str, destination: Destination, uids: &[&str]) -> Admin {
    Admin::Target {
        root: root.to_owned(),
        name: name.into(),
        settings: Settings {
            destination,
            uids: uids.iter().map(|s| (*s).to_owned()).collect(),
        },
    }
}

#[test]
fn per_mailbox_and_target() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let auth = Authority::open(&temp.path().join("signer"))?;
    let x = root(&auth, 4, false)?;
    let y = root(&auth, 6, false)?;
    let base = temp.path().join("www");
    fs::create_dir(&base)?;
    let publisher = Publisher::new(Some(base.clone()), None)?;
    let h = Destination::Hkps("https://hkp.example.org".into());
    assert!(
        auth.admin(target(&x, "test", h.clone(), &["arbor@example.org"]))
            .is_err()
    );
    assert!(
        auth.admin(target(
            &x,
            "test",
            Destination::Hkps("http://example.org".into()),
            &[A]
        ))
        .is_err()
    );
    auth.admin(target(&x, "keyserver", h, &[A]))?;
    auth.admin(target(&x, "web", Destination::Wkd, &[A, B]))?;
    assert!(
        auth.admin(target(&y, "web", Destination::Wkd, &[A]))
            .is_err()
    );
    let mut stale = None;
    for id in auth.jobs()? {
        let job = auth.job(id.clone())?;
        job.check()?;
        if job.id.name == "keyserver" {
            assert_eq!(job.copies.len(), 1);
            let cert = pgp::parse_cert(&job.copies[0].certificate)?;
            assert_eq!(user_ids(&cert)?, [A.to_owned()].into());
            auth.receipt(id.clone(), Delivery::Submitted)?;
            assert!(auth.job(id)?.readback_only);
        } else {
            assert_eq!(job.copies.len(), 2);
            publisher.submit(&job)?;
            for (address, uid) in [("arbor@example.org", A), ("private@example.org", B)] {
                let raw = fs::read(base.join(wkd_path(address)?))?;
                let parsed = pgp::parse_cert(&Blob(raw))?;
                assert_eq!(user_ids(&parsed)?, [uid.to_owned()].into());
            }
            stale = Some(id);
        }
    }
    assert_eq!(auth.jobs()?.len(), 2);
    auth.admin(target(&x, "web", Destination::Wkd, &[A]))?;
    assert!(auth.receipt(stale.unwrap(), Delivery::Verified).is_err());
    let id = auth
        .jobs()?
        .into_iter()
        .find(|id| id.name == "web")
        .unwrap();
    let job = auth.job(id.clone())?;
    publisher.submit(&job)?;
    assert!(!base.join(wkd_path("private@example.org")?).exists());
    assert!(base.join(wkd_path("arbor@example.org")?).exists());
    auth.receipt(id, Delivery::Verified)?;
    auth.admin(target(&x, "web", Destination::Wkd, &[]))?;
    let id = auth
        .jobs()?
        .into_iter()
        .find(|id| id.name == "web")
        .unwrap();
    let job = auth.job(id.clone())?;
    publisher.submit(&job)?;
    assert!(!base.join(wkd_path("arbor@example.org")?).exists());
    publisher.readback(&job)?;
    auth.receipt(id, Delivery::Verified)?;
    auth.admin(target(&y, "web", Destination::Wkd, &[A]))?;
    Ok(())
}

#[test]
fn path_safety() -> Result<()> {
    assert_eq!(
        wkd_path("Joe.Doe@example.org")?,
        wkd_path("joe.doe@example.org")?
    );
    assert_eq!(
        wkd_path("Joe.Doe@example.org")?,
        ".well-known/openpgpkey/example.org/hu/iy9q119eutrkn8s1mk4r39qejnbu3n5q"
    );
    assert!(wkd_path("a@../../arbor").is_err());
    assert!(wkd_path("a@example.org:443").is_err());
    let temp = tempfile::tempdir()?;
    let base = temp.path().join("www");
    fs::create_dir(&base)?;
    std::os::unix::fs::symlink(temp.path(), base.join(".well-known"))?;
    let publisher = Publisher::new(Some(base), None)?;
    let job = Job {
        id: JobId {
            root: "A".repeat(40),
            name: "web".into(),
            revision: 1,
            config: 1,
        },
        destination: Destination::Wkd,
        copies: vec![],
        remove: vec![wkd_path("user@example.org")?],
        readback_only: false,
    };
    assert!(publisher.submit(&job).is_err());
    Ok(())
}
