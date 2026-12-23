use super::*;
use crate::util::digest;
use std::os::unix::fs::MetadataExt;

fn release_mock() -> Release {
    let name = format!("arbor-{}", platform().unwrap());
    Release {
        tag_name: "v100.0.0".into(),
        html_url: format!("https://github.com/{REPOSITORY}/releases/tag/v100.0.0"),
        draft: false,
        prerelease: false,
        immutable: true,
        assets: vec![Asset {
            id: 91,
            browser_download_url: format!(
                "https://github.com/{REPOSITORY}/releases/download/v100.0.0/{name}"
            ),
            name,
            state: "uploaded".into(),
            size: 128,
            digest: Some(format!("sha256:{}", digest("test"))),
        }],
    }
}

#[test]
fn only_stable_official_immutable_releases() {
    let mut r = release_mock();
    let selected = select(&r, Program::Client, Some("v100.0.0")).unwrap();
    assert!(selected.1.available);
    assert!(select(&r, Program::Client, Some("v2.0.0")).is_err());
    assert!(select(&r, Program::Server, None).is_err());
    for tag in [
        "v1.2",
        "v01.2.3",
        "v1.2.3-rc.1",
        "v1.1.0+build",
        "v1.2.3/../../../",
        "1.2.3",
        "latest",
        "v1.2.3?spoof",
    ] {
        assert!(stable(tag).is_err());
    }
    r.immutable = false;
    assert!(select(&r, Program::Client, None).is_err());
    r.immutable = true;
    r.prerelease = true;
    assert!(select(&r, Program::Client, None).is_err());
    r.prerelease = false;
    r.draft = true;
    assert!(select(&r, Program::Client, None).is_err());
    r.draft = false;
    r.tag_name = "v0.0.1".to_owned();
    r.html_url = r.html_url.replace("v100.0.0", "v0.0.1");
    r.assets[0].browser_download_url = r.assets[0]
        .browser_download_url
        .replace("v100.0.0", "v0.0.1");
    assert!(select(&r, Program::Client, None).is_err());
}

#[test]
fn reject_missing_ambiguous_or_redirected_assets() {
    let mut r = release_mock();
    r.assets[0].id = 0;
    assert!(select(&r, Program::Client, None).is_err());
    r.assets[0].id = 91;
    let name = r.assets[0].name.clone();
    r.assets[0].name = "arbor-other-arch".into();
    assert!(select(&r, Program::Client, None).is_err());
    r.assets[0].name = name;
    r.assets.push(release_mock().assets.remove(0));
    assert!(select(&r, Program::Client, None).is_err());
    r.assets.pop();
    r.assets[0].digest = None;
    assert!(select(&r, Program::Client, None).is_err());
    r.assets[0].digest = Some("sha256:123".to_owned());
    assert!(select(&r, Program::Client, None).is_err());
    let mut r = release_mock();
    r.assets[0].size = MAX_BINARY + 1;
    assert!(select(&r, Program::Client, None).is_err());
    r.assets[0].size = 128;
    r.assets[0].browser_download_url = "https://example.org/fake".into();
    assert!(select(&r, Program::Client, None).is_err());
    for url in [
        "http://github.com/file",
        "https://github.com.example.org/file",
        "https://github.com:8443",
        "https://evil@github.com/test",
        "https://localhost/",
    ] {
        assert!(!trusted_redirect(&Url::parse(url).unwrap()));
    }
    assert!(trusted_redirect(
        &Url::parse("https://release-assets.githubusercontent.com/assets/file").unwrap()
    ));
}

#[test]
fn slow_transfers_finish_within_the_download_budget() -> Result<()> {
    let request =
        asset_request(&github()?, &release_mock().assets[0].browser_download_url).build()?;
    assert!(
        request.timeout().is_none(),
        "do not add a second transfer deadline"
    );
    let data = vec![42; 260_000];
    let size = data.len() as u64;
    let expected = digest(&data);
    let duration = std::cell::Cell::new(Duration::ZERO);
    let mut output = Vec::new();
    // Four chunks plus EOF, spanning 25 simulated minutes.
    receive_asset(&data[..], &mut output, size, &expected, || {
        duration.set(duration.get() + Duration::from_secs(300));
        duration.get()
    })?;
    assert_eq!(output, data);
    assert_eq!(duration.get(), Duration::from_secs(25 * 60));
    output.clear();
    let err =
        receive_asset(&data[..], &mut output, size, &expected, || DOWNLOAD_LIMIT).unwrap_err();
    assert!(err.to_string().contains("exceeded one hour"));
    assert!(output.is_empty());
    Ok(())
}

#[test]
fn candidate_verification_precedes_atomic_rename() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let exe = tmp.path().join("arbor");
    let old = b"old executable";
    fs::write(&exe, old)?;
    fs::set_permissions(&exe, fs::Permissions::from_mode(0o750))?;
    let before = fs::metadata(&exe)?;
    let mut report = select(&release_mock(), Program::Client, None)?.1;
    let script = b"#!/bin/sh\necho 'arbor 100.0.0'\n";
    let size = script.len() as u64;
    struct Interrupted;
    impl Read for Interrupted {
        fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
            Err(std::io::ErrorKind::TimedOut.into())
        }
    }
    let partial = (&script[..8]).chain(Interrupted);
    let err = install(&exe, &before, partial, size, &report).unwrap_err();
    assert!(err.to_string().contains("interrupted at 8 of"));
    assert_eq!(fs::read_dir(tmp.path())?.count(), 1);
    assert_eq!(fs::read(&exe)?, old);
    assert!(install(&exe, &before, &script[..], size, &report).is_err());
    report.sha256 = digest(script);
    assert!(install(&exe, &before, &script[..], size + 1, &report).is_err());
    assert!(install(&exe, &before, &script[..], size - 1, &report).is_err());
    report.program = "arbord";
    assert!(install(&exe, &before, &script[..], size, &report).is_err());
    assert_eq!(fs::read(&exe)?, old);
    report.program = "arbor";
    install(&exe, &before, &script[..], size, &report)?;
    assert_eq!(fs::read(&exe)?, script);
    assert_eq!(fs::metadata(&exe)?.mode() & 0o777, 0o750);
    assert!(install(&exe, &before, &script[..], size, &report).is_err());
    assert_eq!(fs::read_dir(tmp.path())?.count(), 1);
    Ok(())
}
