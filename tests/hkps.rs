mod common;
use anyhow::{Context, Result, ensure};
use arbor::{
    authority::Authority,
    openpgp::{Cert, parse::Parse},
    pgp,
    publication::*,
};
use common::*;
use openssl::ssl::{SslAcceptor, SslFiletype, SslMethod};
use std::{
    io::{BufRead, BufReader, Read, Write},
    net::TcpListener,
    path::Path,
    thread,
    time::Duration,
};

fn serve(
    dir: &Path,
    listener: TcpListener,
    replies: Vec<(String, Vec<u8>)>,
) -> Result<thread::JoinHandle<Result<Vec<String>>>> {
    let mut builder = SslAcceptor::mozilla_modern_v5(SslMethod::tls())?;
    builder.set_private_key_file(dir.join("leaf.key"), SslFiletype::PEM)?;
    builder.set_certificate_chain_file(dir.join("leaf.pem"))?;
    let acceptor = builder.build();
    Ok(thread::spawn(move || {
        let mut requests = vec![];
        for (status, body) in replies {
            let (stream, _) = listener.accept()?;
            stream.set_read_timeout(Some(Duration::from_secs(5)))?;
            let mut conn = BufReader::new(acceptor.accept(stream)?);
            let mut first = String::new();
            conn.read_line(&mut first)?;
            let mut length = 0;
            loop {
                let mut line = String::new();
                ensure!(conn.read_line(&mut line)? > 0, "empty request");
                if line == "\r\n" {
                    break;
                }
                if let Some(v) = line.to_lowercase().strip_prefix("content-length: ") {
                    length = v.trim().parse()?;
                }
            }
            let mut data = vec![0u8; length];
            conn.read_exact(&mut data)?;
            requests.push(format!("{first}{}", String::from_utf8(data)?));
            let mut conn = conn.into_inner();
            write!(
                conn,
                "HTTP/1.1 {status}\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",
                body.len()
            )?;
            conn.write_all(&body)?;
            conn.flush()?;
            let _ = conn.shutdown();
        }
        Ok(requests)
    }))
}

#[test]
fn hkps_readback_and_no_redirect() -> Result<()> {
    let tmp = tempfile::tempdir()?;
    let dir = tmp.path();
    tls::certificates(dir)?;
    let server = Authority::open(&dir.join("server"))?;
    let root = root(&server, 6, false)?;
    let cert = server.certificate(&root)?.0;
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let endpoint = format!("https://{}", listener.local_addr()?);
    let other = TcpListener::bind("127.0.0.1:0")?;
    let location = format!("https://{}/elsewhere", other.local_addr()?);
    let selected = "Test <arbor@example.org>";
    let settings = Settings {
        destination: Destination::Hkps(endpoint),
        uids: vec![selected.into()],
    };
    let job = Job {
        id: JobId {
            root: root.clone(),
            name: "local".into(),
            config: 1,
            revision: 1,
        },
        destination: settings.destination.clone(),
        copies: settings.project(&cert)?,
        remove: vec![],
        readback_only: false,
    };
    let handle = serve(
        dir,
        listener,
        vec![
            ("200 OK".into(), b"ok".to_vec()),
            ("200 OK".into(), job.copies[0].certificate.0.clone()),
            (
                format!("307 Temporary Redirect\r\nLocation: {location}"),
                vec![],
            ),
            (
                format!("308 Permanent Redirect\r\nLocation: {location}"),
                vec![],
            ),
        ],
    )?;
    let publisher = Publisher::new(None, Some(&dir.join("ca.pem")))?;
    publisher.submit(&job)?;
    publisher.readback(&job)?;
    assert!(publisher.submit(&job).is_err());
    assert!(publisher.submit(&job).is_err());
    let records = handle.join().unwrap()?;
    other.set_nonblocking(true)?;
    assert!(other.accept().is_err());
    assert!(records[0].starts_with("POST /pks/add "));
    let form = records[0].split_once("\r\n").context("empty form")?.1;
    let query = reqwest::Url::parse(&format!("https://localhost/?{form}"))?;
    let armored = query
        .query_pairs()
        .find(|p| p.0 == "keytext")
        .context("expected keytext")?
        .1;
    let uploaded = Cert::from_bytes(armored.as_bytes())?;
    assert!(!uploaded.is_tsk());
    assert_eq!(user_ids(&uploaded)?, [selected.to_owned()].into());
    assert_eq!(pgp::public_bytes(&uploaded)?.0, job.copies[0].certificate.0);
    assert!(records[1].starts_with(&format!("GET /pks/lookup?op=get&search=0x{root}")));
    Ok(())
}
