//! TLS terminator. Administrative requests remain sealed through this process.
use super::*;
use axum::{
    Json, Router,
    extract::{ConnectInfo, DefaultBodyLimit, State},
    http::StatusCode,
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use axum_server::tls_openssl::OpenSSLConfig;
use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex},
    time::Instant,
};

#[derive(Clone)]
struct Gateway {
    socket: PathBuf,
    buckets: Arc<Mutex<HashMap<IpAddr, (Instant, u32)>>>,
    concurrent: Arc<tokio::sync::Semaphore>,
}

impl Gateway {
    fn allow(&self, ip: IpAddr) -> bool {
        let Ok(mut map) = self.buckets.lock() else {
            return false;
        };
        let interval = Duration::from_secs(60);
        if map.len() >= 4096 {
            map.retain(|_, (start, _)| start.elapsed() < interval);
            if !map.contains_key(&ip) && map.len() >= 4096 {
                return false;
            }
        }
        let (start, count) = map.entry(ip).or_insert((Instant::now(), 0));
        if start.elapsed() >= interval {
            *start = Instant::now();
            *count = 0;
        }
        if *count >= 240 {
            return false;
        }
        *count += 1;
        true
    }
}

async fn limit(
    State(g): State<Gateway>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    req: axum::extract::Request,
    next: Next,
) -> Response {
    let Ok(_permit) = g.concurrent.try_acquire() else {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    };
    if !g.allow(peer.ip()) {
        return StatusCode::TOO_MANY_REQUESTS.into_response();
    }
    tokio::time::timeout(Duration::from_secs(65), next.run(req))
        .await
        .unwrap_or_else(|_| StatusCode::REQUEST_TIMEOUT.into_response())
}

async fn handle(
    State(g): State<Gateway>,
    Json(request): Json<Envelope>,
) -> Result<Json<Reply>, StatusCode> {
    let result =
        tokio::task::spawn_blocking(move || rpc::<Reply>(&g.socket, &Call::Device(request)))
            .await
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    let reply = match result {
        Ok(reply) => reply,
        Err(e) => {
            // No SQL, file paths, packet contents, or parser diagnostics cross
            // the public boundary. Only actionable, fixed status messages do.
            let error = e.to_string();
            let message = match error.as_str() {
                "primary locked"
                | "recovery mode"
                | "outside renewal window"
                | crate::protocol::PRIMARY_EXPIRY_LIMIT
                | crate::protocol::LIFETIME_LIMIT
                | "authorization changed; refresh first"
                | "request rejected"
                | "operation rejected"
                | "invalid or expired invitation"
                | "too many pending operations"
                | "initial issuance limit reached; request a rotation"
                | "retry after previous binding second"
                | "already registered; use status"
                | "rotation requires administrator review"
                | "registration inactive"
                | "device not authorized to issue this usage"
                | "subkey not owned, wrong usage or key frozen"
                | "no escrow permission"
                | "stale escrow version"
                | "not authorized or escrow pending"
                | "invalid or stale device request"
                | "expired or superseded challenge" => error,
                _ => "request rejected or signer unavailable".to_owned(),
            };
            Reply::Failure { error: message }
        }
    };
    Ok(Json(reply))
}

async fn health(State(g): State<Gateway>) -> Result<Json<Value>, StatusCode> {
    match tokio::task::spawn_blocking(move || rpc::<bool>(&g.socket, &Call::Health)).await {
        Ok(Ok(true)) => Ok(Json(
            json!({"status":"ok","version":env!("CARGO_PKG_VERSION")}),
        )),
        _ => Err(StatusCode::SERVICE_UNAVAILABLE),
    }
}

async fn admin_relay(
    State(g): State<Gateway>,
    Json(packet): Json<SealedAdmin>,
) -> Result<Json<SealedAdmin>, StatusCode> {
    let reply = tokio::task::spawn_blocking(move || {
        rpc::<SealedAdmin>(&g.socket, &Call::SealedAdmin(packet))
    })
    .await
    .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
    // Do not reveal whether a pairing exists or why authentication failed.
    reply.map(Json).map_err(|_| StatusCode::FORBIDDEN)
}

fn router(socket: PathBuf) -> Router {
    let state = Gateway {
        socket,
        buckets: Arc::default(),
        concurrent: Arc::new(tokio::sync::Semaphore::new(16)),
    };
    Router::new()
        .route("/healthz", get(health))
        .route("/v1/request", post(handle))
        .layer(DefaultBodyLimit::max(2 * 1024 * 1024))
        .route(
            "/v1/admin",
            post(admin_relay).layer(DefaultBodyLimit::max(MAX_BODY)),
        )
        .route_layer(middleware::from_fn_with_state(state.clone(), limit))
        .with_state(state)
}

/// The proxy owns TLS. No plaintext TCP listener is created. Only the
/// gateway user and the privileged local proxy can reach this socket.
pub async fn serve_proxy(socket: PathBuf, path: &Path) -> Result<()> {
    ensure!(
        path.is_absolute() && path != socket,
        "expected a separate absolute proxy socket path"
    );
    let parent = path.parent().context("missing proxy directory")?;
    private_dir(parent)?;
    let listener = super::bind(path, false)?;
    listener.set_nonblocking(true)?;
    let listener = tokio::net::UnixListener::from_std(listener)?;
    // A proxy shares one request budget. Do not trust client-provided
    // forwarded IP headers for limiting or authorization.
    let service = router(socket).layer(axum::Extension(ConnectInfo(SocketAddr::from((
        [127, 0, 0, 1],
        0,
    )))));
    eprintln!("Arbor proxy socket ready: {}", path.display());
    axum::serve(listener, service).await?;
    Ok(())
}

pub async fn serve(socket: PathBuf, listen: SocketAddr, cert: &Path, key: &Path) -> Result<()> {
    let md = fs::metadata(key)?;
    ensure!(
        md.is_file() && md.mode() & 0o077 == 0,
        "TLS private key must be a private regular file"
    );
    let tls = OpenSSLConfig::from_pem_chain_file(cert, key)?;
    let router = router(socket);
    eprintln!("Arbor HTTPS gateway listening on {listen}");
    axum_server::bind_openssl(listen, tls)
        .serve(router.into_make_service_with_connect_info::<SocketAddr>())
        .await?;
    Ok(())
}
