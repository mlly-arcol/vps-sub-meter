//! Hardened read-only HTTP/HTTPS subscription & ACME server with per-IP concurrency
//! isolation, token-bucket rate limiting, zero-downtime certificate hot-reload,
//! dark Chinese overview dashboard (`/index`), and precompiled Argo loopback mode.

use base64::{Engine, engine::general_purpose::STANDARD};
use bytes::Bytes;
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use rustls_pemfile::{certs, private_key};
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::BufReader;
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};
use tokio_rustls::TlsAcceptor;

use crate::config::{Config, pct};
use crate::qr;
use crate::render::ARTIFACT_FORMATS;
use crate::store::{self, GenerationMeta};
use crate::traffic::{self, TrafficSnapshot};

const INDEX_HTML_TEMPLATE: &str = include_str!("../templates/index.html");

const MAX_HEADER_BYTES: usize = 16 * 1024;
const HEADER_TIMEOUT: Duration = Duration::from_secs(5);
const PROXY_HEADER_TIMEOUT: Duration = Duration::from_secs(1);
const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const CONNECTION_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_CONCURRENT_CONNS: usize = 32;
const MAX_CONNS_PER_IP: usize = 8;
const RATE_BURST: u32 = 60;
const RATE_REFILL: Duration = Duration::from_secs(1);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ListenerKind {
    DirectHttps,
    FallbackHttp,
    ArgoLoopback,
}

type FileStamp = (SystemTime, u64);

struct FileCache<T> {
    entry: Mutex<Option<(FileStamp, Arc<T>)>>,
}

impl<T> FileCache<T> {
    fn new() -> Self {
        Self {
            entry: Mutex::new(None),
        }
    }

    fn get_or_load<E>(&self, path: &Path, load: impl FnOnce() -> Result<T, E>) -> Option<Arc<T>> {
        let meta = fs::symlink_metadata(path).ok()?;
        let modified = meta.modified().ok()?;
        let stamp = (modified, meta.len());
        {
            let guard = self.entry.lock().unwrap_or_else(|e| e.into_inner());
            if let Some((cached_stamp, cached)) = guard.as_ref()
                && *cached_stamp == stamp
            {
                return Some(Arc::clone(cached));
            }
        }
        let fresh = Arc::new(load().ok()?);
        let mut guard = self.entry.lock().unwrap_or_else(|e| e.into_inner());
        *guard = Some((stamp, Arc::clone(&fresh)));
        Some(fresh)
    }
}

#[derive(Clone)]
struct AppState {
    root: PathBuf,
    kind: ListenerKind,
    budget: Arc<Mutex<IpBudget>>,
    config_cache: Arc<FileCache<Config>>,
}

impl AppState {
    fn new(root: PathBuf, kind: ListenerKind, budget: Arc<Mutex<IpBudget>>) -> Self {
        Self {
            root,
            kind,
            budget,
            config_cache: Arc::new(FileCache::new()),
        }
    }
}

struct ConnectionLimits {
    global: Arc<Semaphore>,
    peers: Arc<Mutex<HashMap<IpAddr, usize>>>,
    per_peer: bool,
}

impl ConnectionLimits {
    fn new(per_peer: bool) -> Self {
        Self {
            global: Arc::new(Semaphore::new(MAX_CONCURRENT_CONNS)),
            peers: Arc::new(Mutex::new(HashMap::new())),
            per_peer,
        }
    }

    fn try_acquire(&self, peer: IpAddr) -> Option<ConnPermit> {
        let global = self.global.clone().try_acquire_owned().ok()?;
        let peer = self.per_peer.then(|| peer.to_canonical());
        if let Some(ip) = peer {
            let mut map = self.peers.lock().unwrap_or_else(|e| e.into_inner());
            let count = map.entry(ip).or_default();
            if *count >= MAX_CONNS_PER_IP {
                return None;
            }
            *count += 1;
        }
        Some(ConnPermit {
            _global: global,
            peers: Arc::clone(&self.peers),
            peer,
        })
    }
}

struct ConnPermit {
    _global: OwnedSemaphorePermit,
    peers: Arc<Mutex<HashMap<IpAddr, usize>>>,
    peer: Option<IpAddr>,
}

impl Drop for ConnPermit {
    fn drop(&mut self) {
        if let Some(ip) = self.peer {
            let mut map = self.peers.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(count) = map.get_mut(&ip) {
                *count = count.saturating_sub(1);
                if *count == 0 {
                    map.remove(&ip);
                }
            }
        }
    }
}

struct Bucket {
    tokens: u32,
    at: Instant,
}

struct IpBudget {
    buckets: HashMap<IpAddr, Bucket>,
}

impl IpBudget {
    fn new() -> Self {
        Self {
            buckets: HashMap::new(),
        }
    }

    fn acquire(&mut self, peer: IpAddr, now: Instant) -> Result<(), Duration> {
        let Some(b) = self.buckets.get_mut(&peer) else {
            if self.buckets.len() > 4096 {
                self.buckets.clear();
            }
            self.buckets.insert(
                peer,
                Bucket {
                    tokens: RATE_BURST - 1,
                    at: now,
                },
            );
            return Ok(());
        };
        let elapsed = now.saturating_duration_since(b.at);
        let refill = (elapsed.as_nanos() / RATE_REFILL.as_nanos()) as u32;
        if refill > 0 {
            b.tokens = b.tokens.saturating_add(refill).min(RATE_BURST);
            b.at =
                b.at.checked_add(RATE_REFILL.saturating_mul(refill))
                    .unwrap_or(now);
        }
        if b.tokens == 0 {
            return Err(Duration::from_secs(1));
        }
        b.tokens -= 1;
        Ok(())
    }
}

#[derive(Clone)]
enum LoopMode {
    Acme {
        root: PathBuf,
    },
    Http {
        state: AppState,
    },
    Https {
        state: AppState,
        tls_rx: watch::Receiver<Option<Arc<rustls::ServerConfig>>>,
        proxy_protocol: bool,
    },
}

enum Admission {
    Direct(ConnPermit),
    Xray(OwnedSemaphorePermit),
}

pub const SERVE_READY_REL: &str = "var/lib/vps-sub-meter/runtime/serve-ready.json";

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct ServeReady {
    pub pid: u32,
    pub started_at: i64,
    pub listeners: Vec<String>,
    pub tls_ready: bool,
}

pub struct BoundServer {
    root: PathBuf,
    config: Config,
    bound_addrs: Vec<String>,
    listeners: BoundListeners,
    tls_ready: bool,
    tls_rx: Option<watch::Receiver<Option<Arc<rustls::ServerConfig>>>>,
    tls_tx: Option<watch::Sender<Option<Arc<rustls::ServerConfig>>>>,
}

enum BoundListeners {
    Ip(TcpListener),
    Domain {
        acme: Option<TcpListener>,
        primary: TcpListener,
        extra: Option<TcpListener>,
    },
}

pub async fn bind_server(
    root: PathBuf,
) -> Result<BoundServer, Box<dyn std::error::Error + Send + Sync>> {
    let config = Config::load(&root)?;
    let mut bound_addrs = Vec::new();
    if config.is_ip_mode() {
        let addr: SocketAddr = ([127, 0, 0, 1], config.server.http_fallback_port).into();
        let listener = TcpListener::bind(addr).await?;
        bound_addrs.push(listener.local_addr()?.to_string());
        return Ok(BoundServer {
            root,
            config,
            bound_addrs,
            listeners: BoundListeners::Ip(listener),
            tls_ready: false,
            tls_rx: None,
            tls_tx: None,
        });
    }

    let acme_listener = if config.manages_acme() {
        let acme_addr: SocketAddr = ([0, 0, 0, 0], config.server.acme_port).into();
        let listener = TcpListener::bind(acme_addr).await?;
        bound_addrs.push(listener.local_addr()?.to_string());
        Some(listener)
    } else {
        None
    };

    let primary_addr: SocketAddr = if config.xray_fronts_443() {
        ([127, 0, 0, 1], config.server.loopback_https_port).into()
    } else {
        ([0, 0, 0, 0], config.server.https_port).into()
    };
    let primary_listener = TcpListener::bind(primary_addr).await?;
    bound_addrs.push(primary_listener.local_addr()?.to_string());

    let extra_listener = if let Some(extra) = config.server.extra_https_port {
        let extra_addr: SocketAddr = ([0, 0, 0, 0], extra).into();
        let l = TcpListener::bind(extra_addr).await?;
        bound_addrs.push(l.local_addr()?.to_string());
        Some(l)
    } else {
        None
    };

    let cert = crate::render::cert_paths(&root, &config);
    let initial_tls = match load_rustls_config(Path::new(&cert.fullchain), Path::new(&cert.privkey))
    {
        Ok(tls) => Some(Arc::new(tls)),
        Err(error) if config.is_external_cert() => {
            return Err(format!("无法加载外部证书: {error}").into());
        }
        Err(_) => None,
    };
    let tls_ready = initial_tls.is_some();
    let (tls_tx, tls_rx) = watch::channel(initial_tls);

    Ok(BoundServer {
        root,
        config,
        bound_addrs,
        listeners: BoundListeners::Domain {
            acme: acme_listener,
            primary: primary_listener,
            extra: extra_listener,
        },
        tls_ready,
        tls_rx: Some(tls_rx),
        tls_tx: Some(tls_tx),
    })
}

pub async fn run_server(root: PathBuf) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let bound = bind_server(root).await?;
    run_bound_server(bound).await
}

async fn run_bound_server(
    mut bound: BoundServer,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let root = bound.root.clone();
    let config = bound.config.clone();
    #[cfg(unix)]
    let tls_reload = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())?;
    let budget = Arc::new(Mutex::new(IpBudget::new()));
    let mut handles = Vec::new();

    // Native Cloudflare Argo loopback HTTP listener (bind before signaling ready)
    if config.argo.enabled {
        let argo_addr: SocketAddr = ([127, 0, 0, 1], config.argo.loopback_sub_port).into();
        let argo_listener = TcpListener::bind(argo_addr).await?;
        bound
            .bound_addrs
            .push(argo_listener.local_addr()?.to_string());
        eprintln!("vps-sub-meter listening Argo loopback HTTP on {argo_addr}");
        let argo_state = AppState::new(
            root.clone(),
            ListenerKind::ArgoLoopback,
            Arc::clone(&budget),
        );
        handles.push(tokio::spawn(accept_loop(
            argo_listener,
            LoopMode::Http { state: argo_state },
            false,
        )));
    }

    match bound.listeners {
        BoundListeners::Ip(listener) => {
            eprintln!(
                "vps-sub-meter listening HTTP fallback on {}",
                listener.local_addr()?
            );
            let state = AppState::new(
                root.clone(),
                ListenerKind::FallbackHttp,
                Arc::clone(&budget),
            );
            handles.push(tokio::spawn(accept_loop(
                listener,
                LoopMode::Http { state },
                true,
            )));
        }
        BoundListeners::Domain {
            acme,
            primary,
            extra,
        } => {
            if let Some(acme_listener) = acme {
                eprintln!(
                    "vps-sub-meter listening ACME HTTP on {}",
                    acme_listener.local_addr()?
                );
                handles.push(tokio::spawn(accept_loop(
                    acme_listener,
                    LoopMode::Acme { root: root.clone() },
                    true,
                )));
            }

            let tls_rx = bound.tls_rx.take().expect("tls_rx initialized");
            let tls_tx = bound.tls_tx.take().expect("tls_tx initialized");
            let cert = crate::render::cert_paths(&root, &config);
            let tls_sni = config.tls_sni().to_owned();
            tokio::spawn(async move {
                watch_tls_material(
                    cert,
                    tls_sni,
                    tls_tx,
                    #[cfg(unix)]
                    tls_reload,
                )
                .await;
            });

            eprintln!("vps-sub-meter listening HTTPS on {}", primary.local_addr()?);
            let primary_state =
                AppState::new(root.clone(), ListenerKind::DirectHttps, Arc::clone(&budget));
            handles.push(tokio::spawn(accept_loop(
                primary,
                LoopMode::Https {
                    state: primary_state,
                    tls_rx: tls_rx.clone(),
                    proxy_protocol: config.xray_fronts_443(),
                },
                true,
            )));

            if let Some(extra_listener) = extra {
                eprintln!(
                    "vps-sub-meter listening extra HTTPS on {}",
                    extra_listener.local_addr()?
                );
                let extra_state =
                    AppState::new(root.clone(), ListenerKind::DirectHttps, Arc::clone(&budget));
                handles.push(tokio::spawn(accept_loop(
                    extra_listener,
                    LoopMode::Https {
                        state: extra_state,
                        tls_rx,
                        proxy_protocol: false,
                    },
                    true,
                )));
            }
        }
    }

    // All required listeners are now bound and accepting; record readiness and notify systemd.
    let ready_doc = ServeReady {
        pid: std::process::id(),
        started_at: chrono::Utc::now().timestamp(),
        listeners: bound.bound_addrs,
        tls_ready: bound.tls_ready,
    };
    if let Ok(bytes) = serde_json::to_vec_pretty(&ready_doc) {
        let _ = store::write_atomic(&root.join(SERVE_READY_REL), &bytes, 0o640);
    }
    notify_systemd_ready();

    // Offload initial + periodic traffic checkpoints to a blocking task so the listener startup
    // path and HTTP accept loop never stall on `.operation.lock`.
    let ckpt_root = root.clone();
    let ckpt_busy = Arc::new(AtomicBool::new(false));
    let spawn_checkpoint = move |root_path: PathBuf, busy: Arc<AtomicBool>| {
        if busy
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            tokio::task::spawn_blocking(move || {
                let _ = traffic::checkpoint_current(&root_path);
                busy.store(false, Ordering::Release);
            });
        }
    };
    spawn_checkpoint(ckpt_root.clone(), Arc::clone(&ckpt_busy));
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(60));
        interval.tick().await;
        loop {
            interval.tick().await;
            spawn_checkpoint(ckpt_root.clone(), Arc::clone(&ckpt_busy));
        }
    });

    for h in handles {
        let _ = h.await;
    }
    Ok(())
}

#[cfg(unix)]
fn notify_systemd_ready() {
    let Some(sock) = std::env::var_os("NOTIFY_SOCKET") else {
        return;
    };
    let raw = sock.to_string_lossy();
    if raw.is_empty() {
        return;
    }
    let Ok(dgram) = std::os::unix::net::UnixDatagram::unbound() else {
        return;
    };
    #[cfg(target_os = "linux")]
    if let Some(name) = raw.strip_prefix('@') {
        use std::os::linux::net::SocketAddrExt;
        if let Ok(addr) = std::os::unix::net::SocketAddr::from_abstract_name(name.as_bytes()) {
            let _ = dgram.send_to_addr(b"READY=1", &addr);
        }
        return;
    }
    let _ = dgram.send_to(b"READY=1", Path::new(raw.as_ref()));
}

#[cfg(not(unix))]
fn notify_systemd_ready() {}

async fn accept_loop(listener: TcpListener, mode: LoopMode, per_peer: bool) {
    let limits = Arc::new(ConnectionLimits::new(per_peer));
    let expects_proxy_header = matches!(
        mode,
        LoopMode::Https {
            proxy_protocol: true,
            ..
        }
    );
    let proxy_headers = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNS));
    loop {
        let Ok((mut stream, addr)) = listener.accept().await else {
            tokio::time::sleep(Duration::from_millis(50)).await;
            continue;
        };
        let socket_peer = addr.ip();
        let admission = if expects_proxy_header {
            if !socket_peer.is_loopback() {
                continue;
            }
            let Ok(slot) = Arc::clone(&proxy_headers).try_acquire_owned() else {
                continue;
            };
            Admission::Xray(slot)
        } else {
            let Some(permit) = limits.try_acquire(socket_peer) else {
                continue;
            };
            Admission::Direct(permit)
        };
        let limits = Arc::clone(&limits);
        let m = mode.clone();
        tokio::spawn(async move {
            let (peer, _permit) = match admission {
                Admission::Direct(permit) => (socket_peer, permit),
                Admission::Xray(slot) => {
                    let source = tokio::time::timeout(
                        PROXY_HEADER_TIMEOUT,
                        xray_peer(&mut stream, socket_peer),
                    )
                    .await;
                    drop(slot);
                    let Ok(Some(peer)) = source else {
                        return;
                    };
                    let Some(permit) = limits.try_acquire(peer) else {
                        return;
                    };
                    (peer, permit)
                }
            };
            match m {
                LoopMode::Acme { root } => {
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let resp = with_len(handle_acme(&req, &root));
                        async { Ok::<_, std::convert::Infallible>(resp) }
                    });
                    let _ = tokio::time::timeout(
                        CONNECTION_TIMEOUT,
                        http1_builder().serve_connection(TokioIo::new(stream), svc),
                    )
                    .await;
                }
                LoopMode::Http { state } => {
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let ua = header_str(&req, hyper::header::USER_AGENT);
                        let accept = header_str(&req, hyper::header::ACCEPT);
                        let resp = with_len(route_request(
                            req.method(),
                            req.uri().path(),
                            req.uri().query(),
                            ua.as_deref(),
                            accept.as_deref(),
                            &state,
                            Some(http_request_source(state.kind, peer, req.headers())),
                        ));
                        async { Ok::<_, std::convert::Infallible>(resp) }
                    });
                    let _ = tokio::time::timeout(
                        CONNECTION_TIMEOUT,
                        http1_builder().serve_connection(TokioIo::new(stream), svc),
                    )
                    .await;
                }
                LoopMode::Https { state, tls_rx, .. } => {
                    let Some(tls_cfg) = tls_rx.borrow().clone() else {
                        return;
                    };
                    let acceptor = TlsAcceptor::from(tls_cfg);
                    let Ok(Ok(tls_stream)) =
                        tokio::time::timeout(TLS_HANDSHAKE_TIMEOUT, acceptor.accept(stream)).await
                    else {
                        return;
                    };
                    let svc = service_fn(move |req: Request<Incoming>| {
                        let ua = header_str(&req, hyper::header::USER_AGENT);
                        let accept = header_str(&req, hyper::header::ACCEPT);
                        let resp = with_len(route_request(
                            req.method(),
                            req.uri().path(),
                            req.uri().query(),
                            ua.as_deref(),
                            accept.as_deref(),
                            &state,
                            Some(peer),
                        ));
                        async { Ok::<_, std::convert::Infallible>(resp) }
                    });
                    let _ = tokio::time::timeout(
                        CONNECTION_TIMEOUT,
                        http1_builder().serve_connection(TokioIo::new(Box::pin(tls_stream)), svc),
                    )
                    .await;
                }
            }
        });
    }
}

async fn xray_peer(stream: &mut TcpStream, socket_peer: IpAddr) -> Option<IpAddr> {
    let mut first = [0u8; 1];
    if stream.peek(&mut first).await.ok()? == 0 {
        return None;
    }
    // Direct TLS on this loopback listener covers local probes and rollback to older Xray configs.
    if first[0] == 0x16 {
        return Some(socket_peer);
    }
    read_proxy_source(stream).await
}

// The loopback Xray outbound emits an address-only PROXY v2 TCP header before TLS.
async fn read_proxy_source(stream: &mut (impl AsyncRead + Unpin)) -> Option<IpAddr> {
    const SIGNATURE: &[u8; 12] = b"\r\n\r\n\0\r\nQUIT\n";
    let mut header = [0u8; 16];
    stream.read_exact(&mut header).await.ok()?;
    if &header[..12] != SIGNATURE || header[12] != 0x21 {
        return None;
    }
    let addr_len = u16::from_be_bytes([header[14], header[15]]);
    match (header[13], addr_len) {
        (0x11, 12) => {
            let mut addresses = [0u8; 12];
            stream.read_exact(&mut addresses).await.ok()?;
            Some(std::net::Ipv4Addr::from(<[u8; 4]>::try_from(&addresses[..4]).ok()?).into())
        }
        (0x21, 36) => {
            let mut addresses = [0u8; 36];
            stream.read_exact(&mut addresses).await.ok()?;
            Some(std::net::Ipv6Addr::from(<[u8; 16]>::try_from(&addresses[..16]).ok()?).into())
        }
        _ => None,
    }
}

// Only the dedicated loopback listener accepts source metadata from Cloudflare Tunnel.
fn http_request_source(kind: ListenerKind, peer: IpAddr, headers: &hyper::HeaderMap) -> IpAddr {
    if kind == ListenerKind::ArgoLoopback && peer.is_loopback() {
        let mut sources = headers.get_all("cf-connecting-ip").iter();
        if let Some(source) = sources.next()
            && sources.next().is_none()
            && let Ok(value) = source.to_str()
            && let Ok(ip) = value.parse()
        {
            return ip;
        }
    }
    peer
}

async fn watch_tls_material(
    cert: crate::render::CertPaths,
    sni: String,
    tx: watch::Sender<Option<Arc<rustls::ServerConfig>>>,
    #[cfg(unix)] mut reload: tokio::signal::unix::Signal,
) {
    let cert_path = Path::new(&cert.fullchain);
    let key_path = Path::new(&cert.privkey);
    let mut last_stamp: Option<(SystemTime, u64, SystemTime, u64)> = None;
    loop {
        let stamp = (
            fs::metadata(cert_path)
                .ok()
                .and_then(|m| Some((m.modified().ok()?, m.len()))),
            fs::metadata(key_path)
                .ok()
                .and_then(|m| Some((m.modified().ok()?, m.len()))),
        );
        if let (Some((cm, cl)), Some((km, kl))) = stamp {
            let cur = (cm, cl, km, kl);
            if last_stamp != Some(cur)
                && let Ok(cfg) = load_rustls_config(cert_path, key_path)
            {
                tx.send_replace(Some(Arc::new(cfg)));
                last_stamp = Some(cur);
                eprintln!("TLS certificate loaded/reloaded for {sni}");
            }
        }
        let fallback = tokio::time::sleep(Duration::from_secs(1));
        #[cfg(unix)]
        tokio::select! {
            _ = fallback => {}
            _ = reload.recv() => last_stamp = None,
        }
        #[cfg(not(unix))]
        fallback.await;
    }
}

pub(crate) fn load_rustls_config(
    cert_path: &Path,
    key_path: &Path,
) -> Result<rustls::ServerConfig, Box<dyn std::error::Error + Send + Sync>> {
    let cert_chain =
        certs(&mut BufReader::new(File::open(cert_path)?)).collect::<Result<Vec<_>, _>>()?;
    let key = private_key(&mut BufReader::new(File::open(key_path)?))?.ok_or("私钥文件为空")?;
    let mut cfg = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(cert_chain, key)?;
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(cfg)
}

fn http1_builder() -> hyper::server::conn::http1::Builder {
    let mut b = hyper::server::conn::http1::Builder::new();
    b.max_buf_size(MAX_HEADER_BYTES);
    b.timer(hyper_util::rt::TokioTimer::new());
    b.header_read_timeout(HEADER_TIMEOUT);
    b
}

fn with_len(mut resp: Response<Full<Bytes>>) -> Response<Full<Bytes>> {
    use hyper::body::Body;
    let len = resp.body().size_hint().exact().unwrap_or(0);
    resp.headers_mut()
        .insert(hyper::header::CONTENT_LENGTH, len.into());
    resp
}

fn handle_acme(req: &Request<Incoming>, root: &Path) -> Response<Full<Bytes>> {
    if !matches!(*req.method(), Method::GET | Method::HEAD) {
        return plain_status(StatusCode::METHOD_NOT_ALLOWED, b"Method Not Allowed\n");
    }
    let Some(token) = req
        .uri()
        .path()
        .strip_prefix("/.well-known/acme-challenge/")
        .filter(|t| {
            !t.is_empty()
                && t.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        })
    else {
        return plain_status(StatusCode::NOT_FOUND, b"Not Found\n");
    };
    let path = root
        .join("var/lib/vps-sub-meter/acme-webroot/.well-known/acme-challenge")
        .join(token);
    match store::read_runtime_state(&path) {
        Ok(bytes) => Response::builder()
            .status(StatusCode::OK)
            .header("Content-Type", "text/plain; charset=utf-8")
            .header("Cache-Control", "no-store")
            .header("Connection", "close")
            .body(Full::new(Bytes::from(bytes)))
            .unwrap(),
        Err(_) => plain_status(StatusCode::NOT_FOUND, b"Not Found\n"),
    }
}

fn header_str(req: &Request<Incoming>, name: hyper::header::HeaderName) -> Option<String> {
    req.headers()
        .get(name)
        .and_then(|v| v.to_str().ok())
        .map(str::to_owned)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum AutoFormat {
    Html,
    Clash,
    SingBox,
    Shadowrocket,
}

fn detect_auto_format(user_agent: Option<&str>, accept: Option<&str>) -> AutoFormat {
    let ua = user_agent.unwrap_or("").to_ascii_lowercase();
    let acc = accept.unwrap_or("").to_ascii_lowercase();

    const CLASH_TOKENS: &[&str] = &[
        "clash",
        "mihomo",
        "stash",
        "flclash",
        "metacubex",
        "surfboard",
        "sparkle",
        "verge",
    ];
    if CLASH_TOKENS.iter().any(|tok| ua.contains(tok)) {
        return AutoFormat::Clash;
    }

    const SINGBOX_TOKENS: &[&str] = &[
        "sing-box", "singbox", "sfa", "sfi", "sfm", "sfw", "nekobox", "nekoray", "hiddify",
        "karing",
    ];
    if SINGBOX_TOKENS.iter().any(|tok| ua.contains(tok)) {
        return AutoFormat::SingBox;
    }

    const SHADOWROCKET_TOKENS: &[&str] = &[
        "shadowrocket",
        "quantumult",
        "loon",
        "v2ray",
        "kitsunebi",
        "streisand",
        "foxray",
        "v2box",
        "potatso",
        "surge",
    ];
    if SHADOWROCKET_TOKENS.iter().any(|tok| ua.contains(tok)) {
        return AutoFormat::Shadowrocket;
    }

    const BROWSER_TOKENS: &[&str] = &["mozilla/", "chrome/", "safari/", "firefox/", "edg/"];
    if acc.contains("text/html") || BROWSER_TOKENS.iter().any(|tok| ua.contains(tok)) {
        return AutoFormat::Html;
    }

    AutoFormat::Shadowrocket
}

fn format_content_disposition(profile_title: &str, ext: &str) -> String {
    let sanitized: String = profile_title
        .chars()
        .map(|c| {
            if matches!(c, '/' | '\\' | '"' | ';') || c.is_control() {
                '-'
            } else {
                c
            }
        })
        .collect();
    let sanitized = sanitized.trim();
    let sanitized = if sanitized.is_empty() {
        "vsm"
    } else {
        sanitized
    };

    let ascii_raw: String = sanitized
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ' ') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let ascii_trimmed = ascii_raw.trim_matches(|c: char| matches!(c, ' ' | '_' | '.' | '-'));
    let ascii =
        if ascii_trimmed.is_empty() || !ascii_trimmed.chars().any(|c| c.is_ascii_alphanumeric()) {
            "vsm"
        } else {
            ascii_trimmed
        };

    format!(
        "inline; filename=\"{ascii}.{ext}\"; filename*=UTF-8''{}",
        pct(&format!("{sanitized}.{ext}"))
    )
}

fn with_vary(mut resp: Response<Full<Bytes>>) -> Response<Full<Bytes>> {
    resp.headers_mut().insert(
        hyper::header::VARY,
        hyper::header::HeaderValue::from_static("User-Agent, Accept"),
    );
    resp
}

#[allow(clippy::too_many_arguments)]
fn route_request(
    method: &Method,
    path: &str,
    query: Option<&str>,
    user_agent: Option<&str>,
    accept: Option<&str>,
    state: &AppState,
    peer: Option<IpAddr>,
) -> Response<Full<Bytes>> {
    if let Some(ip) = peer.map(|ip| ip.to_canonical()) {
        let mut budget = state.budget.lock().unwrap_or_else(|e| e.into_inner());
        if budget.acquire(ip, Instant::now()).is_err() {
            return Response::builder()
                .status(StatusCode::TOO_MANY_REQUESTS)
                .header("Retry-After", "1")
                .header("Cache-Control", "no-store")
                .header("Connection", "close")
                .body(Full::new(Bytes::new()))
                .unwrap();
        }
    }

    if !matches!(*method, Method::GET | Method::HEAD) {
        return plain_status(StatusCode::METHOD_NOT_ALLOWED, b"Method Not Allowed\n");
    }
    // Reject all query strings to prevent cache poisoning or parameter overrides.
    if query.is_some() {
        return plain_status(StatusCode::NOT_FOUND, b"Not Found\n");
    }

    let parts: Vec<&str> = path.trim_start_matches('/').split('/').collect();
    if parts.len() < 2 || parts[0] != "sub" {
        return plain_status(StatusCode::NOT_FOUND, b"Not Found\n");
    }
    let token = parts[1];
    let tail = parts[2..].join("/");
    let tail = tail.trim_end_matches('/');

    let Some(config) = state
        .config_cache
        .get_or_load(&Config::path(&state.root), || Config::load(&state.root))
    else {
        return plain_status(StatusCode::SERVICE_UNAVAILABLE, b"Service Unavailable\n");
    };
    // Token rotation can replace this file with an equal-length version whose
    // mtime is unchanged on filesystems with coarse timestamp resolution.
    let Ok(auth) = store::read_serve_auth(&state.root) else {
        return plain_status(StatusCode::SERVICE_UNAVAILABLE, b"Service Unavailable\n");
    };

    if !store::constant_time_hash_match(&auth.token_sha256, token) {
        return plain_status(StatusCode::NOT_FOUND, b"Not Found\n");
    }

    let Ok(Some(gen_meta)) = store::current_generation(&state.root) else {
        return plain_status(StatusCode::SERVICE_UNAVAILABLE, b"Not Ready\n");
    };

    let is_argo = state.kind == ListenerKind::ArgoLoopback;
    if is_argo && (!config.argo.enabled || gen_meta.argo_files.is_empty()) {
        return plain_status(StatusCode::NOT_FOUND, b"Argo Not Enabled\n");
    }

    let snap = traffic::snapshot(&state.root, &config).ok();
    let userinfo = snap.as_ref().map(|s| s.userinfo_header());
    let (base_url, profile_title) = if is_argo {
        (
            config.argo_subscription_base_url(token),
            config.argo.profile_name.as_str(),
        )
    } else {
        (
            config.subscription_base_url(token),
            config.profile_name.as_str(),
        )
    };

    serve_route(
        &state.root,
        tail,
        user_agent,
        accept,
        &config,
        &gen_meta,
        &base_url,
        profile_title,
        snap.as_ref(),
        userinfo.as_deref(),
        is_argo,
    )
}

#[allow(clippy::too_many_arguments)]
fn serve_route(
    root: &Path,
    tail: &str,
    user_agent: Option<&str>,
    accept: Option<&str>,
    config: &Config,
    gen_meta: &GenerationMeta,
    base_url: &str,
    profile_title: &str,
    snap: Option<&TrafficSnapshot>,
    userinfo: Option<&str>,
    is_argo: bool,
) -> Response<Full<Bytes>> {
    let title_b64 = format!("base64:{}", STANDARD.encode(profile_title.as_bytes()));
    let index_url = format!("{base_url}/index");

    let published = |format: &crate::render::ArtifactFormat| format.is_published(gen_meta, is_argo);
    if let Some(format) = ARTIFACT_FORMATS
        .iter()
        .find(|format| format.filename == tail)
    {
        if !published(format) {
            let message: &[u8] = if format.id == "sing_box" {
                b"No compatible sing-box nodes\n"
            } else {
                b"Not Found\n"
            };
            return plain_status(StatusCode::NOT_FOUND, message);
        }
        let disposition = format
            .attachment_ext
            .map(|ext| format_content_disposition(profile_title, ext));
        return serve_artifact(
            root,
            &gen_meta.id,
            is_argo,
            format.filename,
            format.mime,
            disposition.as_deref(),
            format.attachment_ext.map(|_| title_b64.as_str()),
            format.attachment_ext.map(|_| index_url.as_str()),
            userinfo,
        );
    }
    let import = tail == "qr/shadowrocket-sub.svg";
    if let Some(format) = ARTIFACT_FORMATS
        .iter()
        .find(|format| format.qr_route == tail || (import && format.id == "shadowrocket"))
        && published(format)
    {
        let payload = format.qr_payload(&format.url(base_url), profile_title, import);
        return render_qr_response(&payload, is_argo);
    }

    let has_singbox = ARTIFACT_FORMATS
        .iter()
        .any(|format| format.id == "sing_box" && published(format));
    let render_index_resp = || {
        let uri_txt = store::read_generation_file(root, &gen_meta.id, is_argo, "uri.txt")
            .ok()
            .flatten()
            .unwrap_or_default();
        let html = build_index_html(
            config,
            gen_meta,
            &uri_txt,
            base_url,
            profile_title,
            snap,
            has_singbox,
            is_argo,
        );
        build_sub_resp(
            StatusCode::OK,
            "text/html; charset=utf-8",
            html.as_bytes(),
            None,
            None,
            None,
            None,
            is_argo,
        )
    };
    match tail {
        "" => match detect_auto_format(user_agent, accept) {
            AutoFormat::Html => with_vary(render_index_resp()),
            auto_fmt => {
                let target_id = match auto_fmt {
                    AutoFormat::Clash => "clash",
                    AutoFormat::SingBox => "sing_box",
                    AutoFormat::Shadowrocket => "shadowrocket",
                    AutoFormat::Html => unreachable!(),
                };
                let format = ARTIFACT_FORMATS
                    .iter()
                    .find(|format| format.id == target_id)
                    .expect("known auto-dispatch format");
                if !published(format) {
                    let message: &[u8] = if format.id == "sing_box" {
                        b"No compatible sing-box nodes\n"
                    } else {
                        b"Not Found\n"
                    };
                    return with_vary(plain_status(StatusCode::NOT_FOUND, message));
                }
                let disposition = format
                    .attachment_ext
                    .map(|ext| format_content_disposition(profile_title, ext));
                with_vary(serve_artifact(
                    root,
                    &gen_meta.id,
                    is_argo,
                    format.filename,
                    format.mime,
                    disposition.as_deref(),
                    format.attachment_ext.map(|_| title_b64.as_str()),
                    format.attachment_ext.map(|_| index_url.as_str()),
                    userinfo,
                ))
            }
        },
        "index" => render_index_resp(),
        _ => plain_status(StatusCode::NOT_FOUND, b"Not Found\n"),
    }
}

#[allow(clippy::too_many_arguments)]
fn serve_artifact(
    root: &Path,
    gen_id: &str,
    is_argo: bool,
    file: &str,
    content_type: &str,
    filename: Option<&str>,
    profile_title: Option<&str>,
    web_url: Option<&str>,
    userinfo: Option<&str>,
) -> Response<Full<Bytes>> {
    match store::read_generation_file(root, gen_id, is_argo, file) {
        Ok(Some(text)) => build_sub_resp(
            StatusCode::OK,
            content_type,
            text.as_bytes(),
            filename,
            profile_title,
            web_url,
            userinfo,
            is_argo,
        ),
        _ => plain_status(StatusCode::NOT_FOUND, b"Not Found\n"),
    }
}

fn render_qr_response(payload: &str, is_argo: bool) -> Response<Full<Bytes>> {
    match qr::render_svg(payload) {
        Ok(svg) => build_sub_resp(
            StatusCode::OK,
            "image/svg+xml; charset=utf-8",
            svg.as_bytes(),
            None,
            None,
            None,
            None,
            is_argo,
        ),
        Err(_) => plain_status(StatusCode::INTERNAL_SERVER_ERROR, b"QR error\n"),
    }
}

#[allow(clippy::too_many_arguments)]
fn build_sub_resp(
    status: StatusCode,
    content_type: &str,
    body: &[u8],
    filename: Option<&str>,
    profile_title: Option<&str>,
    web_url: Option<&str>,
    userinfo: Option<&str>,
    is_argo: bool,
) -> Response<Full<Bytes>> {
    let mut b = Response::builder()
        .status(status)
        .header("Content-Type", content_type)
        .header("Cache-Control", "no-store")
        .header("X-Content-Type-Options", "nosniff")
        .header("X-Robots-Tag", "noindex, nofollow")
        .header("Connection", "close");
    if is_argo {
        b = b
            .header("CDN-Cache-Control", "no-store")
            .header("Cloudflare-CDN-Cache-Control", "no-store");
    }
    if let Some(name) = filename {
        b = b.header("Content-Disposition", name);
    }
    if let Some(title) = profile_title {
        b = b.header("Profile-Title", title);
        b = b.header("Profile-Update-Interval", "24");
    }
    if let Some(url) = web_url {
        b = b.header("Profile-Web-Page-Url", url);
    }
    if let Some(ui) = userinfo {
        b = b.header("Subscription-Userinfo", ui);
    }
    b.body(Full::new(Bytes::copy_from_slice(body))).unwrap()
}

fn plain_status(status: StatusCode, body: &'static [u8]) -> Response<Full<Bytes>> {
    Response::builder()
        .status(status)
        .header("Content-Type", "text/plain; charset=utf-8")
        .header("Cache-Control", "no-store")
        .header("X-Robots-Tag", "noindex, nofollow")
        .header("Connection", "close")
        .body(Full::new(Bytes::from_static(body)))
        .unwrap()
}

#[allow(clippy::too_many_arguments)]
fn build_index_html(
    config: &Config,
    gen_meta: &GenerationMeta,
    uri_txt: &str,
    base_url: &str,
    title: &str,
    snap: Option<&TrafficSnapshot>,
    has_singbox: bool,
    is_argo: bool,
) -> String {
    let esc = |s: &str| {
        s.replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
            .replace('"', "&quot;")
            .replace('\'', "&#39;")
    };
    let (used_str, total_str, pct_val, bar_class, bar_attr, quota_meta, reset_str) = match snap {
        Some(s) => {
            let used = s.total_used();
            let up_str = traffic::format_iec(s.upload_bytes);
            let down_str = traffic::format_iec(s.download_bytes);
            let (total_lbl, bar_pct, bar_cls, bar, meta) = if s.monthly_limit_bytes > 0 {
                let raw_pct = used as f64 * 100.0 / s.monthly_limit_bytes as f64;
                let bar_pct = format!("{:.2}", raw_pct.min(100.0));
                let text_pct = format!("{raw_pct:.2}");
                let over = used > s.monthly_limit_bytes;
                let meta = if over {
                    format!("已用 {text_pct}%（已超额） · 上传 {up_str} · 下载 {down_str}")
                } else {
                    format!("已用 {text_pct}% · 上传 {up_str} · 下载 {down_str}")
                };
                (
                    traffic::format_iec(s.monthly_limit_bytes),
                    bar_pct,
                    if over { "bar-fill over" } else { "bar-fill" },
                    "",
                    meta,
                )
            } else {
                (
                    "不限".into(),
                    "0.00".into(),
                    "bar-fill",
                    " hidden",
                    format!("不限额度 · 上传 {up_str} · 下载 {down_str}"),
                )
            };
            (
                traffic::format_iec(used),
                total_lbl,
                bar_pct,
                bar_cls,
                bar,
                meta,
                format!(
                    "{} ({})",
                    traffic::format_time_in_tz(s.next_reset_ts, &config.traffic.display_tz),
                    config.traffic.display_tz
                ),
            )
        }
        None => (
            "暂不可用".into(),
            "-".into(),
            "0.00".into(),
            "bar-fill",
            " hidden",
            "流量统计暂不可用".into(),
            "-".into(),
        ),
    };

    let clash_url = format!("{base_url}/clash.yaml");
    let clash_import_url = format!(
        "clash://install-config?url={}&name={}",
        pct(&clash_url),
        pct(title)
    );
    let sr_url = format!("{base_url}/shadowrocket.txt");
    let sr_sub_url = format!(
        "sub://{}#{}",
        STANDARD.encode(sr_url.as_bytes()),
        pct(title)
    );
    let uri_url = format!("{base_url}/uri.txt");

    let mut cards = String::new();
    let mut push_card = |card_title: &str,
                         desc: &str,
                         link: &str,
                         qr_payload: &str,
                         import_href: Option<&str>| {
        let svg = qr::render_svg(qr_payload).unwrap_or_default();
        let import_btn = import_href
            .map(|href| {
                format!(
                    r#"<a class="btn-link btn-secondary" href="{href}">一键导入</a>"#,
                    href = esc(href)
                )
            })
            .unwrap_or_default();
        cards.push_str(&format!(
                r#"<div class="card">
  <h2>{t}</h2>
  <p class="desc">{d}</p>
  <div class="qr">{svg}</div>
  <div class="url-box"><code>{l}</code></div>
  <div class="card-actions"><button type="button" onclick="copyText(this)" data-val="{l}">复制链接</button>{import_btn}</div>
</div>"#,
                t = esc(card_title),
                d = esc(desc),
                l = esc(link)
            ));
    };

    push_card(
        "通用智能订阅 (推荐)",
        "一个链接自动识别 Clash / sing-box / Shadowrocket；浏览器打开显示本看板。",
        base_url,
        base_url,
        None,
    );
    push_card(
        "Clash Party / Mihomo 订阅",
        if is_argo {
            "支持全部 Argo 优选节点及 Argo优选 自动测速组（严格 TCP）。"
        } else {
            "支持全部节点及 TCP优选/自动选择组。"
        },
        &clash_url,
        &clash_url,
        Some(&clash_import_url),
    );
    let node_names = if is_argo {
        &gen_meta.argo_nodes
    } else {
        &gen_meta.direct_nodes
    };
    if has_singbox {
        let sb_url = format!("{base_url}/sing-box.json");
        let sb_qr = format!(
            "sing-box://import-remote-profile?url={}#{}",
            pct(&sb_url),
            pct(title)
        );
        let sb_count = if is_argo {
            node_names.len()
        } else {
            gen_meta.singbox_nodes.len()
        };
        push_card(
            &format!("sing-box 1.14+ 订阅 ({sb_count} 节点)"),
            if is_argo {
                "Cloudflare Argo 优选节点（严格 TCP）。"
            } else {
                "包含 AnyTLS / Hy2 跳跃 / TUIC；Xray PQC 节点已自动过滤。"
            },
            &sb_url,
            &sb_qr,
            Some(&sb_qr),
        );
    }
    if !uri_txt.is_empty() {
        push_card(
            "Shadowrocket 扫码订阅 (推荐)",
            "使用 Shadowrocket 首页左上角扫码，或在手机浏览器直接一键导入。",
            &sr_sub_url,
            &sr_sub_url,
            Some(&sr_sub_url),
        );
        push_card(
            "Shadowrocket / 通用 Base64",
            "粘贴至 Shadowrocket 或 v2rayN 订阅地址。",
            &sr_url,
            &sr_url,
            None,
        );
        push_card(
            "明文 URI 列表",
            "每行一条分享链接。",
            &uri_url,
            &uri_url,
            None,
        );
    }

    const COMPACT_NODE_THRESHOLD: usize = 6;
    let nodes_section = if node_names.len() <= COMPACT_NODE_THRESHOLD {
        format!(r#"<p class="sub">{}</p>"#, esc(&node_names.join(" · ")))
    } else {
        let preview = esc(&node_names[..4].join(" · "));
        let chips: String = node_names
            .iter()
            .map(|name| format!(r#"<span class="node-chip">{}</span>"#, esc(name)))
            .collect();
        format!(
            r#"<p class="sub">{preview} 等共 {} 个节点</p>
  <details class="nodes-details"><summary>展开查看全部 {} 个节点</summary><div class="node-list">{chips}</div></details>"#,
            node_names.len(),
            node_names.len()
        )
    };
    let uri_open_attr = if node_names.len() <= COMPACT_NODE_THRESHOLD {
        " open"
    } else {
        ""
    };
    let title_escaped = esc(title);
    let quota_meta_escaped = esc(&quota_meta);
    let node_count_str = node_names.len().to_string();
    let uri_escaped = esc(uri_txt.trim());

    render_template_once(
        INDEX_HTML_TEMPLATE,
        &[
            ("{{TITLE}}", &title_escaped),
            ("{{NODES_SECTION}}", &nodes_section),
            ("{{USED}}", &used_str),
            ("{{TOTAL}}", &total_str),
            ("{{PCT}}", &pct_val),
            ("{{BAR_CLASS}}", bar_class),
            ("{{BAR_ATTR}}", bar_attr),
            ("{{QUOTA_META}}", &quota_meta_escaped),
            ("{{RESET}}", &reset_str),
            ("{{NODE_COUNT}}", &node_count_str),
            ("{{CARDS}}", &cards),
            ("{{URI_OPEN_ATTR}}", uri_open_attr),
            ("{{URI_ESCAPED}}", &uri_escaped),
        ],
    )
}

fn render_template_once(template: &str, replacements: &[(&str, &str)]) -> String {
    let mut out = String::with_capacity(template.len());
    let mut rest = template;
    while let Some(pos) = rest.find("{{") {
        out.push_str(&rest[..pos]);
        let after = &rest[pos..];
        if let Some((key, val)) = replacements.iter().find(|(k, _)| after.starts_with(k)) {
            out.push_str(val);
            rest = &after[key.len()..];
        } else {
            out.push_str("{{");
            rest = &after[2..];
        }
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::apply;
    use hyper::body::Body;

    #[test]
    fn rejects_invalid_tokens_and_query_params_and_serves_valid_and_argo_routes() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = Config {
            domain: "sub.example.com".into(),
            public_ip: "203.0.113.10".into(),
            ..crate::config::test_defaults()
        };
        cfg.argo.enabled = true;
        cfg.argo.tunnel_domain = "tunnel.example.com".into();
        cfg.argo.sub_domain = "argo.example.com".into();
        cfg.save(dir.path()).unwrap();
        let sec = crate::test_secrets::fixture(&cfg);
        sec.save(dir.path()).unwrap();
        apply::apply_all(dir.path()).unwrap();

        let budget = Arc::new(Mutex::new(IpBudget::new()));
        let direct_state = AppState::new(
            dir.path().to_path_buf(),
            ListenerKind::DirectHttps,
            Arc::clone(&budget),
        );
        let argo_state =
            AppState::new(dir.path().to_path_buf(), ListenerKind::ArgoLoopback, budget);
        let token = sec.primary_token().unwrap();

        let auth = store::read_serve_auth(dir.path()).unwrap();
        assert!(store::constant_time_hash_match(&auth.token_sha256, token));
        assert!(!store::constant_time_hash_match(&auth.token_sha256, "bad"));

        // Valid GET & HEAD (explicit artifact route uses dynamic Content-Disposition)
        let ok = route_request(
            &Method::GET,
            &format!("/sub/{token}/clash.yaml"),
            None,
            None,
            None,
            &direct_state,
            None,
        );
        assert_eq!(ok.status(), StatusCode::OK);
        assert!(ok.headers().contains_key("Profile-Title"));
        assert_eq!(
            ok.headers().get("X-Robots-Tag").unwrap(),
            "noindex, nofollow"
        );
        let disp = ok
            .headers()
            .get("Content-Disposition")
            .unwrap()
            .to_str()
            .unwrap();
        assert!(disp.contains("VPS 5Proto-PQC.yaml"));
        assert!(!disp.contains("vsm-clash.yaml"));
        assert!(ok.body().size_hint().exact().unwrap() > 100);

        // Universal route /sub/<token> dispatches by User-Agent / Accept
        let universal_browser = route_request(
            &Method::GET,
            &format!("/sub/{token}"),
            None,
            Some("Mozilla/5.0 (Windows NT 10.0; Win64; x64)"),
            Some("text/html,application/xhtml+xml"),
            &direct_state,
            None,
        );
        assert_eq!(universal_browser.status(), StatusCode::OK);
        assert_eq!(
            universal_browser.headers()["Content-Type"],
            "text/html; charset=utf-8"
        );
        assert_eq!(universal_browser.headers()["Vary"], "User-Agent, Accept");

        let universal_clash = route_request(
            &Method::GET,
            &format!("/sub/{token}"),
            None,
            Some("clash-verge/v2.0.0"),
            None,
            &direct_state,
            None,
        );
        assert_eq!(universal_clash.status(), StatusCode::OK);
        assert_eq!(
            universal_clash.headers()["Content-Type"],
            "text/yaml; charset=utf-8"
        );
        assert_eq!(universal_clash.headers()["Vary"], "User-Agent, Accept");

        let universal_sb = route_request(
            &Method::GET,
            &format!("/sub/{token}/"),
            None,
            Some("SFA/1.14.0 (sing-box 1.14.2)"),
            None,
            &direct_state,
            None,
        );
        assert_eq!(universal_sb.status(), StatusCode::OK);
        assert_eq!(
            universal_sb.headers()["Content-Type"],
            "application/json; charset=utf-8"
        );

        let universal_sr = route_request(
            &Method::GET,
            &format!("/sub/{token}"),
            None,
            Some("Shadowrocket/2100 CFNetwork/1408 Darwin/22.5.0"),
            None,
            &direct_state,
            None,
        );
        assert_eq!(universal_sr.status(), StatusCode::OK);
        assert_eq!(
            universal_sr.headers()["Content-Type"],
            "text/plain; charset=utf-8"
        );

        let fixture = route_request(
            &Method::GET,
            &format!("/sub/{token}/fixture.txt"),
            None,
            None,
            None,
            &direct_state,
            None,
        );
        assert_eq!(fixture.status(), StatusCode::OK);
        assert_eq!(
            fixture.headers()["Content-Type"],
            "text/plain; charset=utf-8"
        );
        assert_eq!(fixture.body().size_hint().exact(), Some(15));

        let head = route_request(
            &Method::HEAD,
            &format!("/sub/{token}/sing-box.json"),
            None,
            None,
            None,
            &direct_state,
            None,
        );
        assert_eq!(head.status(), StatusCode::OK);

        // Index & QR SVG
        let idx = route_request(
            &Method::GET,
            &format!("/sub/{token}/index"),
            None,
            None,
            None,
            &direct_state,
            None,
        );
        assert_eq!(idx.status(), StatusCode::OK);
        let qr_svg = route_request(
            &Method::GET,
            &format!("/sub/{token}/qr/clash.svg"),
            None,
            None,
            None,
            &direct_state,
            None,
        );
        assert_eq!(qr_svg.status(), StatusCode::OK);

        // Precompiled Argo serving (universal Clash UA)
        let argo_ok = route_request(
            &Method::GET,
            &format!("/sub/{token}"),
            None,
            Some("MihomoParty/1.5.0"),
            None,
            &argo_state,
            None,
        );
        assert_eq!(argo_ok.status(), StatusCode::OK);
        assert_eq!(
            argo_ok.headers().get("CDN-Cache-Control").unwrap(),
            "no-store"
        );
        assert!(
            argo_ok
                .headers()
                .get("Content-Disposition")
                .unwrap()
                .to_str()
                .unwrap()
                .contains("Argo TCP.yaml")
        );

        // Legacy alias removed
        let legacy = route_request(
            &Method::GET,
            &format!("/sub/{token}/sing-box-full.json"),
            None,
            None,
            None,
            &direct_state,
            None,
        );
        assert_eq!(legacy.status(), StatusCode::NOT_FOUND);

        // Query string rejected with 404
        let q = route_request(
            &Method::GET,
            &format!("/sub/{token}/clash.yaml"),
            Some("format=clash"),
            None,
            None,
            &direct_state,
            None,
        );
        assert_eq!(q.status(), StatusCode::NOT_FOUND);

        // Wrong token rejected with 404
        let bad_tok = route_request(
            &Method::GET,
            "/sub/wrong/clash.yaml",
            None,
            None,
            None,
            &direct_state,
            None,
        );
        assert_eq!(bad_tok.status(), StatusCode::NOT_FOUND);

        // POST rejected with 405
        let post = route_request(
            &Method::POST,
            &format!("/sub/{token}/clash.yaml"),
            None,
            None,
            None,
            &direct_state,
            None,
        );
        assert_eq!(post.status(), StatusCode::METHOD_NOT_ALLOWED);

        let rotated_token = crate::secrets::random_urlsafe(32).unwrap();
        apply::update_tokens(dir.path(), |tokens| {
            tokens[0].token = rotated_token.clone();
            Ok(())
        })
        .unwrap();
        for state in [&direct_state, &argo_state] {
            for (token, expected) in [
                (token, StatusCode::NOT_FOUND),
                (rotated_token.as_str(), StatusCode::OK),
            ] {
                let response = route_request(
                    &Method::GET,
                    &format!("/sub/{token}/clash.yaml"),
                    None,
                    None,
                    None,
                    state,
                    None,
                );
                assert_eq!(response.status(), expected);
            }
        }
    }

    #[test]
    fn content_disposition_supports_utf8_and_sanitizes_control_chars() {
        let disp = format_content_disposition("香港/高速\";\n机场", "yaml");
        assert!(disp.starts_with("inline; filename=\"vsm.yaml\"; filename*=UTF-8''"));
        assert!(disp.contains(".yaml"));
        assert!(!disp.contains('\n'));
    }

    #[test]
    fn dashboard_html_handles_unlimited_quota_and_http_copy_fallback() {
        let dir = tempfile::tempdir().unwrap();
        let mut cfg = Config {
            domain: "sub.example.com".into(),
            public_ip: "203.0.113.10".into(),
            ..crate::config::test_defaults()
        };
        cfg.traffic.monthly_gb = 0.0;
        let gen_meta = GenerationMeta {
            id: "abcd1234".into(),
            files: vec!["clash.yaml".into()],
            direct_nodes: vec!["vless-reality-pqc".into()],
            singbox_nodes: vec![],
            argo_nodes: vec![],
            argo_files: vec![],
            config_fingerprint: None,
        };
        let snap = TrafficSnapshot {
            interface: "eth0".into(),
            upload_bytes: 1024 * 1024,
            download_bytes: 2 * 1024 * 1024,
            monthly_limit_bytes: 0,
            next_reset_ts: 1_796_981_520,
        };
        let html_unlimited = build_index_html(
            &cfg,
            &gen_meta,
            "vless://example",
            "https://sub.example.com/sub/tok",
            &cfg.profile_name,
            Some(&snap),
            false,
            false,
        );
        assert!(html_unlimited.contains("不限额度"));
        assert!(html_unlimited.contains(r#"class="bar" hidden"#));
        assert!(html_unlimited.contains("fallbackCopy"));
        assert!(!html_unlimited.contains("已用 0.00%"));

        let snap_limited = TrafficSnapshot {
            monthly_limit_bytes: 10 * 1024 * 1024,
            ..snap
        };
        let html_limited = build_index_html(
            &cfg,
            &gen_meta,
            "vless://example",
            "https://sub.example.com/sub/tok",
            &cfg.profile_name,
            Some(&snap_limited),
            false,
            false,
        );
        assert!(html_limited.contains("已用 30.00%"));
        assert!(!html_limited.contains(r#"class="bar" hidden"#));
        let _ = dir;
    }

    #[test]
    fn dashboard_html_handles_over_quota_argo_copy_and_compact_many_nodes() {
        let cfg = Config {
            domain: "sub.example.com".into(),
            public_ip: "203.0.113.10".into(),
            ..crate::config::test_defaults()
        };
        let argo_nodes: Vec<String> = (1..=10)
            .map(|i| format!("argo-ws [CF-{i:02} 104.16.0.{i}]"))
            .collect();
        let gen_meta = GenerationMeta {
            id: "abcd1234".into(),
            files: vec!["clash.yaml".into()],
            direct_nodes: vec!["vless-reality-pqc".into()],
            singbox_nodes: vec![],
            argo_nodes,
            argo_files: vec!["clash.yaml".into(), "sing-box.json".into()],
            config_fingerprint: None,
        };
        let snap_over = TrafficSnapshot {
            interface: "eth0".into(),
            upload_bytes: 5 * 1024 * 1024,
            download_bytes: 10 * 1024 * 1024,
            monthly_limit_bytes: 10 * 1024 * 1024,
            next_reset_ts: 1_796_981_520,
        };
        let html = build_index_html(
            &cfg,
            &gen_meta,
            "vless://a\nvless://b\n",
            "https://argo.example.com/sub/tok",
            "Argo 订阅",
            Some(&snap_over),
            true,
            true,
        );
        // Argo Clash card accurately describes Argo优选 instead of TCP优选/自动选择组.
        assert!(html.contains("Argo优选"));
        assert!(!html.contains("TCP优选/自动选择组"));
        // Over-quota text shows real >100% value while CSS bar width stays capped at 100.00%.
        assert!(html.contains("已用 150.00%（已超额）"));
        assert!(html.contains("width: 100.00%;"));
        assert!(html.contains(r#"class="bar-fill over""#));
        // Many nodes collapse both header node list and raw URI details by default.
        assert!(html.contains("等共 10 个节点"));
        assert!(html.contains(r#"class="nodes-details""#));
        assert!(html.contains(r#"<details class="uri-details">"#));
        // One-click import deep links and universal card are rendered.
        assert!(html.contains("通用智能订阅 (推荐)"));
        assert!(html.contains("clash://install-config?url="));
        assert!(html.contains("sing-box://import-remote-profile?url="));
        assert!(html.contains("href=\"sub://"));

        // Literal placeholder-like text in title or node names must not be re-expanded.
        let literal_html = build_index_html(
            &cfg,
            &gen_meta,
            "vless://secret-line\n",
            "https://argo.example.com/sub/tok",
            "Title {{USED}} {{URI_ESCAPED}}",
            Some(&snap_over),
            true,
            true,
        );
        assert!(literal_html.contains("<h1>Title {{USED}} {{URI_ESCAPED}}</h1>"));
    }

    #[tokio::test]
    async fn xray_source_header_preserves_ipv4_ipv6_and_tls_bytes() {
        let prefix = b"\r\n\r\n\0\r\nQUIT\n";
        let ipv4 = [203, 0, 113, 12, 127, 0, 0, 1, 0x80, 0x00, 0x20, 0xfb];
        let mut ipv6 = [0u8; 36];
        ipv6[..16].copy_from_slice(
            &"2001:db8::1"
                .parse::<std::net::Ipv6Addr>()
                .unwrap()
                .octets(),
        );
        for (family, addresses, source) in [
            (0x11, ipv4.as_slice(), "203.0.113.12"),
            (0x21, ipv6.as_slice(), "2001:db8::1"),
        ] {
            let header = [
                prefix.as_slice(),
                &[0x21, family, 0, addresses.len() as u8],
                addresses,
                &[0x16],
            ]
            .concat();
            let mut stream = header.as_slice();
            assert_eq!(
                read_proxy_source(&mut stream).await,
                Some(source.parse().unwrap())
            );
            assert_eq!(stream, &[0x16]);
        }
        let truncated = [prefix.as_slice(), &[0x21, 0x11, 0, 12], &ipv4[..4]].concat();
        assert!(read_proxy_source(&mut truncated.as_slice()).await.is_none());
    }

    #[test]
    fn argo_limits_each_trusted_source_and_ignores_headers_on_direct_ingress() {
        let fallback = "127.0.0.1".parse().unwrap();
        let kind = ListenerKind::ArgoLoopback;
        let mut headers = hyper::HeaderMap::new();
        headers.insert("cf-connecting-ip", "203.0.113.4".parse().unwrap());
        let first = http_request_source(kind, fallback, &headers);
        assert_eq!(first, "203.0.113.4".parse::<IpAddr>().unwrap());
        assert_eq!(
            http_request_source(ListenerKind::FallbackHttp, fallback, &headers),
            fallback
        );
        let now = Instant::now();
        let mut budget = IpBudget::new();
        for _ in 0..RATE_BURST {
            budget.acquire(first, now).unwrap();
        }
        assert!(budget.acquire(first, now).is_err());
        headers.insert("cf-connecting-ip", "203.0.113.9".parse().unwrap());
        assert!(
            budget
                .acquire(http_request_source(kind, fallback, &headers), now)
                .is_ok()
        );
        headers.append("cf-connecting-ip", "203.0.113.4".parse().unwrap());
        assert_eq!(http_request_source(kind, fallback, &headers), fallback);
    }

    #[tokio::test]
    async fn direct_ip_and_argo_serve_separate_subscriptions_after_preferred_ip_update() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpStream;

        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let direct_port = TcpListener::bind(("0.0.0.0", 0)).await.unwrap();
        let argo_port = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
        let mut cfg = Config {
            public_ip: "203.0.113.10".into(),
            ..crate::config::test_defaults()
        };
        cfg.nodes.hysteria2_hop.enabled = false;
        cfg.server.http_fallback_port = direct_port.local_addr().unwrap().port();
        cfg.argo.loopback_sub_port = argo_port.local_addr().unwrap().port();
        cfg.argo.enabled = true;
        cfg.argo.tunnel_domain = "tunnel.example.com".into();
        cfg.argo.sub_domain = "argo.example.com".into();
        cfg.save(root).unwrap();
        let cert = crate::render::cert_paths(root, &cfg).fullchain;
        fs::create_dir_all(Path::new(&cert).parent().unwrap()).unwrap();
        fs::write(cert, include_bytes!("../tests/support/ip-mode-cert.txt")).unwrap();
        let sec = crate::test_secrets::fixture(&cfg);
        sec.save(root).unwrap();
        let ips = root.join("etc/vps-sub-meter/argo-ips.txt");
        fs::write(&ips, "104.16.0.1\n").unwrap();
        apply::apply_all(root).unwrap();

        drop((direct_port, argo_port));
        let bound = bind_server(root.to_path_buf()).await.unwrap();
        assert_eq!(
            bound.bound_addrs,
            [format!("127.0.0.1:{}", cfg.server.http_fallback_port)]
        );
        let server = tokio::spawn(run_bound_server(bound));
        let token = sec.primary_token().unwrap();
        let fetch = |port| async move {
            let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
            let request = format!(
                "GET /sub/{token}/clash.yaml HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n"
            );
            stream.write_all(request.as_bytes()).await.unwrap();
            let mut response = String::new();
            tokio::time::timeout(Duration::from_secs(2), stream.read_to_string(&mut response))
                .await
                .unwrap()
                .unwrap();
            assert!(response.starts_with("HTTP/1.1 200 OK\r\n"));
            let (headers, body) = response.split_once("\r\n\r\n").unwrap();
            let index_url = headers
                .lines()
                .find_map(|line| line.strip_prefix("profile-web-page-url: "))
                .unwrap();
            (index_url.to_owned(), body.to_owned())
        };

        let direct = fetch(cfg.server.http_fallback_port).await;
        let argo = fetch(cfg.argo.loopback_sub_port).await;
        assert_eq!(
            direct.0,
            format!(
                "http://127.0.0.1:{}/sub/{token}/index",
                cfg.server.http_fallback_port
            )
        );
        assert_eq!(
            argo.0,
            format!("https://argo.example.com/sub/{token}/index")
        );
        assert!(direct.1.contains("server: 203.0.113.10"));
        assert!(argo.1.contains("server: 104.16.0.1"));
        assert!(!argo.1.contains("server: 203.0.113.10"));

        fs::write(&ips, "104.16.0.2 104.16.0.3\n").unwrap();
        apply::apply_all(root).unwrap();

        assert_eq!(fetch(cfg.server.http_fallback_port).await, direct);
        let updated_argo = fetch(cfg.argo.loopback_sub_port).await;
        assert_eq!(updated_argo.0, argo.0);
        assert!(updated_argo.1.contains("server: 104.16.0.2"));
        assert!(updated_argo.1.contains("server: 104.16.0.3"));
        assert!(!updated_argo.1.contains("server: 104.16.0.1"));
        server.abort();
    }

    #[tokio::test]
    async fn bind_server_fails_immediately_when_expected_port_is_occupied_even_under_operation_lock()
     {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();

        // Hold operation lock (simulates `vsm apply` waiting for serve readiness)
        let _op_lock = store::lock_exclusive(&root.join(crate::config::VAR_DIR)).unwrap();

        // Occupy a local TCP port and configure HTTP fallback to use it
        let occupied = std::net::TcpListener::bind(("0.0.0.0", 0)).unwrap();
        let occupied_port = occupied.local_addr().unwrap().port();
        let mut cfg = Config {
            domain: String::new(),
            public_ip: "203.0.113.10".into(),
            ..crate::config::test_defaults()
        };
        cfg.server.http_fallback_port = occupied_port;
        cfg.nodes.hysteria2_hop.enabled = false;
        cfg.save(root).unwrap();

        let result = tokio::time::timeout(Duration::from_secs(2), run_server(root.to_path_buf()))
            .await
            .expect("run_server must not block on operation lock before binding");
        let error = result.expect_err("serve must reject the occupied HTTP listener");
        assert_eq!(
            error
                .downcast_ref::<std::io::Error>()
                .map(std::io::Error::kind),
            Some(std::io::ErrorKind::AddrInUse),
        );
        assert!(!root.join(SERVE_READY_REL).exists());
    }
}
