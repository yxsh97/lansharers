use axum::{
    body::{Body, Bytes},
    extract::{ConnectInfo, DefaultBodyLimit, Extension, Multipart, Path, Request, State},
    http::{header, HeaderMap, HeaderValue, StatusCode},
    middleware::{self, Next},
    response::{Html, IntoResponse, Response},
    routing::{delete, get, post},
    Json, Router,
};
use futures_util::stream;
use hmac::{Hmac, Mac};
use qrcode::{render::svg, QrCode};
use rand::{rngs::OsRng, Rng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::{
    collections::{BTreeMap, HashMap},
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::{Component, Path as FsPath, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use subtle::ConstantTimeEq;
use tokio::{
    fs::OpenOptions,
    io::{AsyncReadExt, AsyncWriteExt},
    sync::{mpsc, watch},
};
use tokio_util::io::ReaderStream;

pub const INDEX_HTML: &str = include_str!("../index.html");
pub const LAPTOP_HTML: &str = include_str!("../laptop.html");

pub const SERVER_PORT: u16 = 3000;
pub const ALLOWED_ADMIN_HOST: &str = "127.0.0.1:3000";
pub const ALLOWED_ADMIN_ORIGIN: &str = "http://127.0.0.1:3000";
pub const MAX_UPLOAD_BYTES: u64 = 2 * 1024 * 1024 * 1024; // 2 GiB
pub const SESSION_IDLE_TIMEOUT: Duration = Duration::from_secs(10 * 60);
pub const LOCKOUT_DURATION: Duration = Duration::from_secs(60);
pub const MAX_WRONG_PIN_TRIES: u32 = 5;
pub const MAX_GLOBAL_WRONG_PIN_TRIES: u32 = 15;
pub const DEFAULT_MAX_PHONES: usize = 1;
pub const MIN_PHONES: usize = 1;
pub const MAX_PHONES: usize = 10;

type HmacSha256 = Hmac<Sha256>;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct FileEntry {
    pub name: String,
    pub size: u64,
    #[serde(default)]
    pub can_remove: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AdminStatus {
    pub running: bool,
    pub url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub url_error: Option<String>,
    pub pin: String,
    pub folder: String,
    pub received: Vec<FileEntry>,
    pub max_phones: usize,
    pub connected: usize,
}

#[derive(Debug, Deserialize)]
pub struct ToggleRequest {
    pub running: bool,
}

#[derive(Debug, Deserialize)]
pub struct LimitRequest {
    pub max_phones: usize,
}

#[derive(Debug, Deserialize)]
pub struct LoginRequest {
    pub pin: String,
}

#[derive(Debug, Default)]
struct LoginAttempt {
    failures: u32,
    locked_until: Option<Instant>,
}

#[derive(Debug, Clone)]
struct SessionInfo {
    last_seen: Instant,
    ip: IpAddr,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum FileOwner {
    Laptop,
    Phone([u8; 32]),
}

struct InnerState {
    running: bool,
    pin: String,
    pin_mac: [u8; 32],
    global_pin_failures: u32,
    max_phones: usize,
    sessions: HashMap<[u8; 32], SessionInfo>,
    login_attempts: HashMap<IpAddr, LoginAttempt>,
    /// Filenames shared during this app launch mapped to the device/session that uploaded them.
    shared_files: BTreeMap<String, FileOwner>,
    /// Signals active phone transfers to abort when sharing is stopped.
    cancel_tx: watch::Sender<bool>,
}

type LanIpProvider = Arc<dyn Fn() -> Option<Ipv4Addr> + Send + Sync>;

#[derive(Clone)]
pub struct AppState {
    shared_dir: PathBuf,
    max_upload_bytes: u64,
    session_idle_timeout: Duration,
    lockout_duration: Duration,
    pepper: [u8; 32],
    lan_ip_provider: LanIpProvider,
    inner: Arc<Mutex<InnerState>>,
}

fn hmac_digest(key: &[u8; 32], domain: &[u8], data: &[u8]) -> [u8; 32] {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any key size");
    mac.update(domain);
    mac.update(data);
    mac.finalize().into_bytes().into()
}

impl AppState {
    pub fn new(shared_dir: PathBuf) -> std::io::Result<Self> {
        Self::with_config(
            shared_dir,
            MAX_UPLOAD_BYTES,
            SESSION_IDLE_TIMEOUT,
            LOCKOUT_DURATION,
        )
    }

    pub fn with_config(
        shared_dir: PathBuf,
        max_upload_bytes: u64,
        session_idle_timeout: Duration,
        lockout_duration: Duration,
    ) -> std::io::Result<Self> {
        Self::with_lan_ip_provider(
            shared_dir,
            max_upload_bytes,
            session_idle_timeout,
            lockout_duration,
            Arc::new(detect_lan_ip),
        )
    }

    pub fn with_lan_ip_provider(
        shared_dir: PathBuf,
        max_upload_bytes: u64,
        session_idle_timeout: Duration,
        lockout_duration: Duration,
        lan_ip_provider: LanIpProvider,
    ) -> std::io::Result<Self> {
        std::fs::create_dir_all(&shared_dir)?;
        let mut pepper = [0u8; 32];
        OsRng.fill_bytes(&mut pepper);
        let (cancel_tx, _) = watch::channel(true);
        Ok(Self {
            shared_dir,
            max_upload_bytes,
            session_idle_timeout,
            lockout_duration,
            pepper,
            lan_ip_provider,
            inner: Arc::new(Mutex::new(InnerState {
                running: false,
                pin: String::new(),
                pin_mac: [0u8; 32],
                global_pin_failures: 0,
                max_phones: DEFAULT_MAX_PHONES,
                sessions: HashMap::new(),
                login_attempts: HashMap::new(),
                shared_files: BTreeMap::new(),
                cancel_tx,
            })),
        })
    }

    pub fn shared_dir(&self) -> &FsPath {
        &self.shared_dir
    }

    pub fn resolved_lan_url(&self) -> Option<String> {
        (self.lan_ip_provider)()
            .filter(|ip| ip.is_private() && !ip.is_loopback() && !ip.is_link_local())
            .map(|ip| format!("http://{}:{}", ip, SERVER_PORT))
    }

    fn touch_session(&self, session_key: &[u8; 32]) {
        let mut inner = self.inner.lock().unwrap();
        if !inner.running {
            return;
        }
        if let Some(info) = inner.sessions.get_mut(session_key) {
            info.last_seen = Instant::now();
        }
    }

    fn set_new_pin(&self, inner: &mut InnerState) {
        let pin = generate_pin();
        inner.pin_mac = hmac_digest(&self.pepper, b"pin:", pin.as_bytes());
        inner.pin = pin;
        inner.global_pin_failures = 0;
    }

    fn session_key(&self, token: &str) -> [u8; 32] {
        hmac_digest(&self.pepper, b"session:", token.as_bytes())
    }

    fn purge_expired_sessions(&self, inner: &mut InnerState, now: Instant) {
        let timeout = self.session_idle_timeout;
        inner
            .sessions
            .retain(|_, info| now.saturating_duration_since(info.last_seen) <= timeout);
    }

    fn build_status(&self, inner: &mut InnerState) -> AdminStatus {
        let now = Instant::now();
        self.purge_expired_sessions(inner, now);
        let received = list_tracked_files_sync(&self.shared_dir, &inner.shared_files, &FileOwner::Laptop);
        let (url, url_error) = match self.resolved_lan_url() {
            Some(u) => (u, None),
            None => (
                String::new(),
                Some(
                    "No local Wi-Fi or Ethernet network detected. Connect to Wi-Fi or a hotspot."
                        .to_string(),
                ),
            ),
        };
        AdminStatus {
            running: inner.running,
            url,
            url_error,
            pin: if inner.running {
                inner.pin.clone()
            } else {
                String::new()
            },
            folder: self.shared_dir.display().to_string(),
            received,
            max_phones: inner.max_phones,
            connected: inner.sessions.len(),
        }
    }
}

pub fn default_shared_dir() -> PathBuf {
    if let Some(downloads) = dirs::download_dir() {
        return downloads.join("Received");
    }
    if let Some(home) = dirs::home_dir() {
        return home.join("Downloads").join("Received");
    }
    PathBuf::from("Downloads").join("Received")
}

pub fn lan_url() -> Option<String> {
    detect_lan_ip().map(|ip| format!("http://{}:{}", ip, SERVER_PORT))
}

pub fn detect_lan_ip() -> Option<Ipv4Addr> {
    let ifaces = local_ip_address::list_afinet_netifas().ok()?;
    select_best_lan_ip(&ifaces)
}

pub fn select_best_lan_ip(interfaces: &[(String, IpAddr)]) -> Option<Ipv4Addr> {
    let mut candidates: Vec<(i32, &str, Ipv4Addr)> = interfaces
        .iter()
        .filter_map(|(name, ip)| {
            let IpAddr::V4(v4) = *ip else {
                return None;
            };
            if !v4.is_private() || v4.is_loopback() || v4.is_link_local() {
                return None;
            }
            Some((score_interface(name, v4), name.as_str(), v4))
        })
        .collect();

    // Highest score first; deterministic tie-breaker by name then IP.
    candidates.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(b.1)).then_with(|| a.2.cmp(&b.2)));
    candidates.first().map(|(_, _, ip)| *ip)
}

fn score_interface(name: &str, ip: Ipv4Addr) -> i32 {
    let lower = name.to_ascii_lowercase();

    let vm_or_virtual = [
        "vethernet",
        "virtual",
        "vbox",
        "virtualbox",
        "vmware",
        "vmnet",
        "hyper-v",
        "wsl",
        "docker",
        "br-",
        "veth",
        "virbr",
        "tailscale",
        "wireguard",
        "wg",
        "tun",
        "tap",
        "zerotier",
        "nordlynx",
        "hamachi",
        "bluetooth",
        "npcap",
        "loopback",
        "pseudo",
        "utun",
        "awdl",
    ];
    if vm_or_virtual.iter().any(|kw| lower.contains(kw)) {
        return -100;
    }

    // Common VirtualBox host-only subnet if adapter name was customized.
    let octets = ip.octets();
    if octets[0] == 192 && octets[1] == 168 && octets[2] == 56 {
        return -50;
    }

    if lower.contains("wi-fi")
        || lower.contains("wifi")
        || lower.contains("wlan")
        || lower.contains("wireless")
        || lower == "en0"
    {
        return 100;
    }

    if lower.contains("local area connection*") {
        // Windows Mobile Hotspot virtual adapter (e.g. 192.168.137.1)
        return 90;
    }

    if lower.contains("ethernet")
        || lower.starts_with("eth")
        || lower.starts_with("enp")
        || lower.starts_with("eno")
        || lower.starts_with("ens")
        || lower.contains("local area connection")
    {
        return 80;
    }

    0
}

fn generate_pin() -> String {
    let n: u32 = OsRng.gen_range(0..1_000_000);
    format!("{:06}", n)
}

fn generate_session_token() -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    let mut hex = String::with_capacity(64);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{:02x}", b);
    }
    hex
}

pub fn build_router(state: AppState) -> Router {
    let admin_upload_route = Router::new()
        .route("/api/admin/upload", post(admin_upload))
        .layer(DefaultBodyLimit::disable());

    let admin_routes = Router::new()
        .route("/laptop", get(serve_laptop))
        .route("/api/admin/status", get(admin_status))
        .route("/api/admin/toggle", post(admin_toggle))
        .route("/api/admin/limit", post(admin_limit))
        .route("/api/admin/qr", get(admin_qr))
        .route("/api/admin/download/{name}", get(admin_download_file))
        .route("/api/admin/files/{name}", delete(admin_delete_file))
        .merge(admin_upload_route)
        .route_layer(middleware::from_fn(require_local_admin));

    let upload_route = Router::new()
        .route("/api/upload", post(phone_upload))
        .layer(DefaultBodyLimit::disable());

    Router::new()
        .route("/", get(serve_index))
        .route("/api/login", post(phone_login))
        .route("/api/files", get(phone_files))
        .route("/api/files/{name}", delete(phone_delete_file))
        .route("/api/download/{name}", get(phone_download))
        .merge(upload_route)
        .merge(admin_routes)
        .layer(middleware::from_fn(apply_security_headers))
        .with_state(state)
}

async fn apply_security_headers(req: Request, next: Next) -> Response {
    let is_api = req.uri().path().starts_with("/api/");
    let mut resp = next.run(req).await;
    let headers = resp.headers_mut();
    headers.insert(
        header::X_CONTENT_TYPE_OPTIONS,
        HeaderValue::from_static("nosniff"),
    );
    headers.insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    headers.insert(
        header::REFERRER_POLICY,
        HeaderValue::from_static("no-referrer"),
    );
    if is_api {
        headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    } else {
        headers.insert(
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static(
                "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
            ),
        );
    }
    resp
}

async fn require_local_admin(req: Request, next: Next) -> Response {
    let is_loopback = req
        .extensions()
        .get::<ConnectInfo<SocketAddr>>()
        .map(|ci| ci.0.ip().is_loopback())
        .unwrap_or(false);

    if !is_loopback {
        return StatusCode::FORBIDDEN.into_response();
    }

    let valid_host = req
        .headers()
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .map(|h| h == ALLOWED_ADMIN_HOST)
        .unwrap_or(false);

    if !valid_host {
        return StatusCode::FORBIDDEN.into_response();
    }

    // Block cross-origin requests from malicious web pages targeting 127.0.0.1:3000.
    if let Some(origin) = req.headers().get(header::ORIGIN) {
        let valid_origin = origin
            .to_str()
            .map(|o| o == ALLOWED_ADMIN_ORIGIN)
            .unwrap_or(false);
        if !valid_origin {
            return StatusCode::FORBIDDEN.into_response();
        }
    }

    next.run(req).await
}

async fn serve_index() -> Html<&'static str> {
    Html(INDEX_HTML)
}

async fn serve_laptop() -> Html<&'static str> {
    Html(LAPTOP_HTML)
}

async fn admin_status(State(state): State<AppState>) -> Json<AdminStatus> {
    let mut inner = state.inner.lock().unwrap();
    Json(state.build_status(&mut inner))
}

async fn admin_toggle(
    State(state): State<AppState>,
    Json(payload): Json<ToggleRequest>,
) -> Json<AdminStatus> {
    let mut inner = state.inner.lock().unwrap();
    if payload.running {
        if !inner.running {
            inner.running = true;
            let (cancel_tx, _) = watch::channel(false);
            inner.cancel_tx = cancel_tx;
            state.set_new_pin(&mut inner);
            inner.login_attempts.clear();
        }
    } else {
        inner.running = false;
        let _ = inner.cancel_tx.send(true);
        inner.pin.clear();
        inner.pin_mac = [0u8; 32];
        inner.global_pin_failures = 0;
        inner.sessions.clear();
        inner.login_attempts.clear();
    }
    Json(state.build_status(&mut inner))
}

async fn admin_limit(
    State(state): State<AppState>,
    Json(payload): Json<LimitRequest>,
) -> Result<Json<AdminStatus>, StatusCode> {
    if payload.max_phones < MIN_PHONES || payload.max_phones > MAX_PHONES {
        return Err(StatusCode::BAD_REQUEST);
    }
    let mut inner = state.inner.lock().unwrap();
    inner.max_phones = payload.max_phones;
    Ok(Json(state.build_status(&mut inner)))
}

async fn admin_qr(State(state): State<AppState>) -> Result<Response, StatusCode> {
    let Some(url) = state.resolved_lan_url() else {
        return Err(StatusCode::SERVICE_UNAVAILABLE);
    };
    let code = QrCode::new(url.as_bytes()).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let svg_xml = code
        .render::<svg::Color>()
        .min_dimensions(150, 150)
        .dark_color(svg::Color("#000000"))
        .light_color(svg::Color("#ffffff"))
        .build();

    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "image/svg+xml; charset=utf-8")
        .header(header::CACHE_CONTROL, "no-store")
        .body(Body::from(svg_xml))
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
}

async fn admin_upload(
    State(state): State<AppState>,
    multipart: Multipart,
) -> Result<Json<AdminStatus>, StatusCode> {
    let uploaded = handle_multipart_upload(&state, multipart, None, None).await?;
    let mut inner = state.inner.lock().unwrap();
    for name in uploaded {
        inner.shared_files.insert(name, FileOwner::Laptop);
    }
    Ok(Json(state.build_status(&mut inner)))
}

async fn admin_download_file(
    State(state): State<AppState>,
    Path(name): Path<String>,
) -> Result<Response, StatusCode> {
    serve_tracked_download(&state, &name).await
}

async fn admin_delete_file(
    State(state): State<AppState>,
    Path(name): Path<String>,
) -> Result<Json<AdminStatus>, StatusCode> {
    delete_owned_file(&state, &name, &FileOwner::Laptop).await?;
    let mut inner = state.inner.lock().unwrap();
    Ok(Json(state.build_status(&mut inner)))
}

async fn delete_owned_file(
    state: &AppState,
    name: &str,
    caller: &FileOwner,
) -> Result<(), StatusCode> {
    validate_download_name(name)?;
    {
        let inner = state.inner.lock().unwrap();
        match inner.shared_files.get(name) {
            None => return Err(StatusCode::NOT_FOUND),
            Some(owner) if owner != caller => return Err(StatusCode::FORBIDDEN),
            Some(_) => {}
        }
    }
    let (file_path, _) = resolve_safe_existing_file(&state.shared_dir, name).await?;
    tokio::fs::remove_file(&file_path)
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let mut inner = state.inner.lock().unwrap();
    inner.shared_files.remove(name);
    Ok(())
}

fn is_allowed_phone_ua(headers: &HeaderMap) -> bool {
    headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .map(|ua| {
            let lower = ua.to_ascii_lowercase();
            lower.contains("android") || lower.contains("iphone")
        })
        .unwrap_or(false)
}

fn extract_session_cookie(headers: &HeaderMap) -> Option<String> {
    for value in headers.get_all(header::COOKIE) {
        let Ok(cookie_str) = value.to_str() else {
            continue;
        };
        for pair in cookie_str.split(';') {
            let mut parts = pair.trim().splitn(2, '=');
            if let (Some(k), Some(v)) = (parts.next(), parts.next()) {
                if k.trim() == "session" && !v.trim().is_empty() {
                    return Some(v.trim().to_string());
                }
            }
        }
    }
    None
}

fn validate_phone_session(
    state: &AppState,
    headers: &HeaderMap,
    client_ip: IpAddr,
) -> Result<[u8; 32], StatusCode> {
    let mut inner = state.inner.lock().unwrap();
    if !inner.running {
        return Err(StatusCode::SERVICE_UNAVAILABLE);
    }
    let now = Instant::now();
    state.purge_expired_sessions(&mut inner, now);

    let Some(token) = extract_session_cookie(headers) else {
        return Err(StatusCode::UNAUTHORIZED);
    };

    let key = state.session_key(&token);
    if let Some(info) = inner.sessions.get_mut(&key) {
        if info.ip != client_ip {
            return Err(StatusCode::UNAUTHORIZED);
        }
        info.last_seen = now;
        Ok(key)
    } else {
        Err(StatusCode::UNAUTHORIZED)
    }
}

async fn phone_login(
    State(state): State<AppState>,
    headers: HeaderMap,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
    Json(payload): Json<LoginRequest>,
) -> Response {
    {
        let inner = state.inner.lock().unwrap();
        if !inner.running {
            return StatusCode::SERVICE_UNAVAILABLE.into_response();
        }
    }

    if !is_allowed_phone_ua(&headers) {
        return (
            StatusCode::FORBIDDEN,
            "Phones only (Android or iPhone required).",
        )
            .into_response();
    }

    let client_ip = connect_info
        .map(|Extension(ci)| ci.0.ip())
        .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    let now = Instant::now();

    let mut inner = state.inner.lock().unwrap();
    if !inner.running {
        return StatusCode::SERVICE_UNAVAILABLE.into_response();
    }

    // Prevent unbounded memory growth from spoofed/rotating LAN IPs.
    if inner.login_attempts.len() > 1024 {
        inner
            .login_attempts
            .retain(|_, a| a.locked_until.map(|u| now < u).unwrap_or(false));
    }

    if let Some(attempt) = inner.login_attempts.get_mut(&client_ip) {
        if let Some(until) = attempt.locked_until {
            if now < until {
                return StatusCode::TOO_MANY_REQUESTS.into_response();
            } else {
                attempt.failures = 0;
                attempt.locked_until = None;
            }
        }
    }

    let candidate_mac = hmac_digest(&state.pepper, b"pin:", payload.pin.as_bytes());
    let pin_matches = bool::from(candidate_mac.ct_eq(&inner.pin_mac));
    if !pin_matches {
        let attempt = inner.login_attempts.entry(client_ip).or_default();
        attempt.failures += 1;
        if attempt.failures >= MAX_WRONG_PIN_TRIES {
            attempt.locked_until = Some(now + state.lockout_duration);
        }
        inner.global_pin_failures += 1;
        if inner.global_pin_failures >= MAX_GLOBAL_WRONG_PIN_TRIES {
            // Defeat distributed brute-force across multiple IPs by rotating the PIN.
            state.set_new_pin(&mut inner);
        }
        return StatusCode::UNAUTHORIZED.into_response();
    }

    state.purge_expired_sessions(&mut inner, now);

    // If client already has a valid session for this IP, refresh it instead of consuming another slot.
    let existing_token = extract_session_cookie(&headers).filter(|tok| {
        let k = state.session_key(tok);
        inner
            .sessions
            .get(&k)
            .map(|info| info.ip == client_ip)
            .unwrap_or(false)
    });

    let token = if let Some(tok) = existing_token {
        let k = state.session_key(&tok);
        inner.sessions.insert(
            k,
            SessionInfo {
                last_seen: now,
                ip: client_ip,
            },
        );
        tok
    } else {
        if inner.sessions.len() >= inner.max_phones {
            return (
                StatusCode::FORBIDDEN,
                "Phone limit reached. Ask the laptop owner.",
            )
                .into_response();
        }
        let tok = generate_session_token();
        let k = state.session_key(&tok);
        inner.sessions.insert(
            k,
            SessionInfo {
                last_seen: now,
                ip: client_ip,
            },
        );
        tok
    };

    inner.login_attempts.remove(&client_ip);
    inner.global_pin_failures = 0;

    let cookie = format!("session={}; HttpOnly; SameSite=Strict; Path=/", token);
    let mut resp = StatusCode::OK.into_response();
    if let Ok(val) = HeaderValue::from_str(&cookie) {
        resp.headers_mut().insert(header::SET_COOKIE, val);
    }
    resp
}

async fn phone_files(
    State(state): State<AppState>,
    headers: HeaderMap,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
) -> Result<Json<Vec<FileEntry>>, StatusCode> {
    let client_ip = connect_info
        .map(|Extension(ci)| ci.0.ip())
        .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    let session_key = validate_phone_session(&state, &headers, client_ip)?;
    let tracked = {
        let inner = state.inner.lock().unwrap();
        inner.shared_files.clone()
    };
    let dir = state.shared_dir.clone();
    let caller = FileOwner::Phone(session_key);
    let files = tokio::task::spawn_blocking(move || list_tracked_files_sync(&dir, &tracked, &caller))
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Json(files))
}

async fn phone_delete_file(
    State(state): State<AppState>,
    headers: HeaderMap,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
    Path(name): Path<String>,
) -> Result<StatusCode, StatusCode> {
    let client_ip = connect_info
        .map(|Extension(ci)| ci.0.ip())
        .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    let session_key = validate_phone_session(&state, &headers, client_ip)?;
    delete_owned_file(&state, &name, &FileOwner::Phone(session_key)).await?;
    Ok(StatusCode::OK)
}

async fn phone_download(
    State(state): State<AppState>,
    headers: HeaderMap,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
    Path(name): Path<String>,
) -> Result<Response, StatusCode> {
    let client_ip = connect_info
        .map(|Extension(ci)| ci.0.ip())
        .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    let session_key = validate_phone_session(&state, &headers, client_ip)?;
    let cancel_rx = {
        let inner = state.inner.lock().unwrap();
        if !inner.running {
            return Err(StatusCode::SERVICE_UNAVAILABLE);
        }
        inner.cancel_tx.subscribe()
    };
    serve_phone_download(&state, &name, session_key, cancel_rx).await
}

async fn serve_phone_download(
    state: &AppState,
    name: &str,
    session_key: [u8; 32],
    mut cancel_rx: watch::Receiver<bool>,
) -> Result<Response, StatusCode> {
    validate_download_name(name)?;
    {
        let inner = state.inner.lock().unwrap();
        if !inner.shared_files.contains_key(name) {
            return Err(StatusCode::NOT_FOUND);
        }
    }

    let (file_path, file_size) = resolve_safe_existing_file(&state.shared_dir, name).await?;
    let mut file = tokio::fs::File::open(&file_path)
        .await
        .map_err(|_| StatusCode::NOT_FOUND)?;

    let (tx, rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(4);
    let state_clone = state.clone();

    tokio::spawn(async move {
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            if *cancel_rx.borrow() {
                let _ = tx
                    .send(Err(std::io::Error::new(
                        std::io::ErrorKind::Interrupted,
                        "sharing stopped",
                    )))
                    .await;
                break;
            }
            let read_res = tokio::select! {
                biased;
                _ = cancel_rx.changed() => {
                    let _ = tx
                        .send(Err(std::io::Error::new(
                            std::io::ErrorKind::Interrupted,
                            "sharing stopped",
                        )))
                        .await;
                    break;
                }
                res = file.read(&mut buf) => res,
            };

            match read_res {
                Ok(0) => break,
                Ok(n) => {
                    state_clone.touch_session(&session_key);
                    let chunk = Bytes::copy_from_slice(&buf[..n]);
                    let send_ok = tokio::select! {
                        biased;
                        _ = cancel_rx.changed() => {
                            let _ = tx
                                .try_send(Err(std::io::Error::new(
                                    std::io::ErrorKind::Interrupted,
                                    "sharing stopped",
                                )));
                            false
                        }
                        res = tx.send(Ok(chunk)) => res.is_ok(),
                    };
                    if !send_ok {
                        break;
                    }
                }
                Err(e) => {
                    let _ = tx.send(Err(e)).await;
                    break;
                }
            }
        }
    });

    let body_stream = stream::unfold(rx, |mut rx| async move {
        rx.recv().await.map(|item| (item, rx))
    });
    let body = Body::from_stream(body_stream);

    let disposition = content_disposition_attachment(name);
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .header(header::CONTENT_LENGTH, file_size.to_string())
        .header(header::CONTENT_DISPOSITION, disposition)
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .body(body)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
}

async fn serve_tracked_download(state: &AppState, name: &str) -> Result<Response, StatusCode> {
    validate_download_name(name)?;
    {
        let inner = state.inner.lock().unwrap();
        if !inner.shared_files.contains_key(name) {
            return Err(StatusCode::NOT_FOUND);
        }
    }

    let (file_path, file_size) = resolve_safe_existing_file(&state.shared_dir, name).await?;
    let file = tokio::fs::File::open(&file_path)
        .await
        .map_err(|_| StatusCode::NOT_FOUND)?;
    let stream = ReaderStream::with_capacity(file, 64 * 1024);
    let body = Body::from_stream(stream);

    let disposition = content_disposition_attachment(name);
    Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .header(header::CONTENT_LENGTH, file_size.to_string())
        .header(header::CONTENT_DISPOSITION, disposition)
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .body(body)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
}

struct PartialFileCleanup {
    paths: Vec<PathBuf>,
    keep: bool,
}

impl PartialFileCleanup {
    fn new() -> Self {
        Self {
            paths: Vec::new(),
            keep: false,
        }
    }

    fn track(&mut self, path: PathBuf) {
        self.paths.push(path);
    }

    fn commit(&mut self) {
        self.keep = true;
    }
}

impl Drop for PartialFileCleanup {
    fn drop(&mut self) {
        if !self.keep {
            for p in &self.paths {
                let _ = std::fs::remove_file(p);
            }
        }
    }
}

async fn phone_upload(
    State(state): State<AppState>,
    headers: HeaderMap,
    connect_info: Option<Extension<ConnectInfo<SocketAddr>>>,
    multipart: Multipart,
) -> Result<StatusCode, StatusCode> {
    let client_ip = connect_info
        .map(|Extension(ci)| ci.0.ip())
        .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    let session_key = validate_phone_session(&state, &headers, client_ip)?;
    let cancel_rx = {
        let inner = state.inner.lock().unwrap();
        if !inner.running {
            return Err(StatusCode::SERVICE_UNAVAILABLE);
        }
        inner.cancel_tx.subscribe()
    };
    let uploaded =
        handle_multipart_upload(&state, multipart, Some(cancel_rx), Some(session_key)).await?;
    let mut inner = state.inner.lock().unwrap();
    if !inner.running {
        // Sharing was stopped right as upload finished: remove uploaded files.
        for name in &uploaded {
            let _ = std::fs::remove_file(state.shared_dir.join(name));
        }
        return Err(StatusCode::SERVICE_UNAVAILABLE);
    }
    for name in uploaded {
        inner
            .shared_files
            .insert(name, FileOwner::Phone(session_key));
    }
    Ok(StatusCode::OK)
}

async fn handle_multipart_upload(
    state: &AppState,
    mut multipart: Multipart,
    mut cancel_rx: Option<watch::Receiver<bool>>,
    session_key: Option<[u8; 32]>,
) -> Result<Vec<String>, StatusCode> {
    let mut cleanup = PartialFileCleanup::new();
    let mut total_bytes: u64 = 0;
    let mut uploaded_names: Vec<String> = Vec::new();

    loop {
        if cancel_rx.as_ref().map(|rx| *rx.borrow()).unwrap_or(false) {
            return Err(StatusCode::SERVICE_UNAVAILABLE);
        }

        let next = match cancel_rx.as_mut() {
            Some(rx) => tokio::select! {
                biased;
                _ = rx.changed() => return Err(StatusCode::SERVICE_UNAVAILABLE),
                res = multipart.next_field() => res,
            },
            None => multipart.next_field().await,
        };
        let field = match next {
            Ok(Some(f)) => f,
            Ok(None) => break,
            Err(_) => return Err(StatusCode::BAD_REQUEST),
        };

        if field.name() != Some("file") {
            continue;
        }

        let raw_name = field.file_name().unwrap_or("upload");
        let safe_name = sanitize_upload_filename(raw_name);
        let (dest_path, mut file) = create_unique_file(&state.shared_dir, &safe_name)
            .await
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        let final_name = dest_path
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or(StatusCode::INTERNAL_SERVER_ERROR)?
            .to_string();
        cleanup.track(dest_path);

        let mut field = field;
        loop {
            if cancel_rx.as_ref().map(|rx| *rx.borrow()).unwrap_or(false) {
                drop(file);
                return Err(StatusCode::SERVICE_UNAVAILABLE);
            }

            let chunk_opt = match cancel_rx.as_mut() {
                Some(rx) => tokio::select! {
                    biased;
                    _ = rx.changed() => {
                        drop(file);
                        return Err(StatusCode::SERVICE_UNAVAILABLE);
                    }
                    res = field.chunk() => res,
                },
                None => field.chunk().await,
            };

            let chunk = match chunk_opt {
                Ok(Some(c)) => c,
                Ok(None) => break,
                Err(_) => {
                    drop(file);
                    return Err(StatusCode::BAD_REQUEST);
                }
            };

            if let Some(ref sk) = session_key {
                state.touch_session(sk);
            }

            total_bytes = total_bytes.saturating_add(chunk.len() as u64);
            if total_bytes > state.max_upload_bytes {
                drop(file);
                return Err(StatusCode::PAYLOAD_TOO_LARGE);
            }

            if file.write_all(&chunk).await.is_err() {
                drop(file);
                return Err(StatusCode::INTERNAL_SERVER_ERROR);
            }
        }

        if file.flush().await.is_err() {
            drop(file);
            return Err(StatusCode::INTERNAL_SERVER_ERROR);
        }
        drop(file);
        uploaded_names.push(final_name);
    }

    if uploaded_names.is_empty() {
        return Err(StatusCode::BAD_REQUEST);
    }

    if cancel_rx.as_ref().map(|rx| *rx.borrow()).unwrap_or(false) {
        return Err(StatusCode::SERVICE_UNAVAILABLE);
    }

    cleanup.commit();
    Ok(uploaded_names)
}

fn list_tracked_files_sync(
    dir: &FsPath,
    tracked: &BTreeMap<String, FileOwner>,
    caller: &FileOwner,
) -> Vec<FileEntry> {
    let mut entries = Vec::new();
    for (name, owner) in tracked {
        if validate_download_name(name).is_err() {
            continue;
        }
        let path = dir.join(name);
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            continue;
        }
        entries.push(FileEntry {
            name: name.clone(),
            size: meta.len(),
            can_remove: owner == caller,
        });
    }
    entries
}

pub fn validate_download_name(name: &str) -> Result<&str, StatusCode> {
    if name.is_empty()
        || name == "."
        || name == ".."
        || name.contains('/')
        || name.contains('\\')
        || name.contains('\0')
        || name.contains(':')
        || name.chars().any(|c| c.is_control())
    {
        return Err(StatusCode::BAD_REQUEST);
    }

    let mut comps = FsPath::new(name).components();
    match (comps.next(), comps.next()) {
        (Some(Component::Normal(_)), None) => Ok(name),
        _ => Err(StatusCode::BAD_REQUEST),
    }
}

async fn resolve_safe_existing_file(
    shared_dir: &FsPath,
    name: &str,
) -> Result<(PathBuf, u64), StatusCode> {
    validate_download_name(name)?;

    let candidate = shared_dir.join(name);
    let sym_meta = tokio::fs::symlink_metadata(&candidate).await.map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            StatusCode::NOT_FOUND
        } else {
            StatusCode::BAD_REQUEST
        }
    })?;

    if sym_meta.file_type().is_symlink() {
        return Err(StatusCode::FORBIDDEN);
    }
    if !sym_meta.is_file() {
        return Err(StatusCode::NOT_FOUND);
    }

    let canon_dir = tokio::fs::canonicalize(shared_dir)
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let canon_file = tokio::fs::canonicalize(&candidate)
        .await
        .map_err(|_| StatusCode::NOT_FOUND)?;

    if canon_file.parent() != Some(canon_dir.as_path()) {
        return Err(StatusCode::FORBIDDEN);
    }

    Ok((canon_file, sym_meta.len()))
}

pub fn sanitize_upload_filename(raw: &str) -> String {
    let base = raw.rsplit(['/', '\\']).next().unwrap_or("upload");
    let cleaned: String = base
        .chars()
        .filter(|c| !c.is_control() && !matches!(c, '<' | '>' | ':' | '"' | '/' | '\\' | '|' | '?' | '*'))
        .collect();
    let trimmed = cleaned.trim().trim_matches('.');
    if trimmed.is_empty() || trimmed == "." || trimmed == ".." {
        "upload".to_string()
    } else {
        trimmed.to_string()
    }
}

async fn create_unique_file(
    shared_dir: &FsPath,
    base_name: &str,
) -> std::io::Result<(PathBuf, tokio::fs::File)> {
    let (stem, ext) = match base_name.rsplit_once('.') {
        Some((s, e)) if !s.is_empty() && !e.is_empty() => (s, Some(e)),
        _ => (base_name, None),
    };

    for idx in 0u64..100_000 {
        let candidate_name = if idx == 0 {
            base_name.to_string()
        } else if let Some(ext) = ext {
            format!("{} ({}).{}", stem, idx, ext)
        } else {
            format!("{} ({})", stem, idx)
        };

        let path = shared_dir.join(&candidate_name);
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .await
        {
            Ok(file) => return Ok((path, file)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }

    Err(std::io::Error::new(
        std::io::ErrorKind::AlreadyExists,
        "could not allocate unique filename",
    ))
}

fn content_disposition_attachment(filename: &str) -> String {
    let ascii_fallback: String = filename
        .chars()
        .map(|c| {
            if c.is_ascii_graphic() && !matches!(c, '"' | '\\' | ';') {
                c
            } else if c == ' ' {
                ' '
            } else {
                '_'
            }
        })
        .collect();

    let mut encoded = String::with_capacity(filename.len());
    for byte in filename.as_bytes() {
        let b = *byte;
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            encoded.push(b as char);
        } else {
            use std::fmt::Write;
            let _ = write!(&mut encoded, "%{:02X}", b);
        }
    }

    format!(
        "attachment; filename=\"{}\"; filename*=UTF-8''{}",
        ascii_fallback, encoded
    )
}
