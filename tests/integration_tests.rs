use axum::{
    body::{Body, Bytes},
    extract::ConnectInfo,
    http::{header, Method, Request, StatusCode},
    Router,
};
use futures_util::stream;
use http_body_util::BodyExt;
use lan_file_share::{
    build_router, sanitize_upload_filename, select_best_lan_ip, validate_download_name,
    AdminStatus, AppState, FileEntry, ALLOWED_ADMIN_HOST,
};
use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};
use tempfile::TempDir;
use tokio::sync::mpsc;
use tower::ServiceExt;

const ANDROID_UA: &str = "Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36";
const IPHONE_UA: &str = "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15";
const DESKTOP_UA: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36";

fn loopback_addr() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 50000))
}

fn lan_addr(last_octet: u8) -> SocketAddr {
    SocketAddr::from(([192, 168, 1, last_octet], 50001))
}

fn with_ip(mut req: Request<Body>, addr: SocketAddr) -> Request<Body> {
    req.extensions_mut().insert(ConnectInfo(addr));
    req
}

async fn send(app: &Router, req: Request<Body>) -> axum::response::Response {
    app.clone().oneshot(req).await.unwrap()
}

async fn json_body<T: serde::de::DeserializeOwned>(resp: axum::response::Response) -> T {
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).unwrap()
}

async fn admin_toggle(app: &Router, running: bool) -> AdminStatus {
    let req = with_ip(
        Request::builder()
            .method(Method::POST)
            .uri("/api/admin/toggle")
            .header(header::HOST, ALLOWED_ADMIN_HOST)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(format!(r#"{{"running":{}}}"#, running)))
            .unwrap(),
        loopback_addr(),
    );
    let resp = send(app, req).await;
    assert_eq!(resp.status(), StatusCode::OK);
    json_body(resp).await
}

async fn admin_set_limit(app: &Router, max_phones: usize) -> axum::response::Response {
    let req = with_ip(
        Request::builder()
            .method(Method::POST)
            .uri("/api/admin/limit")
            .header(header::HOST, ALLOWED_ADMIN_HOST)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(format!(r#"{{"max_phones":{}}}"#, max_phones)))
            .unwrap(),
        loopback_addr(),
    );
    send(app, req).await
}

async fn phone_login_req(
    app: &Router,
    pin: &str,
    ua: &str,
    ip: SocketAddr,
    cookie: Option<&str>,
) -> axum::response::Response {
    let mut builder = Request::builder()
        .method(Method::POST)
        .uri("/api/login")
        .header(header::CONTENT_TYPE, "application/json")
        .header(header::USER_AGENT, ua);
    if let Some(c) = cookie {
        builder = builder.header(header::COOKIE, c);
    }
    let req = with_ip(
        builder
            .body(Body::from(format!(r#"{{"pin":"{}"}}"#, pin)))
            .unwrap(),
        ip,
    );
    send(app, req).await
}

fn extract_cookie_pair(resp: &axum::response::Response) -> String {
    let set_cookie = resp
        .headers()
        .get(header::SET_COOKIE)
        .expect("missing Set-Cookie")
        .to_str()
        .unwrap();
    set_cookie.split(';').next().unwrap().to_string()
}

fn build_multipart_body(boundary: &str, files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut body = Vec::new();
    for (name, content) in files {
        body.extend_from_slice(format!("--{}\r\n", boundary).as_bytes());
        body.extend_from_slice(
            format!(
                "Content-Disposition: form-data; name=\"file\"; filename=\"{}\"\r\n",
                name
            )
            .as_bytes(),
        );
        body.extend_from_slice(b"Content-Type: application/octet-stream\r\n\r\n");
        body.extend_from_slice(content);
        body.extend_from_slice(b"\r\n");
    }
    body.extend_from_slice(format!("--{}--\r\n", boundary).as_bytes());
    body
}

#[tokio::test]
async fn admin_requires_loopback_and_exact_host() {
    let tmp = TempDir::new().unwrap();
    let app = build_router(AppState::new(tmp.path().to_path_buf()).unwrap());

    // Allowed: loopback + 127.0.0.1:3000
    let ok_req = with_ip(
        Request::builder()
            .uri("/api/admin/status")
            .header(header::HOST, ALLOWED_ADMIN_HOST)
            .body(Body::empty())
            .unwrap(),
        loopback_addr(),
    );
    let resp = send(&app, ok_req).await;
    assert_eq!(resp.status(), StatusCode::OK);
    let status: AdminStatus = json_body(resp).await;
    assert!(!status.running);
    assert_eq!(status.max_phones, 1);
    assert_eq!(status.connected, 0);

    // Rejected: non-loopback IP with valid Host
    let bad_ip_req = with_ip(
        Request::builder()
            .uri("/laptop")
            .header(header::HOST, ALLOWED_ADMIN_HOST)
            .body(Body::empty())
            .unwrap(),
        lan_addr(10),
    );
    assert_eq!(send(&app, bad_ip_req).await.status(), StatusCode::FORBIDDEN);

    // Rejected: loopback IP with wrong Host
    let bad_host_req = with_ip(
        Request::builder()
            .uri("/api/admin/status")
            .header(header::HOST, "localhost:3000")
            .body(Body::empty())
            .unwrap(),
        loopback_addr(),
    );
    assert_eq!(
        send(&app, bad_host_req).await.status(),
        StatusCode::FORBIDDEN
    );

    // Rejected: POST without application/json
    let bad_ct_req = with_ip(
        Request::builder()
            .method(Method::POST)
            .uri("/api/admin/toggle")
            .header(header::HOST, ALLOWED_ADMIN_HOST)
            .header(header::CONTENT_TYPE, "text/plain")
            .body(Body::from(r#"{"running":true}"#))
            .unwrap(),
        loopback_addr(),
    );
    assert_eq!(
        send(&app, bad_ct_req).await.status(),
        StatusCode::UNSUPPORTED_MEDIA_TYPE
    );

    // QR code returns SVG
    let qr_req = with_ip(
        Request::builder()
            .uri("/api/admin/qr")
            .header(header::HOST, ALLOWED_ADMIN_HOST)
            .body(Body::empty())
            .unwrap(),
        loopback_addr(),
    );
    let qr_resp = send(&app, qr_req).await;
    assert_eq!(qr_resp.status(), StatusCode::OK);
    let ct = qr_resp
        .headers()
        .get(header::CONTENT_TYPE)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(ct.starts_with("image/svg+xml"));
    let body = qr_resp.into_body().collect().await.unwrap().to_bytes();
    assert!(std::str::from_utf8(&body).unwrap().contains("<svg"));
}

#[tokio::test]
async fn auth_flow_lockout_ua_cookie_and_stop_clears_sessions() {
    let tmp = TempDir::new().unwrap();
    let app = build_router(AppState::new(tmp.path().to_path_buf()).unwrap());

    // Sharing is off by default -> 503
    let resp = phone_login_req(&app, "000000", ANDROID_UA, lan_addr(20), None).await;
    assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);

    let files_off = send(
        &app,
        with_ip(
            Request::builder().uri("/api/files").body(Body::empty()).unwrap(),
            lan_addr(20),
        ),
    )
    .await;
    assert_eq!(files_off.status(), StatusCode::SERVICE_UNAVAILABLE);

    // Start sharing -> generates 6-digit PIN
    let status = admin_toggle(&app, true).await;
    assert!(status.running);
    assert_eq!(status.pin.len(), 6);
    assert!(status.pin.chars().all(|c| c.is_ascii_digit()));
    let pin = status.pin;

    // Desktop User-Agent rejected -> 403
    let resp = phone_login_req(&app, &pin, DESKTOP_UA, lan_addr(21), None).await;
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);

    // Unauthenticated /api/files -> 401
    let unauth = send(
        &app,
        with_ip(
            Request::builder().uri("/api/files").body(Body::empty()).unwrap(),
            lan_addr(21),
        ),
    )
    .await;
    assert_eq!(unauth.status(), StatusCode::UNAUTHORIZED);

    // 5 wrong tries -> 401, then 6th try -> 429 lockout (even with correct PIN)
    let wrong_pin = if pin == "000000" { "999999" } else { "000000" };
    for _ in 0..5 {
        let r = phone_login_req(&app, wrong_pin, ANDROID_UA, lan_addr(22), None).await;
        assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
    }
    let locked = phone_login_req(&app, &pin, ANDROID_UA, lan_addr(22), None).await;
    assert_eq!(locked.status(), StatusCode::TOO_MANY_REQUESTS);

    // Another phone IP with valid PIN & iPhone UA succeeds and gets HttpOnly + SameSite=Strict cookie
    let ok_login = phone_login_req(&app, &pin, IPHONE_UA, lan_addr(23), None).await;
    assert_eq!(ok_login.status(), StatusCode::OK);
    let set_cookie = ok_login
        .headers()
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert!(set_cookie.contains("HttpOnly"));
    assert!(set_cookie.contains("SameSite=Strict"));
    let cookie = extract_cookie_pair(&ok_login);

    // Authenticated /api/files succeeds
    let auth_files = send(
        &app,
        with_ip(
            Request::builder()
                .uri("/api/files")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
            lan_addr(23),
        ),
    )
    .await;
    assert_eq!(auth_files.status(), StatusCode::OK);

    // Stop sharing -> clears all sessions
    let stopped = admin_toggle(&app, false).await;
    assert!(!stopped.running);
    assert_eq!(stopped.connected, 0);

    // Restart sharing -> old session cookie is still invalid (401)
    let _restarted = admin_toggle(&app, true).await;
    let old_session = send(
        &app,
        with_ip(
            Request::builder()
                .uri("/api/files")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
            lan_addr(23),
        ),
    )
    .await;
    assert_eq!(old_session.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn idle_session_expires() {
    let tmp = TempDir::new().unwrap();
    let state = AppState::with_config(
        tmp.path().to_path_buf(),
        1024 * 1024,
        Duration::from_millis(80),
        Duration::from_secs(60),
    )
    .unwrap();
    let app = build_router(state);

    let pin = admin_toggle(&app, true).await.pin;
    let login = phone_login_req(&app, &pin, ANDROID_UA, lan_addr(30), None).await;
    assert_eq!(login.status(), StatusCode::OK);
    let cookie = extract_cookie_pair(&login);

    tokio::time::sleep(Duration::from_millis(120)).await;

    let expired = send(
        &app,
        with_ip(
            Request::builder()
                .uri("/api/files")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
            lan_addr(30),
        ),
    )
    .await;
    assert_eq!(expired.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn phone_limit_enforced_and_adjustable() {
    let tmp = TempDir::new().unwrap();
    let app = build_router(AppState::new(tmp.path().to_path_buf()).unwrap());

    let pin = admin_toggle(&app, true).await.pin;

    // Limit validation: 0 and 11 rejected with 400
    assert_eq!(admin_set_limit(&app, 0).await.status(), StatusCode::BAD_REQUEST);
    assert_eq!(admin_set_limit(&app, 11).await.status(), StatusCode::BAD_REQUEST);

    // Default limit is 1: first phone succeeds
    let p1 = phone_login_req(&app, &pin, ANDROID_UA, lan_addr(41), None).await;
    assert_eq!(p1.status(), StatusCode::OK);

    // Second phone blocked with 403
    let p2_blocked = phone_login_req(&app, &pin, IPHONE_UA, lan_addr(42), None).await;
    assert_eq!(p2_blocked.status(), StatusCode::FORBIDDEN);

    // Raise limit to 2
    let limit_resp = admin_set_limit(&app, 2).await;
    assert_eq!(limit_resp.status(), StatusCode::OK);
    let status: AdminStatus = json_body(limit_resp).await;
    assert_eq!(status.max_phones, 2);
    assert_eq!(status.connected, 1);

    // Second phone now succeeds
    let p2_ok = phone_login_req(&app, &pin, IPHONE_UA, lan_addr(42), None).await;
    assert_eq!(p2_ok.status(), StatusCode::OK);

    // Third phone blocked with 403
    let p3_blocked = phone_login_req(&app, &pin, ANDROID_UA, lan_addr(43), None).await;
    assert_eq!(p3_blocked.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn path_traversal_blocked_and_uploads_never_overwrite_or_keep_partials() {
    // Unit checks on filename validation & sanitization
    for bad in [
        "",
        ".",
        "..",
        "../secret.txt",
        "..\\secret.txt",
        "sub/file.txt",
        "sub\\file.txt",
        "C:evil.txt",
        "file.txt:ads",
        "bad\0name",
    ] {
        assert!(
            validate_download_name(bad).is_err(),
            "expected {:?} to be rejected",
            bad
        );
    }
    assert_eq!(sanitize_upload_filename("../../etc/passwd"), "passwd");
    assert_eq!(sanitize_upload_filename("..\\..\\secret.txt"), "secret.txt");

    let parent = TempDir::new().unwrap();
    let shared_dir = parent.path().join("Received");
    std::fs::create_dir_all(&shared_dir).unwrap();
    let outside_secret = parent.path().join("secret.txt");
    std::fs::write(&outside_secret, b"TOP SECRET").unwrap();

    // Small upload limit (512 bytes) to verify 413 + partial file deletion
    let state = AppState::with_config(
        shared_dir.clone(),
        512,
        Duration::from_secs(600),
        Duration::from_secs(60),
    )
    .unwrap();
    let app = build_router(state);

    let pin = admin_toggle(&app, true).await.pin;
    let login = phone_login_req(&app, &pin, ANDROID_UA, lan_addr(50), None).await;
    assert_eq!(login.status(), StatusCode::OK);
    let cookie = extract_cookie_pair(&login);

    // Path traversal attempts via HTTP download
    for uri in [
        "/api/download/..%2Fsecret.txt",
        "/api/download/..%5Csecret.txt",
        "/api/download/..",
        "/api/download/sub%2Ffile.txt",
    ] {
        let resp = send(
            &app,
            with_ip(
                Request::builder()
                    .uri(uri)
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
                lan_addr(50),
            ),
        )
        .await;
        assert_ne!(resp.status(), StatusCode::OK, "traversal succeeded for {}", uri);
        assert!(
            resp.status() == StatusCode::BAD_REQUEST || resp.status() == StatusCode::NOT_FOUND,
            "unexpected status {} for {}",
            resp.status(),
            uri
        );
    }

    // Upload two files, then upload duplicate name -> must not overwrite
    let boundary = "----TestBoundary123";
    let body = build_multipart_body(
        boundary,
        &[("note.txt", b"first version"), ("pic.bin", b"12345")],
    );
    let upload_resp = send(
        &app,
        with_ip(
            Request::builder()
                .method(Method::POST)
                .uri("/api/upload")
                .header(header::COOKIE, &cookie)
                .header(
                    header::CONTENT_TYPE,
                    format!("multipart/form-data; boundary={}", boundary),
                )
                .body(Body::from(body))
                .unwrap(),
            lan_addr(50),
        ),
    )
    .await;
    assert_eq!(upload_resp.status(), StatusCode::OK);

    // Upload same name again -> creates note (1).txt, preserves note.txt
    let dup_body = build_multipart_body(boundary, &[("note.txt", b"second version")]);
    let dup_resp = send(
        &app,
        with_ip(
            Request::builder()
                .method(Method::POST)
                .uri("/api/upload")
                .header(header::COOKIE, &cookie)
                .header(
                    header::CONTENT_TYPE,
                    format!("multipart/form-data; boundary={}", boundary),
                )
                .body(Body::from(dup_body))
                .unwrap(),
            lan_addr(50),
        ),
    )
    .await;
    assert_eq!(dup_resp.status(), StatusCode::OK);

    assert_eq!(std::fs::read(shared_dir.join("note.txt")).unwrap(), b"first version");
    assert_eq!(
        std::fs::read(shared_dir.join("note (1).txt")).unwrap(),
        b"second version"
    );

    // Download returns attachment header and file content
    let dl_resp = send(
        &app,
        with_ip(
            Request::builder()
                .uri("/api/download/note.txt")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
            lan_addr(50),
        ),
    )
    .await;
    assert_eq!(dl_resp.status(), StatusCode::OK);
    let cd = dl_resp
        .headers()
        .get(header::CONTENT_DISPOSITION)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(cd.starts_with("attachment;"));
    let dl_bytes = dl_resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(&dl_bytes[..], b"first version");

    // Oversized upload (> 512 bytes) -> 413 and partial file deleted
    let big_data = vec![b'X'; 1024];
    let big_body = build_multipart_body(boundary, &[("too_big.bin", &big_data)]);
    let big_resp = send(
        &app,
        with_ip(
            Request::builder()
                .method(Method::POST)
                .uri("/api/upload")
                .header(header::COOKIE, &cookie)
                .header(
                    header::CONTENT_TYPE,
                    format!("multipart/form-data; boundary={}", boundary),
                )
                .body(Body::from(big_body))
                .unwrap(),
            lan_addr(50),
        ),
    )
    .await;
    assert_eq!(big_resp.status(), StatusCode::PAYLOAD_TOO_LARGE);
    assert!(
        !shared_dir.join("too_big.bin").exists(),
        "partial file was not deleted after oversized upload"
    );

    // Symlink blocking check (if OS permits creating file symlinks)
    let symlink_path = shared_dir.join("link_to_secret.txt");
    #[cfg(unix)]
    let symlink_created = std::os::unix::fs::symlink(&outside_secret, &symlink_path).is_ok();
    #[cfg(windows)]
    let symlink_created = std::os::windows::fs::symlink_file(&outside_secret, &symlink_path).is_ok();

    if symlink_created {
        let files_resp = send(
            &app,
            with_ip(
                Request::builder()
                    .uri("/api/files")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
                lan_addr(50),
            ),
        )
        .await;
        let files: Vec<FileEntry> = json_body(files_resp).await;
        assert!(!files.iter().any(|f| f.name == "link_to_secret.txt"));

        let sym_dl = send(
            &app,
            with_ip(
                Request::builder()
                    .uri("/api/download/link_to_secret.txt")
                    .header(header::COOKIE, &cookie)
                    .body(Body::empty())
                    .unwrap(),
                lan_addr(50),
            ),
        )
        .await;
        assert!(
            sym_dl.status() == StatusCode::FORBIDDEN || sym_dl.status() == StatusCode::NOT_FOUND
        );
    }
}

#[tokio::test]
async fn two_way_laptop_upload_phone_download_and_admin_delete() {
    let tmp = TempDir::new().unwrap();
    let app = build_router(AppState::new(tmp.path().to_path_buf()).unwrap());

    let boundary = "----LaptopBoundary456";
    let body = build_multipart_body(boundary, &[("from_laptop.txt", b"hello phone!")]);

    // Non-loopback client cannot use /api/admin/upload -> 403
    let forbidden_upload = send(
        &app,
        with_ip(
            Request::builder()
                .method(Method::POST)
                .uri("/api/admin/upload")
                .header(header::HOST, ALLOWED_ADMIN_HOST)
                .header(
                    header::CONTENT_TYPE,
                    format!("multipart/form-data; boundary={}", boundary),
                )
                .body(Body::from(body.clone()))
                .unwrap(),
            lan_addr(60),
        ),
    )
    .await;
    assert_eq!(forbidden_upload.status(), StatusCode::FORBIDDEN);

    // Loopback admin uploads a file even before sharing starts
    let admin_up = send(
        &app,
        with_ip(
            Request::builder()
                .method(Method::POST)
                .uri("/api/admin/upload")
                .header(header::HOST, ALLOWED_ADMIN_HOST)
                .header(
                    header::CONTENT_TYPE,
                    format!("multipart/form-data; boundary={}", boundary),
                )
                .body(Body::from(body))
                .unwrap(),
            loopback_addr(),
        ),
    )
    .await;
    assert_eq!(admin_up.status(), StatusCode::OK);
    let status: AdminStatus = json_body(admin_up).await;
    assert_eq!(
        status.received,
        vec![FileEntry {
            name: "from_laptop.txt".to_string(),
            size: 12,
            can_remove: true,
        }]
    );

    // Start sharing, phone logs in, lists and downloads the laptop's file
    let pin = admin_toggle(&app, true).await.pin;
    let login = phone_login_req(&app, &pin, ANDROID_UA, lan_addr(61), None).await;
    assert_eq!(login.status(), StatusCode::OK);
    let cookie = extract_cookie_pair(&login);

    let files_resp = send(
        &app,
        with_ip(
            Request::builder()
                .uri("/api/files")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
            lan_addr(61),
        ),
    )
    .await;
    assert_eq!(files_resp.status(), StatusCode::OK);
    let files: Vec<FileEntry> = json_body(files_resp).await;
    assert_eq!(files.len(), 1);
    assert_eq!(files[0].name, "from_laptop.txt");

    let dl_resp = send(
        &app,
        with_ip(
            Request::builder()
                .uri("/api/download/from_laptop.txt")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
            lan_addr(61),
        ),
    )
    .await;
    assert_eq!(dl_resp.status(), StatusCode::OK);
    let dl_bytes = dl_resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(&dl_bytes[..], b"hello phone!");

    // Admin can download a shared file via /api/admin/download/{name}
    let admin_dl = send(
        &app,
        with_ip(
            Request::builder()
                .uri("/api/admin/download/from_laptop.txt")
                .header(header::HOST, ALLOWED_ADMIN_HOST)
                .body(Body::empty())
                .unwrap(),
            loopback_addr(),
        ),
    )
    .await;
    assert_eq!(admin_dl.status(), StatusCode::OK);
    assert!(admin_dl
        .headers()
        .get(header::CONTENT_DISPOSITION)
        .unwrap()
        .to_str()
        .unwrap()
        .starts_with("attachment;"));
    let admin_dl_bytes = admin_dl.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(&admin_dl_bytes[..], b"hello phone!");

    // Non-loopback cannot use /api/admin/download/{name} -> 403
    let bad_admin_dl = send(
        &app,
        with_ip(
            Request::builder()
                .uri("/api/admin/download/from_laptop.txt")
                .header(header::HOST, ALLOWED_ADMIN_HOST)
                .body(Body::empty())
                .unwrap(),
            lan_addr(61),
        ),
    )
    .await;
    assert_eq!(bad_admin_dl.status(), StatusCode::FORBIDDEN);

    // Path traversal on admin delete is blocked
    let bad_del = send(
        &app,
        with_ip(
            Request::builder()
                .method(Method::DELETE)
                .uri("/api/admin/files/..%2Fsecret.txt")
                .header(header::HOST, ALLOWED_ADMIN_HOST)
                .body(Body::empty())
                .unwrap(),
            loopback_addr(),
        ),
    )
    .await;
    assert_eq!(bad_del.status(), StatusCode::BAD_REQUEST);

    // Admin deletes the file
    let del_resp = send(
        &app,
        with_ip(
            Request::builder()
                .method(Method::DELETE)
                .uri("/api/admin/files/from_laptop.txt")
                .header(header::HOST, ALLOWED_ADMIN_HOST)
                .body(Body::empty())
                .unwrap(),
            loopback_addr(),
        ),
    )
    .await;
    assert_eq!(del_resp.status(), StatusCode::OK);
    let after_del: AdminStatus = json_body(del_resp).await;
    assert!(after_del.received.is_empty());
}

#[tokio::test]
async fn hardened_security_ip_binding_global_rotation_csrf_and_headers() {
    let tmp = TempDir::new().unwrap();
    let app = build_router(AppState::new(tmp.path().to_path_buf()).unwrap());

    // Admin rejects cross-origin CSRF attempts even from loopback
    let evil_origin = send(
        &app,
        with_ip(
            Request::builder()
                .method(Method::POST)
                .uri("/api/admin/toggle")
                .header(header::HOST, ALLOWED_ADMIN_HOST)
                .header(header::ORIGIN, "https://evil.example")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(r#"{"running":true}"#))
                .unwrap(),
            loopback_addr(),
        ),
    )
    .await;
    assert_eq!(evil_origin.status(), StatusCode::FORBIDDEN);

    // Security headers on API responses (no-store prevents caching PIN/status)
    let status_resp = send(
        &app,
        with_ip(
            Request::builder()
                .uri("/api/admin/status")
                .header(header::HOST, ALLOWED_ADMIN_HOST)
                .body(Body::empty())
                .unwrap(),
            loopback_addr(),
        ),
    )
    .await;
    assert_eq!(status_resp.status(), StatusCode::OK);
    assert_eq!(
        status_resp.headers().get(header::CACHE_CONTROL).unwrap(),
        "no-store"
    );
    assert_eq!(
        status_resp.headers().get(header::X_FRAME_OPTIONS).unwrap(),
        "DENY"
    );
    assert_eq!(
        status_resp
            .headers()
            .get(header::X_CONTENT_TYPE_OPTIONS)
            .unwrap(),
        "nosniff"
    );

    // Session IP binding: cookie stolen by another IP is rejected with 401
    let pin = admin_toggle(&app, true).await.pin;
    let login = phone_login_req(&app, &pin, ANDROID_UA, lan_addr(70), None).await;
    assert_eq!(login.status(), StatusCode::OK);
    let cookie = extract_cookie_pair(&login);

    let replayed = send(
        &app,
        with_ip(
            Request::builder()
                .uri("/api/files")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
            lan_addr(71),
        ),
    )
    .await;
    assert_eq!(replayed.status(), StatusCode::UNAUTHORIZED);

    // Distributed brute-force across 5 IPs (3 wrong tries each = 15 total) rotates the PIN
    let wrong_pin = if pin == "000000" { "999999" } else { "000000" };
    for ip_octet in 80u8..85u8 {
        for _ in 0..3 {
            let r = phone_login_req(&app, wrong_pin, ANDROID_UA, lan_addr(ip_octet), None).await;
            assert_eq!(r.status(), StatusCode::UNAUTHORIZED);
        }
    }

    // Check status: PIN should have rotated (unless the 1-in-1,000,000 random collision occurred)
    let new_status_resp = send(
        &app,
        with_ip(
            Request::builder()
                .uri("/api/admin/status")
                .header(header::HOST, ALLOWED_ADMIN_HOST)
                .body(Body::empty())
                .unwrap(),
            loopback_addr(),
        ),
    )
    .await;
    let new_status: AdminStatus = json_body(new_status_resp).await;
    assert_eq!(new_status.pin.len(), 6);
    if new_status.pin != pin {
        let old_pin_attempt = phone_login_req(&app, &pin, ANDROID_UA, lan_addr(90), None).await;
        assert_eq!(old_pin_attempt.status(), StatusCode::UNAUTHORIZED);
    }
}

#[tokio::test]
async fn preexisting_files_hidden_on_fresh_start() {
    let tmp = TempDir::new().unwrap();
    // Simulate an old file already in Downloads/Received from a previous run
    std::fs::write(tmp.path().join("old_file.txt"), b"from yesterday").unwrap();

    // Fresh app launch
    let app = build_router(AppState::new(tmp.path().to_path_buf()).unwrap());

    // Admin status should not show the old file
    let status_resp = send(
        &app,
        with_ip(
            Request::builder()
                .uri("/api/admin/status")
                .header(header::HOST, ALLOWED_ADMIN_HOST)
                .body(Body::empty())
                .unwrap(),
            loopback_addr(),
        ),
    )
    .await;
    let status: AdminStatus = json_body(status_resp).await;
    assert!(status.received.is_empty());

    // Start sharing and log in on phone
    let pin = admin_toggle(&app, true).await.pin;
    let login = phone_login_req(&app, &pin, ANDROID_UA, lan_addr(95), None).await;
    assert_eq!(login.status(), StatusCode::OK);
    let cookie = extract_cookie_pair(&login);

    // Phone file list should be empty
    let files_resp = send(
        &app,
        with_ip(
            Request::builder()
                .uri("/api/files")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
            lan_addr(95),
        ),
    )
    .await;
    let files: Vec<FileEntry> = json_body(files_resp).await;
    assert!(files.is_empty());

    // Phone cannot download the old pre-existing file
    let old_dl = send(
        &app,
        with_ip(
            Request::builder()
                .uri("/api/download/old_file.txt")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
            lan_addr(95),
        ),
    )
    .await;
    assert_eq!(old_dl.status(), StatusCode::NOT_FOUND);

    // Uploading a new file with the same name does NOT overwrite the old file on disk,
    // and only the newly uploaded file appears on the site
    let boundary = "----FreshStartBoundary";
    let body = build_multipart_body(boundary, &[("old_file.txt", b"brand new")]);
    let up = send(
        &app,
        with_ip(
            Request::builder()
                .method(Method::POST)
                .uri("/api/admin/upload")
                .header(header::HOST, ALLOWED_ADMIN_HOST)
                .header(
                    header::CONTENT_TYPE,
                    format!("multipart/form-data; boundary={}", boundary),
                )
                .body(Body::from(body))
                .unwrap(),
            loopback_addr(),
        ),
    )
    .await;
    assert_eq!(up.status(), StatusCode::OK);
    let after_up: AdminStatus = json_body(up).await;
    assert_eq!(
        after_up.received,
        vec![FileEntry {
            name: "old_file (1).txt".to_string(),
            size: 9,
            can_remove: true,
        }]
    );
    // Old file on disk is untouched
    assert_eq!(
        std::fs::read(tmp.path().join("old_file.txt")).unwrap(),
        b"from yesterday"
    );
    assert_eq!(
        std::fs::read(tmp.path().join("old_file (1).txt")).unwrap(),
        b"brand new"
    );
}

#[tokio::test]
async fn remove_only_allowed_on_uploading_device() {
    let tmp = TempDir::new().unwrap();
    let app = build_router(AppState::new(tmp.path().to_path_buf()).unwrap());

    // Allow 2 phones and start sharing
    assert_eq!(admin_set_limit(&app, 2).await.status(), StatusCode::OK);
    let pin = admin_toggle(&app, true).await.pin;

    let p1_login = phone_login_req(&app, &pin, ANDROID_UA, lan_addr(101), None).await;
    assert_eq!(p1_login.status(), StatusCode::OK);
    let p1_cookie = extract_cookie_pair(&p1_login);

    let p2_login = phone_login_req(&app, &pin, IPHONE_UA, lan_addr(102), None).await;
    assert_eq!(p2_login.status(), StatusCode::OK);
    let p2_cookie = extract_cookie_pair(&p2_login);

    // 1) Laptop uploads a file
    let b = "----OwnBoundary";
    let laptop_body = build_multipart_body(b, &[("laptop.txt", b"from laptop")]);
    let up_laptop = send(
        &app,
        with_ip(
            Request::builder()
                .method(Method::POST)
                .uri("/api/admin/upload")
                .header(header::HOST, ALLOWED_ADMIN_HOST)
                .header(
                    header::CONTENT_TYPE,
                    format!("multipart/form-data; boundary={}", b),
                )
                .body(Body::from(laptop_body))
                .unwrap(),
            loopback_addr(),
        ),
    )
    .await;
    assert_eq!(up_laptop.status(), StatusCode::OK);

    // Phone 1 sees laptop.txt with can_remove == false and gets 403 trying to delete it
    let p1_files: Vec<FileEntry> = json_body(
        send(
            &app,
            with_ip(
                Request::builder()
                    .uri("/api/files")
                    .header(header::COOKIE, &p1_cookie)
                    .body(Body::empty())
                    .unwrap(),
                lan_addr(101),
            ),
        )
        .await,
    )
    .await;
    assert_eq!(p1_files.len(), 1);
    assert!(!p1_files[0].can_remove);

    let p1_del_laptop = send(
        &app,
        with_ip(
            Request::builder()
                .method(Method::DELETE)
                .uri("/api/files/laptop.txt")
                .header(header::COOKIE, &p1_cookie)
                .body(Body::empty())
                .unwrap(),
            lan_addr(101),
        ),
    )
    .await;
    assert_eq!(p1_del_laptop.status(), StatusCode::FORBIDDEN);
    assert!(tmp.path().join("laptop.txt").exists());

    // 2) Phone 1 uploads a file
    let p1_body = build_multipart_body(b, &[("phone1.txt", b"from phone 1")]);
    let up_p1 = send(
        &app,
        with_ip(
            Request::builder()
                .method(Method::POST)
                .uri("/api/upload")
                .header(header::COOKIE, &p1_cookie)
                .header(
                    header::CONTENT_TYPE,
                    format!("multipart/form-data; boundary={}", b),
                )
                .body(Body::from(p1_body))
                .unwrap(),
            lan_addr(101),
        ),
    )
    .await;
    assert_eq!(up_p1.status(), StatusCode::OK);

    // Laptop sees laptop.txt (can_remove: true) and phone1.txt (can_remove: false)
    let admin_st: AdminStatus = json_body(
        send(
            &app,
            with_ip(
                Request::builder()
                    .uri("/api/admin/status")
                    .header(header::HOST, ALLOWED_ADMIN_HOST)
                    .body(Body::empty())
                    .unwrap(),
                loopback_addr(),
            ),
        )
        .await,
    )
    .await;
    assert_eq!(
        admin_st
            .received
            .iter()
            .find(|f| f.name == "laptop.txt")
            .unwrap()
            .can_remove,
        true
    );
    assert_eq!(
        admin_st
            .received
            .iter()
            .find(|f| f.name == "phone1.txt")
            .unwrap()
            .can_remove,
        false
    );

    // Laptop cannot delete phone1.txt -> 403
    let laptop_del_p1 = send(
        &app,
        with_ip(
            Request::builder()
                .method(Method::DELETE)
                .uri("/api/admin/files/phone1.txt")
                .header(header::HOST, ALLOWED_ADMIN_HOST)
                .body(Body::empty())
                .unwrap(),
            loopback_addr(),
        ),
    )
    .await;
    assert_eq!(laptop_del_p1.status(), StatusCode::FORBIDDEN);

    // Phone 2 sees phone1.txt with can_remove == false and cannot delete it -> 403
    let p2_files: Vec<FileEntry> = json_body(
        send(
            &app,
            with_ip(
                Request::builder()
                    .uri("/api/files")
                    .header(header::COOKIE, &p2_cookie)
                    .body(Body::empty())
                    .unwrap(),
                lan_addr(102),
            ),
        )
        .await,
    )
    .await;
    assert!(!p2_files
        .iter()
        .find(|f| f.name == "phone1.txt")
        .unwrap()
        .can_remove);

    let p2_del_p1 = send(
        &app,
        with_ip(
            Request::builder()
                .method(Method::DELETE)
                .uri("/api/files/phone1.txt")
                .header(header::COOKIE, &p2_cookie)
                .body(Body::empty())
                .unwrap(),
            lan_addr(102),
        ),
    )
    .await;
    assert_eq!(p2_del_p1.status(), StatusCode::FORBIDDEN);

    // Phone 1 sees phone1.txt with can_remove == true and CAN delete it -> 200
    let p1_files_after: Vec<FileEntry> = json_body(
        send(
            &app,
            with_ip(
                Request::builder()
                    .uri("/api/files")
                    .header(header::COOKIE, &p1_cookie)
                    .body(Body::empty())
                    .unwrap(),
                lan_addr(101),
            ),
        )
        .await,
    )
    .await;
    assert!(p1_files_after
        .iter()
        .find(|f| f.name == "phone1.txt")
        .unwrap()
        .can_remove);

    let p1_del_own = send(
        &app,
        with_ip(
            Request::builder()
                .method(Method::DELETE)
                .uri("/api/files/phone1.txt")
                .header(header::COOKIE, &p1_cookie)
                .body(Body::empty())
                .unwrap(),
            lan_addr(101),
        ),
    )
    .await;
    assert_eq!(p1_del_own.status(), StatusCode::OK);
    assert!(!tmp.path().join("phone1.txt").exists());
}

#[tokio::test]
async fn lan_ip_detection_prefers_wifi_ethernet_over_vm_and_never_uses_loopback() {
    // Prefers Wi-Fi over VM/virtual adapters
    let ifaces = vec![
        (
            "vEthernet (WSL)".to_string(),
            IpAddr::V4(Ipv4Addr::new(172, 24, 16, 1)),
        ),
        (
            "VirtualBox Host-Only Network".to_string(),
            IpAddr::V4(Ipv4Addr::new(192, 168, 56, 1)),
        ),
        (
            "VMware Network Adapter VMnet8".to_string(),
            IpAddr::V4(Ipv4Addr::new(192, 168, 120, 1)),
        ),
        (
            "Wi-Fi".to_string(),
            IpAddr::V4(Ipv4Addr::new(192, 168, 1, 42)),
        ),
        (
            "Loopback Pseudo-Interface 1".to_string(),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
        ),
    ];
    assert_eq!(
        select_best_lan_ip(&ifaces),
        Some(Ipv4Addr::new(192, 168, 1, 42))
    );

    // Prefers Ethernet over VM adapters when Wi-Fi is absent
    let eth_ifaces = vec![
        (
            "docker0".to_string(),
            IpAddr::V4(Ipv4Addr::new(172, 17, 0, 1)),
        ),
        (
            "Ethernet".to_string(),
            IpAddr::V4(Ipv4Addr::new(10, 0, 0, 15)),
        ),
    ];
    assert_eq!(
        select_best_lan_ip(&eth_ifaces),
        Some(Ipv4Addr::new(10, 0, 0, 15))
    );

    // Ignores loopback, link-local, public IPs, and IPv6
    let no_lan_ifaces = vec![
        ("lo".to_string(), IpAddr::V4(Ipv4Addr::LOCALHOST)),
        (
            "Wi-Fi".to_string(),
            IpAddr::V4(Ipv4Addr::new(169, 254, 10, 20)),
        ),
        ("WAN".to_string(), IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))),
        ("Wi-Fi".to_string(), IpAddr::V6(Ipv6Addr::LOCALHOST)),
    ];
    assert_eq!(select_best_lan_ip(&no_lan_ifaces), None);

    // When no LAN IP is available, status never exposes 127.0.0.1, reports url_error, and QR returns 503
    let tmp = TempDir::new().unwrap();
    let state = AppState::with_lan_ip_provider(
        tmp.path().to_path_buf(),
        1024 * 1024,
        Duration::from_secs(600),
        Duration::from_secs(60),
        Arc::new(|| None),
    )
    .unwrap();
    let app = build_router(state);

    let st = admin_toggle(&app, true).await;
    assert!(st.url.is_empty());
    assert!(!st.url.contains("127.0.0.1"));
    assert!(st.url_error.is_some());

    let qr = send(
        &app,
        with_ip(
            Request::builder()
                .uri("/api/admin/qr")
                .header(header::HOST, ALLOWED_ADMIN_HOST)
                .body(Body::empty())
                .unwrap(),
            loopback_addr(),
        ),
    )
    .await;
    assert_eq!(qr.status(), StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn stop_sharing_cancels_active_upload_and_deletes_partial_file() {
    let tmp = TempDir::new().unwrap();
    let app = build_router(AppState::new(tmp.path().to_path_buf()).unwrap());

    let pin = admin_toggle(&app, true).await.pin;
    let login = phone_login_req(&app, &pin, ANDROID_UA, lan_addr(110), None).await;
    assert_eq!(login.status(), StatusCode::OK);
    let cookie = extract_cookie_pair(&login);

    let boundary = "----CancelUploadBoundary";
    let (tx, rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(4);
    let body_stream = stream::unfold(rx, |mut rx| async move {
        rx.recv().await.map(|item| (item, rx))
    });

    let req = with_ip(
        Request::builder()
            .method(Method::POST)
            .uri("/api/upload")
            .header(header::COOKIE, &cookie)
            .header(
                header::CONTENT_TYPE,
                format!("multipart/form-data; boundary={}", boundary),
            )
            .body(Body::from_stream(body_stream))
            .unwrap(),
        lan_addr(110),
    );

    let app_clone = app.clone();
    let upload_task = tokio::spawn(async move { app_clone.oneshot(req).await.unwrap() });

    // Send first part of multipart upload (creates file & writes partial bytes)
    let part1 = format!(
        "--{}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"partial.bin\"\r\nContent-Type: application/octet-stream\r\n\r\n{}",
        boundary,
        "A".repeat(4096)
    );
    tx.send(Ok(Bytes::from(part1))).await.unwrap();

    // Wait briefly until the partial file exists on disk
    let partial_path = tmp.path().join("partial.bin");
    for _ in 0..40 {
        if partial_path.exists() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(partial_path.exists(), "partial file should be created during streaming upload");

    // Stop sharing while upload is still open (tx not closed yet)
    let stopped = admin_toggle(&app, false).await;
    assert!(!stopped.running);

    let upload_resp = upload_task.await.unwrap();
    assert_eq!(upload_resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert!(
        !partial_path.exists(),
        "partial upload file must be deleted when sharing stops"
    );
}

#[tokio::test]
async fn stop_sharing_cancels_active_download() {
    let tmp = TempDir::new().unwrap();
    let app = build_router(AppState::new(tmp.path().to_path_buf()).unwrap());

    // Upload a 1 MB file from laptop so download spans many 64 KB chunks
    let boundary = "----BigDlBoundary";
    let big_content = vec![b'Z'; 1024 * 1024];
    let body = build_multipart_body(boundary, &[("big.bin", &big_content)]);
    let up = send(
        &app,
        with_ip(
            Request::builder()
                .method(Method::POST)
                .uri("/api/admin/upload")
                .header(header::HOST, ALLOWED_ADMIN_HOST)
                .header(
                    header::CONTENT_TYPE,
                    format!("multipart/form-data; boundary={}", boundary),
                )
                .body(Body::from(body))
                .unwrap(),
            loopback_addr(),
        ),
    )
    .await;
    assert_eq!(up.status(), StatusCode::OK);

    let pin = admin_toggle(&app, true).await.pin;
    let login = phone_login_req(&app, &pin, ANDROID_UA, lan_addr(111), None).await;
    assert_eq!(login.status(), StatusCode::OK);
    let cookie = extract_cookie_pair(&login);

    let dl_resp = send(
        &app,
        with_ip(
            Request::builder()
                .uri("/api/download/big.bin")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
            lan_addr(111),
        ),
    )
    .await;
    assert_eq!(dl_resp.status(), StatusCode::OK);

    let mut body = dl_resp.into_body();
    // Read first frame
    let first = body.frame().await.expect("expected first chunk").unwrap();
    let mut received_bytes = first.into_data().unwrap().len();
    assert!(received_bytes > 0);

    // Stop sharing mid-download
    let _ = admin_toggle(&app, false).await;

    // Subsequent reads must error or abort before transferring the full 1 MB file
    let mut saw_error = false;
    while let Some(frame_res) = body.frame().await {
        match frame_res {
            Ok(frame) => {
                if let Ok(data) = frame.into_data() {
                    received_bytes += data.len();
                }
            }
            Err(_) => {
                saw_error = true;
                break;
            }
        }
    }
    assert!(
        saw_error || received_bytes < big_content.len(),
        "download should have been cancelled on stop sharing (received {} of {})",
        received_bytes,
        big_content.len()
    );
}

#[tokio::test]
async fn session_stays_alive_during_long_transfer() {
    let tmp = TempDir::new().unwrap();
    // Short 120ms idle timeout
    let state = AppState::with_config(
        tmp.path().to_path_buf(),
        10 * 1024 * 1024,
        Duration::from_millis(120),
        Duration::from_secs(60),
    )
    .unwrap();
    let app = build_router(state);

    let pin = admin_toggle(&app, true).await.pin;
    let login = phone_login_req(&app, &pin, ANDROID_UA, lan_addr(112), None).await;
    assert_eq!(login.status(), StatusCode::OK);
    let cookie = extract_cookie_pair(&login);

    let boundary = "----KeepAliveBoundary";
    let (tx, rx) = mpsc::channel::<Result<Bytes, std::io::Error>>(4);
    let body_stream = stream::unfold(rx, |mut rx| async move {
        rx.recv().await.map(|item| (item, rx))
    });

    let req = with_ip(
        Request::builder()
            .method(Method::POST)
            .uri("/api/upload")
            .header(header::COOKIE, &cookie)
            .header(
                header::CONTENT_TYPE,
                format!("multipart/form-data; boundary={}", boundary),
            )
            .body(Body::from_stream(body_stream))
            .unwrap(),
        lan_addr(112),
    );

    let app_clone = app.clone();
    let upload_task = tokio::spawn(async move { app_clone.oneshot(req).await.unwrap() });

    // Stream chunks over ~240ms (> 120ms idle timeout)
    let header_chunk = format!(
        "--{}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"slow.bin\"\r\nContent-Type: application/octet-stream\r\n\r\n",
        boundary
    );
    tx.send(Ok(Bytes::from(header_chunk))).await.unwrap();
    for _ in 0..6 {
        tokio::time::sleep(Duration::from_millis(40)).await;
        tx.send(Ok(Bytes::from_static(b"chunk-data-12345"))).await.unwrap();
    }
    tx.send(Ok(Bytes::from(format!("\r\n--{}--\r\n", boundary))))
        .await
        .unwrap();
    drop(tx);

    let upload_resp = upload_task.await.unwrap();
    assert_eq!(upload_resp.status(), StatusCode::OK);

    // Immediately after the 240ms transfer, session must still be alive (200, not 401)
    let files_resp = send(
        &app,
        with_ip(
            Request::builder()
                .uri("/api/files")
                .header(header::COOKIE, &cookie)
                .body(Body::empty())
                .unwrap(),
            lan_addr(112),
        ),
    )
    .await;
    assert_eq!(files_resp.status(), StatusCode::OK);
}
