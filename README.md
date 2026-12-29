# LAN File Share (`lansharers`)

A lightweight, single-binary Rust (`axum` + `tokio`) app for fast 2-way file sharing between your laptop and phones over local Wi-Fi or a hotspot — no internet required. Both `index.html` (phone UI) and `laptop.html` (host control panel) are embedded directly into the executable.

## Quick Start (Windows `.exe`)

Download the standalone `lan-file-share.exe` from the **[Releases](https://github.com/yxsh97/lansharers/releases)** page — no Rust toolchain, runtime, or Visual C++ Redistributable needed.

1. Double-click `lan-file-share.exe` (allow Windows Firewall on Private networks if prompted).
2. Your browser automatically opens `http://127.0.0.1:3000/laptop`.
3. Click **Start sharing**, scan the QR code on your Android or iPhone, click **Show PIN** (visible for 5 seconds), and enter the PIN on your phone.
4. Send files in either direction:
   - **Phone → Laptop**: Tap **Send files to laptop** on your phone. Files save to `Downloads\Received` and appear in the laptop panel with a **Download** button.
   - **Laptop → Phone**: Choose or drop files in **Send files to phone** on the laptop panel, then tap **Refresh list** on your phone to download them.
   - **Remove**: Only the device that uploaded a file can remove it.

> **Important — Stopping Sharing vs. Stopping the Server:**
> - Clicking **Stop sharing** only stops file sharing and disconnects all active phone sessions. The local server keeps running so you can click **Start sharing** again anytime.
> - To **stop the server completely**, close the CMD/terminal window that opened when you launched `lan-file-share.exe` (or press `Ctrl+C` in it).

## Security Features

- **Host-only control panel**: `/laptop` and `/api/admin/*` only accept loopback connections (`127.0.0.1` / `::1`) with `Host: 127.0.0.1:3000` and block cross-origin (`Origin`) CSRF requests. Other devices on your Wi-Fi get `403 Forbidden`.
- **Off by default**: All phone routes return `503 Service Unavailable` until you click **Start sharing**.
- **Short-lived masked PIN & brute-force defense**:
  - Generates a fresh cryptographically random 6-digit PIN (`OsRng`) every time sharing starts.
  - Masked as `••••••` on `/laptop` until you click **Show PIN**, then automatically hides again after **5 seconds**.
  - Verified in constant time using **HMAC-SHA256** with a fresh per-launch 256-bit random key.
  - **Per-IP lockout**: 5 wrong PIN tries trigger a 1-minute lockout (`429 Too Many Requests`).
  - **Distributed brute-force protection**: 15 total wrong PIN tries across all IPs automatically rotate the PIN.
- **Hardened phone sessions**:
  - 256-bit random session token stored in an `HttpOnly; SameSite=Strict` cookie and held in server memory only as its HMAC-SHA256 digest (never plaintext).
  - Bound to the client IP that logged in (replaying a cookie from another IP returns `401`).
  - Expires automatically after **10 idle minutes** and clears immediately when sharing stops.
  - Accepts only **Android or iPhone** `User-Agent`s (other PCs get `403`) with a configurable phone limit (`1`–`10`, default `1`).
- **Safe file handling**:
  - Single shared folder: `Downloads/Received`.
  - **Fresh launch isolation**: Old files already in `Downloads/Received` from previous runs are never listed on the site or downloadable by phones, and are never deleted or overwritten (`create_new` saves duplicates as `name (1).ext`).
  - **Device ownership**: Only the uploading device (laptop or the exact phone session) can delete a file (`403` otherwise).
  - Blocks path traversal (`..`, slashes, colons/ADS, control chars) and symlinks (`symlink_metadata` + `canonicalize`).
  - Streams uploads and downloads in chunks with a **2 GB** upload limit and automatic partial-file cleanup on errors or disconnects.
- **Security headers**: `Cache-Control: no-store` on all `/api/*` responses (so the PIN is never cached), `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, and `Content-Security-Policy` with `frame-ancestors 'none'`.

> **Network note**: This app serves over plain `http://` on your local network. Use it on trusted home Wi-Fi or personal hotspots rather than untrusted public Wi-Fi.

## Build from Source

```bash
cargo test
cargo build --release
```

On Windows MSVC, `.cargo/config.toml` enables `+crt-static` so `target/release/lan-file-share.exe` is a self-contained single executable with no external runtime dependencies.

## API Overview

### Admin Routes (loopback + `Host: 127.0.0.1:3000` only)
- `GET /laptop` — Embedded host panel (`laptop.html`)
- `GET /api/admin/status` — `{running, url, pin, folder, received:[{name,size,can_remove}], max_phones, connected}`
- `POST /api/admin/toggle` — JSON `{running}` (`Content-Type: application/json`), returns status
- `POST /api/admin/limit` — JSON `{max_phones}` (`1..=10`, `Content-Type: application/json`), returns status
- `GET /api/admin/qr` — SVG QR code for the LAN URL
- `POST /api/admin/upload` — Multipart form with repeated `"file"` field to share files from laptop to phone, returns status
- `GET /api/admin/download/{name}` — Streams a shared file as an attachment
- `DELETE /api/admin/files/{name}` — Removes a laptop-uploaded file, returns status

### Phone Routes (`503` while sharing is off)
- `GET /` — Embedded phone UI (`index.html`)
- `POST /api/login` — JSON `{pin}` (`401` wrong PIN, `403` phone limit or non-phone UA, `429` locked out)
- `GET /api/files` — `[{name, size, can_remove}]` (requires valid session)
- `GET /api/download/{name}` — Streams file as an attachment (requires valid session)
- `POST /api/upload` — Multipart form with repeated `"file"` field (requires valid session)
- `DELETE /api/files/{name}` — Removes a file uploaded by this phone session (requires valid session)
