use lan_file_share::{build_router, default_shared_dir, AppState, SERVER_PORT};
use std::net::SocketAddr;
use std::process::Command;

fn open_browser(url: &str) {
    #[cfg(target_os = "windows")]
    {
        let _ = Command::new("cmd").args(["/C", "start", "", url]).spawn();
    }
    #[cfg(target_os = "macos")]
    {
        let _ = Command::new("open").arg(url).spawn();
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let _ = Command::new("xdg-open").arg(url).spawn();
    }
}

#[tokio::main]
async fn main() {
    let shared_dir = default_shared_dir();
    let state = AppState::new(shared_dir.clone()).expect("failed to initialize shared folder");
    let app = build_router(state);

    let bind_addr = SocketAddr::from(([0, 0, 0, 0], SERVER_PORT));
    let listener = tokio::net::TcpListener::bind(bind_addr)
        .await
        .expect("failed to bind 0.0.0.0:3000");

    let admin_url = format!("http://127.0.0.1:{}/laptop", SERVER_PORT);
    println!("LAN file share running.");
    println!("Laptop panel: {}", admin_url);
    println!("Shared folder: {}", shared_dir.display());

    open_browser(&admin_url);

    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .await
    .expect("server error");
}
