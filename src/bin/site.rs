//! Example relying site. Env: `DOMI_SITE_ADDR` (default 127.0.0.1:4000),
//! `DOMI_SITE_ORIGIN` (default http://<addr>), `DOMI_REGISTRY_URL`
//! (default http://127.0.0.1:3000), `DOMI_SECURE_COOKIE` (set to 1 behind HTTPS).

use domi_blockchain::site::{self, SiteConfig};

#[tokio::main]
async fn main() {
    let env = |k: &str, default: String| std::env::var(k).unwrap_or(default);
    let addr = env("DOMI_SITE_ADDR", "127.0.0.1:4000".into());
    let config = SiteConfig {
        origin: env("DOMI_SITE_ORIGIN", format!("http://{addr}")),
        registry_url: env("DOMI_REGISTRY_URL", "http://127.0.0.1:3000".into()),
        challenge_ttl_secs: 120,
        session_ttl_secs: 3600,
        secure_cookie: std::env::var("DOMI_SECURE_COOKIE").is_ok_and(|v| v == "1"),
    };
    println!("site origin {} using registry {}", config.origin, config.registry_url);

    let app = site::router(site::Site::new(config));
    let listener = tokio::net::TcpListener::bind(&addr).await.expect("bind site address");
    println!("site listening on http://{addr}");
    axum::serve(listener, app)
        .with_graceful_shutdown(domi_blockchain::shutdown_signal())
        .await
        .expect("server error");
}
