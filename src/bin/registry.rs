//! Registry node. Env: `DOMI_REGISTRY_ADDR` (default 127.0.0.1:3000),
//! `DOMI_CHAIN_FILE` (default domi-chain.json).

use std::path::PathBuf;

use domi_blockchain::{chain::Blockchain, registry};

#[tokio::main]
async fn main() {
    let addr = std::env::var("DOMI_REGISTRY_ADDR").unwrap_or_else(|_| "127.0.0.1:3000".into());
    let path = PathBuf::from(std::env::var("DOMI_CHAIN_FILE").unwrap_or_else(|_| "domi-chain.json".into()));

    let chain = match Blockchain::load(&path) {
        Ok(chain) => chain,
        Err(e) => {
            eprintln!("refusing to start: {} is not a valid chain ({e})", path.display());
            std::process::exit(1);
        }
    };
    println!("loaded {} block(s) from {}", chain.len(), path.display());

    let app = registry::router(registry::Registry::new(chain, Some(path)));
    let listener = tokio::net::TcpListener::bind(&addr)
        .await
        .expect("bind registry address");
    println!("registry listening on http://{addr}");
    axum::serve(listener, app)
        .with_graceful_shutdown(domi_blockchain::shutdown_signal())
        .await
        .expect("server error");
}
