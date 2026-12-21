//! Domi: decentralized-identity login without passwords.
//!
//! - [`crypto`]: P-256 keys, signatures and DID derivation
//! - [`chain`]: the hash-linked registry ledger and its validation
//! - [`registry`]: HTTP API of the registry node
//! - [`site`]: an example website with "Sign in with Domi"
//! - [`session`]: HMAC session tokens used by the site

pub mod chain;
pub mod crypto;
pub mod error;
pub mod registry;
pub mod session;
pub mod site;

pub use error::{DomiError, Result};

/// Resolves on Ctrl-C or SIGTERM, for `axum::serve(..).with_graceful_shutdown`.
/// Without it, the server ignores `docker stop` when running as PID 1.
pub async fn shutdown_signal() {
    let ctrl_c = async { tokio::signal::ctrl_c().await.expect("install Ctrl-C handler") };
    #[cfg(unix)]
    let term = async {
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("install SIGTERM handler")
            .recv()
            .await;
    };
    #[cfg(not(unix))]
    let term = std::future::pending::<()>();
    tokio::select! { _ = ctrl_c => {}, _ = term => {} }
}
