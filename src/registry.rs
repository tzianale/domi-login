//! The registry node: stores the chain and answers "which key belongs to this DID?".
//!
//! It never sees a private key and holds no secrets. Anything it serves can be
//! re-checked by a client with `GET /chain` and the validation in [`crate::chain`].

use std::path::PathBuf;
use std::sync::{Arc, RwLock};

use axum::{
    extract::{Path, State},
    http::StatusCode,
    routing::{get, post},
    Json, Router,
};
use serde_json::{json, Value};

use crate::chain::{Blockchain, Registration};
use crate::error::Result;

pub struct Registry {
    chain: RwLock<Blockchain>,
    /// Where the chain is persisted. `None` keeps it in memory only (tests).
    path: Option<PathBuf>,
}

impl Registry {
    pub fn new(chain: Blockchain, path: Option<PathBuf>) -> Arc<Self> {
        Arc::new(Registry {
            chain: RwLock::new(chain),
            path,
        })
    }
}

pub fn router(registry: Arc<Registry>) -> Router {
    Router::new()
        .route("/health", get(|| async { "ok" }))
        .route("/dids", post(register))
        .route("/dids/{did}", get(resolve))
        .route("/chain", get(chain))
        .route("/chain/verify", get(verify_chain))
        .with_state(registry)
}

async fn register(
    State(reg): State<Arc<Registry>>,
    Json(body): Json<Registration>,
) -> Result<(StatusCode, Json<Value>)> {
    let mut chain = reg.chain.write().expect("lock poisoned");
    let mut next = chain.clone();
    let block = next.register(body)?.clone();
    // Persist before publishing in memory, so a failed write changes nothing.
    if let Some(path) = &reg.path {
        next.save(path)?;
    }
    *chain = next;
    Ok((StatusCode::CREATED, Json(json!({ "block": block }))))
}

/// Resolves a DID to a minimal DID document (W3C DID Core shape).
async fn resolve(State(reg): State<Arc<Registry>>, Path(did): Path<String>) -> Result<Json<Value>> {
    let chain = reg.chain.read().expect("lock poisoned");
    let public_key = chain.public_key(&did)?;
    let block = chain.find(&did).expect("key found, so block exists");
    Ok(Json(json!({
        "did": did,
        "public_key": public_key,
        "block": block.index,
        "did_document": {
            "@context": ["https://www.w3.org/ns/did/v1"],
            "id": did,
            "verificationMethod": [{
                "id": format!("{did}#key-1"),
                "type": "EcdsaSecp384r1VerificationKey2019",
                "controller": did,
                "publicKeyHex": public_key,
            }],
            "authentication": [format!("{did}#key-1")],
        }
    })))
}

async fn chain(State(reg): State<Arc<Registry>>) -> Json<Value> {
    let chain = reg.chain.read().expect("lock poisoned");
    Json(json!({ "length": chain.len(), "blocks": chain.blocks() }))
}

async fn verify_chain(State(reg): State<Arc<Registry>>) -> Json<Value> {
    let chain = reg.chain.read().expect("lock poisoned");
    match chain.validate() {
        Ok(()) => Json(json!({ "valid": true, "length": chain.len() })),
        Err(e) => Json(json!({ "valid": false, "length": chain.len(), "error": e.to_string() })),
    }
}
