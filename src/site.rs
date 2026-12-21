//! The relying site: a website that lets people "Sign in with Domi".
//!
//! It holds no user keys. The login flow:
//! 1. `POST /api/challenge {did}`: the site issues a challenge bound to its own
//!    origin, the DID, a random nonce and an expiry. The challenge travels as a
//!    token sealed with the site's challenge key, so the site stores nothing per
//!    challenge: no table for anyone to fill, and no way for one caller to
//!    evict another caller's challenge.
//! 2. The browser wallet checks the audience is the page's own origin, then
//!    signs the challenge message with its non-extractable key.
//! 3. `POST /api/login {challenge, signature}`: the site checks the seal and
//!    expiry, fetches the DID's key from the registry, verifies the signature,
//!    records the nonce as used (so the login cannot be replayed) and sets an
//!    HttpOnly session cookie.
//! 4. Protected pages (`/me`, `/api/me`) require that cookie.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use axum::{
    extract::State,
    http::{header, HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Redirect, Response},
    routing::{get, post},
    Json, Router,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::chain::Registration;
use crate::crypto::{self, DID_PREFIX};
use crate::session::{Claims, SessionKey};

const COOKIE: &str = "domi_session";

#[derive(Clone, Debug)]
pub struct SiteConfig {
    /// This site's origin, e.g. `http://127.0.0.1:4000`. Signed into every challenge.
    pub origin: String,
    /// Base URL of the registry node.
    pub registry_url: String,
    pub challenge_ttl_secs: u64,
    pub session_ttl_secs: u64,
    /// Adds `Secure` to the session cookie. Turn on whenever the site is served over HTTPS.
    pub secure_cookie: bool,
}

/// What a challenge token carries.
#[derive(Serialize, Deserialize)]
struct ChallengeClaims {
    did: String,
    nonce: String,
    exp: u64,
}

/// Nonces of challenges that already produced a session, kept until they
/// expire. Only a successful login adds one, which takes a registered key.
#[derive(Default)]
struct UsedNonces {
    expiry_by_nonce: HashMap<String, u64>,
    prune_at: usize,
}

impl UsedNonces {
    /// Marks `nonce` as used. Returns false if it already was, or if it has
    /// expired. The expiry check must happen here, with the same `now` that
    /// pruning uses: a record is only pruned once its nonce is expired, so a
    /// nonce that is still accepted here is always still remembered.
    fn claim(&mut self, nonce: &str, exp: u64, now: u64) -> bool {
        if now >= exp {
            return false;
        }
        if self.expiry_by_nonce.len() >= self.prune_at {
            self.expiry_by_nonce.retain(|_, e| *e > now);
            // Prune again once the live set has doubled: amortized O(1) per login.
            self.prune_at = (self.expiry_by_nonce.len() * 2).max(1024);
        }
        match self.expiry_by_nonce.entry(nonce.to_string()) {
            std::collections::hash_map::Entry::Occupied(_) => false,
            std::collections::hash_map::Entry::Vacant(slot) => {
                slot.insert(exp);
                true
            }
        }
    }
}

pub struct Site {
    config: SiteConfig,
    http: reqwest::Client,
    sessions: SessionKey,
    /// A different key from `sessions`, so a challenge is never a valid session.
    challenge_key: SessionKey,
    used: Mutex<UsedNonces>,
}

impl Site {
    pub fn new(config: SiteConfig) -> Arc<Self> {
        Arc::new(Site {
            config,
            http: reqwest::Client::new(),
            sessions: SessionKey::random(),
            challenge_key: SessionKey::random(),
            used: Mutex::new(UsedNonces::default()),
        })
    }
}

/// The exact text a wallet signs to log in. Every field is part of the signed
/// bytes, so a signature for one site, DID, nonce or time window is useless
/// for any other.
pub fn login_message(audience: &str, did: &str, nonce: &str, expires: u64) -> String {
    format!("domi:login:v1\naudience: {audience}\ndid: {did}\nnonce: {nonce}\nexpires: {expires}")
}

pub fn router(site: Arc<Site>) -> Router {
    Router::new()
        .route("/", get(|| async { page(include_str!("../web/index.html")) }))
        .route(
            "/app.js",
            get(|| async { asset("text/javascript", include_str!("../web/app.js")) }),
        )
        .route(
            "/style.css",
            get(|| async { asset("text/css", include_str!("../web/style.css")) }),
        )
        .route("/me", get(me_page))
        .route("/api/register", post(register))
        .route("/api/challenge", post(challenge))
        .route("/api/login", post(login))
        .route("/api/me", get(me))
        .route("/api/logout", post(logout))
        .with_state(site)
}

// ---------- handlers ----------

async fn register(State(site): State<Arc<Site>>, Json(body): Json<Registration>) -> Response {
    // Pass-through to the registry. The site relays public data only; the
    // registry does all the checking.
    let url = format!("{}/dids", site.config.registry_url);
    match site.http.post(url).json(&body).send().await {
        Ok(resp) => {
            let status = StatusCode::from_u16(resp.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
            let body: Value = resp
                .json()
                .await
                .unwrap_or_else(|_| json!({ "error": "bad registry response" }));
            (status, Json(body)).into_response()
        }
        Err(_) => error(StatusCode::BAD_GATEWAY, "registry unreachable"),
    }
}

#[derive(Deserialize)]
struct ChallengeRequest {
    did: String,
}

#[derive(Serialize)]
struct ChallengeResponse {
    /// Sealed token to send back with the signature.
    challenge: String,
    nonce: String,
    message: String,
    audience: String,
    expires: u64,
}

async fn challenge(State(site): State<Arc<Site>>, Json(req): Json<ChallengeRequest>) -> Response {
    if !is_well_formed_did(&req.did) {
        return error(StatusCode::UNPROCESSABLE_ENTITY, "malformed DID");
    }
    let nonce = hex::encode(crypto::random_bytes::<16>());
    let expires = now() + site.config.challenge_ttl_secs;
    let challenge = site.challenge_key.seal(&ChallengeClaims {
        did: req.did.clone(),
        nonce: nonce.clone(),
        exp: expires,
    });
    let audience = site.config.origin.clone();
    let message = login_message(&audience, &req.did, &nonce, expires);
    Json(ChallengeResponse {
        challenge,
        nonce,
        message,
        audience,
        expires,
    })
    .into_response()
}

#[derive(Deserialize)]
struct LoginRequest {
    challenge: String,
    signature: String,
}

async fn login(State(site): State<Arc<Site>>, Json(req): Json<LoginRequest>) -> Response {
    let Some(ch) = site.challenge_key.open::<ChallengeClaims>(&req.challenge) else {
        return error(StatusCode::UNAUTHORIZED, "invalid challenge");
    };
    if now() >= ch.exp {
        return error(StatusCode::UNAUTHORIZED, "challenge expired");
    }

    let public_key = match lookup_key(&site, &ch.did).await {
        Ok(key) => key,
        Err(resp) => return resp,
    };
    let message = login_message(&site.config.origin, &ch.did, &ch.nonce, ch.exp);
    if crypto::verify(&public_key, &message, &req.signature).is_err() {
        return error(StatusCode::UNAUTHORIZED, "signature does not verify");
    }

    // Claim the nonce only after the signature checks out, under one lock, so a
    // replay loses even when it races the original request. `claim` re-checks
    // expiry: the registry lookup above can take long enough for the challenge
    // to expire, and its used-record to be pruned, in the meantime.
    let now = now();
    if !site.used.lock().expect("lock poisoned").claim(&ch.nonce, ch.exp, now) {
        let reason = if now >= ch.exp {
            "challenge expired"
        } else {
            "challenge already used"
        };
        return error(StatusCode::UNAUTHORIZED, reason);
    }

    let exp = now + site.config.session_ttl_secs;
    let token = site.sessions.issue(&Claims {
        sub: ch.did.clone(),
        exp,
    });
    let mut cookie = format!(
        "{COOKIE}={token}; HttpOnly; SameSite=Strict; Path=/; Max-Age={}",
        site.config.session_ttl_secs
    );
    if site.config.secure_cookie {
        cookie.push_str("; Secure");
    }
    let mut resp = Json(json!({ "did": ch.did, "expires": exp })).into_response();
    resp.headers_mut().insert(
        header::SET_COOKIE,
        HeaderValue::from_str(&cookie).expect("ascii cookie"),
    );
    resp
}

async fn me(State(site): State<Arc<Site>>, headers: HeaderMap) -> Response {
    match session(&site, &headers) {
        Some(c) => Json(json!({ "did": c.sub, "expires": c.exp })).into_response(),
        None => error(StatusCode::UNAUTHORIZED, "not logged in"),
    }
}

async fn me_page(State(site): State<Arc<Site>>, headers: HeaderMap) -> Response {
    let Some(claims) = session(&site, &headers) else {
        return Redirect::to("/").into_response();
    };
    let html = include_str!("../web/me.html").replace("{{DID}}", &html_escape(&claims.sub));
    page_owned(html)
}

async fn logout(State(site): State<Arc<Site>>) -> Response {
    let mut cookie = format!("{COOKIE}=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0");
    if site.config.secure_cookie {
        cookie.push_str("; Secure");
    }
    let mut resp = StatusCode::NO_CONTENT.into_response();
    resp.headers_mut().insert(
        header::SET_COOKIE,
        HeaderValue::from_str(&cookie).expect("ascii cookie"),
    );
    resp
}

// ---------- helpers ----------

async fn lookup_key(site: &Site, did: &str) -> Result<String, Response> {
    let url = format!("{}/dids/{did}", site.config.registry_url);
    let resp = site
        .http
        .get(url)
        .send()
        .await
        .map_err(|_| error(StatusCode::BAD_GATEWAY, "registry unreachable"))?;
    if resp.status() == reqwest::StatusCode::NOT_FOUND {
        return Err(error(StatusCode::UNAUTHORIZED, "DID is not registered"));
    }
    let body: Value = resp
        .json()
        .await
        .map_err(|_| error(StatusCode::BAD_GATEWAY, "bad registry response"))?;
    let key = body["public_key"].as_str().unwrap_or_default().to_string();
    // Don't trust the registry blindly: the key must be the one the DID commits to.
    match crypto::derive_did(&key) {
        Ok(derived) if derived == did => Ok(key),
        _ => Err(error(
            StatusCode::BAD_GATEWAY,
            "registry returned a key that does not match the DID",
        )),
    }
}

fn session(site: &Site, headers: &HeaderMap) -> Option<Claims> {
    let cookies = headers.get(header::COOKIE)?.to_str().ok()?;
    let token = cookies
        .split(';')
        .filter_map(|c| c.trim().split_once('='))
        .find(|(name, _)| *name == COOKIE)
        .map(|(_, value)| value)?;
    site.sessions.verify(token, now())
}

fn is_well_formed_did(did: &str) -> bool {
    did.strip_prefix(DID_PREFIX)
        .is_some_and(|rest| rest.len() == 40 && rest.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

fn error(status: StatusCode, msg: &str) -> Response {
    (status, Json(json!({ "error": msg }))).into_response()
}

fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

const SECURITY_HEADERS: [(header::HeaderName, &str); 4] = [
    (
        header::CONTENT_SECURITY_POLICY,
        "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
    ),
    (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
    (header::REFERRER_POLICY, "no-referrer"),
    (header::X_FRAME_OPTIONS, "DENY"),
];

fn page(html: &'static str) -> Response {
    page_owned(html.to_string())
}

fn page_owned(html: String) -> Response {
    let mut resp = axum::response::Html(html).into_response();
    for (name, value) in SECURITY_HEADERS {
        resp.headers_mut().insert(name, HeaderValue::from_static(value));
    }
    resp
}

fn asset(content_type: &'static str, body: &'static str) -> Response {
    (
        [
            (header::CONTENT_TYPE, content_type),
            (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
        ],
        body,
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn did_format_check() {
        assert!(is_well_formed_did(&format!("{DID_PREFIX}{}", "a1".repeat(20))));
        assert!(!is_well_formed_did(&format!("{DID_PREFIX}{}", "A1".repeat(20))));
        assert!(!is_well_formed_did(&format!("{DID_PREFIX}{}", "a1".repeat(21))));
        assert!(!is_well_formed_did("did:other:abc"));
        assert!(!is_well_formed_did("<script>"));
    }

    #[test]
    fn nonce_can_be_claimed_once() {
        let mut used = UsedNonces::default();
        assert!(used.claim("n1", 100, 0));
        assert!(!used.claim("n1", 100, 0));
        assert!(used.claim("n2", 100, 0));
    }

    #[test]
    fn expired_nonce_cannot_be_claimed() {
        let mut used = UsedNonces::default();
        assert!(!used.claim("n", 100, 100));
        assert!(!used.claim("n", 100, 500));
    }

    #[test]
    fn replay_after_prune_is_refused() {
        // The original login claims the nonce; later its record is pruned. A
        // replay that passed the handler's early expiry check but reaches
        // `claim` after expiry must still lose.
        let mut used = UsedNonces::default();
        assert!(used.claim("n", 100, 10));
        for i in 0..1100 {
            used.claim(&format!("x{i}"), 1000, 200); // forces a prune at t=200
        }
        assert!(!used.expiry_by_nonce.contains_key("n"), "record was pruned");
        assert!(!used.claim("n", 100, 200));
    }

    #[test]
    fn expired_nonces_are_pruned_but_live_ones_kept() {
        let mut used = UsedNonces::default();
        // Fill exactly to the first prune threshold (1024 entries).
        for i in 0..1023 {
            assert!(used.claim(&format!("old{i}"), 10, 0));
        }
        assert!(used.claim("live", 1000, 0));
        assert_eq!(used.expiry_by_nonce.len(), 1024);
        assert!(used.claim("new", 1000, 50)); // at the threshold: prunes at t=50
        assert_eq!(used.expiry_by_nonce.len(), 2, "expired ones dropped");
        assert!(!used.claim("live", 1000, 60), "a live nonce survives pruning");
    }
}
