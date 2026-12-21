//! The relying site: a website that lets people "Sign in with Domi".
//!
//! It holds no user keys. The login flow:
//! 1. `POST /api/challenge {did}`: the site issues a one-time challenge bound to
//!    its own origin, the DID, a random nonce and an expiry.
//! 2. The browser wallet checks the audience is the page's own origin, then
//!    signs the challenge with its non-extractable key.
//! 3. `POST /api/login {nonce, signature}`: the site consumes the challenge
//!    (whatever the outcome), fetches the DID's key from the registry, verifies
//!    the signature and sets an HttpOnly session cookie.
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
/// Upper bound on outstanding challenges, a backstop against memory growth.
/// Challenges are only issued for registered DIDs, at most one per DID, so
/// filling this takes that many registrations, not just that many requests.
const MAX_PENDING: usize = 10_000;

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

struct Pending {
    did: String,
    expires: u64,
}

/// Outstanding challenges, by nonce, with an index so each DID has at most one.
#[derive(Default)]
struct Challenges {
    by_nonce: HashMap<String, Pending>,
    by_did: HashMap<String, String>,
}

impl Challenges {
    /// Issues a challenge for `did`, replacing any earlier one for that DID.
    fn issue(&mut self, did: &str, nonce: String, expires: u64, now: u64) -> bool {
        if let Some(old) = self.by_did.remove(did) {
            self.by_nonce.remove(&old);
        }
        if self.by_nonce.len() >= MAX_PENDING {
            self.by_nonce.retain(|_, p| p.expires > now);
            self.by_did.retain(|_, n| self.by_nonce.contains_key(n));
            if self.by_nonce.len() >= MAX_PENDING {
                return false;
            }
        }
        self.by_did.insert(did.to_string(), nonce.clone());
        self.by_nonce.insert(
            nonce,
            Pending {
                did: did.to_string(),
                expires,
            },
        );
        true
    }

    fn take(&mut self, nonce: &str) -> Option<Pending> {
        let pending = self.by_nonce.remove(nonce)?;
        self.by_did.remove(&pending.did);
        Some(pending)
    }
}

pub struct Site {
    config: SiteConfig,
    http: reqwest::Client,
    sessions: SessionKey,
    challenges: Mutex<Challenges>,
}

impl Site {
    pub fn new(config: SiteConfig) -> Arc<Self> {
        Arc::new(Site {
            config,
            http: reqwest::Client::new(),
            sessions: SessionKey::random(),
            challenges: Mutex::new(Challenges::default()),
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
    nonce: String,
    message: String,
    audience: String,
    expires: u64,
}

async fn challenge(State(site): State<Arc<Site>>, Json(req): Json<ChallengeRequest>) -> Response {
    if !is_well_formed_did(&req.did) {
        return error(StatusCode::UNPROCESSABLE_ENTITY, "malformed DID");
    }
    // Only registered DIDs get challenges, so random DIDs can't fill the table.
    if let Err(resp) = lookup_key(&site, &req.did).await {
        return resp;
    }
    let now = now();
    let nonce = hex::encode(crypto::random_bytes::<16>());
    let expires = now + site.config.challenge_ttl_secs;
    let issued = site
        .challenges
        .lock()
        .expect("lock poisoned")
        .issue(&req.did, nonce.clone(), expires, now);
    if !issued {
        return error(
            StatusCode::SERVICE_UNAVAILABLE,
            "too many pending logins, try again shortly",
        );
    }
    let audience = site.config.origin.clone();
    let message = login_message(&audience, &req.did, &nonce, expires);
    Json(ChallengeResponse {
        nonce,
        message,
        audience,
        expires,
    })
    .into_response()
}

#[derive(Deserialize)]
struct LoginRequest {
    nonce: String,
    signature: String,
}

async fn login(State(site): State<Arc<Site>>, Json(req): Json<LoginRequest>) -> Response {
    // Remove first: a challenge is single-use even when the attempt fails.
    let pending = site.challenges.lock().expect("lock poisoned").take(&req.nonce);
    let Some(pending) = pending else {
        return error(StatusCode::UNAUTHORIZED, "unknown or already used challenge");
    };
    let now = now();
    if now >= pending.expires {
        return error(StatusCode::UNAUTHORIZED, "challenge expired");
    }

    let public_key = match lookup_key(&site, &pending.did).await {
        Ok(key) => key,
        Err(resp) => return resp,
    };
    let message = login_message(&site.config.origin, &pending.did, &req.nonce, pending.expires);
    if crypto::verify(&public_key, &message, &req.signature).is_err() {
        return error(StatusCode::UNAUTHORIZED, "signature does not verify");
    }

    let exp = now + site.config.session_ttl_secs;
    let token = site.sessions.issue(&Claims {
        sub: pending.did.clone(),
        exp,
    });
    let mut cookie = format!(
        "{COOKIE}={token}; HttpOnly; SameSite=Strict; Path=/; Max-Age={}",
        site.config.session_ttl_secs
    );
    if site.config.secure_cookie {
        cookie.push_str("; Secure");
    }
    let mut resp = Json(json!({ "did": pending.did, "expires": exp })).into_response();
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
    fn one_pending_challenge_per_did() {
        let mut c = Challenges::default();
        assert!(c.issue("did:a", "n1".into(), 100, 0));
        assert!(c.issue("did:a", "n2".into(), 100, 0));
        assert!(c.take("n1").is_none(), "replaced challenge is gone");
        assert_eq!(c.take("n2").unwrap().did, "did:a");
        assert!(c.by_did.is_empty() && c.by_nonce.is_empty());
    }

    #[test]
    fn cap_reclaims_expired_challenges() {
        let mut c = Challenges::default();
        for i in 0..MAX_PENDING {
            assert!(c.issue(&format!("did:{i}"), format!("n{i}"), 10, 0));
        }
        assert!(!c.issue("did:new", "x".into(), 20, 5), "full while all are live");
        assert!(c.issue("did:new", "x".into(), 20, 10), "expired ones are pruned");
        assert_eq!((c.by_nonce.len(), c.by_did.len()), (1, 1));
    }
}
