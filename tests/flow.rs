//! End-to-end tests: a real registry and a real site on random local ports,
//! driven over HTTP by a software wallet that does what the browser wallet does.

use domi_blockchain::{
    chain::Blockchain,
    crypto, registry,
    site::{self, SiteConfig},
};
use p384::ecdsa::{signature::Signer, Signature, SigningKey};
use reqwest::{header, StatusCode};
use serde_json::{json, Value};

struct Wallet {
    key: SigningKey,
    public_key: String,
    did: String,
}

impl Wallet {
    fn new() -> Self {
        let key = SigningKey::from_slice(&crypto::random_bytes::<48>()).unwrap();
        let public_key = hex::encode(key.verifying_key().to_sec1_bytes());
        let did = crypto::derive_did(&public_key).unwrap();
        Wallet { key, public_key, did }
    }
    fn sign(&self, msg: &str) -> String {
        let sig: Signature = self.key.sign(msg.as_bytes());
        hex::encode(sig.to_bytes())
    }
    fn registration(&self) -> Value {
        json!({ "did": self.did, "public_key": self.public_key, "proof": self.sign(&crypto::registration_message(&self.did)) })
    }
}

struct Env {
    site: String,
    registry: String,
    http: reqwest::Client,
}

async fn serve(app: axum::Router) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    format!("http://{addr}")
}

async fn start(challenge_ttl_secs: u64) -> Env {
    let registry = serve(registry::router(registry::Registry::new(Blockchain::new(), None))).await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let site_url = format!("http://{}", listener.local_addr().unwrap());
    let config = SiteConfig {
        origin: site_url.clone(),
        registry_url: registry.clone(),
        challenge_ttl_secs,
        session_ttl_secs: 3600,
        secure_cookie: false,
    };
    let app = site::router(site::Site::new(config));
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    Env {
        site: site_url,
        registry,
        http: reqwest::Client::new(),
    }
}

impl Env {
    async fn post(&self, path: &str, body: Value) -> (StatusCode, Value, Option<String>) {
        let resp = self
            .http
            .post(format!("{}{path}", self.site))
            .json(&body)
            .send()
            .await
            .unwrap();
        let status = resp.status();
        let cookie = resp
            .headers()
            .get(header::SET_COOKIE)
            .map(|v| v.to_str().unwrap().split(';').next().unwrap().to_string());
        (status, resp.json().await.unwrap_or(Value::Null), cookie)
    }

    async fn me(&self, cookie: Option<&str>) -> StatusCode {
        let mut req = self.http.get(format!("{}/api/me", self.site));
        if let Some(c) = cookie {
            req = req.header(header::COOKIE, c);
        }
        req.send().await.unwrap().status()
    }

    /// Logs in and asserts it was refused with exactly `reason`.
    async fn refused(&self, challenge: &Value, signature: String, reason: &str) {
        let (status, body, cookie) = self.login_with(challenge, signature).await;
        assert_eq!(
            (status, body["error"].as_str()),
            (StatusCode::UNAUTHORIZED, Some(reason))
        );
        assert!(cookie.is_none(), "no session on a refused login");
    }

    async fn register(&self, w: &Wallet) {
        let (status, body, _) = self.post("/api/register", w.registration()).await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
    }

    async fn challenge(&self, w: &Wallet) -> Value {
        let (status, body, _) = self.post("/api/challenge", json!({ "did": w.did })).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body
    }

    async fn login_with(&self, challenge: &Value, signature: String) -> (StatusCode, Value, Option<String>) {
        self.post("/api/login", json!({ "challenge": challenge, "signature": signature }))
            .await
    }
}

#[tokio::test]
async fn full_login_flow() {
    let env = start(60).await;
    let alice = Wallet::new();
    env.register(&alice).await;

    assert_eq!(env.me(None).await, StatusCode::UNAUTHORIZED);

    let ch = env.challenge(&alice).await;
    let message = ch["message"].as_str().unwrap();
    assert!(
        message.contains(&format!("audience: {}", env.site)),
        "challenge is bound to the site"
    );
    assert!(message.contains(&format!("did: {}", alice.did)));

    let (status, body, cookie) = env.login_with(&ch["challenge"], alice.sign(message)).await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["did"], alice.did);
    let cookie = cookie.expect("session cookie set");
    assert_eq!(env.me(Some(&cookie)).await, StatusCode::OK);

    // The protected HTML page renders for the session and redirects without it.
    let page = env
        .http
        .get(format!("{}/me", env.site))
        .header(header::COOKIE, &cookie)
        .send()
        .await
        .unwrap();
    assert!(page.text().await.unwrap().contains(&alice.did));
    let no_redirect = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap();
    let anon = no_redirect.get(format!("{}/me", env.site)).send().await.unwrap();
    assert!(anon.status().is_redirection());
}

#[tokio::test]
async fn challenge_cannot_be_replayed() {
    let env = start(60).await;
    let alice = Wallet::new();
    env.register(&alice).await;
    let ch = env.challenge(&alice).await;
    let sig = alice.sign(ch["message"].as_str().unwrap());

    assert_eq!(env.login_with(&ch["challenge"], sig.clone()).await.0, StatusCode::OK);
    env.refused(&ch["challenge"], sig, "challenge already used").await;
}

#[tokio::test]
async fn others_cannot_evict_your_challenge() {
    let env = start(60).await;
    let alice = Wallet::new();
    env.register(&alice).await;
    let mine = env.challenge(&alice).await;
    // Someone who knows Alice's DID floods challenges for it.
    for _ in 0..50 {
        env.challenge(&alice).await;
    }
    let sig = alice.sign(mine["message"].as_str().unwrap());
    assert_eq!(env.login_with(&mine["challenge"], sig).await.0, StatusCode::OK);
}

#[tokio::test]
async fn tampered_challenge_is_refused() {
    let env = start(60).await;
    let (alice, mallory) = (Wallet::new(), Wallet::new());
    env.register(&alice).await;
    env.register(&mallory).await;
    // Mallory takes his own sealed challenge and edits it to name Alice.
    let ch = env.challenge(&mallory).await;
    let token = ch["challenge"].as_str().unwrap();
    let (payload, tag) = token.split_once('.').unwrap();
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
    let mut claims: Value = serde_json::from_slice(&B64.decode(payload).unwrap()).unwrap();
    claims["did"] = json!(alice.did);
    let forged = format!("{}.{tag}", B64.encode(serde_json::to_vec(&claims).unwrap()));
    let msg = site::login_message(
        &env.site,
        &alice.did,
        claims["nonce"].as_str().unwrap(),
        claims["exp"].as_u64().unwrap(),
    );
    let (status, body, _) = env.login_with(&json!(forged), mallory.sign(&msg)).await;
    assert_eq!(
        (status, body["error"].as_str()),
        (StatusCode::UNAUTHORIZED, Some("invalid challenge"))
    );
}

#[tokio::test]
async fn challenge_token_is_not_a_session() {
    let env = start(60).await;
    let alice = Wallet::new();
    let ch = env.challenge(&alice).await;
    let cookie = format!("domi_session={}", ch["challenge"].as_str().unwrap());
    assert_eq!(env.me(Some(&cookie)).await, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn expired_challenge_is_refused() {
    let env = start(0).await;
    let alice = Wallet::new();
    env.register(&alice).await;
    let ch = env.challenge(&alice).await;
    let (status, body, _) = env
        .login_with(&ch["challenge"], alice.sign(ch["message"].as_str().unwrap()))
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["error"], "challenge expired");
}

#[tokio::test]
async fn someone_elses_key_cannot_log_in() {
    let env = start(60).await;
    let (alice, mallory) = (Wallet::new(), Wallet::new());
    env.register(&alice).await;
    env.register(&mallory).await;
    let ch = env.challenge(&alice).await;
    let sig = mallory.sign(ch["message"].as_str().unwrap());
    env.refused(&ch["challenge"], sig, "signature does not verify").await;
}

#[tokio::test]
async fn signature_for_another_site_is_useless() {
    let env = start(60).await;
    let alice = Wallet::new();
    env.register(&alice).await;
    let ch = env.challenge(&alice).await;
    // A phishing site relays the real nonce but gets Alice to sign for its own origin.
    let phished = site::login_message(
        "https://evil.example",
        &alice.did,
        ch["nonce"].as_str().unwrap(),
        ch["expires"].as_u64().unwrap(),
    );
    env.refused(&ch["challenge"], alice.sign(&phished), "signature does not verify")
        .await;
}

#[tokio::test]
async fn unregistered_did_cannot_log_in() {
    let env = start(60).await;
    let ghost = Wallet::new();
    let ch = env.challenge(&ghost).await;
    let (status, body, _) = env
        .login_with(&ch["challenge"], ghost.sign(ch["message"].as_str().unwrap()))
        .await;
    assert_eq!(
        (status, body["error"].as_str()),
        (StatusCode::UNAUTHORIZED, Some("DID is not registered"))
    );
}

#[tokio::test]
async fn registration_checks() {
    let env = start(60).await;
    let (alice, mallory) = (Wallet::new(), Wallet::new());

    // Squatting: Alice's DID with Mallory's key.
    let mut squat = mallory.registration();
    squat["did"] = json!(alice.did);
    assert_eq!(
        env.post("/api/register", squat).await.0,
        StatusCode::UNPROCESSABLE_ENTITY
    );

    // Alice's DID and key, but Mallory can't produce the proof.
    let mut no_proof = alice.registration();
    no_proof["proof"] = json!(mallory.sign(&crypto::registration_message(&alice.did)));
    assert_eq!(
        env.post("/api/register", no_proof).await.0,
        StatusCode::UNPROCESSABLE_ENTITY
    );

    env.register(&alice).await;
    assert_eq!(
        env.post("/api/register", alice.registration()).await.0,
        StatusCode::CONFLICT
    );

    // The registry resolves the DID and its chain still validates.
    let doc: Value = env
        .http
        .get(format!("{}/dids/{}", env.registry, alice.did))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(doc["public_key"], alice.public_key);
    assert_eq!(doc["did_document"]["id"], alice.did);
    let verify: Value = env
        .http
        .get(format!("{}/chain/verify", env.registry))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(verify, json!({ "valid": true, "length": 2 }));
}

#[tokio::test]
async fn forged_or_cleared_session_is_refused() {
    let env = start(60).await;
    assert_eq!(env.me(Some("domi_session=abc.def")).await, StatusCode::UNAUTHORIZED);
    assert_eq!(env.me(Some("domi_session=")).await, StatusCode::UNAUTHORIZED);

    let (status, _, cookie) = env.post("/api/logout", json!({})).await;
    assert_eq!(status, StatusCode::NO_CONTENT);
    assert_eq!(cookie.as_deref(), Some("domi_session="));
}

#[tokio::test]
async fn pages_send_security_headers() {
    let env = start(60).await;
    let resp = env.http.get(&env.site).send().await.unwrap();
    let csp = resp.headers()[header::CONTENT_SECURITY_POLICY].to_str().unwrap();
    assert!(csp.contains("script-src 'self'") && csp.contains("frame-ancestors 'none'"));
    assert_eq!(resp.headers()[header::X_FRAME_OPTIONS], "DENY");
}
