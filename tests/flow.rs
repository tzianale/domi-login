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

    async fn register(&self, w: &Wallet) {
        let (status, body, _) = self.post("/api/register", w.registration()).await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
    }

    async fn challenge(&self, w: &Wallet) -> Value {
        let (status, body, _) = self.post("/api/challenge", json!({ "did": w.did })).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body
    }

    async fn login_with(&self, nonce: &Value, signature: String) -> (StatusCode, Value, Option<String>) {
        self.post("/api/login", json!({ "nonce": nonce, "signature": signature }))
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

    let (status, body, cookie) = env.login_with(&ch["nonce"], alice.sign(message)).await;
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

    assert_eq!(env.login_with(&ch["nonce"], sig.clone()).await.0, StatusCode::OK);
    assert_eq!(env.login_with(&ch["nonce"], sig).await.0, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn failed_attempt_burns_the_challenge() {
    let env = start(60).await;
    let alice = Wallet::new();
    env.register(&alice).await;
    let ch = env.challenge(&alice).await;
    let message = ch["message"].as_str().unwrap();

    assert_eq!(
        env.login_with(&ch["nonce"], "00".repeat(96)).await.0,
        StatusCode::UNAUTHORIZED
    );
    // Even the correct signature is refused now: no guessing against one challenge.
    assert_eq!(
        env.login_with(&ch["nonce"], alice.sign(message)).await.0,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn expired_challenge_is_refused() {
    let env = start(0).await;
    let alice = Wallet::new();
    env.register(&alice).await;
    let ch = env.challenge(&alice).await;
    let (status, body, _) = env
        .login_with(&ch["nonce"], alice.sign(ch["message"].as_str().unwrap()))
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
    let (status, _, cookie) = env
        .login_with(&ch["nonce"], mallory.sign(ch["message"].as_str().unwrap()))
        .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(cookie.is_none());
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
    assert_eq!(
        env.login_with(&ch["nonce"], alice.sign(&phished)).await.0,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn unregistered_did_gets_no_challenge() {
    // Otherwise anyone could fill the challenge table with made-up DIDs and
    // lock every user out.
    let env = start(60).await;
    let ghost = Wallet::new();
    let (status, _, _) = env.post("/api/challenge", json!({ "did": ghost.did })).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn new_challenge_replaces_the_old_one() {
    let env = start(60).await;
    let alice = Wallet::new();
    env.register(&alice).await;
    let first = env.challenge(&alice).await;
    let second = env.challenge(&alice).await;
    let sig = |ch: &Value| alice.sign(ch["message"].as_str().unwrap());
    assert_eq!(
        env.login_with(&first["nonce"], sig(&first)).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(env.login_with(&second["nonce"], sig(&second)).await.0, StatusCode::OK);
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
