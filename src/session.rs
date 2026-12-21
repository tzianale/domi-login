//! HMAC-sealed tokens: session cookies and login challenges.
//!
//! A token is `base64url(json) . base64url(HMAC-SHA256(key, json))`. The site
//! uses one key for session cookies and a separate key for login challenges, so
//! a token of one kind can never be accepted as the other. It is the same shape
//! as a JWT with `alg: HS256`, minus the header, because there is only one
//! algorithm and nothing to negotiate.

use base64::{engine::general_purpose::URL_SAFE_NO_PAD as B64, Engine};
use hmac::{Hmac, KeyInit, Mac};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use sha2::Sha256;

type HmacSha256 = Hmac<Sha256>;

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct Claims {
    /// The DID that logged in.
    pub sub: String,
    /// Unix time after which the token is no longer accepted.
    pub exp: u64,
}

pub struct SessionKey([u8; 32]);

impl SessionKey {
    pub fn random() -> Self {
        SessionKey(crate::crypto::random_bytes())
    }

    fn mac(&self) -> HmacSha256 {
        <HmacSha256 as KeyInit>::new_from_slice(&self.0).expect("HMAC accepts any key length")
    }

    /// Serializes `value` and appends a MAC over it.
    pub fn seal<T: Serialize>(&self, value: &T) -> String {
        let payload = B64.encode(serde_json::to_vec(value).expect("value serializes"));
        let mut mac = self.mac();
        mac.update(payload.as_bytes());
        let tag = B64.encode(mac.finalize().into_bytes());
        format!("{payload}.{tag}")
    }

    /// Returns the value if the MAC is genuine. Checking expiry is up to the caller.
    pub fn open<T: DeserializeOwned>(&self, token: &str) -> Option<T> {
        let (payload, tag) = token.split_once('.')?;
        let tag = B64.decode(tag).ok()?;
        let mut mac = self.mac();
        mac.update(payload.as_bytes());
        mac.verify_slice(&tag).ok()?; // constant-time comparison
        serde_json::from_slice(&B64.decode(payload).ok()?).ok()
    }

    pub fn issue(&self, claims: &Claims) -> String {
        self.seal(claims)
    }

    /// Returns the claims if the tag is genuine and the token has not expired.
    pub fn verify(&self, token: &str, now: u64) -> Option<Claims> {
        let claims: Claims = self.open(token)?;
        (now < claims.exp).then_some(claims)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn claims() -> Claims {
        Claims {
            sub: "did:domi:abc".into(),
            exp: 1_000,
        }
    }

    #[test]
    fn round_trip() {
        let key = SessionKey::random();
        let token = key.issue(&claims());
        assert_eq!(key.verify(&token, 999), Some(claims()));
    }

    #[test]
    fn expired_token_is_rejected() {
        let key = SessionKey::random();
        assert_eq!(key.verify(&key.issue(&claims()), 1_000), None);
    }

    #[test]
    fn forged_claims_are_rejected() {
        let key = SessionKey::random();
        let token = key.issue(&claims());
        let (_, tag) = token.split_once('.').unwrap();
        let forged = Claims {
            sub: "did:domi:someone-else".into(),
            exp: 1_000,
        };
        let forged_payload = B64.encode(serde_json::to_vec(&forged).unwrap());
        assert_eq!(key.verify(&format!("{forged_payload}.{tag}"), 0), None);
    }

    #[test]
    fn token_from_another_key_is_rejected() {
        let token = SessionKey::random().issue(&claims());
        assert_eq!(SessionKey::random().verify(&token, 0), None);
    }

    #[test]
    fn garbage_is_rejected() {
        let key = SessionKey::random();
        for t in ["", ".", "abc", "a.b", "a.b.c"] {
            assert_eq!(key.verify(t, 0), None, "{t:?}");
        }
    }
}
