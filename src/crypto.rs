//! Keys, signatures and DID derivation.
//!
//! Identities are ECDSA P-384 keys signing with SHA-384 (ES384). P-384 is the
//! classical curve current guidance (CNSA 2.0) accepts until post-quantum
//! signatures are deployable, and the browser's WebCrypto API supports it, so
//! the wallet can keep its private key as a non-extractable `CryptoKey`: the
//! servers only ever see public keys and signatures.
//!
//! Encodings on the wire:
//! - public key: hex of the 97-byte uncompressed SEC1 point (`04 || x || y`),
//!   which is what `crypto.subtle.exportKey("raw", publicKey)` returns
//! - signature: hex of the 96-byte `r || s` form, which is what
//!   `crypto.subtle.sign({ name: "ECDSA", hash: "SHA-384" }, ...)` returns

use p384::ecdsa::{signature::Verifier, Signature, VerifyingKey};
use sha2::{Digest, Sha256};

use crate::error::{DomiError, Result};

/// Prefix of every DID this system issues.
pub const DID_PREFIX: &str = "did:domi:";

/// Parses a hex-encoded uncompressed SEC1 P-384 public key.
pub fn parse_public_key(public_key_hex: &str) -> Result<VerifyingKey> {
    let bytes = hex::decode(public_key_hex).map_err(|_| DomiError::InvalidPublicKey)?;
    if bytes.len() != 97 || bytes[0] != 0x04 {
        return Err(DomiError::InvalidPublicKey);
    }
    VerifyingKey::from_sec1_bytes(&bytes).map_err(|_| DomiError::InvalidPublicKey)
}

/// Derives the DID for a public key: `did:domi:` + the first 20 bytes of
/// SHA-256(public key), hex encoded. The DID is a commitment to the key, so
/// nobody can register a DID for a key they did not generate it from.
pub fn derive_did(public_key_hex: &str) -> Result<String> {
    let key = parse_public_key(public_key_hex)?;
    let point = key.to_sec1_bytes();
    let hash = Sha256::digest(&point);
    Ok(format!("{DID_PREFIX}{}", hex::encode(&hash[..20])))
}

/// Verifies a hex `r || s` signature over `message` with a hex public key.
pub fn verify(public_key_hex: &str, message: &str, signature_hex: &str) -> Result<()> {
    let key = parse_public_key(public_key_hex)?;
    let bytes = hex::decode(signature_hex).map_err(|_| DomiError::InvalidSignature)?;
    let signature = Signature::from_slice(&bytes).map_err(|_| DomiError::InvalidSignature)?;
    key.verify(message.as_bytes(), &signature)
        .map_err(|_| DomiError::InvalidSignature)
}

/// The message a key holder signs to prove they own the key behind `did`
/// when registering it. Domain-separated so it can never double as a login.
pub fn registration_message(did: &str) -> String {
    format!("domi:register:v1\ndid: {did}")
}

/// Fills a buffer from the operating system's CSPRNG.
pub fn random_bytes<const N: usize>() -> [u8; N] {
    let mut buf = [0u8; N];
    getrandom::fill(&mut buf).expect("the OS random number generator failed");
    buf
}

#[cfg(test)]
pub(crate) mod testkit {
    //! A software wallet for tests. The real wallet lives in the browser.
    use p384::ecdsa::{signature::Signer, Signature, SigningKey};

    pub struct TestWallet {
        key: SigningKey,
        pub public_key: String,
        pub did: String,
    }

    impl TestWallet {
        pub fn new() -> Self {
            let key = SigningKey::from_slice(&super::random_bytes::<48>()).expect("valid scalar");
            let public_key = hex::encode(key.verifying_key().to_sec1_bytes());
            let did = super::derive_did(&public_key).unwrap();
            TestWallet { key, public_key, did }
        }

        pub fn sign(&self, message: &str) -> String {
            let sig: Signature = self.key.sign(message.as_bytes());
            hex::encode(sig.to_bytes())
        }

        /// A signature and its malleable twin, `(r, s)` and `(r, n - s)`. Both are
        /// valid; exactly one is "high-S". Browsers emit either form.
        pub fn sign_with_twin(&self, message: &str) -> (String, String) {
            let sig: Signature = self.key.sign(message.as_bytes());
            let mut twin = sig.to_bytes();
            let s = p384::Scalar::from(sig.s());
            twin[48..].copy_from_slice(&(-s).to_bytes());
            (hex::encode(sig.to_bytes()), hex::encode(twin))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::testkit::TestWallet;
    use super::*;

    #[test]
    fn did_is_derived_from_the_key() {
        let w = TestWallet::new();
        assert!(w.did.starts_with(DID_PREFIX));
        assert_eq!(w.did.len(), DID_PREFIX.len() + 40);
        assert_eq!(derive_did(&w.public_key).unwrap(), w.did);
        assert_ne!(derive_did(&TestWallet::new().public_key).unwrap(), w.did);
    }

    #[test]
    fn valid_signature_verifies() {
        let w = TestWallet::new();
        assert!(verify(&w.public_key, "hello", &w.sign("hello")).is_ok());
    }

    #[test]
    fn low_and_high_s_both_verify() {
        let w = TestWallet::new();
        for _ in 0..16 {
            let (sig, twin) = w.sign_with_twin("hello");
            assert_ne!(sig, twin);
            assert!(verify(&w.public_key, "hello", &sig).is_ok());
            assert!(verify(&w.public_key, "hello", &twin).is_ok());
        }
    }

    #[test]
    fn wrong_message_or_key_fails() {
        let w = TestWallet::new();
        let other = TestWallet::new();
        let sig = w.sign("hello");
        assert!(verify(&w.public_key, "hellO", &sig).is_err());
        assert!(verify(&other.public_key, "hello", &sig).is_err());
    }

    #[test]
    fn malformed_inputs_are_rejected() {
        let w = TestWallet::new();
        assert!(parse_public_key("zz").is_err());
        assert!(parse_public_key(&w.public_key[..64]).is_err());
        // compressed points are not the wire format
        assert!(parse_public_key(&format!("02{}", &w.public_key[2..98])).is_err());
        assert!(verify(&w.public_key, "hello", "00").is_err());
    }
}
