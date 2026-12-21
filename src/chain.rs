//! The DID registry ledger: an append-only, hash-linked chain of registrations.
//!
//! Every block after genesis carries one registration: a DID, the public key it
//! was derived from, and a signature by that key proving the registrant holds
//! it. Validation replays the whole chain and re-checks every link, hash, DID
//! derivation and ownership proof, so a tampered file is rejected on load.
//!
//! This is a single-node ledger. There is no consensus or peer sync yet; see the
//! README for what that would take.

use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::crypto;
use crate::error::{DomiError, Result};

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct Registration {
    pub did: String,
    pub public_key: String,
    /// Signature by `public_key` over [`crypto::registration_message`].
    pub proof: String,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct Block {
    pub index: u64,
    pub timestamp: u64,
    pub previous_hash: String,
    pub registration: Option<Registration>,
    pub hash: String,
}

/// The fields a block's hash commits to. Hashing a serialized struct, rather
/// than concatenated strings, keeps field boundaries unambiguous.
#[derive(Serialize)]
struct BlockHeader<'a> {
    index: u64,
    timestamp: u64,
    previous_hash: &'a str,
    registration: &'a Option<Registration>,
}

impl Block {
    fn new(index: u64, timestamp: u64, previous_hash: String, registration: Option<Registration>) -> Block {
        let hash = Self::compute_hash(index, timestamp, &previous_hash, &registration);
        Block {
            index,
            timestamp,
            previous_hash,
            registration,
            hash,
        }
    }

    fn genesis() -> Block {
        // Fixed contents, so every node derives the same genesis hash.
        Block::new(0, 0, "0".repeat(64), None)
    }

    fn compute_hash(index: u64, timestamp: u64, previous_hash: &str, registration: &Option<Registration>) -> String {
        let header = BlockHeader {
            index,
            timestamp,
            previous_hash,
            registration,
        };
        let bytes = serde_json::to_vec(&header).expect("block header serializes");
        hex::encode(Sha256::digest(&bytes))
    }
}

/// Checks a registration on its own: the DID must be derived from the key, and
/// the proof must be that key's signature over the registration message.
pub fn check_registration(reg: &Registration) -> Result<()> {
    if crypto::derive_did(&reg.public_key)? != reg.did {
        return Err(DomiError::DidMismatch);
    }
    crypto::verify(&reg.public_key, &crypto::registration_message(&reg.did), &reg.proof)
}

#[derive(Serialize, Debug, Clone)]
pub struct Blockchain {
    chain: Vec<Block>,
}

impl Default for Blockchain {
    fn default() -> Self {
        Self::new()
    }
}

impl Blockchain {
    pub fn new() -> Self {
        Blockchain {
            chain: vec![Block::genesis()],
        }
    }

    pub fn blocks(&self) -> &[Block] {
        &self.chain
    }

    pub fn len(&self) -> usize {
        self.chain.len()
    }

    pub fn is_empty(&self) -> bool {
        false // there is always a genesis block
    }

    pub fn find(&self, did: &str) -> Option<&Block> {
        self.chain
            .iter()
            .find(|b| b.registration.as_ref().is_some_and(|r| r.did == did))
    }

    pub fn public_key(&self, did: &str) -> Result<&str> {
        self.find(did)
            .and_then(|b| b.registration.as_ref())
            .map(|r| r.public_key.as_str())
            .ok_or(DomiError::UnknownDid)
    }

    /// Validates a registration and appends it as a new block.
    pub fn register(&mut self, reg: Registration) -> Result<&Block> {
        check_registration(&reg)?;
        if self.find(&reg.did).is_some() {
            return Err(DomiError::DidTaken);
        }
        let last = self.chain.last().expect("chain has genesis");
        let timestamp = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
        let block = Block::new(last.index + 1, timestamp, last.hash.clone(), Some(reg));
        self.chain.push(block);
        Ok(self.chain.last().expect("just pushed"))
    }

    /// Replays the chain from genesis and returns the first bad block, if any.
    pub fn validate(&self) -> Result<()> {
        Self::validate_blocks(&self.chain)
    }

    fn validate_blocks(blocks: &[Block]) -> Result<()> {
        if blocks.first() != Some(&Block::genesis()) {
            return Err(DomiError::InvalidChain(0));
        }
        let mut seen = std::collections::HashSet::new();
        for pair in blocks.windows(2) {
            let (prev, cur) = (&pair[0], &pair[1]);
            let bad = || DomiError::InvalidChain(cur.index);
            if cur.index != prev.index + 1 || cur.previous_hash != prev.hash {
                return Err(bad());
            }
            let expected = Block::compute_hash(cur.index, cur.timestamp, &cur.previous_hash, &cur.registration);
            if cur.hash != expected {
                return Err(bad());
            }
            let reg = cur.registration.as_ref().ok_or_else(bad)?;
            check_registration(reg).map_err(|_| bad())?;
            if !seen.insert(reg.did.as_str()) {
                return Err(bad());
            }
        }
        Ok(())
    }

    /// Loads and validates a chain file. A missing file gives a fresh chain.
    pub fn load(path: &Path) -> Result<Self> {
        let json = match fs::read_to_string(path) {
            Ok(json) => json,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Self::new()),
            Err(e) => return Err(DomiError::Storage(e.to_string())),
        };
        let chain: Vec<Block> = serde_json::from_str(&json).map_err(|e| DomiError::Storage(e.to_string()))?;
        Self::validate_blocks(&chain)?;
        Ok(Blockchain { chain })
    }

    /// Writes the chain atomically: a crash mid-write leaves the old file intact.
    pub fn save(&self, path: &Path) -> Result<()> {
        let storage = |e: std::io::Error| DomiError::Storage(e.to_string());
        let json = serde_json::to_vec_pretty(&self.chain).expect("chain serializes");
        let tmp = path.with_extension("tmp");
        fs::write(&tmp, json).map_err(storage)?;
        fs::rename(&tmp, path).map_err(storage)
    }
}

#[cfg(test)]
pub(crate) fn signed_registration(w: &crypto::testkit::TestWallet) -> Registration {
    Registration {
        did: w.did.clone(),
        public_key: w.public_key.clone(),
        proof: w.sign(&crypto::registration_message(&w.did)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::testkit::TestWallet;

    fn chain_with(n: usize) -> (Blockchain, Vec<TestWallet>) {
        let mut chain = Blockchain::new();
        let wallets: Vec<_> = (0..n).map(|_| TestWallet::new()).collect();
        for w in &wallets {
            chain.register(signed_registration(w)).unwrap();
        }
        (chain, wallets)
    }

    #[test]
    fn registers_and_looks_up() {
        let (chain, wallets) = chain_with(3);
        assert_eq!(chain.len(), 4);
        assert!(chain.validate().is_ok());
        assert_eq!(chain.public_key(&wallets[1].did).unwrap(), wallets[1].public_key);
        assert_eq!(chain.public_key("did:domi:nobody"), Err(DomiError::UnknownDid));
    }

    #[test]
    fn rejects_did_not_derived_from_key() {
        let (alice, mallory) = (TestWallet::new(), TestWallet::new());
        // Mallory tries to claim Alice's DID with Mallory's own key.
        let reg = Registration {
            did: alice.did.clone(),
            public_key: mallory.public_key.clone(),
            proof: mallory.sign(&crypto::registration_message(&alice.did)),
        };
        assert_eq!(Blockchain::new().register(reg), Err(DomiError::DidMismatch));
    }

    #[test]
    fn rejects_registration_without_key_ownership() {
        let (alice, mallory) = (TestWallet::new(), TestWallet::new());
        // Mallory registers Alice's DID and key early, but cannot sign for it.
        let reg = Registration {
            did: alice.did.clone(),
            public_key: alice.public_key.clone(),
            proof: mallory.sign(&crypto::registration_message(&alice.did)),
        };
        assert_eq!(Blockchain::new().register(reg), Err(DomiError::InvalidSignature));
    }

    #[test]
    fn rejects_duplicate_did() {
        let (mut chain, wallets) = chain_with(1);
        assert_eq!(
            chain.register(signed_registration(&wallets[0])),
            Err(DomiError::DidTaken)
        );
    }

    #[test]
    fn detects_tampered_key() {
        let (mut chain, _) = chain_with(3);
        chain.chain[2].registration.as_mut().unwrap().public_key = TestWallet::new().public_key;
        assert_eq!(chain.validate(), Err(DomiError::InvalidChain(2)));
    }

    #[test]
    fn detects_rehashed_forgery() {
        // An attacker who swaps a registration and recomputes that block's hash
        // still breaks the link to the next block, and the proof check.
        let (mut chain, _) = chain_with(3);
        let forged = signed_registration(&TestWallet::new());
        let b = &mut chain.chain[1];
        b.registration = Some(forged);
        b.hash = Block::compute_hash(b.index, b.timestamp, &b.previous_hash, &b.registration);
        assert_eq!(chain.validate(), Err(DomiError::InvalidChain(2)));
    }

    #[test]
    fn detects_reordered_or_dropped_blocks() {
        let (mut chain, _) = chain_with(3);
        chain.chain.remove(1);
        assert!(chain.validate().is_err());
        let (mut chain, _) = chain_with(3);
        chain.chain.swap(1, 2);
        assert!(chain.validate().is_err());
    }

    #[test]
    fn detects_replaced_genesis() {
        let (mut chain, _) = chain_with(1);
        chain.chain[0].timestamp = 1;
        assert_eq!(chain.validate(), Err(DomiError::InvalidChain(0)));
    }

    #[test]
    fn save_and_load_round_trip() {
        let dir = std::env::temp_dir().join(format!("domi-test-{}", hex::encode(crypto::random_bytes::<8>())));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("chain.json");

        assert_eq!(
            Blockchain::load(&path).unwrap().len(),
            1,
            "missing file gives a fresh chain"
        );

        let (chain, wallets) = chain_with(2);
        chain.save(&path).unwrap();
        let loaded = Blockchain::load(&path).unwrap();
        assert_eq!(loaded.blocks(), chain.blocks());
        assert!(loaded.public_key(&wallets[1].did).is_ok());

        // A tampered file is refused rather than silently served.
        let text = fs::read_to_string(&path)
            .unwrap()
            .replace(&wallets[0].public_key, &TestWallet::new().public_key);
        fs::write(&path, text).unwrap();
        assert!(matches!(Blockchain::load(&path), Err(DomiError::InvalidChain(_))));

        fs::remove_dir_all(&dir).unwrap();
    }
}
