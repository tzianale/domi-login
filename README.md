# domi

[![CI](https://github.com/tzianale/domi-blockchain/actions/workflows/ci.yml/badge.svg)](https://github.com/tzianale/domi-blockchain/actions/workflows/ci.yml)

Passwordless login with a decentralized identifier (DID), in Rust.

Your browser creates a key pair whose private half can never be read out, not even by the page's own JavaScript. Your identity, `did:domi:…`, is derived from the public half and recorded on a hash-linked registry. To sign in, a website sends a one-time challenge, your browser signs it, and the site checks the signature against the key the registry holds for your DID. No password, no shared secret, and the site never holds your key.

<p align="center">
  <img src="docs/sign-request.png" width="400" alt="The wallet showing a login challenge bound to the site's origin">
  <img src="docs/signed-in.png" width="400" alt="The protected page after a successful login">
</p>

> **Status:** research prototype. The cryptography and the login protocol are tested end to end. The ledger is a single node; see [Limitations](#limitations-and-roadmap).

## Run it

With Docker:

```bash
docker compose up --build
```

Or with Cargo, in two terminals:

```bash
cargo run --bin registry   # the DID registry, http://127.0.0.1:3000
cargo run --bin site       # an example website, http://127.0.0.1:4000
```

Open **http://127.0.0.1:4000** (use `127.0.0.1`, not `localhost`: the wallet refuses challenges whose audience doesn't match the page's exact origin). Click **Create identity**, then **Sign in with Domi**.

```bash
cargo test                 # 36 unit and end-to-end tests
```

## How it works

There are three parties, and only the wallet ever touches a private key.

| Part | Code | Role |
|---|---|---|
| **Wallet** | [`web/app.js`](web/app.js) | Runs in the browser. Holds an ECDSA P-384 key as a non-extractable WebCrypto `CryptoKey` in IndexedDB. Signs registrations and login challenges. |
| **Registry** | [`src/registry.rs`](src/registry.rs), [`src/chain.rs`](src/chain.rs) | Append-only, hash-linked ledger of DID → public key. Accepts a registration only with proof of key ownership. Resolves DIDs to W3C-style DID documents. |
| **Site** | [`src/site.rs`](src/site.rs) | A website offering "Sign in with Domi". Issues challenges, verifies signatures against the registry, sets a session cookie. Holds no user keys. |

```mermaid
sequenceDiagram
    participant W as Wallet (browser)
    participant S as Site
    participant R as Registry

    Note over W: generateKey(P-384, extractable=false)<br/>did = "did:domi:" + SHA-256(pubkey)[0..20]
    W->>S: register {did, pubkey, sign("domi:register:v1 …")}
    S->>R: POST /dids
    Note over R: did == derive(pubkey)?<br/>proof verifies?<br/>DID not taken?
    R-->>W: 201 block #n

    W->>S: POST /api/challenge {did}
    S-->>W: message (audience, did, nonce, expires)<br/>+ the same fields HMAC-sealed
    Note over W: audience == location.origin?
    W->>S: POST /api/login {sealed challenge, signature}
    Note over S: seal genuine? not expired?
    S->>R: GET /dids/{did}
    R-->>S: public key
    Note over S: key matches DID?<br/>signature verifies?<br/>nonce not used before?
    S-->>W: Set-Cookie: session (HttpOnly, SameSite=Strict)
```

### The ledger

Each block after genesis holds one registration: `did`, `public_key`, and `proof`, a signature by that key over a domain-separated registration message. A block's hash is SHA-256 over its serialized header (index, timestamp, previous hash, registration), so field boundaries are unambiguous. The genesis block is fixed, so every node computes the same one.

`Blockchain::validate` replays the whole chain: links, indices, hashes, every DID derivation, every ownership proof, and DID uniqueness. The registry runs it on startup and **refuses to start on a tampered chain file**. Writes are atomic (write to a temp file, then rename), and a registration only becomes visible after it has been persisted.

## Security model

Each row is covered by a test, either in [`tests/flow.rs`](tests/flow.rs), where real servers are driven over HTTP, or in the unit tests next to the code.

| Threat | Mitigation | Test |
|---|---|---|
| Claim someone else's DID with your own key | DID must equal `derive(pubkey)`; checked by the registry, and again by the site on every lookup | `registration_checks`, `rejects_did_not_derived_from_key` |
| Register someone's DID and public key before they do | Registration requires a signature by that key | `rejects_registration_without_key_ownership` |
| Replay a captured login | A challenge's nonce is recorded when it produces a session, until it expires; a second use is refused, even when racing the first | `challenge_cannot_be_replayed`, `nonce_can_be_claimed_once`, `replay_after_prune_is_refused` |
| Phishing site relays a real challenge | The signed message includes the audience; the site rebuilds it with its own origin, and the wallet refuses a foreign audience before signing | `signature_for_another_site_is_useless` |
| Slow or stockpiled challenges | Challenges expire (120 s by default) | `expired_challenge_is_refused` |
| Sign in with another identity's key | The signature is verified against the key the registry holds for the DID | `someone_elses_key_cannot_log_in` |
| Forge or edit a session cookie | HMAC-SHA256 token with expiry, constant-time comparison; random key per process | `forged_or_cleared_session_is_refused`, `session::tests` |
| Steal the key via XSS or a malicious page | The key is non-extractable and scoped to the origin; strict CSP (`script-src 'self'`, no inline script), `frame-ancestors 'none'` | `pages_send_security_headers`; `exportKey` failing was checked by hand in Chromium |
| Tamper with the stored chain | Full replay validation on load; the registry refuses to start | `save_and_load_round_trip`, `detects_*` |
| Flooding challenges to lock users out | Challenges are HMAC-sealed tokens held by the client: the site stores nothing per challenge, so there is no table to fill and nobody can evict someone else's challenge | `others_cannot_evict_your_challenge` |
| Forging or editing a challenge token | HMAC seal with its own key, separate from the session key | `tampered_challenge_is_refused`, `challenge_token_is_not_a_session` |

Not covered: per-client rate limiting against plain request volume (the used-nonce set grows only with successful logins, which take a registered key, and is pruned as nonces expire); TLS termination (set `DOMI_SECURE_COOKIE=1` behind HTTPS), and losing the browser profile, which loses the identity because there is no recovery yet.

## Design decisions

- **ES384 (P-384 + SHA-384).** It is the classical signature that the CNSA 2.0 guidance still accepts while post-quantum signatures (ML-DSA) roll out, and WebCrypto supports it natively. That native support is what allows a non-extractable key in the browser. secp256k1, used in an earlier version, has no WebCrypto support, which forced the private key onto a server.
- **Low-S and high-S signatures are both accepted.** Browsers produce either form; rejecting high-S would fail about half of all logins. Malleability doesn't matter here because challenges are single-use and keyed by nonce. Unit-tested with both forms; also checked by hand with 30 Chromium logins, 15 of which used high-S signatures.
- **The DID is a commitment to the key.** Because `did = SHA-256(pubkey)[0..20]`, the site doesn't have to trust the registry: it re-derives the DID from whatever key the registry returns.
- **The site is a separate process from the registry.** This keeps the trust boundaries honest: the registry stores only public data, and any site can verify logins without coordinating with it.
- **Stateless challenges.** An earlier version kept pending challenges in a size-capped table. Any shared, capped table can be filled or churned by anonymous callers, which locks out either everyone or one chosen user. Sealing the challenge and handing it to the client removes that state; the only state left is replay protection for logins that succeeded.
- **Stateless sessions.** An HMAC token in an `HttpOnly; SameSite=Strict` cookie. It has the same shape as an HS256 JWT, minus the header.

## API

**Registry** (`:3000`)

| Method | Path | |
|---|---|---|
| `POST` | `/dids` | Register `{did, public_key, proof}`. Returns `201`, `409` if taken, or `422` if invalid. |
| `GET` | `/dids/{did}` | Public key, block index, and a DID document |
| `GET` | `/chain` | All blocks |
| `GET` | `/chain/verify` | Re-validate the whole chain |

**Site** (`:4000`): `POST /api/register`, `POST /api/challenge`, `POST /api/login`, `GET /api/me`, `POST /api/logout`, and the pages `/` and `/me`.

## Limitations and roadmap

Plainly: this is a **single-node, hash-linked ledger**, not yet a distributed blockchain. Anyone running the registry can refuse registrations or rewrite history and re-hash it; clients can detect inconsistencies with `/chain/verify` but cannot prevent them.

1. **Multi-node consensus.** Signed blocks from a set of authorities (proof of authority), peer sync, and fork choice. Alternatively, anchor the DID registry on an existing chain.
2. **Key rotation and revocation.** "Update" registrations signed by the current key, so a DID outlives a lost or compromised key.
3. **Post-quantum signatures.** ML-DSA once browsers support it in WebCrypto. Related work: [swiyu-crypto-agile](https://github.com/tzianale/swiyu-crypto-agile).
4. **Verifiable credentials.** An issuer signs a claim such as "over 18" about a DID, and a site checks the claim without learning who you are.
5. **Wallet as a browser extension**, so one identity works across sites, with WebAuthn or passkey-backed keys.

## Layout

```
src/
  crypto.rs     P-384 keys, signature checks, DID derivation
  chain.rs      ledger, registration validation, persistence
  registry.rs   registry HTTP API
  site.rs       example relying site, challenge/login/session flow
  session.rs    HMAC session tokens
  bin/          registry and site entry points
web/            browser wallet (no dependencies, no build step)
tests/flow.rs   end-to-end tests over HTTP
```
