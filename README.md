# domi

[![CI](https://github.com/tzianale/domi-blockchain/actions/workflows/ci.yml/badge.svg)](https://github.com/tzianale/domi-blockchain/actions/workflows/ci.yml)

Passwordless login with a decentralized identity, in Rust.

<p align="center">
  <img src="docs/create.png" width="260" alt="1. Create identity">
  <img src="docs/sign-request.png" width="260" alt="2. Sign the challenge">
  <img src="docs/signed-in.png" width="260" alt="3. Signed in">
</p>

## Run

```bash
docker compose up --build
```

Open http://127.0.0.1:4000

## How it works

1. Your browser creates a key. The private key can't leave the browser.
2. Your ID (`did:domi:…`) is derived from the public key and stored on a hash-linked chain.
3. To log in, the site sends a challenge, your browser signs it, the site checks it.

```mermaid
sequenceDiagram
    Browser->>Site: request challenge
    Site-->>Browser: challenge
    Browser->>Site: signed challenge
    Site->>Registry: public key for this DID?
    Registry-->>Site: public key
    Site-->>Browser: session cookie
```

## Security

- You can only register an ID with proof that you own its key.
- Challenges expire, are bound to the site, and work only once.
- Keys use ECDSA P-384.
- A tampered chain is rejected on startup.

36 tests cover these, including attacks: `cargo test`

## Limits

- Single node, no consensus yet.
- No key recovery.
- No rate limiting.
