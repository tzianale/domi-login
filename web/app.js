// Domi browser wallet.
//
// The private key is a WebCrypto CryptoKey created with extractable = false and
// stored in IndexedDB. Page scripts can ask the browser to sign with it, but no
// code, not even this file, can read the key bytes out. IndexedDB is scoped to
// the page's origin, so a phishing site on another origin cannot use it at all.

const DB = "domi-wallet";
const STORE = "keys";
const ID = "default";
const DID_PREFIX = "did:domi:";

const $ = (id) => document.getElementById(id);
const enc = new TextEncoder();
const hex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");

// ---------- storage ----------

function openDb() {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(DB, 1);
    req.onupgradeneeded = () => req.result.createObjectStore(STORE);
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error);
  });
}

async function tx(mode, fn) {
  const db = await openDb();
  return new Promise((resolve, reject) => {
    const t = db.transaction(STORE, mode);
    const req = fn(t.objectStore(STORE));
    t.oncomplete = () => resolve(req && req.result);
    t.onerror = () => reject(t.error);
  });
}

const loadWallet = () => tx("readonly", (s) => s.get(ID));
const saveWallet = (w) => tx("readwrite", (s) => s.put(w, ID));
const deleteWallet = () => tx("readwrite", (s) => s.delete(ID));

// ---------- crypto ----------

async function deriveDid(rawPublicKey) {
  const digest = await crypto.subtle.digest("SHA-256", rawPublicKey);
  return DID_PREFIX + hex(digest.slice(0, 20));
}

async function sign(privateKey, message) {
  const sig = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-384" }, privateKey, enc.encode(message));
  return hex(sig); // 96-byte r || s
}

// ---------- api ----------

async function api(path, body) {
  const res = await fetch(path, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  const data = res.status === 204 ? {} : await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
  return data;
}

// ---------- flows ----------

async function createIdentity() {
  const keyPair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-384" }, false, ["sign", "verify"]);
  const raw = await crypto.subtle.exportKey("raw", keyPair.publicKey); // public half only
  const publicKey = hex(raw);
  const did = await deriveDid(raw);
  const proof = await sign(keyPair.privateKey, `domi:register:v1\ndid: ${did}`);

  await api("/api/register", { did, public_key: publicKey, proof });
  await saveWallet({ did, publicKey, keyPair });
  return did;
}

// Parses the challenge text and refuses anything this wallet should not sign.
function checkChallenge(challenge, did) {
  const lines = challenge.message.split("\n");
  const fields = Object.fromEntries(lines.slice(1).map((l) => l.split(/: (.*)/s).slice(0, 2)));
  if (lines[0] !== "domi:login:v1") throw new Error("not a Domi login challenge");
  if (fields.audience !== location.origin) {
    throw new Error(`challenge is for ${fields.audience}, but this page is ${location.origin}`);
  }
  if (fields.did !== did) throw new Error("challenge is for a different identity");
  if (Number(fields.expires) * 1000 < Date.now()) throw new Error("challenge already expired");
  return fields;
}

let pendingLogin = null;

async function startLogin() {
  const wallet = await loadWallet();
  const challenge = await api("/api/challenge", { did: wallet.did });
  checkChallenge(challenge, wallet.did);
  pendingLogin = { wallet, challenge };
  $("sign-message").textContent = challenge.message;
  show("sign");
}

async function approveLogin() {
  const { wallet, challenge } = pendingLogin;
  pendingLogin = null;
  const signature = await sign(wallet.keyPair.privateKey, challenge.message);
  await api("/api/login", { challenge: challenge.challenge, signature });
  location.href = "/me";
}

// ---------- ui ----------

function show(panel) {
  for (const p of document.querySelectorAll("[data-panel]")) p.hidden = p.dataset.panel !== panel;
  $("error").hidden = true;
}

function fail(err) {
  $("error").textContent = err.message || String(err);
  $("error").hidden = false;
}

function guard(fn) {
  return async (event) => {
    const button = event.currentTarget;
    button.disabled = true;
    try {
      await fn();
    } catch (err) {
      fail(err);
    } finally {
      button.disabled = false;
    }
  };
}

async function render() {
  const wallet = await loadWallet();
  if (wallet) {
    $("wallet-did").textContent = wallet.did;
    show("login");
  } else {
    show("create");
  }
}

function initIndex() {
  $("create").addEventListener("click", guard(async () => {
    await createIdentity();
    await render();
  }));
  $("login").addEventListener("click", guard(startLogin));
  $("approve").addEventListener("click", guard(approveLogin));
  $("reject").addEventListener("click", () => {
    pendingLogin = null;
    render();
  });
  $("forget").addEventListener("click", guard(async () => {
    if (!confirm("Delete this identity from this browser? The key cannot be recovered.")) return;
    await deleteWallet();
    await render();
  }));
  render().catch(fail);
}

function initMe() {
  $("logout").addEventListener("click", guard(async () => {
    await api("/api/logout", {});
    location.href = "/";
  }));
}

if ($("logout")) initMe();
else initIndex();
