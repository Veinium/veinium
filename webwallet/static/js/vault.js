// Encrypted storage of the recovery phrase in IndexedDB.
//
// The secret ({mnemonic, passphrase}) is sealed with AES-256-GCM under a key derived from the user's password by
// PBKDF2-HMAC-SHA256 (600,000 iterations, 16-byte random salt), through WebCrypto with a non-extractable key.
// The additional data binds the record format. Nothing secret is ever stored in clear, sent over the network or
// logged. Non-secret settings (network, auto-lock, backup done, scan depth) live in a separate record.

const DB = 'veinium-wallet';
const STORE = 'kv';
export const KDF_ITERATIONS = 600000;
const AAD = new TextEncoder().encode('veinium-webwallet|vault|v1');

function idb() {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open(DB, 1);
    req.onupgradeneeded = () => req.result.createObjectStore(STORE);
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error || new Error('storage unavailable'));
  });
}

async function tx(mode, fn) {
  const db = await idb();
  try {
    return await new Promise((resolve, reject) => {
      const t = db.transaction(STORE, mode);
      const st = t.objectStore(STORE);
      let out;
      Promise.resolve(fn(st)).then((v) => { out = v; });
      t.oncomplete = () => resolve(out);
      t.onerror = () => reject(t.error);
      t.onabort = () => reject(t.error || new Error('storage aborted'));
    });
  } finally {
    db.close();
  }
}

const get = (key) => tx('readonly', (st) => new Promise((res, rej) => {
  const r = st.get(key); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error);
}));
const put = (key, val) => tx('readwrite', (st) => { st.put(val, key); });
const del = (key) => tx('readwrite', (st) => { st.delete(key); });

async function deriveKey(password, salt, iterations) {
  const base = await crypto.subtle.importKey('raw', new TextEncoder().encode(password.normalize('NFKC')), 'PBKDF2', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'PBKDF2', hash: 'SHA-256', salt, iterations }, base,
    { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}

export async function seal(secret, password) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const key = await deriveKey(password, salt, KDF_ITERATIONS);
  const pt = new TextEncoder().encode(JSON.stringify(secret));
  const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: AAD }, key, pt));
  pt.fill(0);
  return { v: 1, kdf: 'PBKDF2-SHA256', iterations: KDF_ITERATIONS, cipher: 'AES-256-GCM', salt, iv, ct, created: Date.now() };
}

export async function open(vault, password) {
  if (!vault || vault.v !== 1 || vault.kdf !== 'PBKDF2-SHA256') throw new Error('unsupported wallet format');
  const key = await deriveKey(password, vault.salt, vault.iterations);
  let pt;
  try {
    pt = new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: vault.iv, additionalData: AAD }, key, vault.ct));
  } catch {
    throw new Error('Wrong password.');
  }
  const s = JSON.parse(new TextDecoder().decode(pt));
  pt.fill(0);
  return s;
}

export const loadVault = () => get('vault');
export const saveVault = (v) => put('vault', v);
export async function loadSettings() {
  return Object.assign({ network: null, autolock: 5, backedUp: false, scan: {} }, (await get('settings')) || {});
}
export const saveSettings = (s) => put('settings', s);
export async function wipe() {
  await del('vault');
  await del('settings');
}
