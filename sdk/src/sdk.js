// Zeptoverse browser SDK — one script tag: signing, verification and GPU work.
//
//   <script type="module" src="zeptoverse.js"></script>
//   <script type="module">
//     const zv = await Zeptoverse.connect({ server: 'https://ledger.example', deployment: '/deployment.json',
//                                           pin: '9f3c…' });           // refuse any other deployment
//     const key = Zeptoverse.Key.fromSeed(seedHex);                  // or Key.generate()
//     await zv.pay({ key, payer: '111', payee: '222', amount: '500' });
//   </script>
//
// Signing, fingerprints and signature checks run in WebAssembly compiled from the server's own
// Rust (sdk/wasm), so the browser signs exactly the bytes the server verifies. The WebAssembly
// module has no imports: it cannot reach the network, the page or storage.

const ZV_VERSION = '0.1.0';
const NAT_MAX = (1n << 128n) - 1n;

export class ZvError extends Error {
  constructor(message, details) { super(message); this.name = 'ZvError'; this.details = details; }
}

/* ---------- the WebAssembly core ---------- */

let corePromise;
function loadCore() {
  corePromise ??= (async () => {
    const bin = Uint8Array.from(atob(ZV_WASM_B64), (c) => c.charCodeAt(0));
    const { instance } = await WebAssembly.instantiate(bin, {});
    return instance.exports;
  })();
  return corePromise;
}

const enc = new TextEncoder(), dec = new TextDecoder();
function coreCall(core, fn, request) {
  const bytes = enc.encode(JSON.stringify(request));
  const ptr = core.zv_alloc(bytes.length);
  new Uint8Array(core.memory.buffer, ptr, bytes.length).set(bytes);
  let code;
  try { code = core[fn](ptr, bytes.length); }
  finally { core.zv_free(ptr, bytes.length); }
  // Re-read the memory view after the call: the module may have grown its memory.
  const out = JSON.parse(dec.decode(new Uint8Array(core.memory.buffer, core.zv_out_ptr(), core.zv_out_len())));
  if (code !== 0) throw new ZvError(out.error ?? 'core error');
  return out;
}

/* ---------- numbers: exact, as decimal strings ---------- */

function nat(x, name) {
  let v;
  if (typeof x === 'bigint') v = x;
  else if (typeof x === 'number' && Number.isSafeInteger(x)) v = BigInt(x);
  else if (typeof x === 'string' && /^[0-9]{1,39}$/.test(x)) v = BigInt(x);
  else throw new ZvError(`${name} must be a non-negative integer (bigint, safe integer, or decimal string)`);
  if (v < 0n || v > NAT_MAX) throw new ZvError(`${name} is out of range`);
  return v.toString();
}

/* ---------- keys ---------- */

const SEED = Symbol('seed');

export class Key {
  /** A key from a 32-byte hex seed. Keep seeds out of logs, URLs and localStorage. */
  static fromSeed(seedHex) {
    if (typeof seedHex !== 'string' || !/^[0-9a-fA-F]{64}$/.test(seedHex.trim())) throw new ZvError('seed must be 64 hex characters');
    const k = new Key();
    Object.defineProperty(k, SEED, { value: seedHex.trim().toLowerCase(), enumerable: false });
    return k;
  }

  /** A fresh key from the browser's cryptographic random generator. */
  static generate() {
    const b = new Uint8Array(32);
    globalThis.crypto.getRandomValues(b);
    return Key.fromSeed([...b].map((x) => x.toString(16).padStart(2, '0')).join(''));
  }

  async publicKey() {
    return coreCall(await loadCore(), 'zv_public_key', { seed: this[SEED] }).publicKey;
  }

  /** The seed, for the app to store somewhere safe. Deliberately explicit. */
  exportSeed() { return this[SEED]; }

  toJSON() { return { key: 'redacted' }; }
  toString() { return '[Zeptoverse Key]'; }
}

/* ---------- wallets (MetaMask or any EIP-1193 wallet) ---------- */

/**
 * A person's Ethereum wallet as a signer. The private key never enters the page: the wallet shows
 * the transfer field by field (EIP-712) and the person approves or refuses it there.
 *   const w = await Zeptoverse.Wallet.connect();          // window.ethereum by default
 *   await zv.pay({ key: w, payer: 333, payee: 222, amount: 500 });
 */
export class Wallet {
  static async connect(provider = globalThis.ethereum) {
    if (!provider?.request) throw new ZvError('no Ethereum wallet found (window.ethereum)');
    const accounts = await provider.request({ method: 'eth_requestAccounts' });
    if (!accounts?.length) throw new ZvError('the wallet shared no account');
    const w = new Wallet();
    w.provider = provider;
    w.address = String(accounts[0]);
    return w;
  }

  toJSON() { return { wallet: this.address }; }
  toString() { return `[Zeptoverse Wallet ${this.address}]`; }
}

/* ---------- Bitcoin wallets (Unisat, Xverse, Leather) ---------- */

/** Each wallet's own interface: how to list its addresses, and how to ask for a BIP-322 signature
 *  (never the old signmessage format, which some of them use unless told otherwise). */
const BITCOIN_WALLETS = {
  unisat: {
    find: () => globalThis.unisat,
    addresses: async (w) => (await w.requestAccounts()).slice(0, 1),
    sign: (w, address, text) => w.signMessage(text, 'bip322-simple'),
  },
  xverse: {
    find: () => globalThis.XverseProviders?.BitcoinProvider,
    addresses: async (w) => (await rpc(w, 'getAccounts', { purposes: ['payment', 'ordinals'], message: 'Choose the address you sign with' })).map((a) => a.address),
    sign: async (w, address, text) => (await rpc(w, 'signMessage', { address, message: text, protocol: 'BIP322' })).signature,
  },
  leather: {
    find: () => globalThis.LeatherProvider,
    addresses: async (w) => (await rpc(w, 'getAddresses')).addresses.filter((a) => a.symbol === 'BTC').map((a) => a.address),
    sign: async (w, address, text) => (await rpc(w, 'signMessage', { message: text, type: 'bip322', paymentType: bitcoinType(address) })).signature,
  },
};

/** Xverse and Leather answer JSON-RPC: a result, or an error returned or thrown. */
async function rpc(provider, method, params) {
  const r = await provider.request(method, params);
  if (r?.error) throw r;
  return r.result;
}
const bitcoinType = (address) => (/^bc1p/i.test(address) ? 'p2tr' : 'p2wpkh');
function bitcoinError(e) {
  const { code, message } = e?.error ?? e ?? {};
  return new ZvError(code === 4001 || code === -32000 ? 'the request was refused in the wallet' : `Bitcoin wallet error: ${message ?? e}`);
}

/**
 * A person's Bitcoin wallet as a signer. The private key never enters the page: the wallet shows
 * the transfer as text, one field per line, and the person approves or refuses it there (BIP-322).
 *   const w = await Zeptoverse.BitcoinWallet.connect();                    // the one installed
 *   const w = await Zeptoverse.BitcoinWallet.connect({ wallet: 'leather', type: 'p2tr' });
 *   await zv.pay({ key: w, payer: 555, payee: 222, amount: 500 });
 */
export class BitcoinWallet {
  /** Installed wallets this SDK can use: some of 'unisat', 'xverse', 'leather'. */
  static available() { return Object.keys(BITCOIN_WALLETS).filter((n) => BITCOIN_WALLETS[n].find()); }

  /** `type`: 'p2wpkh' (bc1q…) or 'p2tr' (bc1p…); by default the first address the wallet lists that
   *  one key signs for. Unisat shares one address: the one selected in it. */
  static async connect({ wallet, type } = {}) {
    const found = BitcoinWallet.available();
    if (wallet ? !found.includes(wallet) : !found.length) throw new ZvError(wallet ? `${wallet} was not found` : 'no Bitcoin wallet found (Unisat, Xverse or Leather)');
    if (!wallet && found.length > 1) throw new ZvError(`several Bitcoin wallets are installed (${found.join(', ')}): pass the one to use as wallet`);
    const name = wallet ?? found[0], w = BITCOIN_WALLETS[name], provider = w.find();
    let list;
    try { list = await w.addresses(provider); } catch (e) { throw bitcoinError(e); }
    const address = list.find((a) => (type ? bitcoinType(a) === type : true) && /^bc1[pq]/i.test(a));
    if (!address) throw new ZvError(`${name} shared no ${type === 'p2tr' ? 'bc1p…' : type ? 'bc1q…' : 'bc1q… or bc1p…'} address (mainnet; old-style addresses can't sign)`);
    return BitcoinWallet.#make(name, address, (text) => w.sign(provider, address, text));
  }

  /** A wallet made of a raw 32-byte key, for tests and tools. For people, connect() a wallet. */
  static async fromKey(secretHex, type = 'p2tr') {
    const core = await loadCore();
    const { address } = coreCall(core, 'zv_bitcoin_key', { secret: secretHex, type });
    return BitcoinWallet.#make('raw key', address, async (text) => coreCall(core, 'zv_bitcoin_key', { secret: secretHex, type, message: text }).signature);
  }

  static #make(wallet, address, sign) {
    const w = new BitcoinWallet();
    w.wallet = wallet;
    w.address = address;
    Object.defineProperty(w, 'sign', { value: sign, enumerable: false });
    return w;
  }

  toJSON() { return { bitcoinWallet: this.address }; }
  toString() { return `[Zeptoverse Bitcoin wallet ${this.address}]`; }
}

/* ---------- passkeys (Face ID, fingerprint, PIN) ---------- */

const b64u = {
  enc: (buf) => btoa(String.fromCharCode(...new Uint8Array(buf))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, ''),
  dec: (s) => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (s.length % 4)) % 4)), (c) => c.charCodeAt(0)),
};

/**
 * A passkey as a signer: the key lives in the device's secure hardware (Secure Enclave, Android
 * Keystore, Windows Hello, a security key) and every signature needs Face ID, a fingerprint or a PIN.
 *   const p = await Zeptoverse.Passkey.create({ rpId: 'pay.example.com', userName: 'dana' });
 *   p.deploymentEntry(['https://pay.example.com'])   // → put in deployment.json as {"passkey": …}
 *   await zv.pay({ key: p, payer: 444, payee: 222, amount: 500 });
 */
export class Passkey {
  /** Registers a new passkey on this device (P-256, user verification required). */
  static async create({ rpId, rpName = 'Zeptoverse', userName, userId } = {}) {
    if (!globalThis.navigator?.credentials?.create) throw new ZvError('this browser has no WebAuthn');
    const id = userId ?? globalThis.crypto.getRandomValues(new Uint8Array(16));
    const cred = await navigator.credentials.create({ publicKey: {
      challenge: globalThis.crypto.getRandomValues(new Uint8Array(32)),
      rp: { id: rpId, name: rpName },
      user: { id, name: userName ?? 'zeptoverse', displayName: userName ?? 'Zeptoverse' },
      pubKeyCredParams: [{ type: 'public-key', alg: -7 }],                 // ES256 = P-256 only
      authenticatorSelection: { residentKey: 'preferred', userVerification: 'required' },
      attestation: 'none',
    } });
    if (cred.response.getPublicKeyAlgorithm?.() !== -7) throw new ZvError('the authenticator did not create a P-256 key');
    const spki = new Uint8Array(cred.response.getPublicKey());
    if (spki.length !== 91 || spki[26] !== 4) throw new ZvError('unexpected public key format');
    const p = new Passkey();
    p.rpId = rpId;
    p.credentialId = b64u.enc(cred.rawId);
    p.publicKey = [...spki.slice(26)].map((x) => x.toString(16).padStart(2, '0')).join('');
    return p;
  }

  /** A passkey already registered (from its deployment entry, or saved after opening an account:
   *  pass `publicKey` and `origins` too, so the page can sign for that account). */
  static from({ credentialId, rpId, publicKey, origins }) {
    const p = new Passkey();
    p.credentialId = credentialId;
    p.rpId = rpId;
    if (publicKey) p.publicKey = publicKey;
    if (origins) p.origins = origins;
    return p;
  }

  /** What goes in deployment.json for this passkey. */
  deploymentEntry(origins) {
    return { publicKey: this.publicKey, rpId: this.rpId, origins, credentialId: this.credentialId };
  }

  toJSON() { return { passkey: this.credentialId }; }
  toString() { return `[Zeptoverse Passkey ${this.credentialId}]`; }
}

/* ---------- post-quantum keys (ML-DSA-65), and keeping one in the browser ---------- */

const hexOf = (b) => [...new Uint8Array(b)].map((x) => x.toString(16).padStart(2, '0')).join('');
const bytesOf = (h) => Uint8Array.from(h.match(/../g) ?? [], (x) => parseInt(x, 16));
const randomBytes = (n) => globalThis.crypto.getRandomValues(new Uint8Array(n));

/** One IndexedDB store, by key name. */
async function keyStore(mode, run) {
  if (!globalThis.indexedDB) throw new ZvError('this browser has no IndexedDB: the key can\'t be kept here');
  const db = await new Promise((resolve, reject) => {
    const r = indexedDB.open('zeptoverse-keys', 1);
    r.onupgradeneeded = () => r.result.createObjectStore('keys', { keyPath: 'name' });
    r.onsuccess = () => resolve(r.result);
    r.onerror = () => reject(new ZvError(`IndexedDB: ${r.error?.message}`));
  });
  try {
    return await new Promise((resolve, reject) => {
      const t = db.transaction('keys', mode, { durability: 'strict' });
      const r = run(t.objectStore('keys'));
      t.oncomplete = () => resolve(r.result);
      t.onabort = t.onerror = () => reject(t.error?.name === 'ConstraintError' ? new ZvError('a key with this name is already saved') : new ZvError(`IndexedDB: ${t.error?.message}`));
    });
  } finally { db.close(); }
}

/** What the wrapped seed is bound to: changing any of it in storage makes unwrapping fail. */
const wrapContext = (r) => enc.encode(JSON.stringify(['zeptoverse key v1', r.name, r.kind, r.publicKey, r.protection, r.rpId ?? '', r.credentialId ?? '']));

const PRF_INFO = enc.encode('zeptoverse ML-DSA key wrap v1');
async function prfWrapKey(output, salt) {
  const ikm = await crypto.subtle.importKey('raw', output, 'HKDF', false, ['deriveKey']);
  return crypto.subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt, info: PRF_INFO }, ikm, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
}

const NO_PRF = 'this browser or device can\'t lock a key with a passkey (no WebAuthn PRF extension)';
const BROWSER_ONLY = 'Not locked by a passkey: any script that runs on this site, and anyone who can open this browser profile, can use this key without a fingerprint, face or PIN.';

/** Asks the passkey for its secret for `salt` (WebAuthn PRF): the same bytes every time, only after
 *  Face ID, a fingerprint or a PIN, and never the same for another passkey or site. */
async function prfOutput({ rpId, credentialId, salt }) {
  let a;
  try {
    a = await navigator.credentials.get({ publicKey: {
      challenge: randomBytes(32), rpId, userVerification: 'required',
      allowCredentials: [{ type: 'public-key', id: b64u.dec(credentialId) }],
      extensions: { prf: { evalByCredential: { [credentialId]: { first: salt } } } },
    } });
  } catch (e) {
    throw new ZvError(e?.name === 'NotAllowedError' ? 'the passkey request was cancelled or timed out' : `passkey error: ${e?.message ?? e}`);
  }
  return a.getClientExtensionResults().prf?.results?.first ?? null;
}

/**
 * A post-quantum key (ML-DSA-65, FIPS 204) as a signer. Signing runs in the WebAssembly core.
 *   const k = Zeptoverse.MlDsaKey.generate();
 *   await k.save({ name: 'main', rpId: 'pay.example.com' });     // locked with a new passkey
 *   const k2 = await Zeptoverse.MlDsaKey.load('main');           // asks for the passkey
 *   await zv.pay({ key: k2, payer, payee: 222, amount: 500 });
 *
 * Phones and browsers have no post-quantum passkeys yet, so unlike a Passkey this key is not inside
 * the device's secure hardware: the passkey only locks it while it's stored. Once loaded, it is in
 * the page's memory and the page's scripts can sign with it.
 */
export class MlDsaKey {
  /** A key from a 32-byte hex seed. Don't reuse an Ed25519 key's seed. */
  static fromSeed(seedHex) {
    if (typeof seedHex !== 'string' || !/^[0-9a-fA-F]{64}$/.test(seedHex.trim())) throw new ZvError('seed must be 64 hex characters');
    const k = new MlDsaKey();
    Object.defineProperty(k, SEED, { value: seedHex.trim().toLowerCase(), enumerable: false });
    return k;
  }

  /** A fresh key from the browser's cryptographic random generator. */
  static generate() { return MlDsaKey.fromSeed(hexOf(randomBytes(32))); }

  async publicKey() {
    return coreCall(await loadCore(), 'zv_public_key', { seed: this[SEED], kind: 'mlDsa65' }).publicKey;
  }

  /** The seed, to back up somewhere safe: clearing this site's data deletes a saved key for good. */
  exportSeed() { return this[SEED]; }

  /** Can this browser lock a key with a passkey? true, false, or null where it can't say until
   *  asked (then save() finds out). */
  static async canLock() {
    if (!globalThis.navigator?.credentials?.create || !globalThis.PublicKeyCredential) return false;
    const c = await PublicKeyCredential.getClientCapabilities?.().catch(() => null);
    return c?.['extension:prf'] ?? null;
  }

  /**
   * Keeps the key in this browser (IndexedDB), encrypted. The encryption key comes from a passkey
   * (made here for `rpId`, this site by default): opening it again takes Face ID, a fingerprint or
   * a PIN. Where the browser or device can't do that, save() refuses, unless `withoutPasskey: true`
   * accepts what is left: the seed encrypted under a key the browser won't export, which keeps it
   * out of a copied file but not from the site's own scripts.
   * Returns {name, protection: 'passkey' | 'browser', persistent, warning?}. Show the warning.
   */
  async save({ name, rpId = globalThis.location?.hostname, userName, withoutPasskey = false } = {}) {
    if (typeof name !== 'string' || !name) throw new ZvError('save needs a name');
    if (!globalThis.crypto?.subtle) throw new ZvError('keys can only be saved on an https:// page');
    if ((await MlDsaKey.saved()).some((k) => k.name === name)) throw new ZvError('a key with this name is already saved');
    const record = { name, kind: 'mlDsa65', publicKey: await this.publicKey(), salt: randomBytes(32), iv: randomBytes(12) };
    let wrap = null;
    if (await MlDsaKey.canLock() !== false) {
      const lock = await MlDsaKey.#makeLock(rpId, userName ?? `Zeptoverse key: ${name}`, record.salt);
      if (lock) { Object.assign(record, { protection: 'passkey', rpId, credentialId: lock.credentialId }); wrap = await prfWrapKey(lock.output, record.salt); }
    }
    if (!wrap) {
      if (!withoutPasskey) throw new ZvError(`${NO_PRF}. The key was not saved. Pass withoutPasskey: true to keep it with less protection.`);
      record.protection = 'browser';
      wrap = record.wrapKey = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
    }
    record.sealed = await crypto.subtle.encrypt({ name: 'AES-GCM', iv: record.iv, additionalData: wrapContext(record) }, wrap, bytesOf(this[SEED]));
    await keyStore('readwrite', (s) => s.add(record)); // add, not put: never overwrites a key
    const persistent = await navigator.storage?.persist?.().catch(() => false) ?? false;
    return { name, protection: record.protection, persistent, ...(record.protection === 'browser' && { warning: BROWSER_ONLY }) };
  }

  /** A new passkey that can hold a lock, and its secret for `salt`; null if this device can't. */
  static async #makeLock(rpId, userName, salt) {
    let cred;
    try {
      cred = await navigator.credentials.create({ publicKey: {
        challenge: randomBytes(32), rp: { id: rpId, name: 'Zeptoverse' },
        user: { id: randomBytes(16), name: userName, displayName: userName },
        pubKeyCredParams: [{ type: 'public-key', alg: -7 }, { type: 'public-key', alg: -257 }],
        authenticatorSelection: { residentKey: 'preferred', userVerification: 'required' },
        attestation: 'none', extensions: { prf: { eval: { first: salt } } },
      } });
    } catch (e) {
      throw new ZvError(e?.name === 'NotAllowedError' ? 'the passkey request was cancelled or timed out' : `passkey error: ${e?.message ?? e}`);
    }
    const prf = cred.getClientExtensionResults().prf;
    if (!prf?.enabled && !prf?.results?.first) return null;
    const credentialId = b64u.enc(cred.rawId);
    // Some devices give the secret only when signing in, not when the passkey is made.
    const output = prf.results?.first ?? await prfOutput({ rpId, credentialId, salt });
    return output && { credentialId, output };
  }

  /** Opens a saved key. One locked by a passkey asks for it (Face ID, fingerprint or PIN). */
  static async load(name) {
    const r = await keyStore('readonly', (s) => s.get(name));
    if (!r) throw new ZvError(`no saved key named ${name}`);
    let wrap = r.wrapKey;
    if (r.protection === 'passkey') {
      const output = await prfOutput(r);
      if (!output) throw new ZvError(`${NO_PRF}: this key can only be opened where its passkey works with it`);
      wrap = await prfWrapKey(output, r.salt);
    }
    let seed;
    try { seed = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: r.iv, additionalData: wrapContext(r) }, wrap, r.sealed); }
    catch { throw new ZvError('the saved key was altered, or this isn\'t the passkey that locked it'); }
    return MlDsaKey.fromSeed(hexOf(seed));
  }

  /** The keys saved here: [{name, protection, publicKey}]. Asks for nothing. */
  static async saved() {
    return (await keyStore('readonly', (s) => s.getAll())).map(({ name, protection, publicKey }) => ({ name, protection, publicKey }));
  }

  /** Deletes a saved key for good (its passkey stays on the device). */
  static async forget(name) { await keyStore('readwrite', (s) => s.delete(name)); }

  toJSON() { return { key: 'redacted' }; }
  toString() { return '[Zeptoverse MlDsaKey]'; }
}

/* ---------- opening accounts ---------- */

/** The public part of a signer, as the server's open event carries it. */
async function keySpec(key, origins) {
  if (key instanceof Key) return { key: await key.publicKey() };
  if (key instanceof MlDsaKey) return { key: { mlDsa65: await key.publicKey() } };
  if (key instanceof Wallet) return { ethAddress: key.address };
  if (key instanceof BitcoinWallet) return { bitcoinAddress: key.address };
  if (key instanceof Passkey) {
    if (!key.publicKey) throw new ZvError('this passkey has no public key here: use the Passkey from create(), or Passkey.from({..., publicKey, origins})');
    const o = origins ?? key.origins ?? (globalThis.location ? [globalThis.location.origin] : null);
    if (!o?.length) throw new ZvError('a passkey account needs its origins (the sites it signs from)');
    return { passkey: { publicKey: key.publicKey, rpId: key.rpId, origins: o } };
  }
  if (key && typeof key === 'object' && (key.key || key.ethAddress || key.bitcoinAddress || key.passkey)) return key;
  throw new ZvError('key must be a Zeptoverse.Key, MlDsaKey, Wallet, BitcoinWallet, Passkey or a key spec');
}

/** The account id a key gets when it opens an account (derived from the key; same as the server). */
export async function accountId(key, { origins } = {}) {
  return coreCall(await loadCore(), 'zv_account_id', { key: await keySpec(key, origins) }).id;
}

/* ---------- offline verification: a whole log, or one event ---------- */

async function loadDeployment(deployment) {
  if (typeof deployment === 'string') {
    const r = await fetch(deployment);
    if (!r.ok) throw new ZvError(`could not load deployment (${r.status})`);
    deployment = await r.json();
  }
  const core = await loadCore();
  return { core, info: coreCall(core, 'zv_load_deployment', deployment) };
}

async function textOf(f) {
  if (typeof f === 'string') return { name: 'log', text: f };
  if (f && typeof f.text === 'function') return { name: f.name ?? 'log', text: await f.text() };
  throw new ZvError('log files must be strings, Files or Blobs');
}

/**
 * Replays a log offline, from its deployment's genesis, with the server's own Rust (the same as
 * `zeptoverse --full-replay`): every hash link, every signature, every proved rule. Pass the
 * active log and, if it was rotated, its sealed segments (any order: they're sorted by where they
 * start). No server is contacted.
 *
 *   const r = await Zeptoverse.verifyLog({ deployment, files: [segment1, log], checkpoints: ['120:ab…'] });
 *   r.valid       // true, or false with r.error, r.file, r.line and r.seq (the last event that verified)
 *   r.checkpoint  // 'SEQ:HASH' the log leads to: compare it with the server's /health
 *
 * The WebAssembly core holds one deployment: a Client on the same page should reconnect after.
 */
export async function verifyLog({ deployment, files, checkpoints = [], onProgress, batch = 2000 } = {}) {
  const { core, info } = await loadDeployment(deployment);
  const list = await Promise.all((Array.isArray(files) ? files : [files]).map(textOf));
  if (!list.length) throw new ZvError('no log files given');
  const parsed = list.map(({ name, text }) => {
    const nl = text.indexOf('\n');
    let from = 0;
    try { from = Number(JSON.parse(nl < 0 ? text : text.slice(0, nl)).from_seq ?? 0); } catch { from = Infinity; }
    return { name, text, from };
  }).sort((a, b) => a.from - b.from);
  coreCall(core, 'zv_log_begin', { checkpoints });
  const warnings = [];
  const fail = (error, file, line) => {
    const st = coreCall(core, 'zv_log_status', {});
    return { valid: false, error, file, line, seq: st.seq, fingerprint: info.fingerprint, warnings };
  };
  let total = 0;
  for (const [fi, f] of parsed.entries()) {
    const lines = f.text.split('\n');
    // Every line the server acknowledged ends in a newline; bytes after the last one are a write a
    // crash cut short, which the server drops too. Only the newest file may have them.
    const tail = lines.pop();
    if (tail !== '') {
      if (fi !== parsed.length - 1) return fail(`${f.name} doesn't end with a whole line — a sealed segment was altered`, f.name, lines.length + 1);
      warnings.push(`${f.name}: ignored a partial last line (a write a crash cut short; the server drops it too)`);
    }
    if (!lines.length) return fail(`${f.name} is empty`, f.name, 1);
    try { coreCall(core, 'zv_log_header', { line: lines[0] }); }
    catch (e) { return fail(`${f.name}: ${e.message}`, f.name, 1); }
    for (let i = 1; i < lines.length; i += batch) {
      try { coreCall(core, 'zv_log_lines', { lines: lines.slice(i, i + batch) }); }
      catch (e) {
        const st = coreCall(core, 'zv_log_status', {});
        const at = st.seq - f.from + 2; // the failing event is seq + 1; the header is line 1
        return fail(e.message, f.name, at);
      }
      total += Math.min(batch, lines.length - i);
      if (onProgress) { onProgress({ file: f.name, events: total }); await new Promise((r) => setTimeout(r, 0)); }
    }
  }
  let out;
  try { out = coreCall(core, 'zv_log_end', {}); }
  catch (e) { return { valid: false, error: e.message, seq: total, fingerprint: info.fingerprint, warnings }; }
  return { valid: true, fingerprint: info.fingerprint, warnings, ...out };
}

/**
 * Checks one event offline: its signatures against the deployment's keys. Give an event, or a
 * log line (then its hash is checked against its content too). A cancel needs the transfer's
 * `payer`; a freeze or release needs the account's `epoch`.
 */
export async function verifyEvent({ deployment, event, payer, epoch } = {}) {
  const { core, info } = await loadDeployment(deployment);
  let ev = typeof event === 'string' ? JSON.parse(event) : event;
  let line = null;
  if (ev && typeof ev === 'object' && 'hash' in ev && 'prev' in ev && 'event' in ev) {
    line = coreCall(core, 'zv_check_line', { line: typeof event === 'string' ? event : JSON.stringify(ev) });
    ev = line.event;
  }
  const req = { event: ev };
  if (payer !== undefined) req.payer = nat(payer, 'payer');
  if (epoch !== undefined) req.epoch = nat(epoch, 'epoch');
  const r = coreCall(core, 'zv_verify', req);
  return { ...r, fingerprint: info.fingerprint, line: line && { seq: line.seq, hash: line.hash, prev: line.prev } };
}

/* ---------- client ---------- */

function checkServer(url, allowInsecure) {
  const u = new URL(url);
  const local = ['localhost', '127.0.0.1', '[::1]'].includes(u.hostname);
  if (u.protocol !== 'https:' && !(local && u.protocol === 'http:') && !allowInsecure) {
    throw new ZvError('server must be https:// (reads are only trustworthy over TLS)');
  }
  return u.origin;
}

/** The post-quantum hybrid key exchange (TLS 1.3): X25519 + ML-KEM-768 (FIPS 203). */
const PQ_KX = 'X25519MLKEM768';

export class Client {
  /**
   * Connects only if the server runs exactly this deployment: the fingerprint is computed here,
   * from the deployment's keys and settings, and must match the server's and the pin (if given).
   */
  static async connect({ server, deployment, pin, allowInsecure = false, quantumLock = false, fetch: f = globalThis.fetch.bind(globalThis) } = {}) {
    const c = new Client();
    c.server = checkServer(server, allowInsecure);
    c.#lock = { required: !!quantumLock, locked: false, kx: null, reason: 'not checked yet', listeners: new Set() };
    // Every response from the ledger says which key exchange carried it (zv-kx). The lock holds
    // only while every one of them was post-quantum; one classical response breaks it for good.
    c.fetch = async (url, init) => {
      if (c.#lock.required && c.#lock.kx !== null && !c.#lock.locked) throw new ZvError(`Quantum Lock is broken: ${c.#lock.reason}`);
      const res = await f(url, init);
      if (String(url).startsWith(c.server)) c.#observe(res.headers.get('zv-kx'));
      return res;
    };
    if (typeof deployment === 'string') {
      const r = await f(deployment);
      if (!r.ok) throw new ZvError(`could not load deployment (${r.status})`);
      deployment = await r.json();
    }
    c.core = await loadCore();
    c.info = coreCall(c.core, 'zv_load_deployment', deployment);
    c.fingerprint = c.info.fingerprint;
    if (pin && pin.toLowerCase() !== c.fingerprint) {
      throw new ZvError(`deployment fingerprint ${c.fingerprint} does not match the pinned ${pin}`);
    }
    const h = await c.health();
    if (c.#lock.required && !c.#lock.locked) {
      throw new ZvError(`Quantum Lock: refusing to connect, ${c.#lock.reason}`);
    }
    if (h.fingerprint !== c.fingerprint) {
      throw new ZvError(`server runs deployment ${h.fingerprint}, not ${c.fingerprint}; refusing to connect`);
    }
    c.nonces = new Map();
    return c;
  }

  #lock;

  #observe(kx) {
    const L = this.#lock, was = L.locked;
    const pq = kx === PQ_KX;
    const reason = kx == null ? 'the server did not say which key exchange it used (plain http, or a proxy in front ending TLS)'
      : pq ? '' : `this connection used ${kx}, not post-quantum ${PQ_KX}`;
    if (L.kx === null) { L.locked = pq; L.reason = reason; }
    else if (L.locked && !pq) { L.locked = false; L.reason = reason; }
    L.kx = kx ?? 'unknown';
    if (was !== L.locked || L.listeners.size && L.kx !== null) for (const cb of L.listeners) { try { cb(this.quantum); } catch { /* a listener can't break the lock */ } }
  }

  /** The Quantum Lock: {locked, kx, reason, required}. `locked` is true only while every response
   *  from the ledger since connect() came over X25519MLKEM768 (hybrid ML-KEM) TLS. */
  get quantum() {
    const { locked, kx, reason, required } = this.#lock;
    return Object.freeze({ locked, kx, reason: locked ? '' : reason, required });
  }

  /** Calls `cb(quantum)` whenever the lock is checked. Returns an unsubscribe function. */
  onQuantum(cb) { this.#lock.listeners.add(cb); cb(this.quantum); return () => this.#lock.listeners.delete(cb); }

  #requireLock() {
    if (this.#lock.required && !this.#lock.locked) throw new ZvError(`Quantum Lock is broken: ${this.#lock.reason}`);
  }

  async #get(path) {
    const r = await this.fetch(this.server + path);
    const body = await r.json().catch(() => ({}));
    if (!r.ok) throw new ZvError(body.error ?? `GET ${path} failed (${r.status})`, body);
    return body;
  }

  /** Posts a signed event. Returns {applied: true, seq, id?} or {applied: false, reason}. */
  async post(event) {
    this.#requireLock();
    const r = await this.fetch(this.server + '/v1/events', {
      method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(event),
    });
    const body = await r.json().catch(() => ({}));
    if (r.status === 200 || r.status === 422) return body;
    throw new ZvError(body.error ?? `event refused (${r.status})`, body);
  }

  /** True where the deployment has pqSignaturesOnly on: only an MlDsaKey can sign or open an account. */
  get pqSignaturesOnly() { return this.info.pqSignaturesOnly; }

  health() { return this.#get('/health'); }
  state() { return this.#get('/v1/state'); }
  account(id) { return this.#get(`/v1/accounts/${nat(id, 'account')}`); }

  /** Lets this page sign for an account opened after genesis (it isn't in the deployment file).
   *  The id is derived from the key, so a key only ever signs for its own account. Returns the id. */
  async useAccount(key, { origins } = {}) {
    return coreCall(this.core, 'zv_register_key', { key: await keySpec(key, origins) }).id;
  }

  /** Step 1 of opening an account: the new owner signs. Returns a request to pass to an approver. */
  async requestOpen({ key, origins } = {}) {
    const id = await this.useAccount(key, { origins });
    return this.#sign(key, id, { t: 'open', id });
  }

  /** Step 2: a configured approver co-signs. Returns the complete open event. */
  async approveOpen({ request, key, approver } = {}) {
    if (request?.t !== 'open' || !request.sig || !request.key) throw new ZvError('not an open request from requestOpen()');
    const a = await this.#sign(key, approver, { t: 'open', id: nat(request.id, 'id') });
    return { ...request, approver: a.approver, approval: a.approval };
  }

  /** Step 3: send it. Returns {applied, account, …} or {applied: false, reason}. */
  open(event) { return this.post(event); }

  /** Signs with a Key, an MlDsaKey, a Wallet, a BitcoinWallet or a Passkey. Nothing is returned unless the signature is
   *  provably from `signer` for this exact request. A signer not in the deployment file is
   *  tried as an opened account: its key must derive exactly that id. */
  async #sign(key, signer, request) {
    this.#requireLock();
    signer = nat(signer, 'signer');
    try {
      return await this.#signAs(key, signer, request);
    } catch (e) {
      if (!(e instanceof ZvError) || !/register its key first/.test(e.message)) throw e;
      if ((await this.useAccount(key)) !== signer) throw new ZvError(`this key's account is not ${signer}`);
      return this.#signAs(key, signer, request);
    }
  }

  async #signAs(key, signer, request) {
    if (key instanceof Key) return coreCall(this.core, 'zv_sign', { seed: key[SEED], signer, request });
    if (key instanceof MlDsaKey) return coreCall(this.core, 'zv_sign', { seed: key[SEED], kind: 'mlDsa65', signer, request });
    if (key instanceof Passkey) {
      const { challenge, rpId } = coreCall(this.core, 'zv_passkey_challenge', { signer, request });
      if (key.rpId && key.rpId !== rpId) throw new ZvError(`id ${signer}'s passkey belongs to ${rpId}, not ${key.rpId}`);
      let a;
      try {
        a = await navigator.credentials.get({ publicKey: {
          challenge: b64u.dec(challenge), rpId, userVerification: 'required',
          allowCredentials: key.credentialId ? [{ type: 'public-key', id: b64u.dec(key.credentialId) }] : [],
        } });
      } catch (e) {
        throw new ZvError(e?.name === 'NotAllowedError' ? 'the passkey request was cancelled or timed out' : `passkey error: ${e?.message ?? e}`);
      }
      const r = a.response;
      return coreCall(this.core, 'zv_attach', { signer, request, passkey: {
        authenticatorData: b64u.enc(r.authenticatorData), clientDataJSON: b64u.enc(r.clientDataJSON), signature: b64u.enc(r.signature) } });
    }
    if (key instanceof BitcoinWallet) {
      const { text, address } = coreCall(this.core, 'zv_bitcoin_text', { signer, request });
      if (address !== key.address.toLowerCase()) throw new ZvError(`id ${signer} signs with Bitcoin address ${address}, but the connected one is ${key.address}`);
      let bitcoin;
      try { bitcoin = String(await key.sign(text)); } catch (e) { throw e instanceof ZvError ? e : bitcoinError(e); }
      return coreCall(this.core, 'zv_attach', { signer, request, bitcoin });
    }
    if (!(key instanceof Wallet)) throw new ZvError('key must be a Zeptoverse.Key, MlDsaKey, Wallet, BitcoinWallet or Passkey');
    const { typedData, address } = coreCall(this.core, 'zv_typed_data', { signer, request });
    if (address.toLowerCase() !== key.address.toLowerCase()) {
      throw new ZvError(`id ${signer} signs with wallet ${address}, but the connected wallet is ${key.address}`);
    }
    let sig;
    try {
      sig = await key.provider.request({ method: 'eth_signTypedData_v4', params: [key.address, JSON.stringify(typedData)] });
    } catch (e) {
      throw new ZvError(e?.code === 4001 ? 'the request was refused in the wallet' : `wallet error: ${e?.message ?? e}`);
    }
    return coreCall(this.core, 'zv_attach', { signer, request, sig: String(sig) });
  }

  async #nextNonce(payer) {
    const server = BigInt((await this.account(payer)).lastNonce);
    const local = this.nonces.get(payer) ?? 0n;
    const n = (server > local ? server : local) + 1n;
    this.nonces.set(payer, n);
    return n.toString();
  }

  /** Signs a transfer without sending it (offline signing, receipts, other transports). */
  async signPay({ key, payer, payee, amount, nonce }) {
    payer = nat(payer, 'payer');
    return this.#sign(key, payer, { t: 'submit', payer, payee: nat(payee, 'payee'), amount: nat(amount, 'amount'), nonce: nat(nonce, 'nonce') });
  }

  /** Signs (as the payer) and sends a transfer. The nonce is picked automatically if omitted. */
  async pay({ key, payer, payee, amount, nonce }) {
    payer = nat(payer, 'payer');
    const n = nonce === undefined ? await this.#nextNonce(payer) : nat(nonce, 'nonce');
    const event = await this.#sign(key, payer, { t: 'submit', payer, payee: nat(payee, 'payee'), amount: nat(amount, 'amount'), nonce: n });
    return { ...(await this.post(event)), event };
  }

  async cancel({ key, payer, id }) {
    const event = await this.#sign(key, payer, { t: 'cancel', id: nat(id, 'id') });
    return { ...(await this.post(event)), event };
  }

  settle(id) { return this.post({ t: 'settle', id: nat(id, 'id') }); }

  /** For a clock service: sign and send the new time. */
  async tick({ key, time }) {
    const event = await this.#sign(key, this.info.clock, { t: 'tick', time: nat(time, 'time') });
    return { ...(await this.post(event)), event };
  }

  async #approval(kind, { key, approver, account, epoch }) {
    account = nat(account, 'account');
    const e = epoch === undefined ? (await this.account(account)).epoch : nat(epoch, 'epoch');
    return this.#sign(key, approver, { t: kind, account, epoch: e });
  }
  /** One approver's signature to freeze `account` at its current epoch. */
  approveFreeze(o) { return this.#approval('approve-freeze', o); }
  approveRelease(o) { return this.#approval('approve-release', o); }
  freeze({ account, approvals }) { return this.post({ t: 'freeze', key: nat(account, 'account'), approvals }); }
  release({ account, approvals }) { return this.post({ t: 'release', key: nat(account, 'account'), approvals }); }

  /**
   * For a risk advisor (e.g. a model's signing service): hold queued transfer `id` for `extra`
   * more ticks. Capped by the deployment, once per transfer; it can only delay.
   */
  async advise({ key, id, extra }) {
    if (!this.info.advisor) throw new ZvError('this deployment has no advisor');
    const event = await this.#sign(key, this.info.advisor, { t: 'advise', id: nat(id, 'id'), extra: nat(extra, 'extra') });
    return { ...(await this.post(event)), event };
  }

  /**
   * Live alerts from the server's risk advisor (GET /v1/alerts): `onAlert(alert)` runs when it
   * holds a transfer (`type: 'hold'`, with `heldUntil` and `reasons`) and when money goes to an
   * address the payer has never paid (`type: 'notice'`, held for the server's --notice-hold). Pass `account` to
   * hear only about one payer. `onLagged(n)` runs if this reader fell behind and `n` alerts were
   * skipped. Returns a function that stops listening. Pair it with
   * `Zeptoverse.alarm(alert, {onCancel})` to put a DON'T TRUST warning in front of the person.
   */
  watch({ account, onAlert, onError, onLagged } = {}) {
    this.#requireLock();
    if (typeof onAlert !== 'function') throw new ZvError('watch needs onAlert');
    const url = new URL(this.server + '/v1/alerts');
    if (account !== undefined) url.searchParams.set('account', String(nat(account, 'account')));
    const es = new EventSource(url);
    es.addEventListener('alert', (m) => {
      let a;
      try { a = JSON.parse(m.data); } catch { return; }
      if (a && (a.type === 'hold' || a.type === 'notice')) onAlert(Object.freeze(a));
    });
    // The server says when this reader fell behind and alerts were skipped: check the account then.
    es.addEventListener('lagged', (m) => { let n = 0; try { n = Number(JSON.parse(m.data).missed) || 0; } catch {} onLagged?.(n); });
    if (onError) es.onerror = onError;
    return () => es.close();
  }

  /** Checks an event's signatures against this deployment, offline. */
  verify(event, { payer, epoch } = {}) {
    const req = { event };
    if (payer !== undefined) req.payer = nat(payer, 'payer');
    if (epoch !== undefined) req.epoch = nat(epoch, 'epoch');
    return coreCall(this.core, 'zv_verify', req);
  }

  /** The GPU module (WebGPU when available, otherwise the CPU, with the same bits). */
  gpu() { return (this.gpuPromise ??= ZvGpu.open({ kernelSource: ZV_WGSL })); }

  /**
   * Pays a GPU worker for C = A×B only if C checks out (Freivalds, error ≤ 2^-64).
   * Returns {paid: false, reason} without signing anything when the result is wrong.
   */
  async payForJob({ key, payer, worker, amount, A, B, C, M, K, N, nonce }) {
    if (!freivalds(A, B, C, M, K, N)) return { paid: false, reason: 'result failed verification; nothing was signed' };
    const r = await this.pay({ key, payer, payee: worker, amount, nonce });
    return { paid: r.applied === true, ...r };
  }
}

/**
 * Puts a full-screen DON'T TRUST alarm in front of the person for an advisor alert. Text only
 * (no HTML from the alert is ever parsed). `onCancel(alert)` runs when they press "Cancel it" —
 * sign the cancel there, with their own key. Returns {close, element}.
 */
export function alarm(alert, { onCancel, onDismiss, parent = globalThis.document?.body } = {}) {
  if (!parent) throw new ZvError('alarm needs a page (document.body)');
  const host = document.createElement('div');
  host.setAttribute('data-zeptoverse-alarm', String(alert.id));
  host.setAttribute('role', 'alertdialog');
  const root = host.attachShadow({ mode: 'open' });
  const css = document.createElement('style');
  css.textContent = `:host{all:initial;position:fixed;inset:0;z-index:2147483647;display:grid;place-items:center;
    background:rgba(120,0,0,.88);font:16px/1.45 system-ui,sans-serif;color:#fff}
    .box{max-width:30rem;margin:1rem;padding:1.5rem;background:#1b0000;border:3px solid #ff4d4d;border-radius:12px}
    h1{margin:0 0 .5rem;font-size:1.6rem;letter-spacing:.02em;color:#ff4d4d} ul{padding-left:1.2rem}
    button{font:inherit;padding:.6rem 1rem;margin:.5rem .5rem 0 0;border-radius:8px;border:0;cursor:pointer}
    .cancel{background:#ff4d4d;color:#fff;font-weight:700}.dismiss{background:#444;color:#fff}`;
  const box = document.createElement('div'); box.className = 'box';
  const h = document.createElement('h1'); h.textContent = "⚠ DON'T TRUST THIS TRANSFER";
  const p = document.createElement('p');
  p.textContent = `Transfer ${alert.id}: ${alert.amount} from account ${alert.payer} to account ${alert.payee}. ` +
    `It is held until time ${alert.heldUntil}. If you didn't make it, cancel it now.`;
  const ul = document.createElement('ul');
  for (const r of alert.reasons ?? []) { const li = document.createElement('li'); li.textContent = String(r); ul.append(li); }
  const close = () => host.remove();
  const cancel = document.createElement('button'); cancel.className = 'cancel'; cancel.textContent = 'Cancel it';
  cancel.onclick = async () => { cancel.disabled = true; try { await onCancel?.(alert); close(); } catch (e) { p.textContent = 'Cancel failed: ' + e.message; cancel.disabled = false; } };
  const dismiss = document.createElement('button'); dismiss.className = 'dismiss'; dismiss.textContent = 'It was me';
  dismiss.onclick = () => { close(); onDismiss?.(alert); };
  box.append(h, p, ul, cancel, dismiss); root.append(css, box); parent.append(host);
  cancel.focus?.();
  return { close, element: host };
}

/**
 * A small Quantum Lock badge for the page: green and locked while every ledger response came over
 * post-quantum TLS, red with the reason as soon as one didn't. Text only. Returns {element, remove}.
 */
export function quantumBadge(client, { parent = globalThis.document?.body } = {}) {
  if (!parent) throw new ZvError('quantumBadge needs a page (document.body)');
  const host = document.createElement('div');
  host.setAttribute('data-zeptoverse-quantum', '');
  host.setAttribute('role', 'status');
  const root = host.attachShadow({ mode: 'open' });
  const css = document.createElement('style');
  css.textContent = `:host{all:initial;position:fixed;right:12px;bottom:12px;z-index:2147483646;font:13px/1.3 system-ui,sans-serif}
    .b{display:flex;gap:.45rem;align-items:center;padding:.45rem .7rem;border-radius:999px;color:#fff;box-shadow:0 2px 10px rgba(0,0,0,.25)}
    .on{background:#0f7b3c}.off{background:#b3261e}.i{font-size:15px}`;
  const b = document.createElement('div'); const icon = document.createElement('span'); icon.className = 'i';
  const t = document.createElement('span'); b.append(icon, t); root.append(css, b); parent.append(host);
  const paint = (q) => {
    b.className = 'b ' + (q.locked ? 'on' : 'off');
    icon.textContent = q.locked ? '🔒' : '⚠';
    t.textContent = q.locked ? 'Quantum Lock: post-quantum (ML-KEM)' : 'Quantum Lock off: ' + q.reason;
    host.setAttribute('data-locked', String(q.locked));
    host.title = q.locked ? `Key exchange ${q.kx}: classical X25519 + ML-KEM-768. Recorded traffic stays private against a future quantum computer.` : q.reason;
  };
  const off = client.onQuantum(paint);
  return { element: host, remove: () => { off(); host.remove(); } };
}

export const connect = (o) => Client.connect(o);
export const ready = () => loadCore().then(() => true);
export const gpu = { open: (o = {}) => ZvGpu.open({ kernelSource: ZV_WGSL, ...o }), freivalds, matmulCPU, encodeMatrix, decodeMatrix, runCheckedJob };
export const version = ZV_VERSION;
/** sha256 of the WebAssembly core inside this bundle (the same Rust as the server, built reproducibly). */
export const coreSha256 = ZV_WASM_SHA256;
export const verify = { log: verifyLog, event: verifyEvent };

globalThis.Zeptoverse = Object.freeze({ connect, ready, alarm, quantumBadge, accountId, verify, verifyLog, verifyEvent, Key, MlDsaKey, Wallet, BitcoinWallet, Passkey, Client, ZvError, gpu, version, coreSha256 });
