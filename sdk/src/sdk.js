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

/* ---------- opening accounts ---------- */

/** The public part of a signer, as the server's open event carries it. */
async function keySpec(key, origins) {
  if (key instanceof Key) return { key: await key.publicKey() };
  if (key instanceof Wallet) return { ethAddress: key.address };
  if (key instanceof Passkey) {
    if (!key.publicKey) throw new ZvError('this passkey has no public key here: use the Passkey from create(), or Passkey.from({..., publicKey, origins})');
    const o = origins ?? key.origins ?? (globalThis.location ? [globalThis.location.origin] : null);
    if (!o?.length) throw new ZvError('a passkey account needs its origins (the sites it signs from)');
    return { passkey: { publicKey: key.publicKey, rpId: key.rpId, origins: o } };
  }
  if (key && typeof key === 'object' && (key.key || key.ethAddress || key.passkey)) return key;
  throw new ZvError('key must be a Zeptoverse.Key, Wallet, Passkey or a key spec');
}

/** The account id a key gets when it opens an account (derived from the key; same as the server). */
export async function accountId(key, { origins } = {}) {
  return coreCall(await loadCore(), 'zv_account_id', { key: await keySpec(key, origins) }).id;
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

export class Client {
  /**
   * Connects only if the server runs exactly this deployment: the fingerprint is computed here,
   * from the deployment's keys and settings, and must match the server's and the pin (if given).
   */
  static async connect({ server, deployment, pin, allowInsecure = false, fetch: f = globalThis.fetch.bind(globalThis) } = {}) {
    const c = new Client();
    c.server = checkServer(server, allowInsecure);
    c.fetch = f;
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
    if (h.fingerprint !== c.fingerprint) {
      throw new ZvError(`server runs deployment ${h.fingerprint}, not ${c.fingerprint}; refusing to connect`);
    }
    c.nonces = new Map();
    return c;
  }

  async #get(path) {
    const r = await this.fetch(this.server + path);
    const body = await r.json().catch(() => ({}));
    if (!r.ok) throw new ZvError(body.error ?? `GET ${path} failed (${r.status})`, body);
    return body;
  }

  /** Posts a signed event. Returns {applied: true, seq, id?} or {applied: false, reason}. */
  async post(event) {
    const r = await this.fetch(this.server + '/v1/events', {
      method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(event),
    });
    const body = await r.json().catch(() => ({}));
    if (r.status === 200 || r.status === 422) return body;
    throw new ZvError(body.error ?? `event refused (${r.status})`, body);
  }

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

  /** Signs with a seed Key, a Wallet or a Passkey. Nothing is returned unless the signature is
   *  provably from `signer` for this exact request. A signer not in the deployment file is
   *  tried as an opened account: its key must derive exactly that id. */
  async #sign(key, signer, request) {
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
    if (!(key instanceof Wallet)) throw new ZvError('key must be a Zeptoverse.Key, Wallet or Passkey');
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
   * address the payer has never paid (`type: 'notice'`, not held). Pass `account` to
   * hear only about one payer. `onLagged(n)` runs if this reader fell behind and `n` alerts were
   * skipped. Returns a function that stops listening. Pair it with
   * `Zeptoverse.alarm(alert, {onCancel})` to put a DON'T TRUST warning in front of the person.
   */
  watch({ account, onAlert, onError, onLagged } = {}) {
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

export const connect = (o) => Client.connect(o);
export const ready = () => loadCore().then(() => true);
export const gpu = { open: (o = {}) => ZvGpu.open({ kernelSource: ZV_WGSL, ...o }), freivalds, matmulCPU, encodeMatrix, decodeMatrix, runCheckedJob };
export const version = ZV_VERSION;

globalThis.Zeptoverse = Object.freeze({ connect, ready, alarm, accountId, Key, Wallet, Passkey, Client, ZvError, gpu, version });
