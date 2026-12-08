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

  /** Signs with a seed Key or a Wallet. Either way, nothing is returned unless the signature is
   *  provably from `signer` for this exact request. */
  async #sign(key, signer, request) {
    signer = nat(signer, 'signer');
    if (key instanceof Key) return coreCall(this.core, 'zv_sign', { seed: key[SEED], signer, request });
    if (!(key instanceof Wallet)) throw new ZvError('key must be a Zeptoverse.Key or Zeptoverse.Wallet');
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
   * For a risk advisor (e.g. a model's signing service): pause settling of `account`'s transfers
   * for `extra` ticks. Capped by the deployment, once per account per epoch; it can only delay.
   */
  async advise({ key, account, extra, epoch }) {
    if (!this.info.advisor) throw new ZvError('this deployment has no advisor');
    account = nat(account, 'account');
    const e = epoch === undefined ? (await this.account(account)).epoch : nat(epoch, 'epoch');
    const event = await this.#sign(key, this.info.advisor, { t: 'advise', account, extra: nat(extra, 'extra'), epoch: e });
    return { ...(await this.post(event)), event };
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

export const connect = (o) => Client.connect(o);
export const ready = () => loadCore().then(() => true);
export const gpu = { open: (o = {}) => ZvGpu.open({ kernelSource: ZV_WGSL, ...o }), freivalds, matmulCPU, encodeMatrix, decodeMatrix, runCheckedJob };
export const version = ZV_VERSION;

globalThis.Zeptoverse = Object.freeze({ connect, ready, Key, Wallet, Client, ZvError, gpu, version });
