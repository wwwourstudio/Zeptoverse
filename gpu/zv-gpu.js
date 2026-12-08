// zv-gpu — GPU work for Zeptoverse, checked before anyone is paid.
//
//   const gpu = await ZvGpu.open();             // WebGPU if available, else CPU
//   const C   = await gpu.matmul(A, B, M, K, N); // integer matmul, exact mod 2^32
//   freivalds(A, B, C, M, K, N)                 // true only if C = A×B (error ≤ 2^-64)
//
// Rules: integer maths only (same bits on every GPU), short dispatches (browsers kill long
// GPU work), read back only what's needed, and a GPU result never moves money until the
// check passes. No dependencies; works in browsers, Deno and (CPU path) Node.

const KERNEL_URL = new URL('./kernels/matmul.wgsl', import.meta.url);
const TILE = 16;

/* ---------- CPU reference (also the fallback) ---------- */

export function matmulCPU(A, B, M, K, N) {
  checkDims(A, B, M, K, N);
  const C = new Uint32Array(M * N);
  for (let i = 0; i < M; i++) {
    for (let k = 0; k < K; k++) {
      const a = A[i * K + k];
      if (a === 0) continue;
      const rowB = k * N, rowC = i * N;
      for (let j = 0; j < N; j++) C[rowC + j] = (C[rowC + j] + Math.imul(a, B[rowB + j])) >>> 0;
    }
  }
  return C;
}

function checkDims(A, B, M, K, N) {
  for (const [v, n] of [[M, 'M'], [K, 'K'], [N, 'N']]) {
    if (!Number.isInteger(v) || v < 1 || v > 65535) throw new RangeError(`${n} must be 1..65535`);
  }
  if (!(A instanceof Uint32Array) || A.length !== M * K) throw new TypeError('A must be a Uint32Array of M*K');
  if (!(B instanceof Uint32Array) || B.length !== K * N) throw new TypeError('B must be a Uint32Array of K*N');
}

/* ---------- Freivalds: check C = A×B in O(n²) instead of O(n³) ---------- */

function randomU32(n) {
  const r = new Uint32Array(n);
  globalThis.crypto.getRandomValues(r); // never a seeded or guessable generator: the worker must not predict r
  return r;
}

/** A·v for an M×K matrix (mod 2^32). */
function mulVec(A, v, rows, cols) {
  const out = new Uint32Array(rows);
  for (let i = 0; i < rows; i++) {
    let s = 0;
    const o = i * cols;
    for (let j = 0; j < cols; j++) s = (s + Math.imul(A[o + j], v[j])) >>> 0;
    out[i] = s;
  }
  return out;
}

/**
 * True iff C = A×B (mod 2^32), except with probability ≤ 2^-rounds.
 * Each round draws r uniformly from (Z/2^32)^N; if C ≠ A×B, some entry of D = A×B − C is
 * nonzero, and D·r misses it with probability ≤ 1/2, so 64 rounds leave ≤ 2^-64.
 */
export function freivalds(A, B, C, M, K, N, rounds = 64) {
  checkDims(A, B, M, K, N);
  // Zero rounds would "verify" anything. A bad setting must never mean "pay for garbage".
  if (!Number.isInteger(rounds) || rounds < 1) return false;
  if (!(C instanceof Uint32Array) || C.length !== M * N) return false;
  for (let t = 0; t < rounds; t++) {
    const r = randomU32(N);
    const Br = mulVec(B, r, K, N);
    const ABr = mulVec(A, Br, M, K);
    const Cr = mulVec(C, r, M, N);
    for (let i = 0; i < M; i++) if (ABr[i] !== Cr[i]) return false;
  }
  return true;
}

/* ---------- Matrix files: the format the Rust verifier reads ---------- */
// "ZVM1" | rows u32 LE | cols u32 LE | rows*cols u32 LE

const MAX_ENTRIES = 1 << 26; // same cap as the Rust reader

function checkShape(rows, cols) {
  if (!Number.isInteger(rows) || !Number.isInteger(cols) || rows < 1 || cols < 1 || rows * cols > MAX_ENTRIES) {
    throw new RangeError('matrix must be at least 1×1 and at most 2^26 entries');
  }
}

export function encodeMatrix(m, rows, cols) {
  checkShape(rows, cols);
  if (m.length !== rows * cols) throw new RangeError('size mismatch');
  const buf = new ArrayBuffer(12 + 4 * m.length);
  const dv = new DataView(buf);
  dv.setUint32(0, 0x314d565a, true); // "ZVM1"
  dv.setUint32(4, rows, true);
  dv.setUint32(8, cols, true);
  for (let i = 0; i < m.length; i++) dv.setUint32(12 + 4 * i, m[i], true);
  return new Uint8Array(buf);
}

export function decodeMatrix(bytes) {
  const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  if (bytes.byteLength < 12 || dv.getUint32(0, true) !== 0x314d565a) throw new Error('not a ZVM1 matrix');
  const rows = dv.getUint32(4, true), cols = dv.getUint32(8, true);
  checkShape(rows, cols);
  if (bytes.byteLength !== 12 + 4 * rows * cols) throw new Error('ZVM1 length does not match its dimensions');
  const m = new Uint32Array(rows * cols);
  for (let i = 0; i < m.length; i++) m[i] = dv.getUint32(12 + 4 * i, true);
  return { m, rows, cols };
}

/* ---------- Device ---------- */

export class ZvGpu {
  /** Opens WebGPU if present; otherwise returns a CPU-only instance. Never throws for lack of a GPU. */
  static async open({ forceCPU = false, kernelSource } = {}) {
    const g = new ZvGpu();
    g.backend = 'cpu';
    g.info = { reason: 'no WebGPU' };
    if (forceCPU || !globalThis.navigator?.gpu) return g;
    try {
      const adapter = await navigator.gpu.requestAdapter();
      if (!adapter) { g.info = { reason: 'no adapter' }; return g; }
      const device = await adapter.requestDevice();
      const code = kernelSource ?? await (await fetch(KERNEL_URL)).text();
      const module = device.createShaderModule({ code });
      const info = await module.getCompilationInfo?.();
      if (info?.messages?.some((m) => m.type === 'error')) throw new Error('kernel failed to compile');
      g.device = device;
      g.pipeline = device.createComputePipeline({ layout: 'auto', compute: { module, entryPoint: 'main' } });
      g.limits = device.limits;
      g.backend = 'webgpu';
      g.info = { reason: 'ok', subgroups: adapter.features.has('subgroups'), maxBuffer: device.limits.maxStorageBufferBindingSize };
      device.lost.then((l) => { g.backend = 'cpu'; g.info = { reason: `device lost: ${l.message}` }; });
    } catch (e) {
      g.backend = 'cpu';
      g.info = { reason: `WebGPU unavailable: ${e.message}` };
    }
    return g;
  }

  /** C = A×B mod 2^32 — on the GPU when it fits, otherwise on the CPU. Same bits either way. */
  async matmul(A, B, M, K, N, { bandRows = 256 } = {}) {
    checkDims(A, B, M, K, N);
    const bytes = 4 * Math.max(M * K, K * N, M * N);
    if (this.backend !== 'webgpu' || bytes > Math.min(this.limits.maxStorageBufferBindingSize, this.limits.maxBufferSize)) {
      return matmulCPU(A, B, M, K, N);
    }
    try {
      return await this.#matmulGPU(A, B, M, K, N, bandRows);
    } catch (e) {
      // Device lost, out of memory, driver error: finish this call on the CPU (same bits) and
      // stay on the CPU from now on.
      this.backend = 'cpu';
      this.info = { reason: `GPU failed mid-call (${e.message}); using CPU` };
      return matmulCPU(A, B, M, K, N);
    }
  }

  async #matmulGPU(A, B, M, K, N, bandRows) {
    const dev = this.device;
    const S = GPUBufferUsage;
    const buf = (data, usage) => {
      const b = dev.createBuffer({ size: Math.max(16, data.byteLength), usage: usage | S.COPY_DST });
      dev.queue.writeBuffer(b, 0, data);
      return b;
    };
    const a = buf(A, S.STORAGE), b = buf(B, S.STORAGE);
    const c = dev.createBuffer({ size: Math.max(16, 4 * M * N), usage: S.STORAGE | S.COPY_SRC });
    const read = dev.createBuffer({ size: Math.max(16, 4 * M * N), usage: S.MAP_READ | S.COPY_DST });
    const uniforms = [];
    // Short dispatches: one band of rows at a time, so no single submission runs long.
    for (let row0 = 0; row0 < M; row0 += bandRows) {
      const rows = Math.min(bandRows, M - row0);
      const u = buf(new Uint32Array([M, K, N, row0]), S.UNIFORM);
      uniforms.push(u);
      const bind = dev.createBindGroup({
        layout: this.pipeline.getBindGroupLayout(0),
        entries: [a, b, c, u].map((buffer, binding) => ({ binding, resource: { buffer } })),
      });
      const enc = dev.createCommandEncoder();
      const pass = enc.beginComputePass();
      pass.setPipeline(this.pipeline);
      pass.setBindGroup(0, bind);
      pass.dispatchWorkgroups(Math.ceil(N / TILE), Math.ceil(rows / TILE));
      pass.end();
      dev.queue.submit([enc.finish()]);
    }
    const enc = dev.createCommandEncoder();
    enc.copyBufferToBuffer(c, 0, read, 0, 4 * M * N);
    dev.queue.submit([enc.finish()]);
    await read.mapAsync(GPUMapMode.READ);
    const out = new Uint32Array(read.getMappedRange().slice(0, 4 * M * N));
    read.unmap();
    for (const x of [a, b, c, read, ...uniforms]) x.destroy();
    return out;
  }
}

/**
 * The full job, as a requester runs it: send work out, get C back, check it, and only then
 * produce the payment. `pay` is called with nothing if the check fails.
 */
export async function runCheckedJob(worker, A, B, M, K, N, pay) {
  const C = await worker(A, B, M, K, N);
  const ok = freivalds(A, B, C, M, K, N);
  return { C, ok, payment: ok ? await pay() : null };
}
