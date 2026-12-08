// node --test gpu/test — the CPU path, Freivalds, and the file format.
import test from 'node:test';
import assert from 'node:assert/strict';
import { matmulCPU, freivalds, encodeMatrix, decodeMatrix, runCheckedJob, ZvGpu } from '../zv-gpu.js';

function rand(n, seed) {
  const m = new Uint32Array(n);
  let x = seed >>> 0 || 1;
  for (let i = 0; i < n; i++) { x ^= x << 13; x >>>= 0; x ^= x >>> 17; x ^= x << 5; x >>>= 0; m[i] = x; }
  return m;
}
function naive(A, B, M, K, N) {
  const C = new Uint32Array(M * N);
  for (let i = 0; i < M; i++) for (let j = 0; j < N; j++) {
    let s = 0n;
    for (let k = 0; k < K; k++) s += BigInt(A[i * K + k]) * BigInt(B[k * N + j]);
    C[i * N + j] = Number(s % 4294967296n);
  }
  return C;
}

test('CPU matmul equals exact BigInt arithmetic mod 2^32', () => {
  for (const [M, K, N] of [[1, 1, 1], [3, 5, 7], [17, 33, 9], [32, 32, 32]]) {
    const A = rand(M * K, M * 7 + K), B = rand(K * N, N * 13 + K);
    assert.deepEqual(matmulCPU(A, B, M, K, N), naive(A, B, M, K, N));
  }
});

test('Freivalds accepts correct results and rejects every kind of single wrong entry', () => {
  const [M, K, N] = [24, 40, 16];
  const A = rand(M * K, 3), B = rand(K * N, 5);
  const C = matmulCPU(A, B, M, K, N);
  assert.equal(freivalds(A, B, C, M, K, N), true);
  let rejected = 0, trials = 0;
  for (let i = 0; i < C.length; i += 7) {
    for (const delta of [1, 2 ** 31, 2 ** 16, 0xffffffff]) {   // includes the hardest: a 2^31 error
      const bad = C.slice();
      bad[i] = (bad[i] + delta) >>> 0;
      trials++;
      if (!freivalds(A, B, bad, M, K, N)) rejected++;
    }
  }
  assert.equal(rejected, trials, `missed ${trials - rejected} of ${trials} wrong results`);
});

test('Freivalds rejects wrong shapes and lazy answers', () => {
  const [M, K, N] = [8, 8, 8];
  const A = rand(64, 1), B = rand(64, 2);
  assert.equal(freivalds(A, B, new Uint32Array(64), M, K, N), false);   // all zeros
  assert.equal(freivalds(A, B, new Uint32Array(63), M, K, N), false);   // wrong length
  assert.equal(freivalds(A, B, A.slice(), M, K, N), false);             // returns the input
});

test('matrix files round-trip and refuse damage', () => {
  const m = rand(12, 9);
  const bytes = encodeMatrix(m, 3, 4);
  const d = decodeMatrix(bytes);
  assert.deepEqual([d.rows, d.cols, [...d.m]], [3, 4, [...m]]);
  assert.throws(() => decodeMatrix(bytes.slice(0, bytes.length - 1)));
  const bad = bytes.slice(); bad[0] ^= 1;
  assert.throws(() => decodeMatrix(bad));
});

test('without WebGPU it falls back to the CPU, with the same bits', async () => {
  const g = await ZvGpu.open();
  assert.equal(g.backend, 'cpu');
  const A = rand(20 * 30, 4), B = rand(30 * 10, 6);
  assert.deepEqual(await g.matmul(A, B, 20, 30, 10), matmulCPU(A, B, 20, 30, 10));
});

test('a cheating worker is not paid; an honest one is', async () => {
  const [M, K, N] = [16, 16, 16];
  const A = rand(256, 11), B = rand(256, 12);
  let paid = 0;
  const pay = async () => { paid++; return 'signed payment'; };
  const honest = async (a, b, m, k, n) => matmulCPU(a, b, m, k, n);
  const cheat = async (a, b, m, k, n) => { const c = matmulCPU(a, b, m, k, n); c[200] ^= 4; return c; };
  const lazy = async () => new Uint32Array(M * N);
  assert.equal((await runCheckedJob(cheat, A, B, M, K, N, pay)).payment, null);
  assert.equal((await runCheckedJob(lazy, A, B, M, K, N, pay)).payment, null);
  assert.equal((await runCheckedJob(honest, A, B, M, K, N, pay)).payment, 'signed payment');
  assert.equal(paid, 1);
});

test('audit: bad round counts and empty matrices are refused, never accepted', () => {
  const A = new Uint32Array([1, 2, 3, 4]), B = new Uint32Array([5, 6, 7, 8]), junk = new Uint32Array([9, 9, 9, 9]);
  for (const r of [0, -5, 1.5, NaN]) assert.equal(freivalds(A, B, junk, 2, 2, 2, r), false);
  assert.throws(() => encodeMatrix(new Uint32Array(0), 0, 5));
  const fake = new Uint8Array(12); new DataView(fake.buffer).setUint32(0, 0x314d565a, true);
  assert.throws(() => decodeMatrix(fake)); // a 0×0 header
});
