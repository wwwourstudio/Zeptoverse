// Writes ZVM1 vectors for the Rust verifier: A, B, the correct C, and tampered versions.
//   node gpu/test/make-vectors.mjs service/tests/gpu-vectors
import { writeFileSync, mkdirSync } from 'node:fs';
import { matmulCPU, encodeMatrix } from '../zv-gpu.js';
const dir = process.argv[2] ?? 'service/tests/gpu-vectors';
mkdirSync(dir, { recursive: true });
function rand(n, seed) { const m = new Uint32Array(n); let x = seed >>> 0 || 1;
  for (let i = 0; i < n; i++) { x ^= x << 13; x >>>= 0; x ^= x >>> 17; x ^= x << 5; x >>>= 0; m[i] = x; } return m; }
const [M, K, N] = [37, 53, 29];
const A = rand(M * K, 1234), B = rand(K * N, 5678);
const C = matmulCPU(A, B, M, K, N);
const w = (name, m, r, c) => writeFileSync(`${dir}/${name}.zvm`, encodeMatrix(m, r, c));
w('a', A, M, K); w('b', B, K, N); w('c', C, M, N);
const bit = C.slice(); bit[500] ^= 1; w('c-flip-bit', bit, M, N);
const top = C.slice(); top[17] = (top[17] + 2 ** 31) >>> 0; w('c-plus-2pow31', top, M, N);
const lazy = new Uint32Array(M * N); w('c-zeros', lazy, M, N);
console.log(`wrote ${M}x${K} · ${K}x${N} vectors to ${dir}`);
