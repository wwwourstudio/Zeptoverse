// Writes ML-DSA-65 vectors made by @noble/post-quantum (JavaScript, not the crate the service
// uses): keys from a seed, and deterministic signatures over the service's own message encoding
// under its context string. The same input always gives the same file, so CI checks it is current.
//   npm ci --ignore-scripts && node vectors.mjs ../../../service/tests/mldsa-noble.json
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';
import { createHash } from 'node:crypto';
import { writeFileSync } from 'node:fs';

const CONTEXT = new TextEncoder().encode('zeptoverse v1');
const hex = (b) => Buffer.from(b).toString('hex');
const seed = (name) => new Uint8Array(createHash('sha256').update(`zeptoverse test ${name}`).digest());

// Every number as 16 big-endian bytes, after a tag and the count (service/src/crypto.rs, msg_bytes).
function encode(msg) {
  const be = (n, len) => Buffer.from(n.toString(16).padStart(len * 2, '0'), 'hex');
  return Buffer.concat([Buffer.from('zeptoverse/msg/v1\0'), be(BigInt(msg.length), 8), ...msg.map((x) => be(x, 16))]);
}

const max = (1n << 128n) - 1n;
const fp = 0x0123456789abcdef0123456789abcdefn;
const messages = {
  pay: [1n, fp, 111n, 222n, 5000000n, 1n],
  payLargest: [1n, max, max, max - 1n, max, max],
  cancel: [2n, fp, 7n],
  freeze: [3n, fp, 666n, 0n],
  release: [4n, fp, 666n, 1n],
  tick: [5n, fp, 1000n],
  advise: [6n, fp, 7n, 50n],
  open: [7n, fp, (1n << 127n) | 99n],
};
const vectors = Object.entries(messages).map(([name, msg]) => {
  const s = seed(name);
  const { publicKey, secretKey } = ml_dsa65.keygen(s);
  const m = encode(msg);
  const sign = (context) => hex(ml_dsa65.sign(m, secretKey, { context, extraEntropy: false }));
  return {
    name, seed: hex(s), public: hex(publicKey), msg: msg.map(String), encoded: hex(m), sig: sign(CONTEXT),
    // The same key and message without our context: a signature made for something else.
    otherContext: name === 'pay' ? { none: sign(new Uint8Array()), v2: sign(new TextEncoder().encode('zeptoverse v2')) } : undefined,
  };
});
writeFileSync(process.argv[2], JSON.stringify({ madeWith: '@noble/post-quantum 0.8.1 (sdk/test/pq/vectors.mjs)', context: 'zeptoverse v1', vectors }, null, 1) + '\n');
