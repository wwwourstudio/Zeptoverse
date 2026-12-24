// Independent cross-check: bip322-js (not our code) signs Zeptoverse's messages as a Bitcoin wallet
// would, writing vectors the Rust verifier must accept.
//   node sdk/test/btc/make-vectors.mjs service/tests/btc-vectors.json
import { writeFileSync } from 'node:fs';
import { wallet } from './wallet.mjs';

const fp = 0x9c5a3256e37d5a722226c49bc87612c6n;
const specs = [
  ['Transfer', ['payer', 'payee', 'amount', 'nonce'], 1],
  ['Cancel', ['id'], 2],
  ['Freeze', ['account', 'epoch'], 3],
  ['Release', ['account', 'epoch'], 4],
  ['Tick', ['time'], 5],
  ['Advise', ['id', 'extra'], 6],
  ['Open', ['id'], 7],
];
const big = (2n ** 128n - 1n).toString();
const out = [];
for (const [name, names, tag] of specs) {
  for (const type of ['p2wpkh', 'p2tr']) {
    for (const [k, values] of [[1, names.map((_, i) => String(111 + i))], [2, names.map(() => big)], [3, names.map(() => '0')]]) {
      const w = wallet(String(k).repeat(64), type);
      const text = [`Zeptoverse ${name}`, `deployment: 0x${fp.toString(16).padStart(32, '0')}`, ...names.map((n, i) => `${n}: ${values[i]}`)].join('\n');
      out.push({ msg: [String(tag), fp.toString(), ...values], type, secret: String(k).repeat(64), address: w.address, text, sig: w.sign(text), legacy: w.signLegacy(text) });
    }
  }
}
writeFileSync(process.argv[2], JSON.stringify(out, null, 1) + '\n');
console.log(`${out.length} vectors signed by bip322-js written`);
